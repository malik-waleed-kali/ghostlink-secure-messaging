"""File transfer over an authenticated chat session.

Sender:
  1. Check the file is a regular file within the size limit, and hash it.
  2. Offer it (name, size, SHA-256). Wait for the peer's yes or no.
  3. Stream it in 8 KiB chunks, then send an end marker.
  4. Wait for the peer's verdict.

Receiver:
  1. Refuse offers over the size limit without prompting the user.
  2. Sanitize the offered name to a base name that is safe on Windows.
  3. Ask the user (as a separate task, so the chat keeps running).
  4. Write chunks to a quarantine file. Nothing reaches the downloads folder early.
  5. On the end marker, verify the byte count and SHA-256. Then move the file into the
     downloads folder without overwriting anything and set the Mark of the Web on Windows.
     If the mark cannot be set, the file is deleted.

Received files are never opened or executed by GhostLink.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import os
import re
import secrets
import sys
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from ghostlink.core.errors import FileTransferError, ProtocolError
from ghostlink.core.events import EventSink, emit
from ghostlink.core.protocol import (
    Message,
    file_abort,
    file_chunk,
    file_end,
    file_offer,
    file_response,
    file_result,
)

if TYPE_CHECKING:
    from ghostlink.core.secure_connection import PeerSession

FILE_MESSAGE_TYPES = frozenset(
    {"file_offer", "file_response", "file_chunk", "file_end", "file_result", "file_abort"}
)
CHUNK_BYTES = 8192
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
RESPONSE_TIMEOUT = 120.0
RESULT_TIMEOUT = 600.0
INCOMING_DIR_NAME = ".incoming"
MAX_NAME_LENGTH = 128
MAX_EXTENSION_LENGTH = 16

_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_FORBIDDEN_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Cn"})


@dataclass(frozen=True)
class FileOffer:
    transfer_id: str
    name: str
    size: int
    sha256: str


OfferDecision = Callable[[FileOffer], Awaitable[bool]]


def sanitize_filename(raw: object) -> str:
    """Reduce an untrusted name to a safe base name, or raise FileTransferError.

    Removes directory parts (both separators), control and hidden characters (including
    bidirectional overrides that can make a name look like another extension), characters
    Windows forbids, and trailing dots and spaces. Reserved device names such as CON are
    prefixed with an underscore.
    """
    if not isinstance(raw, str):
        raise FileTransferError("file name must be text")
    name = unicodedata.normalize("NFC", raw)
    name = re.split(r"[\\/]", name)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch) not in _HIDDEN_CATEGORIES)
    name = _FORBIDDEN_CHARS.sub("_", name).strip(" .")
    if not name or name in {".", ".."}:
        raise FileTransferError("file name is empty after cleaning")

    # Windows treats everything before the first dot as the device name, so CON.tar.gz
    # is as reserved as CON. Check the first segment, not the stem.
    if name.split(".", 1)[0].upper() in _RESERVED_NAMES:
        name = f"_{name}"
    stem, extension = _split_extension(name)
    if len(stem) > MAX_NAME_LENGTH:
        stem = stem[:MAX_NAME_LENGTH]
    if len(extension) > MAX_EXTENSION_LENGTH:
        extension = extension[:MAX_EXTENSION_LENGTH]
    return f"{stem}{extension}"


def _split_extension(name: str) -> tuple[str, str]:
    if "." in name[1:]:
        stem, _, extension = name.rpartition(".")
        if stem:
            return stem, f".{extension}"
    return name, ""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK_BYTES * 16), b""):
            digest.update(block)
    return digest.hexdigest()


def _decode_chunk(text: str) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("invalid chunk encoding") from exc
    if not raw or len(raw) > CHUNK_BYTES:
        raise ProtocolError("chunk size is out of bounds")
    return raw


def _unique_destination(directory: Path, name: str) -> Path:
    """Reserve a name without overwriting. Uses an exclusive create, so it cannot race."""
    stem, extension = _split_extension(name)
    counter = 0
    while True:
        candidate_name = name if counter == 0 else f"{stem} ({counter}){extension}"
        candidate = directory / candidate_name
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            counter += 1
            continue
        os.close(fd)
        return candidate


def mark_of_web(path: Path) -> bool:
    """Tag a file as downloaded from the internet so Windows warns before running it.

    Returns True when the tag was written. Returns False on platforms without the feature.
    Raises OSError if the tag should have been written but was not.
    """
    if sys.platform != "win32":
        return False
    with open(f"{path}:Zone.Identifier", "w", encoding="ascii", newline="") as handle:
        handle.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    return True


@dataclass
class _Inbound:
    transfer_id: str
    name: str
    size: int
    sha256: str
    state: str  # "awaiting" | "receiving"
    expected_seq: int = 0
    received: int = 0
    hasher: Any = field(default_factory=hashlib.sha256)
    handle: BinaryIO | None = None
    part_path: Path | None = None


class FileTransfers:
    def __init__(
        self,
        session: PeerSession,
        *,
        downloads_dir: Path | None,
        decide: OfferDecision | None,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        events: EventSink | None = None,
    ) -> None:
        self._session = session
        self._downloads = Path(downloads_dir) if downloads_dir is not None else None
        self._decide = decide
        self._max_bytes = max_bytes
        self._events = events
        self._responses: dict[str, asyncio.Future[bool]] = {}
        self._results: dict[str, asyncio.Future[tuple[bool, str]]] = {}
        self._inbound: _Inbound | None = None
        self._decision_tasks: set[asyncio.Task[None]] = set()

    # --- Sending -----------------------------------------------------------------------

    async def send_file(self, path: Path) -> None:
        source = Path(path)
        if source.is_symlink() or not source.is_file():
            raise FileTransferError("only regular files can be sent")
        size = source.stat().st_size
        if size > self._max_bytes:
            raise FileTransferError("file is larger than the transfer limit")
        digest = _sha256_file(source)
        transfer_id = secrets.token_hex(16)

        loop = asyncio.get_running_loop()
        response: asyncio.Future[bool] = loop.create_future()
        result: asyncio.Future[tuple[bool, str]] = loop.create_future()
        self._responses[transfer_id] = response
        self._results[transfer_id] = result
        try:
            await self._session.send(
                file_offer(transfer_id, source.name[:MAX_NAME_LENGTH], size, digest)
            )
            try:
                accepted = await asyncio.wait_for(response, RESPONSE_TIMEOUT)
            except TimeoutError as exc:
                await self._abort(transfer_id, "no response")
                raise FileTransferError("peer did not respond to the offer") from exc
            if not accepted:
                raise FileTransferError("peer declined the file")

            await self._stream(source, transfer_id, size)
            try:
                ok, reason = await asyncio.wait_for(result, RESULT_TIMEOUT)
            except TimeoutError as exc:
                raise FileTransferError("peer did not confirm the file") from exc
            if not ok:
                raise FileTransferError(f"peer could not verify the file: {reason}")
        finally:
            self._responses.pop(transfer_id, None)
            self._results.pop(transfer_id, None)

    async def _stream(self, source: Path, transfer_id: str, size: int) -> None:
        sent = 0
        seq = 0
        try:
            with source.open("rb") as handle:
                while block := handle.read(CHUNK_BYTES):
                    sent += len(block)
                    if sent > size:
                        raise FileTransferError("file grew during transfer")
                    encoded = base64.b64encode(block).decode("ascii")
                    await self._session.send(file_chunk(transfer_id, seq, encoded))
                    seq += 1
            if sent != size:
                raise FileTransferError("file changed size during transfer")
            await self._session.send(file_end(transfer_id))
        except FileTransferError as exc:
            await self._abort(transfer_id, "sender error")
            raise exc

    async def _abort(self, transfer_id: str, reason: str) -> None:
        with contextlib.suppress(Exception):
            await self._session.send(file_abort(transfer_id, reason))

    # --- Receiving ---------------------------------------------------------------------

    async def handle(self, message: Message) -> None:
        kind = message.type
        if kind == "file_offer":
            await self._on_offer(message)
        elif kind == "file_response":
            self._on_response(message)
        elif kind == "file_chunk":
            self._on_chunk(message)
        elif kind == "file_end":
            await self._on_end(message)
        elif kind == "file_result":
            self._on_result(message)
        elif kind == "file_abort":
            self._on_abort(message)
        else:
            raise ProtocolError("not a file message")

    async def _on_offer(self, message: Message) -> None:
        transfer_id = str(message.fields["id"])
        size = int(message.fields["size"])
        digest = str(message.fields["sha256"])

        if self._downloads is None or self._decide is None:
            await self._reject(transfer_id, "file receiving is disabled")
            return
        if self._inbound is not None:
            await self._reject(transfer_id, "another transfer is in progress")
            return
        if size > self._max_bytes:
            await self._reject(transfer_id, "file is larger than the limit")
            return
        try:
            name = sanitize_filename(message.fields["name"])
        except FileTransferError:
            await self._reject(transfer_id, "file name is not acceptable")
            return

        inbound = _Inbound(
            transfer_id=transfer_id,
            name=name,
            size=size,
            sha256=digest,
            state="awaiting",
        )
        self._inbound = inbound
        offer = FileOffer(transfer_id=transfer_id, name=name, size=size, sha256=digest)
        task = asyncio.create_task(self._decide_and_respond(offer, inbound))
        self._decision_tasks.add(task)
        task.add_done_callback(self._decision_tasks.discard)

    async def _reject(self, transfer_id: str, reason: str) -> None:
        emit(self._events, "file_rejected", reason)
        await self._session.send(file_response(transfer_id, False))

    async def _decide_and_respond(self, offer: FileOffer, inbound: _Inbound) -> None:
        decide = self._decide
        if decide is None:
            raise FileTransferError("receiving is disabled")
        try:
            accepted = bool(await decide(offer))
        except Exception:  # a failing prompt must never accept a file
            accepted = False
        try:
            if accepted and self._inbound is inbound:
                self._open_part_file(inbound)
                await self._session.send(file_response(offer.transfer_id, True))
            else:
                self._forget(inbound)
                await self._session.send(file_response(offer.transfer_id, False))
        except (OSError, FileTransferError):
            self._forget(inbound)
            with contextlib.suppress(Exception):
                await self._session.send(file_response(offer.transfer_id, False))

    def _open_part_file(self, inbound: _Inbound) -> None:
        if self._downloads is None:
            raise FileTransferError("receiving is disabled")
        incoming = self._downloads / INCOMING_DIR_NAME
        incoming.mkdir(parents=True, exist_ok=True)
        part = incoming / f"{inbound.transfer_id}.part"
        inbound.part_path = part
        # Exclusive create: a stale part file from an earlier run is never reused.
        inbound.handle = open(part, "xb")
        inbound.state = "receiving"

    def _require_inbound(self, transfer_id: str) -> _Inbound:
        inbound = self._inbound
        if inbound is None or inbound.transfer_id != transfer_id:
            raise ProtocolError("file message for an unknown transfer")
        return inbound

    def _on_chunk(self, message: Message) -> None:
        inbound = self._require_inbound(str(message.fields["id"]))
        if inbound.state != "receiving" or inbound.handle is None:
            raise ProtocolError("file data arrived before it was accepted")
        if int(message.fields["seq"]) != inbound.expected_seq:
            raise ProtocolError("file chunk arrived out of order")
        data = _decode_chunk(str(message.fields["data"]))
        if inbound.received + len(data) > inbound.size:
            raise ProtocolError("file data exceeds the declared size")
        inbound.handle.write(data)
        inbound.hasher.update(data)
        inbound.received += len(data)
        inbound.expected_seq += 1

    async def _on_end(self, message: Message) -> None:
        transfer_id = str(message.fields["id"])
        inbound = self._require_inbound(transfer_id)
        if inbound.state != "receiving" or inbound.handle is None:
            raise ProtocolError("end marker arrived before the file was accepted")
        inbound.handle.close()
        inbound.handle = None

        if inbound.received != inbound.size:
            self._discard(inbound)
            await self._finish(transfer_id, False, "size mismatch")
            return
        if inbound.hasher.hexdigest() != inbound.sha256:  # public data; not a secret compare
            self._discard(inbound)
            emit(self._events, "file_rejected", "hash mismatch")
            await self._finish(transfer_id, False, "hash mismatch")
            return

        try:
            self._place(inbound)
        except OSError:
            self._discard(inbound)
            await self._finish(transfer_id, False, "could not store the file")
            return
        # The local path stays on this machine; only the verdict goes back to the peer.
        emit(self._events, "file_received", inbound.name)
        await self._finish(transfer_id, True, "ok")

    def _place(self, inbound: _Inbound) -> Path:
        if self._downloads is None or inbound.part_path is None:
            raise OSError("no quarantined file to place")
        self._downloads.mkdir(parents=True, exist_ok=True)
        destination = _unique_destination(self._downloads, inbound.name)
        os.replace(inbound.part_path, destination)
        try:
            mark_of_web(destination)
        except OSError as exc:
            # Fail closed: a file without its Mark of the Web is worse than no file.
            destination.unlink(missing_ok=True)
            raise OSError("could not mark file as downloaded") from exc
        return destination

    async def _finish(self, transfer_id: str, ok: bool, reason: str) -> None:
        self._inbound = None
        await self._session.send(file_result(transfer_id, ok, reason))

    def _on_response(self, message: Message) -> None:
        future = self._responses.get(str(message.fields["id"]))
        if future is not None and not future.done():
            future.set_result(bool(message.fields["accepted"]))

    def _on_result(self, message: Message) -> None:
        future = self._results.get(str(message.fields["id"]))
        if future is not None and not future.done():
            future.set_result((bool(message.fields["ok"]), str(message.fields["reason"])))

    def _on_abort(self, message: Message) -> None:
        transfer_id = str(message.fields["id"])
        emit(self._events, "transfer_aborted", str(message.fields["reason"]))
        inbound = self._inbound
        if inbound is not None and inbound.transfer_id == transfer_id:
            self._discard(inbound)
        future = self._results.get(transfer_id)
        if future is not None and not future.done():
            future.set_result((False, "aborted by peer"))

    # --- Cleanup -----------------------------------------------------------------------

    def _forget(self, inbound: _Inbound) -> None:
        if self._inbound is inbound:
            self._inbound = None

    def _discard(self, inbound: _Inbound) -> None:
        if inbound.handle is not None:
            with contextlib.suppress(OSError):
                inbound.handle.close()
            inbound.handle = None
        if inbound.part_path is not None:
            with contextlib.suppress(OSError):
                inbound.part_path.unlink(missing_ok=True)
        self._forget(inbound)

    async def close(self) -> None:
        """Called when the session ends. Drops partial files and fails waiting senders."""
        for task in list(self._decision_tasks):
            task.cancel()
        if self._inbound is not None:
            self._discard(self._inbound)
        for future in list(self._responses.values()):
            if not future.done():
                future.set_exception(FileTransferError("session ended"))
        for result in list(self._results.values()):
            if not result.done():
                result.set_exception(FileTransferError("session ended"))
