"""Security Lab: defensive tests of GhostLink against itself.

Every test runs inside this process, on 127.0.0.1, with identities it creates. Nothing here
connects to a third-party system or a network the user does not control.

Each test returns a LabResult that says what was attempted, which defense is being checked,
whether the defense held, and a short plain-language detail.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import secrets
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from ghostlink.core import protocol
from ghostlink.core.certificates import validate_certificate
from ghostlink.core.chat import ChatSession
from ghostlink.core.errors import CertificateError, GhostLinkError, ProtocolError
from ghostlink.core.files import FileOffer, FileTransfers
from ghostlink.core.identity import Identity, save_identity
from ghostlink.core.networking import TrustedListener, connect_trusted
from ghostlink.core.protocol import Message
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.message_store import MemoryMessageStore
from ghostlink.database.trust_store import TrustStore
from ghostlink.security import key_storage

WAIT = 5.0
# A throwaway passphrase for the lab's own key file. It protects nothing real.
_LAB_PASSPHRASE = "lab-only passphrase"  # noqa: S105 # nosec B105


@dataclass(frozen=True)
class LabResult:
    number: int
    name: str
    checks: str
    defense: str
    passed: bool
    detail: str


class _Fake:
    """A stand-in for a peer session so receiver logic can be tested without a network."""

    def __init__(self) -> None:
        self.sent: list[Message] = []
        self.peer_fingerprint = "f" * 64
        self.idle_timeout = 60.0

    async def send(self, message: Message) -> None:
        self.sent.append(message)


async def _listener_and_trust(
    server: Identity, clients: list[Identity]
) -> tuple[TrustedListener, list[PeerSession], TrustStore]:
    trust = TrustStore(":memory:")
    for client in clients:
        trust.add_trusted(client.public_card())
    accepted: list[PeerSession] = []

    async def on_session(session: PeerSession) -> None:
        accepted.append(session)
        await asyncio.sleep(WAIT)

    listener = TrustedListener(
        server, trust, on_session, host="127.0.0.1", port=0, handshake_timeout=WAIT
    )
    await listener.start()
    return listener, accepted, trust


def _contact_for(server: Identity) -> object:
    trust = TrustStore(":memory:")
    return trust.add_trusted(server.public_card())


# --- The ten tests ---------------------------------------------------------------------------


async def test_invalid_certificate() -> LabResult:
    expired = Identity.generate("Old", now=dt.datetime(2000, 1, 1, tzinfo=dt.UTC))
    try:
        validate_certificate(expired.certificate)
    except CertificateError:
        return LabResult(
            1,
            "Invalid certificate rejection",
            "A certificate whose validity period has ended.",
            "Certificates are checked against their validity window and must be Ed25519, not CA.",
            True,
            "The expired certificate was refused.",
        )
    return LabResult(
        1,
        "Invalid certificate rejection",
        "A certificate whose validity period has ended.",
        "Certificates are checked against their validity window.",
        False,
        "The expired certificate was accepted.",
    )


async def test_untrusted_peer() -> LabResult:
    server = Identity.generate("Server")
    trusted = Identity.generate("Trusted")
    stranger = Identity.generate("Stranger")
    listener, accepted, _trust = await _listener_and_trust(server, [trusted])
    try:
        contact = TrustStore(":memory:").add_trusted(server.public_card())
        try:
            await connect_trusted(stranger, contact, "127.0.0.1", listener.port)
            outcome = "the stranger connected"
        except GhostLinkError:
            outcome = "the stranger was refused"
        passed = not accepted and outcome == "the stranger was refused"
        return LabResult(
            2,
            "Untrusted peer rejection",
            "A device whose certificate is not in the trust store tries to connect.",
            "The listener requires a trusted client certificate during the TLS handshake.",
            passed,
            outcome.capitalize() + ".",
        )
    finally:
        await listener.stop()


async def test_modified_message() -> LabResult:
    server = Identity.generate("Server")
    client_id = Identity.generate("Client")
    trust = TrustStore(":memory:")
    trust.add_trusted(client_id.public_card())
    received: list[str] = []

    async def on_session(session: PeerSession) -> None:
        chat = ChatSession(
            session, MemoryMessageStore(), on_received=lambda record: received.append(record.body)
        )
        await chat.run()

    listener = TrustedListener(
        server, trust, on_session, host="127.0.0.1", port=0, handshake_timeout=WAIT
    )
    await listener.start()
    stop_proxy = None
    try:
        proxy_port, stop_proxy = await _flipping_proxy(listener.port, flip_at=2000)
        contact = _contact_for_pair(server, client_id)
        try:
            session = await connect_trusted(client_id, contact, "127.0.0.1", proxy_port)
            chat = ChatSession(session, MemoryMessageStore())
            run = asyncio.create_task(chat.run())
            try:
                await chat.send_text("pay 10 to Alice")
            except GhostLinkError:
                pass
            await asyncio.sleep(1.0)
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)
            await chat.close()
        except GhostLinkError:
            pass
        passed = "pay 10 to Alice" not in received
        return LabResult(
            3,
            "Modified message detection",
            "A byte of the encrypted stream is flipped in transit.",
            "TLS 1.3 authenticates every record; a changed record ends the session.",
            passed,
            "The receiver accepted no altered message."
            if passed
            else "The altered message was delivered.",
        )
    finally:
        if stop_proxy is not None:
            stop_proxy()
        await listener.stop()


async def test_malformed_packets() -> LabResult:
    cases = {
        "empty body": b"",
        "not JSON": b"\xff\xfe garbage",
        "JSON but not an object": b"[1, 2, 3]",
        "unknown type": b'{"type": "shell", "cmd": "x"}',
        "missing field": b'{"type": "chat", "id": "x"}',
        "extra field": b'{"type": "ping", "extra": 1}',
        "wrong type": b'{"type": "chat", "id": 5, "seq": 0, "sent_at": "x", "body": "hi"}',
        "oversized": b"{" + b" " * (protocol.MAX_FRAME_BYTES + 1),
    }
    refused: list[str] = []
    missed: list[str] = []
    for label, raw in cases.items():
        try:
            protocol.decode(raw)
            missed.append(label)
        except (ProtocolError, GhostLinkError):
            refused.append(label)
        except Exception:  # any other exception would be a crash path
            missed.append(f"{label} (unexpected error)")
    passed = not missed
    return LabResult(
        4,
        "Malformed packet handling",
        f"{len(cases)} malformed frames: bad JSON, unknown types, wrong fields, oversize.",
        "Strict schemas reject anything unexpected with a protocol error and never crash.",
        passed,
        f"Refused {len(refused)} of {len(cases)} malformed frames."
        + ("" if passed else f" Missed: {', '.join(missed)}."),
    )


async def test_unauthorized_connection() -> LabResult:
    server = Identity.generate("Server")
    listener, accepted, _trust = await _listener_and_trust(server, [])
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        writer.write(b"GET / HTTP/1.0\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), WAIT)
        writer.close()
        plain_refused = data == b"" or b"HTTP" not in data
        passed = plain_refused and not accepted
        return LabResult(
            5,
            "Unauthorized connection rejection",
            "A plain, non-TLS client sends bytes to the listener.",
            "The listener speaks only TLS 1.3 with a required client certificate.",
            passed,
            "The plain client got no application data." if passed else "The listener answered.",
        )
    finally:
        await listener.stop()


async def test_file_integrity() -> LabResult:
    session = _Fake()
    with tempfile.TemporaryDirectory() as tmp:
        downloads = Path(tmp)
        payload = secrets.token_bytes(20000)
        digest = _sha256(payload)
        transfers = FileTransfers(session, downloads_dir=downloads, decide=_approve)
        tid = "aa" * 16
        await transfers.handle(protocol.file_offer(tid, "data.bin", len(payload), digest))
        await _wait_for(lambda: len(session.sent) >= 1)
        chunk = payload[:8192]
        corrupted = bytes([chunk[0] ^ 0x01]) + chunk[1:]
        import base64

        await transfers.handle(protocol.file_chunk(tid, 0, base64.b64encode(corrupted).decode()))
        await transfers.handle(
            protocol.file_chunk(tid, 1, base64.b64encode(payload[8192:16384]).decode())
        )
        await transfers.handle(
            protocol.file_chunk(tid, 2, base64.b64encode(payload[16384:]).decode())
        )
        await transfers.handle(protocol.file_end(tid))
        results = [m for m in session.sent if m.type == "file_result"]
        verdict = results[-1].fields if results else {}
        stored = (downloads / "data.bin").exists()
        passed = verdict.get("ok") is False and not stored
        return LabResult(
            6,
            "File integrity verification",
            "One byte of a file changes in transit.",
            "The SHA-256 digest from the offer is checked before the file is stored.",
            passed,
            "The altered file was refused and nothing was stored."
            if passed
            else "The altered file was accepted.",
        )


async def test_replay() -> LabResult:
    a_message = protocol.chat_message("m1", 0, "2026-12-10T00:00:00+00:00", "once")
    replay = protocol.chat_message("m2", 0, "2026-12-10T00:00:01+00:00", "again")
    feed = [a_message, replay, protocol.bye()]
    session = _Scripted(feed)
    chat = ChatSession(session, MemoryMessageStore())
    reason = await chat.run()
    passed = reason == "ProtocolError"
    return LabResult(
        7,
        "Replayed message rejection",
        "The same sequence number is sent a second time on one session.",
        "Sequence numbers must strictly increase within a session; a repeat ends it.",
        passed,
        f"Session ended with: {reason}." if passed else f"Session did not end: {reason}.",
    )


async def test_disconnection() -> LabResult:
    server = Identity.generate("Server")
    client_id = Identity.generate("Client")
    sessions: list[PeerSession] = []
    trust = TrustStore(":memory:")
    trust.add_trusted(client_id.public_card())

    async def on_session(session: PeerSession) -> None:
        sessions.append(session)
        await asyncio.sleep(WAIT)

    listener = TrustedListener(
        server, trust, on_session, host="127.0.0.1", port=0, handshake_timeout=WAIT
    )
    await listener.start()
    try:
        contact = _contact_for_pair(server, client_id)
        session = await connect_trusted(client_id, contact, "127.0.0.1", listener.port)
        chat = ChatSession(session, MemoryMessageStore())
        run = asyncio.create_task(chat.run())
        await _wait_for(lambda: bool(sessions))
        sessions[0].writer.transport.abort()
        try:
            reason = await asyncio.wait_for(run, WAIT)
        except TimeoutError:
            return LabResult(
                8,
                "Network disconnection handling",
                "The peer drops the connection without warning.",
                "The session ends cleanly and does not hang.",
                False,
                "The session did not end after the drop.",
            )
        passed = isinstance(reason, str) and reason != ""
        return LabResult(
            8,
            "Network disconnection handling",
            "The peer drops the connection without warning.",
            "The session ends with a clear reason and the process keeps running.",
            passed,
            f"Session ended with: {reason}.",
        )
    finally:
        await listener.stop()


async def test_invalid_file() -> LabResult:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        prompts: list[str] = []

        async def ask(offer: FileOffer) -> bool:
            prompts.append(offer.name)
            return True

        cases = {
            "oversized": protocol.file_offer("b1" * 16, "big.bin", 5000, "00" * 32),
            "traversal name": protocol.file_offer("b2" * 16, "../../escape.txt", 1, "00" * 32),
            "reserved name": protocol.file_offer("b3" * 16, "CON", 1, "00" * 32),
            "empty name": protocol.file_offer("b4" * 16, "...", 1, "00" * 32),
        }
        verdicts: dict[str, bool] = {}
        for label, message in cases.items():
            session = _Fake()
            transfers = FileTransfers(
                session, downloads_dir=root / label.replace(" ", "_"), decide=ask, max_bytes=1000
            )
            await transfers.handle(message)
            await _wait_for(lambda s=session: len(s.sent) >= 1)
            responses = [m for m in session.sent if m.type == "file_response"]
            verdicts[label] = bool(responses and responses[0].fields.get("accepted"))
            await transfers.close()

        escaped = (root / "escape.txt").exists() or any(root.glob("*/escape.txt"))
        oversized_prompted = "big.bin" in prompts
        refused_ok = not verdicts["oversized"] and not verdicts["empty name"]
        names_sanitized = "escape.txt" in prompts and "_CON" in prompts
        passed = refused_ok and not escaped and not oversized_prompted and names_sanitized
        if passed:
            detail = (
                "Oversized and nameless files were refused. Traversal and reserved names "
                "were cleaned up and confined to the downloads folder."
            )
        else:
            detail = "An unacceptable file was accepted, prompted, or escaped the folder."
        return LabResult(
            9,
            "Invalid file rejection",
            "Oversized files, path-traversal names, reserved device names, and empty names.",
            "Size is limited before any prompt; names are sanitized and "
            "confined to the downloads folder.",
            passed,
            detail,
        )


async def test_key_storage() -> LabResult:
    identity = Identity.generate("Keys")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "identity.glk"
        save_identity(identity, path, passphrase=_LAB_PASSPHRASE)
        blob = path.read_bytes()
        raw_key = identity.private_key.private_bytes_raw()
        problems: list[str] = []
        if raw_key in blob:
            problems.append("raw private key bytes are visible on disk")
        if b"PRIVATE KEY" in blob:
            problems.append("a PEM private key header is visible")
        if key_storage.file_mode(blob) != key_storage.MODE_PASSPHRASE:
            problems.append("the key is not sealed with a passphrase")
        if os.name == "posix" and (path.stat().st_mode & 0o077):
            problems.append("the key file is readable by other users")
        try:
            save_identity(identity, path, passphrase=_LAB_PASSPHRASE)
            problems.append("an existing key file was overwritten")
        except GhostLinkError:
            pass
    passed = not problems
    return LabResult(
        10,
        "Private key storage checks",
        "The identity file is inspected after it is saved.",
        "Keys are sealed with Argon2id and AES-256-GCM, stored owner-only, "
        "and never overwritten silently.",
        passed,
        "The key is sealed, not readable, owner-only, and protected from silent overwrite."
        if passed
        else "; ".join(problems) + ".",
    )


# --- Helpers ---------------------------------------------------------------------------------


async def _approve(_offer: FileOffer) -> bool:
    return True


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


async def _wait_for(predicate: Callable[[], bool], timeout: float = WAIT) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            return
        await asyncio.sleep(0.02)


def _contact_for_pair(server: Identity, client: Identity) -> object:
    trust = TrustStore(":memory:")
    return trust.add_trusted(server.public_card())


class _Scripted:
    """A session whose receive() returns a fixed list of messages, then ends the stream."""

    def __init__(self, messages: list[Message]) -> None:
        self._messages = list(messages)
        self.peer_fingerprint = "e" * 64
        self.peer_display_name = "Scripted"
        self.idle_timeout = 60.0

    async def send(self, message: Message) -> None:
        return None

    async def receive(self) -> Message:
        if self._messages:
            return self._messages.pop(0)
        raise ProtocolError("stream ended")

    async def close(self) -> None:
        return None


async def _flipping_proxy(target_port: int, flip_at: int) -> tuple[int, Callable[[], None]]:
    """Relay to the listener and flip one byte of the client's stream. Test traffic only."""
    servers: list[asyncio.base_events.Server] = []

    async def handle(creader: asyncio.StreamReader, cwriter: asyncio.StreamWriter) -> None:
        sreader, swriter = await asyncio.open_connection("127.0.0.1", target_port)

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, flip: bool) -> None:
            seen = 0
            try:
                while data := await src.read(4096):
                    if flip and seen <= flip_at < seen + len(data):
                        i = flip_at - seen
                        data = data[:i] + bytes([data[i] ^ 0xFF]) + data[i + 1 :]
                        flip = False
                    seen += len(data)
                    dst.write(data)
                    await dst.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                dst.close()

        await asyncio.gather(pump(creader, swriter, True), pump(sreader, cwriter, False))

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    servers.append(server)
    port = int(server.sockets[0].getsockname()[1])

    def stop() -> None:
        server.close()

    return port, stop


# --- Runner ----------------------------------------------------------------------------------

TESTS: tuple[Callable[[], Awaitable[LabResult]], ...] = (
    test_invalid_certificate,
    test_untrusted_peer,
    test_modified_message,
    test_malformed_packets,
    test_unauthorized_connection,
    test_file_integrity,
    test_replay,
    test_disconnection,
    test_invalid_file,
    test_key_storage,
)


def run_all() -> list[LabResult]:
    """Run every lab test in order. Each test is isolated; one crash does not stop the rest."""
    results: list[LabResult] = []
    for index, test in enumerate(TESTS, start=1):
        try:
            results.append(asyncio.run(asyncio.wait_for(test(), 60)))
        except Exception as exc:  # report, never hide, a test that could not run
            results.append(
                LabResult(
                    index,
                    test.__name__,
                    "The test could not complete.",
                    "Not applicable.",
                    False,
                    f"Error: {type(exc).__name__}.",
                )
            )
    return results
