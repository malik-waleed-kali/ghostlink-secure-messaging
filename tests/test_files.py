"""File transfer tests.

Two layers:
- Receiver unit tests drive FileTransfers with a fake session, so each hostile or broken
  sequence is exercised exactly.
- Live tests run full transfers over TLS 1.3 on loopback.
"""

import asyncio
import base64
import contextlib
import hashlib
import os
import secrets
import sys
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import pytest

from ghostlink.core.chat import ChatSession
from ghostlink.core.errors import FileTransferError, GhostLinkError, ProtocolError
from ghostlink.core.events import SecurityEvent
from ghostlink.core.files import (
    CHUNK_BYTES,
    FileTransfers,
    mark_of_web,
    sanitize_filename,
)
from ghostlink.core.identity import Identity
from ghostlink.core.networking import TrustedListener, connect_trusted
from ghostlink.core.protocol import (
    Message,
    file_abort,
    file_chunk,
    file_end,
    file_offer,
)
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.message_store import MemoryMessageStore
from ghostlink.database.trust_store import TrustStore

OVERALL_TIMEOUT = 60
WAIT = 5
TID = "ab" * 16


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(asyncio.wait_for(coro, OVERALL_TIMEOUT))


async def wait_until(predicate: Callable[[], bool], timeout: float = WAIT) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition was not met in time")
        await asyncio.sleep(0.02)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class FakeSession:
    def __init__(self) -> None:
        self.sent: list[Message] = []

    async def send(self, message: Message) -> None:
        self.sent.append(message)

    def responses(self) -> list[Message]:
        return [m for m in self.sent if m.type == "file_response"]

    def results(self) -> list[Message]:
        return [m for m in self.sent if m.type == "file_result"]


def approve_all(calls: list[str] | None = None) -> Callable[[Any], Coroutine[Any, Any, bool]]:
    async def decide(offer: Any) -> bool:
        if calls is not None:
            calls.append(offer.name)
        return True

    return decide


def deny_all(calls: list[str] | None = None) -> Callable[[Any], Coroutine[Any, Any, bool]]:
    async def decide(offer: Any) -> bool:
        if calls is not None:
            calls.append(offer.name)
        return False

    return decide


# --- Filename sanitization -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\evil.exe", "evil.exe"),
        ("C:\\Users\\bob\\note.txt", "note.txt"),
        ("a<b>c.txt", "a_b_c.txt"),
        ("trailing. ", "trailing"),
        ("normal file.pdf", "normal file.pdf"),
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("CON.tar.gz", "_CON.tar.gz"),
        ("COM1.log", "_COM1.log"),
        ("conx.txt", "conx.txt"),
        ("e\u0301.txt", "\u00e9.txt"),
    ],
)
def test_sanitize_produces_a_safe_base_name(raw: str, expected: str) -> None:
    assert sanitize_filename(raw) == expected


def test_sanitize_removes_right_to_left_override() -> None:
    cleaned = sanitize_filename("invoice\u202efdp.exe")
    assert "\u202e" not in cleaned
    assert cleaned == "invoicefdp.exe"


@pytest.mark.parametrize("raw", ["", "...", ".", "..", "   ", 42, None])
def test_sanitize_refuses_names_with_nothing_left(raw: object) -> None:
    with pytest.raises(FileTransferError):
        sanitize_filename(raw)


def test_sanitize_truncates_long_names_and_keeps_the_extension() -> None:
    cleaned = sanitize_filename("a" * 300 + ".pdf")
    assert cleaned.endswith(".pdf")
    assert len(cleaned) <= 128 + 4


# --- Receiver: successful and failing transfers, with a fake session -----------------------


def test_receiver_stores_a_verified_file_and_reports_ok(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        downloads = tmp_path / "downloads"
        receiver = FileTransfers(session, downloads_dir=downloads, decide=approve_all())
        data = secrets.token_bytes(CHUNK_BYTES * 2 + 100)
        await receiver.handle(
            file_offer(TID, "report.bin", len(data), hashlib.sha256(data).hexdigest())
        )
        await wait_until(lambda: len(session.responses()) == 1)
        assert session.responses()[0].fields["accepted"] is True

        for seq, start in enumerate(range(0, len(data), CHUNK_BYTES)):
            await receiver.handle(file_chunk(TID, seq, b64(data[start : start + CHUNK_BYTES])))
        await receiver.handle(file_end(TID))

        [result] = session.results()
        assert result.fields == {"id": TID, "ok": True, "reason": "ok"}
        assert (downloads / "report.bin").read_bytes() == data
        assert list((downloads / ".incoming").iterdir()) == []

    run(scenario())


def test_wrong_digest_is_rejected_and_nothing_is_stored(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        downloads = tmp_path / "downloads"
        receiver = FileTransfers(session, downloads_dir=downloads, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 5, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(b"hello")))
        await receiver.handle(file_end(TID))

        [result] = session.results()
        assert result.fields["ok"] is False
        assert result.fields["reason"] == "hash mismatch"
        assert not (downloads / "x.bin").exists()
        assert list((downloads / ".incoming").iterdir()) == []

    run(scenario())


def test_short_file_is_rejected_on_size(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 100, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(b"only ten!")))
        await receiver.handle(file_end(TID))
        assert session.results()[0].fields["reason"] == "size mismatch"

    run(scenario())


def test_oversized_offer_is_declined_without_prompting(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        prompts: list[str] = []
        receiver = FileTransfers(
            session,
            downloads_dir=tmp_path,
            decide=approve_all(prompts),
            max_bytes=1000,
        )
        await receiver.handle(file_offer(TID, "big.bin", 5000, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        assert session.responses()[0].fields["accepted"] is False
        assert prompts == []  # the user is never asked about a file that is too big

    run(scenario())


def test_offer_with_hostile_name_is_stored_under_its_base_name(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        downloads = tmp_path / "downloads"
        receiver = FileTransfers(session, downloads_dir=downloads, decide=approve_all())
        data = b"x"
        await receiver.handle(
            file_offer(TID, "../../../../etc/passwd", 1, hashlib.sha256(data).hexdigest())
        )
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(data)))
        await receiver.handle(file_end(TID))
        assert (downloads / "passwd").read_bytes() == data
        assert not (tmp_path / "etc").exists()

    run(scenario())


def test_unusable_name_is_declined(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "...", 1, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        assert session.responses()[0].fields["accepted"] is False

    run(scenario())


def test_a_prompt_that_fails_never_accepts(tmp_path: Path) -> None:
    async def broken(_offer: Any) -> bool:
        raise RuntimeError("dialog crashed")

    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=broken)
        await receiver.handle(file_offer(TID, "x.bin", 1, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        assert session.responses()[0].fields["accepted"] is False

    run(scenario())


def test_second_offer_while_one_is_pending_is_declined(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        gate = asyncio.Event()

        async def slow(_offer: Any) -> bool:
            await gate.wait()
            return True

        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=slow)
        await receiver.handle(file_offer(TID, "one.bin", 1, "00" * 32))
        await receiver.handle(file_offer("cd" * 16, "two.bin", 1, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        assert session.responses()[0].fields["id"] == "cd" * 16
        assert session.responses()[0].fields["accepted"] is False
        gate.set()
        await wait_until(lambda: len(session.responses()) == 2)

    run(scenario())


def test_chunk_before_acceptance_is_a_protocol_violation(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=deny_all())
        await receiver.handle(file_offer(TID, "x.bin", 1, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        with pytest.raises(ProtocolError):
            await receiver.handle(file_chunk(TID, 0, b64(b"x")))

    run(scenario())


@pytest.mark.parametrize(
    ("seq", "data", "message"),
    [
        (1, b64(b"ab"), "out of order"),
        (0, "!!not base64!!", "invalid chunk encoding"),
        (0, b64(b""), "out of bounds"),
        (0, b64(b"x" * (CHUNK_BYTES + 1)), "out of bounds"),
    ],
)
def test_bad_chunks_end_the_transfer_with_a_protocol_error(
    tmp_path: Path, seq: int, data: str, message: str
) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 10, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        with pytest.raises(ProtocolError, match=message):
            await receiver.handle(file_chunk(TID, seq, data))

    run(scenario())


def test_chunk_beyond_the_declared_size_is_refused(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 3, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        with pytest.raises(ProtocolError, match="exceeds the declared size"):
            await receiver.handle(file_chunk(TID, 0, b64(b"four")))

    run(scenario())


def test_peer_abort_removes_the_partial_file(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 10, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(b"partial")))
        part = tmp_path / ".incoming" / f"{TID}.part"
        assert part.exists()
        await receiver.handle(file_abort(TID, "changed my mind"))
        assert not part.exists()

    run(scenario())


def test_closing_the_session_removes_partial_files(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        receiver = FileTransfers(session, downloads_dir=tmp_path, decide=approve_all())
        await receiver.handle(file_offer(TID, "x.bin", 10, "00" * 32))
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(b"partial")))
        await receiver.close()
        assert list((tmp_path / ".incoming").iterdir()) == []

    run(scenario())


def test_same_name_twice_does_not_overwrite(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        downloads = tmp_path / "downloads"
        receiver = FileTransfers(session, downloads_dir=downloads, decide=approve_all())
        for index, payload in enumerate([b"first", b"second"]):
            tid = f"{index:02d}" * 16
            await receiver.handle(
                file_offer(tid, "same.txt", len(payload), hashlib.sha256(payload).hexdigest())
            )
            await wait_until(lambda n=index + 1: len(session.responses()) == n)
            await receiver.handle(file_chunk(tid, 0, b64(payload)))
            await receiver.handle(file_end(tid))
        assert (downloads / "same.txt").read_bytes() == b"first"
        assert (downloads / "same (1).txt").read_bytes() == b"second"

    run(scenario())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_received_file_is_not_executable(tmp_path: Path) -> None:
    async def scenario() -> None:
        session = FakeSession()
        downloads = tmp_path / "downloads"
        receiver = FileTransfers(session, downloads_dir=downloads, decide=approve_all())
        payload = b"#!/bin/sh\necho hi\n"
        await receiver.handle(
            file_offer(TID, "script.sh", len(payload), hashlib.sha256(payload).hexdigest())
        )
        await wait_until(lambda: len(session.responses()) == 1)
        await receiver.handle(file_chunk(TID, 0, b64(payload)))
        await receiver.handle(file_end(TID))
        assert (downloads / "script.sh").stat().st_mode & 0o111 == 0

    run(scenario())


def test_mark_of_web_is_skipped_off_windows(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_bytes(b"x")
    if sys.platform == "win32":
        pytest.skip("the Mark of the Web is applied on Windows")
    assert mark_of_web(target) is False


# --- Live transfers over TLS 1.3 -----------------------------------------------------------


async def open_live(
    alice: Identity,
    bob: Identity,
    *,
    alice_downloads: Path,
    decide: Any,
    alice_max: int | None = None,
    bob_max: int | None = None,
    alice_events: list[SecurityEvent] | None = None,
) -> tuple[TrustedListener, ChatSession, asyncio.Task[str]]:
    server_chats: asyncio.Queue[ChatSession] = asyncio.Queue()

    async def on_session(session: PeerSession) -> None:
        kwargs: dict[str, Any] = {}
        if alice_max is not None:
            kwargs["max_file_bytes"] = alice_max
        chat = ChatSession(
            session,
            MemoryMessageStore(),
            downloads_dir=alice_downloads,
            decide_offer=decide,
            events=alice_events.append if alice_events is not None else None,
            **kwargs,
        )
        await server_chats.put(chat)
        await chat.run()

    bob_trust = TrustStore(":memory:")
    bob_trust.add_trusted(alice.public_card())
    alice_trust = TrustStore(":memory:")
    alice_trust.add_trusted(bob.public_card())
    listener = TrustedListener(alice, alice_trust, on_session)
    await listener.start()

    contact = bob_trust.get(alice.fingerprint)
    assert contact is not None
    session = await connect_trusted(bob, contact, "127.0.0.1", listener.port)
    client_kwargs: dict[str, Any] = {}
    if bob_max is not None:
        client_kwargs["max_file_bytes"] = bob_max
    client = ChatSession(session, MemoryMessageStore(), **client_kwargs)
    task = asyncio.create_task(client.run())
    return listener, client, task


async def close_live(
    listener: TrustedListener, client: ChatSession, task: asyncio.Task[str]
) -> None:
    await client.close()
    await listener.stop()
    if not task.done():
        task.cancel()
    with contextlib.suppress(asyncio.CancelledError, GhostLinkError):
        await task


def test_file_sent_end_to_end_is_stored_verified_and_reported(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        downloads = tmp_path / "alice-downloads"
        events: list[SecurityEvent] = []
        listener, client, task = await open_live(
            alice,
            bob,
            alice_downloads=downloads,
            decide=approve_all(),
            alice_events=events,
        )
        try:
            source = tmp_path / "bob-photo.bin"
            payload = os.urandom(300_000)  # several chunks
            source.write_bytes(payload)
            await client.send_file(source)
            stored = downloads / "bob-photo.bin"
            await wait_until(lambda: stored.exists())
            assert stored.read_bytes() == payload
            assert any(e.code == "file_received" for e in events)
        finally:
            await close_live(listener, client, task)

    run(scenario())


def test_declined_file_raises_for_the_sender_and_stores_nothing(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        downloads = tmp_path / "alice-downloads"
        listener, client, task = await open_live(
            alice, bob, alice_downloads=downloads, decide=deny_all()
        )
        try:
            source = tmp_path / "nope.txt"
            source.write_bytes(b"not wanted")
            with pytest.raises(FileTransferError, match="declined"):
                await client.send_file(source)
            assert not (downloads / "nope.txt").exists()
        finally:
            await close_live(listener, client, task)

    run(scenario())


def test_receiver_size_limit_declines_a_file_too_big_for_it(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        downloads = tmp_path / "alice-downloads"
        prompts: list[str] = []
        listener, client, task = await open_live(
            alice,
            bob,
            alice_downloads=downloads,
            decide=approve_all(prompts),
            alice_max=1000,
        )
        try:
            source = tmp_path / "large.bin"
            source.write_bytes(os.urandom(5000))
            with pytest.raises(FileTransferError, match="declined"):
                await client.send_file(source)
            assert prompts == []
        finally:
            await close_live(listener, client, task)

    run(scenario())


def test_sender_refuses_a_file_over_its_own_limit(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        listener, client, task = await open_live(
            alice,
            bob,
            alice_downloads=tmp_path / "d",
            decide=approve_all(),
            bob_max=10,
        )
        try:
            source = tmp_path / "f.bin"
            source.write_bytes(b"x" * 100)
            with pytest.raises(FileTransferError, match="transfer limit"):
                await client.send_file(source)
        finally:
            await close_live(listener, client, task)

    run(scenario())


def test_chat_keeps_working_while_a_file_is_in_flight(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        downloads = tmp_path / "alice-downloads"
        listener, client, task = await open_live(
            alice, bob, alice_downloads=downloads, decide=approve_all()
        )
        try:
            source = tmp_path / "big.bin"
            source.write_bytes(os.urandom(200_000))
            transfer = asyncio.create_task(client.send_file(source))
            record = await client.send_text("sent during the transfer")
            await transfer
            assert record.body == "sent during the transfer"
            assert (downloads / "big.bin").exists()
        finally:
            await close_live(listener, client, task)

    run(scenario())


def test_sender_refuses_a_symlink_or_directory(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        listener, client, task = await open_live(
            alice, bob, alice_downloads=tmp_path / "d", decide=approve_all()
        )
        try:
            with pytest.raises(FileTransferError, match="regular files"):
                await client.send_file(tmp_path)
            if hasattr(os, "symlink"):
                target = tmp_path / "real.txt"
                target.write_bytes(b"x")
                link = tmp_path / "link.txt"
                try:
                    link.symlink_to(target)
                except OSError:
                    pytest.skip("symlinks need extra privilege on this system")
                with pytest.raises(FileTransferError, match="regular files"):
                    await client.send_file(link)
        finally:
            await close_live(listener, client, task)

    run(scenario())
