"""Live chat tests over real TLS 1.3 sessions on loopback."""

import asyncio
import contextlib
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from ghostlink.core.chat import ChatSession
from ghostlink.core.errors import SecureConnectionError, ValidationError
from ghostlink.core.identity import Identity
from ghostlink.core.networking import TrustedListener, connect_trusted
from ghostlink.core.protocol import chat_message
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.message_store import (
    STATUS_DELIVERED,
    STATUS_RECEIVED,
    STATUS_UNDELIVERED,
    ChatRecord,
    EncryptedSqliteMessageStore,
    MemoryMessageStore,
)
from ghostlink.database.trust_store import TrustStore

OVERALL_TIMEOUT = 30
WAIT = 5


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(asyncio.wait_for(coro, OVERALL_TIMEOUT))


def trust_for(*identities: Identity) -> TrustStore:
    store = TrustStore(":memory:")
    for identity in identities:
        store.add_trusted(identity.public_card())
    return store


async def wait_until(predicate: Callable[[], bool], timeout: float = WAIT) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition was not met in time")
        await asyncio.sleep(0.02)


@dataclass
class Pair:
    listener: TrustedListener
    client: ChatSession
    client_task: asyncio.Task[str]
    server_chats: asyncio.Queue[ChatSession]
    server_events: list[str] = field(default_factory=list)
    client_events: list[str] = field(default_factory=list)
    server_received: list[ChatRecord] = field(default_factory=list)
    client_received: list[ChatRecord] = field(default_factory=list)
    client_statuses: dict[str, str] = field(default_factory=dict)
    server_statuses: dict[str, str] = field(default_factory=dict)

    async def server(self) -> ChatSession:
        return await asyncio.wait_for(self.server_chats.get(), WAIT)

    async def teardown(self) -> None:
        await self.client.close()
        await self.listener.stop()
        with contextlib.suppress(asyncio.TimeoutError, Exception):
            await asyncio.wait_for(self.client_task, WAIT)


async def start_pair(
    alice: Identity,
    bob: Identity,
    *,
    alice_store: Any = None,
    bob_store: Any = None,
    idle_timeout: float = 120.0,
    keepalive: float | None = None,
    hold_server: asyncio.Event | None = None,
) -> Pair:
    """Alice listens. Bob connects and runs a chat session. Alice runs hers unless held."""
    server_chats: asyncio.Queue[ChatSession] = asyncio.Queue()
    server_events: list[str] = []
    server_received: list[ChatRecord] = []
    server_statuses: dict[str, str] = {}

    async def on_session(session: PeerSession) -> None:
        if hold_server is not None:
            await hold_server.wait()
            return
        chat = ChatSession(
            session,
            alice_store or MemoryMessageStore(),
            on_received=server_received.append,
            on_status=lambda mid, st: server_statuses.__setitem__(mid, st),
            events=lambda event: server_events.append(event.code),
            keepalive_interval=keepalive,
        )
        await server_chats.put(chat)
        await chat.run()

    listener = TrustedListener(
        alice,
        trust_for(bob),
        on_session,
        idle_timeout=idle_timeout,
        events=lambda event: server_events.append(event.code),
    )
    await listener.start()

    contact = trust_for(alice).get(alice.fingerprint)
    assert contact is not None
    session = await connect_trusted(
        bob, contact, "127.0.0.1", listener.port, idle_timeout=idle_timeout
    )
    client_events: list[str] = []
    client_received: list[ChatRecord] = []
    client_statuses: dict[str, str] = {}
    client = ChatSession(
        session,
        bob_store or MemoryMessageStore(),
        on_received=client_received.append,
        on_status=lambda mid, st: client_statuses.__setitem__(mid, st),
        events=lambda event: client_events.append(event.code),
        keepalive_interval=keepalive,
    )
    client_task = asyncio.create_task(client.run())
    pair = Pair(
        listener=listener,
        client=client,
        client_task=client_task,
        server_chats=server_chats,
        server_events=server_events,
        client_events=client_events,
        server_received=server_received,
        client_received=client_received,
        client_statuses=client_statuses,
        server_statuses=server_statuses,
    )
    return pair


# --- Delivery and history ------------------------------------------------------------------


def test_messages_flow_both_ways_with_timestamps_and_delivery_status() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob)
        try:
            server = await pair.server()
            sent = await pair.client.send_text("hello alice")
            await wait_until(lambda: len(pair.server_received) == 1)
            await wait_until(lambda: pair.client_statuses.get(sent.id) == STATUS_DELIVERED)

            received = pair.server_received[0]
            assert received.body == "hello alice"
            assert received.sent_at == sent.sent_at
            assert received.received_at is not None
            assert received.status == STATUS_RECEIVED
            assert received.peer_fingerprint == bob.fingerprint

            reply = await server.send_text("hi bob")
            await wait_until(lambda: len(pair.client_received) == 1)
            assert pair.client_received[0].body == "hi bob"
            await wait_until(lambda: pair.server_statuses.get(reply.id) == STATUS_DELIVERED)
        finally:
            await pair.teardown()

    run(scenario())


def test_message_not_acknowledged_before_session_ends_is_undelivered() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        release = asyncio.Event()
        pair = await start_pair(alice, bob, hold_server=release)
        try:
            # Alice's side never runs a chat session, so no ack can come back.
            sent = await pair.client.send_text("will this arrive?")
            assert pair.client_statuses.get(sent.id) is None
            release.set()  # Alice closes her session, and Bob's session ends
            await asyncio.wait_for(pair.client_task, WAIT)
            assert pair.client_statuses[sent.id] == STATUS_UNDELIVERED
        finally:
            release.set()
            await pair.teardown()

    run(scenario())


def test_chat_history_is_encrypted_when_enabled(tmp_path: Path) -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        key = bytes(range(32))
        db_path = tmp_path / "bob-history.sqlite3"
        bob_store = EncryptedSqliteMessageStore(db_path, key)
        pair = await start_pair(alice, bob, bob_store=bob_store)
        try:
            await pair.client.send_text("codeword plum-canyon-42")
            await wait_until(lambda: len(pair.server_received) == 1)
        finally:
            await pair.teardown()
            bob_store.close()

        assert b"plum-canyon-42" not in db_path.read_bytes()
        reopened = EncryptedSqliteMessageStore(db_path, key)
        try:
            [stored] = reopened.conversation(alice.fingerprint)
            assert stored.body == "codeword plum-canyon-42"
            assert stored.status == STATUS_DELIVERED
        finally:
            reopened.close()

    run(scenario())


# --- Replay, duplicates, and protocol violations --------------------------------------------


def test_duplicate_message_id_is_stored_and_shown_once() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob)
        try:
            sent = await pair.client.send_text("only once")
            await wait_until(lambda: len(pair.server_received) == 1)

            # Retransmit the same message ID with a fresh, higher sequence number.
            await pair.client._session.send(chat_message(sent.id, 1, sent.sent_at, "only once"))
            await asyncio.sleep(0.2)

            assert len(pair.server_received) == 1
            server = await pair.server()
            assert len(server._store.conversation(bob.fingerprint)) == 1  # type: ignore[attr-defined]
        finally:
            await pair.teardown()

    run(scenario())


def test_replayed_sequence_number_ends_the_session() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob)
        try:
            sent = await pair.client.send_text("first")
            await wait_until(lambda: len(pair.server_received) == 1)
            # Replay the first frame exactly: same ID, same sequence number 0.
            await pair.client._session.send(chat_message(sent.id, 0, sent.sent_at, "first"))
            await wait_until(lambda: "chat_ended" in pair.server_events)
            assert len(pair.server_received) == 1
        finally:
            await pair.teardown()

    run(scenario())


def test_invalid_text_is_refused_before_anything_is_stored_or_sent() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        store = MemoryMessageStore()
        pair = await start_pair(alice, bob, alice_store=None, bob_store=store)
        try:
            for bad in ["   ", "‮evil", "x" * 4001, "hidden​space"]:
                with pytest.raises(ValidationError):
                    await pair.client.send_text(bad)
            assert store.conversation(alice.fingerprint) == []
            assert pair.server_received == []
        finally:
            await pair.teardown()

    run(scenario())


def test_newlines_and_tabs_are_kept_in_messages() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob)
        try:
            await pair.client.send_text("line one\nline\ttwo")
            await wait_until(lambda: len(pair.server_received) == 1)
            assert pair.server_received[0].body == "line one\nline\ttwo"
        finally:
            await pair.teardown()

    run(scenario())


# --- Liveness -----------------------------------------------------------------------------


def test_quiet_session_stays_open_because_of_keepalives() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob, idle_timeout=0.6, keepalive=0.1)
        try:
            await asyncio.sleep(1.2)  # longer than the idle timeout, with no user traffic
            assert not pair.client_task.done()
            await pair.client.send_text("still here")
            await wait_until(lambda: len(pair.server_received) == 1)
        finally:
            await pair.teardown()

    run(scenario())


def test_silent_peer_ends_the_session_when_keepalives_stop() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        pair = await start_pair(alice, bob, idle_timeout=0.3, keepalive=10.0)
        try:
            await asyncio.wait_for(pair.client_task, WAIT)
            assert any(code == "chat_ended" for code in pair.client_events)
        finally:
            await pair.teardown()

    run(scenario())


# --- Tampering on the wire -----------------------------------------------------------------


async def _flipping_proxy(
    target_port: int,
    flip_offset: int,
) -> asyncio.Server:
    """Relays bytes to the target, flipping one byte of the target-to-client stream."""

    async def pipe(
        source: asyncio.StreamReader,
        destination: asyncio.StreamWriter,
        flip_at: int | None,
    ) -> None:
        position = 0
        try:
            while data := await source.read(4096):
                if flip_at is not None and position <= flip_at < position + len(data):
                    index = flip_at - position
                    data = data[:index] + bytes([data[index] ^ 0xFF]) + data[index + 1 :]
                    flip_at = None
                position += len(data)
                destination.write(data)
                await destination.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            destination.close()

    async def handle(
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        server_reader, server_writer = await asyncio.open_connection("127.0.0.1", target_port)
        await asyncio.gather(
            pipe(client_reader, server_writer, None),
            pipe(server_reader, client_writer, flip_offset),
        )

    return await asyncio.start_server(handle, "127.0.0.1", 0)


def test_a_byte_flipped_on_the_wire_is_refused_before_any_message_moves() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        accepted: list[PeerSession] = []

        async def on_session(session: PeerSession) -> None:
            accepted.append(session)

        listener = TrustedListener(alice, trust_for(bob), on_session)
        await listener.start()
        proxy = await _flipping_proxy(listener.port, flip_offset=200)
        try:
            proxy_port = int(proxy.sockets[0].getsockname()[1])
            contact = trust_for(alice).get(alice.fingerprint)
            assert contact is not None
            # Byte 200 falls inside the server's encrypted handshake records. TLS 1.3 rejects
            # the altered record, so no session is created and no application data moves.
            with pytest.raises(SecureConnectionError):
                await connect_trusted(bob, contact, "127.0.0.1", proxy_port)
            await asyncio.sleep(0.1)
            assert accepted == []
        finally:
            proxy.close()
            await listener.stop()

    run(scenario())


def test_two_sessions_do_not_share_sequence_numbers() -> None:
    async def scenario() -> None:
        alice, bob = Identity.generate("Alice"), Identity.generate("Bob")
        first = await start_pair(alice, bob)
        try:
            await first.client.send_text("one")
            await first.client.send_text("two")
            await wait_until(lambda: len(first.server_received) == 2)
        finally:
            await first.teardown()

        second = await start_pair(alice, bob)
        try:
            await second.client.send_text("three")
            await wait_until(lambda: len(second.server_received) == 1)
            assert second.server_received[0].body == "three"
        finally:
            await second.teardown()

    run(scenario())
