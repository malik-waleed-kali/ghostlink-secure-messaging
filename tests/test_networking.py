"""Live loopback tests: real TLS 1.3 handshakes between asyncio endpoints on 127.0.0.1.

Each scenario runs inside asyncio.run with a hard overall timeout, so a hang fails the test
instead of stalling the suite.
"""

import asyncio
import ssl
from collections.abc import Coroutine
from typing import Any

import pytest

from ghostlink.core import tls
from ghostlink.core.errors import PairingError, SecureConnectionError
from ghostlink.core.identity import Identity
from ghostlink.core.networking import (
    PairingListener,
    TrustedListener,
    backoff_delays,
    connect_trusted,
    pair_with,
)
from ghostlink.core.protocol import pair_card, write_message
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.trust_store import TrustStore

OVERALL_TIMEOUT = 30


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(asyncio.wait_for(coro, OVERALL_TIMEOUT))


def make_store(*identities: Identity) -> TrustStore:
    store = TrustStore(":memory:")
    for identity in identities:
        store.add_trusted(identity.public_card())
    return store


async def noop_handler(session: PeerSession) -> None:
    return None


# --- Trusted mode -------------------------------------------------------------------------


def test_mutual_trusted_connection_completes_hello_over_tls13() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        alice_trust = make_store(bob)
        bob_trust = make_store(alice)

        server_sessions: asyncio.Queue[PeerSession] = asyncio.Queue()
        release = asyncio.Event()

        async def on_session(session: PeerSession) -> None:
            await server_sessions.put(session)
            await release.wait()

        listener = TrustedListener(alice, alice_trust, on_session)
        await listener.start()
        try:
            contact = bob_trust.get(alice.fingerprint)
            assert contact is not None
            client = await connect_trusted(bob, contact, "127.0.0.1", listener.port)
            server = await asyncio.wait_for(server_sessions.get(), 5)

            assert client.tls_version == "TLSv1.3"
            assert server.tls_version == "TLSv1.3"
            assert client.peer_display_name == "Alice"
            assert server.peer_display_name == "Bob"
            assert client.peer_fingerprint == alice.fingerprint
            assert server.peer_fingerprint == bob.fingerprint
            await client.close()
        finally:
            release.set()
            await listener.stop()

    run(scenario())


def test_unknown_client_is_refused_and_never_reaches_the_handler() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        mallory = Identity.generate("Mallory")
        accepted: list[PeerSession] = []

        async def on_session(session: PeerSession) -> None:
            accepted.append(session)

        listener = TrustedListener(alice, make_store(), on_session)  # nobody is trusted
        await listener.start()
        try:
            contact_for_alice = make_store(alice).get(alice.fingerprint)
            assert contact_for_alice is not None
            with pytest.raises(SecureConnectionError):
                await connect_trusted(mallory, contact_for_alice, "127.0.0.1", listener.port)
            await asyncio.sleep(0.1)
            assert accepted == []
        finally:
            await listener.stop()

    run(scenario())


def test_blocked_contact_is_refused_after_trust_reload() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        alice_trust = make_store(bob)
        bob_trust = make_store(alice)
        sessions: asyncio.Queue[PeerSession] = asyncio.Queue()
        release = asyncio.Event()

        async def on_session(session: PeerSession) -> None:
            await sessions.put(session)
            await release.wait()

        listener = TrustedListener(alice, alice_trust, on_session)
        await listener.start()
        try:
            contact = bob_trust.get(alice.fingerprint)
            assert contact is not None
            first = await connect_trusted(bob, contact, "127.0.0.1", listener.port)
            await asyncio.wait_for(sessions.get(), 5)
            await first.close()

            alice_trust.set_blocked(bob.fingerprint, blocked=True)
            await listener.reload_trust()

            with pytest.raises(SecureConnectionError):
                await connect_trusted(bob, contact, "127.0.0.1", listener.port)
        finally:
            release.set()
            await listener.stop()

    run(scenario())


def test_client_refuses_a_server_that_is_not_the_pinned_contact() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        mallory = Identity.generate("Mallory")

        # Mallory answers at Alice's address with her own certificate.
        impostor = TrustedListener(mallory, make_store(bob), noop_handler)
        await impostor.start()
        try:
            pinned_alice = make_store(alice).get(alice.fingerprint)
            assert pinned_alice is not None
            with pytest.raises(SecureConnectionError):
                await connect_trusted(bob, pinned_alice, "127.0.0.1", impostor.port)
        finally:
            await impostor.stop()

    run(scenario())


def test_tls12_only_server_is_refused_by_the_client() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")

        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.maximum_version = ssl.TLSVersion.TLSv1_2
        with tls._identity_on_disk(alice) as (cert, key):
            server_context.load_cert_chain(cert, key)

        async def close_immediately(
            _reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            writer.close()

        server = await asyncio.start_server(close_immediately, "127.0.0.1", 0, ssl=server_context)
        try:
            port = int(server.sockets[0].getsockname()[1])
            contact = make_store(alice).get(alice.fingerprint)
            assert contact is not None
            with pytest.raises(SecureConnectionError):
                await connect_trusted(bob, contact, "127.0.0.1", port)
        finally:
            server.close()

    run(scenario())


def test_idle_peer_is_timed_out_by_the_server() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        timed_out = asyncio.Event()

        async def on_session(session: PeerSession) -> None:
            try:
                await session.receive()
            except SecureConnectionError:
                timed_out.set()

        listener = TrustedListener(alice, make_store(bob), on_session, idle_timeout=0.3)
        await listener.start()
        try:
            contact = make_store(alice).get(alice.fingerprint)
            assert contact is not None
            client = await connect_trusted(bob, contact, "127.0.0.1", listener.port)
            await asyncio.wait_for(timed_out.wait(), 5)
            await client.close()
        finally:
            await listener.stop()

    run(scenario())


# --- Pairing mode -------------------------------------------------------------------------


def test_pairing_stores_both_contacts_and_enables_trusted_connection() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        alice_trust = TrustStore(":memory:")
        bob_trust = TrustStore(":memory:")

        window = PairingListener(alice, alice_trust, confirm=lambda card: True)
        await window.start()
        client_task = asyncio.create_task(
            pair_with(bob, bob_trust, lambda card: True, "127.0.0.1", window.port, timeout=10)
        )
        alice_saw = await window.wait_for_pairing()
        bob_saw = await client_task

        assert alice_saw is not None and alice_saw.fingerprint == bob.fingerprint
        assert bob_saw is not None and bob_saw.fingerprint == alice.fingerprint
        assert alice_trust.get(bob.fingerprint) is not None
        assert bob_trust.get(alice.fingerprint) is not None

        released = asyncio.Event()
        sessions: asyncio.Queue[PeerSession] = asyncio.Queue()

        async def on_session(session: PeerSession) -> None:
            await sessions.put(session)
            await released.wait()

        listener = TrustedListener(alice, alice_trust, on_session)
        await listener.start()
        try:
            contact = bob_trust.get(alice.fingerprint)
            assert contact is not None
            client = await connect_trusted(bob, contact, "127.0.0.1", listener.port)
            await asyncio.wait_for(sessions.get(), 5)
            assert client.peer_display_name == "Alice"
            await client.close()
        finally:
            released.set()
            await listener.stop()

    run(scenario())


def test_pairing_declined_by_one_side_stores_nothing() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        alice_trust = TrustStore(":memory:")
        bob_trust = TrustStore(":memory:")

        window = PairingListener(alice, alice_trust, confirm=lambda card: False)
        await window.start()
        client_task = asyncio.create_task(
            pair_with(bob, bob_trust, lambda card: True, "127.0.0.1", window.port, timeout=10)
        )
        alice_outcome = await window.wait_for_pairing()
        bob_outcome = await client_task

        assert alice_outcome is None
        assert bob_outcome is None
        assert alice_trust.contacts() == []
        assert bob_trust.contacts() == []

    run(scenario())


def test_pairing_with_an_impostor_is_declined_by_fingerprint_comparison() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        mallory = Identity.generate("Mallory")
        bob_trust = TrustStore(":memory:")
        mallory_trust = TrustStore(":memory:")

        # Mallory intercepts Bob. Bob compares the fingerprint he received with the one
        # Alice's screen shows, and the two differ.
        shown_on_alices_screen = alice.fingerprint
        seen_by_bob: list[str] = []

        def bob_confirms(card: Any) -> bool:
            seen_by_bob.append(card.fingerprint)
            return bool(card.fingerprint == shown_on_alices_screen)

        window = PairingListener(mallory, mallory_trust, confirm=lambda card: True)
        await window.start()
        client_task = asyncio.create_task(
            pair_with(bob, bob_trust, bob_confirms, "127.0.0.1", window.port, timeout=10)
        )
        mallory_outcome = await window.wait_for_pairing()
        bob_outcome = await client_task

        assert seen_by_bob == [mallory.fingerprint]
        assert bob_outcome is None
        assert mallory_outcome is None
        assert bob_trust.contacts() == []

    run(scenario())


def test_pairing_card_that_contradicts_the_tls_certificate_is_refused() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        mallory = Identity.generate("Mallory")
        bob_trust = TrustStore(":memory:")

        async def lying_server(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            from ghostlink.core.protocol import read_message

            await read_message(reader)
            # Mallory's TLS certificate is presented, but the card names Alice's.
            from ghostlink.core.certificates import certificate_to_pem

            card = pair_card(
                alice.display_name,
                certificate_to_pem(alice.certificate).decode("ascii"),
            )
            await write_message(writer, card)
            writer.close()

        server = await asyncio.start_server(
            lying_server,
            "127.0.0.1",
            0,
            ssl=tls.pairing_server_context(mallory),
        )
        try:
            port = int(server.sockets[0].getsockname()[1])
            with pytest.raises(PairingError, match="does not match"):
                await pair_with(bob, bob_trust, lambda card: True, "127.0.0.1", port, timeout=10)
            assert bob_trust.contacts() == []
        finally:
            server.close()

    run(scenario())


def test_pairing_window_expires_without_a_peer() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        trust = TrustStore(":memory:")
        window = PairingListener(alice, trust, confirm=lambda card: True, window=0.3)
        await window.start()
        with pytest.raises(PairingError, match="expired"):
            await window.wait_for_pairing()
        assert trust.contacts() == []

    run(scenario())


def test_pairing_window_is_single_use() -> None:
    async def scenario() -> None:
        alice = Identity.generate("Alice")
        bob = Identity.generate("Bob")
        carol = Identity.generate("Carol")
        alice_trust = TrustStore(":memory:")

        window = PairingListener(alice, alice_trust, confirm=lambda card: True)
        await window.start()
        port = window.port
        first = asyncio.create_task(
            pair_with(bob, TrustStore(":memory:"), lambda c: True, "127.0.0.1", port, timeout=10)
        )
        await window.wait_for_pairing()
        await first

        with pytest.raises(PairingError):
            await pair_with(
                carol, TrustStore(":memory:"), lambda c: True, "127.0.0.1", port, timeout=5
            )

    run(scenario())


# --- Key material on disk --------------------------------------------------------------------


def test_identity_key_file_is_removed_once_the_context_is_built(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    identity = Identity.generate("Alice")
    tls.server_context(identity, [])
    tls.client_context(identity, identity.public_card().certificate_pem)
    tls.pairing_server_context(identity)
    assert list(tmp_path.iterdir()) == []


# --- Reconnect schedule --------------------------------------------------------------------


def test_backoff_doubles_and_caps() -> None:
    delays = backoff_delays(base=0.5, cap=8.0)
    assert [next(delays) for _ in range(7)] == [0.5, 1.0, 2.0, 4.0, 8.0, 8.0, 8.0]
