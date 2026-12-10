"""TCP transport for GhostLink: trusted listeners, trusted clients, and pairing.

Two modes exist, and they never mix:

- Trusted mode (TrustedListener, connect_trusted): mutual TLS against the trusted-contact
  store. Unknown and blocked peers are refused during the TLS handshake.
- Pairing mode (PairingListener, pair_with): a short, user-started window in which two
  devices exchange public certificate cards. Each side shows the fingerprint it received,
  and the users must confirm that it matches the other device's own display. A pairing
  succeeds only when both sides accept, and it is single-use.

Discovery is not implemented here. Connections are made by address.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Awaitable, Callable, Iterator

from ghostlink.core import tls
from ghostlink.core.certificates import (
    certificate_to_pem,
    load_certificate_pem,
    pins_match,
    spki_fingerprint,
    validate_certificate,
)
from ghostlink.core.errors import (
    CertificateError,
    ConnectionClosedError,
    GhostLinkError,
    PairingError,
    ProtocolError,
    SecureConnectionError,
)
from ghostlink.core.events import EventSink, emit
from ghostlink.core.identity import Identity, PublicCard
from ghostlink.core.protocol import (
    Message,
    pair_card,
    pair_result,
    read_message,
    write_message,
)
from ghostlink.core.secure_connection import (
    PeerSession,
    open_session,
    require_pinned_peer,
    tls_peer_fingerprint,
)
from ghostlink.database.trust_store import STATUS_TRUSTED, Contact, TrustStore

HANDSHAKE_TIMEOUT = 10.0
IDLE_TIMEOUT = 120.0
PAIRING_WINDOW = 120.0

SessionHandler = Callable[[PeerSession], Awaitable[None]]
PairingConfirm = Callable[[PublicCard], bool]


def backoff_delays(base: float = 0.5, cap: float = 30.0, factor: float = 2.0) -> Iterator[float]:
    """Capped exponential delays for reconnect attempts. Callers add jitter if they need it."""
    delay = base
    while True:
        yield min(delay, cap)
        delay *= factor


class TrustedListener:
    """Accepts only connections from trusted contacts.

    Trust changes (adding, blocking, or removing a contact) take effect after reload_trust().
    Sessions that are already open are not affected by a reload.
    """

    def __init__(
        self,
        identity: Identity,
        trust_store: TrustStore,
        on_session: SessionHandler,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        events: EventSink | None = None,
        handshake_timeout: float = HANDSHAKE_TIMEOUT,
        idle_timeout: float = IDLE_TIMEOUT,
    ) -> None:
        self._identity = identity
        self._trust = trust_store
        self._on_session = on_session
        self._host = host
        self._bound_port = port
        self._events = events
        self._handshake_timeout = handshake_timeout
        self._idle_timeout = idle_timeout
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        return self._bound_port

    async def start(self) -> None:
        if self._server is not None:
            raise SecureConnectionError("listener is already running")
        self._server = await self._serve()
        self._bound_port = int(self._server.sockets[0].getsockname()[1])

    async def reload_trust(self) -> None:
        """Rebuild the TLS context from the current trust store and rebind the same port."""
        if self._server is None:
            raise SecureConnectionError("listener is not running")
        old = self._server
        old.close()  # synchronous: releases the port before the new server binds it
        self._server = await self._serve()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _serve(self) -> asyncio.Server:
        context = tls.server_context(self._identity, self._trust.trusted_pems())
        return await asyncio.start_server(
            self._on_connection,
            self._host,
            self._bound_port,
            ssl=context,
            ssl_handshake_timeout=self._handshake_timeout,
        )

    async def _on_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        session: PeerSession | None = None
        try:
            fingerprint = tls_peer_fingerprint(writer)
            contact = self._trust.get(fingerprint) if fingerprint else None
            if contact is None or contact.status != STATUS_TRUSTED:
                emit(self._events, "peer_rejected", "certificate is not a trusted contact")
                return
            session = await open_session(
                reader,
                writer,
                display_name=self._identity.display_name,
                peer_fingerprint=contact.fingerprint,
                idle_timeout=self._idle_timeout,
            )
            await self._on_session(session)
        except GhostLinkError as exc:
            emit(self._events, "session_failed", type(exc).__name__)
        finally:
            if session is not None:
                await session.close()
            elif not writer.is_closing():
                writer.close()


async def connect_trusted(
    identity: Identity,
    contact: Contact,
    host: str,
    port: int,
    *,
    handshake_timeout: float = HANDSHAKE_TIMEOUT,
    idle_timeout: float = IDLE_TIMEOUT,
) -> PeerSession:
    """Connect to one pinned contact. Refuses any server that is not that contact."""
    context = tls.client_context(identity, contact.certificate_pem)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=context,
                server_hostname=tls.SERVER_NAME,
                ssl_handshake_timeout=handshake_timeout,
            ),
            timeout=handshake_timeout,
        )
    except (OSError, TimeoutError) as exc:  # ssl.SSLError is an OSError subclass
        raise SecureConnectionError("could not establish a verified TLS connection") from exc

    try:
        require_pinned_peer(writer, contact.fingerprint)
        # In TLS 1.3 the client can finish its handshake before the server has verified the
        # client certificate. The server's hello is therefore the real acceptance signal, and
        # a close before it means the peer refused this identity.
        return await open_session(
            reader,
            writer,
            display_name=identity.display_name,
            peer_fingerprint=contact.fingerprint,
            idle_timeout=idle_timeout,
        )
    except ConnectionClosedError as exc:
        writer.close()
        raise SecureConnectionError("peer closed the connection during setup") from exc
    except GhostLinkError:
        writer.close()
        raise


def _card_from_message(message: Message, own_fingerprint: str) -> PublicCard:
    if message.type != "pair_card":
        raise ProtocolError("expected a pair_card message")
    try:
        pem = str(message.fields["certificate"]).encode("ascii")
        certificate = load_certificate_pem(pem)
        validate_certificate(certificate)
    except (CertificateError, UnicodeEncodeError) as exc:
        raise PairingError("peer sent an invalid certificate") from exc
    fingerprint = spki_fingerprint(certificate)
    if fingerprint == own_fingerprint:
        raise PairingError("cannot pair a device with its own identity")
    return PublicCard(
        display_name=str(message.fields["display_name"]),
        fingerprint=fingerprint,
        certificate_pem=pem,
    )


async def _pair_as_listener(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: Identity,
    confirm: PairingConfirm,
) -> PublicCard | None:
    peer = _card_from_message(await read_message(reader), identity.fingerprint)
    await write_message(
        writer,
        pair_card(identity.display_name, certificate_to_pem(identity.certificate).decode("ascii")),
    )
    accepted = bool(confirm(peer))
    await write_message(writer, pair_result(accepted))
    result = await read_message(reader)
    if result.type != "pair_result":
        raise ProtocolError("expected a pair_result message")
    return peer if accepted and bool(result.fields["accepted"]) else None


async def _pair_as_initiator(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: Identity,
    confirm: PairingConfirm,
    tls_server_fingerprint: str,
) -> PublicCard | None:
    await write_message(
        writer,
        pair_card(identity.display_name, certificate_to_pem(identity.certificate).decode("ascii")),
    )
    peer = _card_from_message(await read_message(reader), identity.fingerprint)
    # The card must describe the certificate the TLS channel actually presented. This does
    # not prove the channel is genuine; the fingerprint comparison by the users does that.
    if not pins_match(tls_server_fingerprint, peer.fingerprint):
        raise PairingError("pairing card does not match the TLS certificate")
    accepted = bool(confirm(peer))
    await write_message(writer, pair_result(accepted))
    result = await read_message(reader)
    if result.type != "pair_result":
        raise ProtocolError("expected a pair_result message")
    return peer if accepted and bool(result.fields["accepted"]) else None


class PairingListener:
    """A single-use pairing window. Closes after one attempt or after the window expires."""

    def __init__(
        self,
        identity: Identity,
        trust_store: TrustStore,
        confirm: PairingConfirm,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        window: float = PAIRING_WINDOW,
        events: EventSink | None = None,
        handshake_timeout: float = HANDSHAKE_TIMEOUT,
    ) -> None:
        self._identity = identity
        self._trust = trust_store
        self._confirm = confirm
        self._host = host
        self._bound_port = port
        self._window = window
        self._events = events
        self._handshake_timeout = handshake_timeout
        self._server: asyncio.Server | None = None
        self._outcome: asyncio.Future[PublicCard | None] | None = None

    @property
    def port(self) -> int:
        return self._bound_port

    async def start(self) -> None:
        if self._server is not None:
            raise PairingError("pairing window is already open")
        loop = asyncio.get_running_loop()
        self._outcome = loop.create_future()
        context = tls.pairing_server_context(self._identity)
        self._server = await asyncio.start_server(
            self._on_connection,
            self._host,
            self._bound_port,
            ssl=context,
            ssl_handshake_timeout=self._handshake_timeout,
        )
        self._bound_port = int(self._server.sockets[0].getsockname()[1])

    async def wait_for_pairing(self) -> PublicCard | None:
        """Wait for the outcome. Returns the new contact, or None if pairing was declined."""
        if self._outcome is None:
            raise PairingError("pairing window is not open")
        try:
            return await asyncio.wait_for(asyncio.shield(self._outcome), timeout=self._window)
        except TimeoutError as exc:
            raise PairingError("pairing window expired") from exc
        finally:
            self.close()

    def close(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _on_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if self._outcome is None or self._outcome.done():
            writer.close()  # single use: a second connection after the first is refused
            return
        card: PublicCard | None = None
        try:
            card = await _pair_as_listener(reader, writer, self._identity, self._confirm)
            if card is not None:
                self._trust.add_trusted(card)
            self._outcome.set_result(card)
        except GhostLinkError as exc:
            emit(self._events, "pairing_failed", type(exc).__name__)
            if not self._outcome.done():
                self._outcome.set_result(None)
        finally:
            writer.close()
            self.close()


async def pair_with(
    identity: Identity,
    trust_store: TrustStore,
    confirm: PairingConfirm,
    host: str,
    port: int,
    *,
    timeout: float = PAIRING_WINDOW,
) -> PublicCard | None:
    """Pair with a device that has its pairing window open. Returns the contact or None."""
    context: ssl.SSLContext = tls.pairing_client_context()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=context,
                server_hostname=tls.SERVER_NAME,
                ssl_handshake_timeout=HANDSHAKE_TIMEOUT,
            ),
            timeout=timeout,
        )
    except (OSError, TimeoutError) as exc:
        raise PairingError("could not reach the pairing window") from exc

    try:
        server_fingerprint = tls_peer_fingerprint(writer)
        if server_fingerprint is None:
            raise PairingError("pairing peer presented no certificate")
        card = await asyncio.wait_for(
            _pair_as_initiator(reader, writer, identity, confirm, server_fingerprint),
            timeout=timeout,
        )
        if card is not None:
            trust_store.add_trusted(card)
        return card
    except TimeoutError as exc:
        raise PairingError("pairing timed out") from exc
    finally:
        writer.close()
