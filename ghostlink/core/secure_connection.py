"""Authenticated sessions: channel checks, the hello exchange, and the PeerSession wrapper.

Order of operations for every connection GhostLink accepts:

1. TLS 1.3 handshake, with certificate verification done by ssl (see tls.py).
2. Channel check: TLS 1.3 negotiated, and the peer's fingerprint matches the pinned contact.
3. Hello exchange. This is the first application-level message and it happens only after
   steps 1 and 2 pass.

Nothing else is sent or accepted before those steps succeed.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass, field

from cryptography import x509

from ghostlink.core.certificates import pins_match, spki_fingerprint
from ghostlink.core.errors import ProtocolError, SecureConnectionError
from ghostlink.core.protocol import Message, bye, hello, read_message, write_message


def tls_peer_fingerprint(writer: asyncio.StreamWriter) -> str | None:
    """Return the peer's SPKI fingerprint, or None if the peer sent no certificate.

    Raises SecureConnectionError if the connection is not TLS 1.3.
    """
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None:
        raise SecureConnectionError("connection is not TLS-protected")
    if ssl_object.version() != "TLSv1.3":
        raise SecureConnectionError("TLS 1.3 was not negotiated")
    der = ssl_object.getpeercert(binary_form=True)
    if der is None:
        return None
    return spki_fingerprint(x509.load_der_x509_certificate(der))


def require_pinned_peer(writer: asyncio.StreamWriter, expected_fingerprint: str) -> None:
    """Second check on top of ssl's verification: the peer must be the pinned identity."""
    actual = tls_peer_fingerprint(writer)
    if actual is None or not pins_match(expected_fingerprint, actual):
        raise SecureConnectionError("peer identity does not match the pinned contact")


async def exchange_hello(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    display_name: str,
) -> str:
    await write_message(writer, hello(display_name))
    message = await read_message(reader)
    if message.type != "hello":
        raise ProtocolError("expected a hello message first")
    return str(message.fields["display_name"])


@dataclass
class PeerSession:
    reader: asyncio.StreamReader = field(repr=False)
    writer: asyncio.StreamWriter = field(repr=False)
    peer_fingerprint: str
    peer_display_name: str
    idle_timeout: float

    @property
    def tls_version(self) -> str:
        ssl_object = self.writer.get_extra_info("ssl_object")
        return str(ssl_object.version()) if ssl_object is not None else "none"

    async def send(self, message: Message) -> None:
        await write_message(self.writer, message)

    async def receive(self) -> Message:
        try:
            return await asyncio.wait_for(read_message(self.reader), timeout=self.idle_timeout)
        except TimeoutError as exc:
            raise SecureConnectionError("peer was idle for too long") from exc

    async def close(self) -> None:
        if self.writer.is_closing():
            return
        with contextlib.suppress(Exception):
            await write_message(self.writer, bye())
        self.writer.close()
        with contextlib.suppress(OSError):
            await self.writer.wait_closed()


async def open_session(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    display_name: str,
    peer_fingerprint: str,
    idle_timeout: float,
) -> PeerSession:
    """Run the hello exchange on an already verified channel and return a session."""
    peer_name = await exchange_hello(reader, writer, display_name)
    return PeerSession(
        reader=reader,
        writer=writer,
        peer_fingerprint=peer_fingerprint,
        peer_display_name=peer_name,
        idle_timeout=idle_timeout,
    )
