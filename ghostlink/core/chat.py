"""One-to-one chat over an authenticated session.

Delivery rules:

- A message is "delivered" only when the peer's ack arrives. The peer sends an ack only
  after the message is stored.
- A message still waiting for an ack when the session ends is "undelivered". GhostLink does
  not queue messages for offline peers, so the user must send again after reconnecting.
- Within one session, sequence numbers must strictly increase. A frame that goes backwards
  is a replay or a protocol violation, and the session ends.
- A message ID that is already stored is acknowledged again but not stored or shown twice.
  This covers retransmission after a lost ack.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import Callable
from pathlib import Path

from ghostlink.core.errors import GhostLinkError, ProtocolError
from ghostlink.core.events import EventSink, emit
from ghostlink.core.files import (
    DEFAULT_MAX_FILE_BYTES,
    FILE_MESSAGE_TYPES,
    FileTransfers,
    OfferDecision,
)
from ghostlink.core.protocol import Message, ack_message, chat_message, ping, pong
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.message_store import (
    DIRECTION_IN,
    DIRECTION_OUT,
    STATUS_DELIVERED,
    STATUS_PENDING,
    STATUS_RECEIVED,
    STATUS_UNDELIVERED,
    ChatRecord,
    MessageStore,
    now_iso,
)
from ghostlink.security.validation import normalize_message_body

ReceivedCallback = Callable[[ChatRecord], None]
StatusCallback = Callable[[str, str], None]


class ChatSession:
    def __init__(
        self,
        session: PeerSession,
        store: MessageStore,
        *,
        on_received: ReceivedCallback | None = None,
        on_status: StatusCallback | None = None,
        events: EventSink | None = None,
        keepalive_interval: float | None = None,
        downloads_dir: Path | None = None,
        decide_offer: OfferDecision | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._session = session
        self._store = store
        self._on_received = on_received
        self._on_status = on_status
        self._events = events
        # Keep the connection alive well inside the peer's idle timeout.
        self._keepalive = keepalive_interval or session.idle_timeout / 3
        self._next_seq = 0
        self._last_seq_in = -1
        self._pending: dict[str, ChatRecord] = {}
        self._files = FileTransfers(
            session,
            downloads_dir=downloads_dir,
            decide=decide_offer,
            max_bytes=max_file_bytes,
            events=events,
        )

    @property
    def peer_fingerprint(self) -> str:
        return self._session.peer_fingerprint

    @property
    def peer_display_name(self) -> str:
        return self._session.peer_display_name

    async def send_text(self, text: str) -> ChatRecord:
        body = normalize_message_body(text)
        record = ChatRecord(
            id=secrets.token_hex(16),
            peer_fingerprint=self.peer_fingerprint,
            direction=DIRECTION_OUT,
            body=body,
            sent_at=now_iso(),
            received_at=None,
            status=STATUS_PENDING,
        )
        self._store.add(record)
        self._pending[record.id] = record
        seq = self._next_seq
        self._next_seq += 1
        try:
            await self._session.send(chat_message(record.id, seq, record.sent_at, body))
        except GhostLinkError:
            self._pending.pop(record.id, None)
            self._set_status(record.id, STATUS_UNDELIVERED)
            raise
        return record

    async def send_file(self, path: Path) -> None:
        """Offer a local file to the peer. Returns once the peer has verified it."""
        await self._files.send_file(path)

    async def run(self) -> str:
        """Process incoming frames until the session ends. Returns the reason it ended."""
        keepalive = asyncio.create_task(self._send_keepalives())
        reason = "closed"
        try:
            while True:
                message = await self._session.receive()
                if message.type == "bye":
                    reason = "peer closed the session"
                    break
                await self._handle(message)
        except GhostLinkError as exc:
            reason = type(exc).__name__
            emit(self._events, "chat_ended", reason)
        finally:
            keepalive.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await keepalive
            await self._files.close()
            for message_id in list(self._pending):
                self._set_status(message_id, STATUS_UNDELIVERED)
            self._pending.clear()
        return reason

    async def close(self) -> None:
        await self._session.close()

    async def _send_keepalives(self) -> None:
        while True:
            await asyncio.sleep(self._keepalive)
            try:
                await self._session.send(ping())
            except GhostLinkError:
                return

    async def _handle(self, message: Message) -> None:
        if message.type == "chat":
            await self._handle_chat(message)
        elif message.type == "ack":
            self._handle_ack(message)
        elif message.type == "ping":
            await self._session.send(pong())
        elif message.type == "pong":
            return
        elif message.type in FILE_MESSAGE_TYPES:
            await self._files.handle(message)
        else:
            raise ProtocolError(f"'{message.type}' is not valid in a chat session")

    async def _handle_chat(self, message: Message) -> None:
        seq = int(message.fields["seq"])
        if seq <= self._last_seq_in:
            raise ProtocolError("message sequence went backwards; possible replay")
        self._last_seq_in = seq

        message_id = str(message.fields["id"])
        if self._store.has_incoming(self.peer_fingerprint, message_id):
            await self._session.send(ack_message(message_id))
            return

        record = ChatRecord(
            id=message_id,
            peer_fingerprint=self.peer_fingerprint,
            direction=DIRECTION_IN,
            body=str(message.fields["body"]),
            sent_at=str(message.fields["sent_at"]),
            received_at=now_iso(),
            status=STATUS_RECEIVED,
        )
        self._store.add(record)
        await self._session.send(ack_message(message_id))
        if self._on_received is not None:
            self._on_received(record)

    def _handle_ack(self, message: Message) -> None:
        message_id = str(message.fields["id"])
        if self._pending.pop(message_id, None) is None:
            return  # unknown or already acknowledged; harmless
        self._set_status(message_id, STATUS_DELIVERED)

    def _set_status(self, message_id: str, status: str) -> None:
        self._store.set_status(message_id, status)
        if self._on_status is not None:
            self._on_status(message_id, status)
