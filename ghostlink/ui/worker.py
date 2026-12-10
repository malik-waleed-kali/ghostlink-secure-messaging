"""Runs all networking on a private asyncio loop in its own thread.

Rules that keep this safe:
- The trust store, the listener, and every chat session are touched only on the network
  thread. The GUI sends requests with run_coroutine_threadsafe and receives results through
  Qt signals, which Qt delivers to the GUI thread.
- Blocking decisions (pairing, incoming file offers) suspend on the network side until the
  user answers. Pairing blocks the network thread while the user compares codes, because
  the core pairing API takes a synchronous confirm callback. Offers do not block.
- Message bodies are never written to logs. Errors reach the GUI as short sentences.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

from PySide6.QtCore import QThread, Signal

from ghostlink.core.chat import ChatSession
from ghostlink.core.errors import GhostLinkError, TrustStoreError
from ghostlink.core.events import SecurityEvent
from ghostlink.core.files import FileOffer
from ghostlink.core.identity import Identity, PublicCard
from ghostlink.core.networking import (
    PAIRING_WINDOW,
    PairingListener,
    TrustedListener,
    connect_trusted,
    pair_with,
)
from ghostlink.core.secure_connection import PeerSession
from ghostlink.database.message_store import ChatRecord, MemoryMessageStore
from ghostlink.database.trust_store import STATUS_TRUSTED, Contact, TrustStore

OFFER_TIMEOUT = 120.0
READY_TIMEOUT = 10.0


class NetworkWorker(QThread):
    listening_changed = Signal(bool, int)  # listening, port
    contacts_changed = Signal(object)  # list[Contact]
    session_changed = Signal(str, bool)  # peer fingerprint, connected
    message_received = Signal(object)  # ChatRecord
    message_sent = Signal(object)  # ChatRecord
    message_status = Signal(str, str)  # message id, new status
    file_offer_requested = Signal(str, object)  # peer fingerprint, FileOffer
    file_transfer_done = Signal(str, bool, str)  # peer fingerprint, ok, text
    pairing_requested = Signal(object)  # PublicCard, shown for comparison
    pairing_window_changed = Signal(bool, int)  # open, port
    pairing_finished = Signal(bool, str)  # ok, text
    security_event = Signal(object)  # SecurityEvent
    error = Signal(str)

    def __init__(
        self,
        identity: Identity,
        *,
        trust_path: Path,
        downloads_dir: Path,
        max_file_bytes: int,
    ) -> None:
        super().__init__()
        self._identity = identity
        self._trust_path = trust_path
        self._downloads_dir = downloads_dir
        self._max_bytes = max_file_bytes
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._trust: TrustStore | None = None
        self._store = MemoryMessageStore()  # history is off by default
        self._listener: TrustedListener | None = None
        self._pairing_listener: PairingListener | None = None
        self._pairing_task: asyncio.Task[PublicCard | None] | None = None
        self._chats: dict[str, ChatSession] = {}
        self._offers: dict[str, asyncio.Future[bool]] = {}
        self._pairing_answer: threading.Event | None = None
        self._pairing_result = False

    # --- Thread body -------------------------------------------------------------------

    def run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._main())
        except Exception:
            self.error.emit("The network component stopped. Restart GhostLink.")
        finally:
            self._ready.set()
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    async def _main(self) -> None:
        self._stop = asyncio.Event()
        self._trust = TrustStore(self._trust_path)
        self._ready.set()
        try:
            await self._stop.wait()
        finally:
            await self._shutdown()

    async def _shutdown(self) -> None:
        if self._pairing_task is not None:
            self._pairing_task.cancel()
        if self._pairing_listener is not None:
            self._pairing_listener.close()
        if self._listener is not None:
            await self._listener.stop()
        for chat in list(self._chats.values()):
            await chat.close()
        self._chats.clear()
        if self._trust is not None:
            self._trust.close()

    # --- Scheduling from the GUI thread --------------------------------------------------

    def _require_trust(self) -> TrustStore:
        if self._trust is None:
            raise GhostLinkError("The network component is not ready.")
        return self._trust

    def _require_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None:
            raise GhostLinkError("The network component is not ready.")
        return self._loop

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        if not self._ready.wait(READY_TIMEOUT) or self._loop is None:
            coro.close()
            self.error.emit("The network component is not running.")
            return
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        future.add_done_callback(self._on_task_done)

    def _on_task_done(self, future: concurrent.futures.Future[Any]) -> None:
        if future.cancelled():
            return
        exc = future.exception()
        if exc is None:
            return
        if isinstance(exc, GhostLinkError):
            self.error.emit(str(exc))
        else:
            self.error.emit("Something went wrong. The action did not complete.")

    def _emit_event(self, event: SecurityEvent) -> None:
        self.security_event.emit(event)

    def shutdown(self) -> None:
        """Stop the listener, end sessions, and wait for the thread to finish. Safe to repeat."""
        if self._ready.wait(READY_TIMEOUT) and self._loop is not None and self._stop:
            if not self._loop.is_closed() and self.isRunning():
                self._loop.call_soon_threadsafe(self._stop.set)
        self.wait(int(READY_TIMEOUT * 1000))

    # --- Listener ----------------------------------------------------------------------

    def start_listening(self, host: str, port: int) -> None:
        self._spawn(self._start_listening(host, port))

    async def _start_listening(self, host: str, port: int) -> None:
        if self._listener is not None:
            raise GhostLinkError("already listening")
        self._require_trust()
        listener = TrustedListener(
            self._identity,
            self._trust,
            self._on_session,
            host=host,
            port=port,
            events=self._emit_event,
        )
        await listener.start()
        self._listener = listener
        self.listening_changed.emit(True, listener.port)

    def stop_listening(self) -> None:
        self._spawn(self._stop_listening())

    async def _stop_listening(self) -> None:
        if self._listener is not None:
            await self._listener.stop()
            self._listener = None
        self.listening_changed.emit(False, 0)

    # --- Chat sessions -----------------------------------------------------------------

    async def _on_session(self, session: PeerSession) -> None:
        peer = session.peer_fingerprint
        chat = self._make_chat(session, peer)
        previous = self._chats.get(peer)
        self._chats[peer] = chat
        if previous is not None:
            await previous.close()
        self.session_changed.emit(peer, True)
        try:
            await chat.run()
        finally:
            if self._chats.get(peer) is chat:
                del self._chats[peer]
                self.session_changed.emit(peer, False)

    def _make_chat(self, session: PeerSession, peer: str) -> ChatSession:
        async def decide(offer: FileOffer) -> bool:
            return await self._decide_offer(peer, offer)

        return ChatSession(
            session,
            self._store,
            on_received=self.message_received.emit,
            on_status=self.message_status.emit,
            events=self._emit_event,
            downloads_dir=self._downloads_dir,
            decide_offer=decide,
            max_file_bytes=self._max_bytes,
        )

    def connect_contact(self, fingerprint: str, host: str, port: int) -> None:
        self._spawn(self._connect(fingerprint, host, port))

    async def _connect(self, fingerprint: str, host: str, port: int) -> None:
        if fingerprint in self._chats:
            return
        self._require_trust()
        contact = self._trust.get(fingerprint)
        if contact is None or contact.status != STATUS_TRUSTED:
            raise TrustStoreError("that contact is not trusted")
        session = await connect_trusted(self._identity, contact, host, port)
        await self._on_session(session)

    def send_text(self, fingerprint: str, text: str) -> None:
        self._spawn(self._send_text(fingerprint, text))

    async def _send_text(self, fingerprint: str, text: str) -> None:
        chat = self._chats.get(fingerprint)
        if chat is None:
            raise GhostLinkError("Connect to this contact before sending.")
        record: ChatRecord = await chat.send_text(text)
        self.message_sent.emit(record)

    def send_file(self, fingerprint: str, path: Path) -> None:
        self._spawn(self._send_file(fingerprint, path))

    async def _send_file(self, fingerprint: str, path: Path) -> None:
        chat = self._chats.get(fingerprint)
        if chat is None:
            raise GhostLinkError("Connect to this contact before sending a file.")
        try:
            await chat.send_file(path)
        except GhostLinkError as exc:
            self.file_transfer_done.emit(fingerprint, False, str(exc))
        else:
            self.file_transfer_done.emit(fingerprint, True, path.name)

    # --- Incoming file offers ----------------------------------------------------------

    async def _decide_offer(self, peer: str, offer: FileOffer) -> bool:
        loop = self._require_loop()
        future: asyncio.Future[bool] = loop.create_future()
        self._offers[offer.transfer_id] = future
        self.file_offer_requested.emit(peer, offer)
        try:
            return await asyncio.wait_for(future, OFFER_TIMEOUT)
        except TimeoutError:
            return False
        finally:
            self._offers.pop(offer.transfer_id, None)

    def answer_offer(self, transfer_id: str, accepted: bool) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._resolve_offer, transfer_id, accepted)

    def _resolve_offer(self, transfer_id: str, accepted: bool) -> None:
        future = self._offers.get(transfer_id)
        if future is not None and not future.done():
            future.set_result(accepted)

    # --- Contacts ----------------------------------------------------------------------

    def refresh_contacts(self) -> None:
        self._spawn(self._publish_contacts())

    async def _publish_contacts(self) -> None:
        self._require_trust()
        contacts: list[Contact] = self._trust.contacts()
        self.contacts_changed.emit(contacts)

    async def _after_trust_change(self) -> None:
        if self._listener is not None:
            await self._listener.reload_trust()
        await self._publish_contacts()

    def set_blocked(self, fingerprint: str, blocked: bool) -> None:
        self._spawn(self._set_blocked(fingerprint, blocked))

    async def _set_blocked(self, fingerprint: str, blocked: bool) -> None:
        self._require_trust()
        self._trust.set_blocked(fingerprint, blocked)
        if blocked and fingerprint in self._chats:
            await self._chats[fingerprint].close()
        await self._after_trust_change()

    def remove_contact(self, fingerprint: str) -> None:
        self._spawn(self._remove_contact(fingerprint))

    async def _remove_contact(self, fingerprint: str) -> None:
        self._require_trust()
        if fingerprint in self._chats:
            await self._chats[fingerprint].close()
        self._trust.remove(fingerprint)
        await self._after_trust_change()

    # --- Pairing -----------------------------------------------------------------------

    def _confirm_pairing(self, card: PublicCard) -> bool:
        """Runs on the network thread. Blocks until the user compares the code."""
        answer = threading.Event()
        self._pairing_answer = answer
        self._pairing_result = False
        self.pairing_requested.emit(card)
        answer.wait(PAIRING_WINDOW)
        self._pairing_answer = None
        return self._pairing_result

    def answer_pairing(self, accepted: bool) -> None:
        self._pairing_result = accepted
        answer = self._pairing_answer
        if answer is not None:
            answer.set()

    def open_pairing_window(self, host: str, port: int) -> None:
        self._spawn(self._open_pairing_window(host, port))

    async def _open_pairing_window(self, host: str, port: int) -> None:
        if self._pairing_listener is not None:
            raise GhostLinkError("A pairing window is already open.")
        self._require_trust()
        listener = PairingListener(
            self._identity,
            self._trust,
            self._confirm_pairing,
            host=host,
            port=port,
            events=self._emit_event,
        )
        await listener.start()
        self._pairing_listener = listener
        self.pairing_window_changed.emit(True, listener.port)
        task: asyncio.Task[PublicCard | None] = asyncio.ensure_future(listener.wait_for_pairing())
        self._pairing_task = task
        try:
            card = await task
        except (asyncio.CancelledError, GhostLinkError):
            card = None
        finally:
            listener.close()
            self._pairing_listener = None
            self._pairing_task = None
            self.pairing_window_changed.emit(False, 0)
        await self._after_trust_change()
        if card is not None:
            self.pairing_finished.emit(True, f"Paired with {card.display_name}.")
        else:
            self.pairing_finished.emit(False, "Pairing window closed without a new contact.")

    def close_pairing_window(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._cancel_pairing_window)

    def _cancel_pairing_window(self) -> None:
        if self._pairing_task is not None:
            self._pairing_task.cancel()
        if self._pairing_listener is not None:
            self._pairing_listener.close()

    def pair_with_address(self, host: str, port: int) -> None:
        self._spawn(self._pair_with_address(host, port))

    async def _pair_with_address(self, host: str, port: int) -> None:
        self._require_trust()
        card = await pair_with(self._identity, self._trust, self._confirm_pairing, host, port)
        await self._after_trust_change()
        if card is not None:
            self.pairing_finished.emit(True, f"Paired with {card.display_name}.")
        else:
            self.pairing_finished.emit(False, "The other device declined.")
