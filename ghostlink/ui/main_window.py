"""The main window: navigation, the network worker, and the prompts that need a human."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QInputDialog,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QWidget,
)

from ghostlink.core.certificates import fingerprint_for_display
from ghostlink.core.files import FileOffer
from ghostlink.core.identity import Identity, PublicCard, reset_identity
from ghostlink.database.message_store import ChatRecord
from ghostlink.database.trust_store import Contact
from ghostlink.security.lab import LabResult, run_all
from ghostlink.ui.config import TRUST_FILE, Settings, downloads_folder, save_settings
from ghostlink.ui.pages import (
    ChatPage,
    ContactsPage,
    DashboardPage,
    LabPage,
    SecurityPage,
    SettingsPage,
    ask_confirm,
)
from ghostlink.ui.worker import NetworkWorker

MB = 1024 * 1024
NAV_ITEMS = ("Dashboard", "Contacts", "Chat", "Security center", "Security Lab", "Settings")


def parse_address(text: str) -> tuple[str, int] | None:
    """Parse 'host:port'. Returns None for anything that is not a usable address."""
    host, separator, port_text = text.strip().rpartition(":")
    if not separator or not host or any(ch.isspace() for ch in host):
        return None
    if not port_text.isdigit():
        return None
    port = int(port_text)
    if not 1 <= port <= 65535:
        return None
    return host, port


def ask_address(parent: QWidget, title: str, current: str = "") -> tuple[str, int] | None:
    while True:
        text, accepted = QInputDialog.getText(
            parent,
            title,
            "Address as host:port, for example 192.168.1.20:47600",
            text=current,
        )
        if not accepted:
            return None
        parsed = parse_address(text)
        if parsed is not None:
            return parsed
        QMessageBox.warning(parent, title, "Enter an address like 192.168.1.20:47600.")
        current = text


def human_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    if size < MB:
        return f"{size / 1024:.1f} KB"
    return f"{size / MB:.1f} MB"


class _LabRunner(QThread):
    finished_with = Signal(object)

    def run(self) -> None:
        results: list[LabResult] = run_all()
        self.finished_with.emit(results)


class MainWindow(QMainWindow):
    def __init__(
        self,
        identity: Identity,
        settings: Settings,
        base_dir: Path,
        settings_path: Path,
    ) -> None:
        super().__init__()
        self.setWindowTitle("GhostLink")
        self.resize(1000, 680)
        self._identity = identity
        self._settings = settings
        self._base = base_dir
        self._settings_path = settings_path
        self._identity_path = base_dir / "identity.glk"
        self._contacts: list[Contact] = []

        self._worker = NetworkWorker(
            identity,
            trust_path=base_dir / TRUST_FILE,
            downloads_dir=downloads_folder(settings, base_dir),
            max_file_bytes=settings.max_file_mb * MB,
        )

        self._dashboard = DashboardPage(identity.display_name, identity.fingerprint)
        self._contacts_page = ContactsPage()
        self._chat = ChatPage()
        self._security = SecurityPage()
        self._lab = LabPage()
        self._settings_page = SettingsPage(settings, downloads_folder(settings, base_dir))
        self._contacts_page.set_addresses(settings.peer_addresses)

        self._nav = QListWidget()
        self._nav.addItems(NAV_ITEMS)
        self._nav.setFixedWidth(180)
        self._pages = QStackedWidget()
        for page in (
            self._dashboard,
            self._contacts_page,
            self._chat,
            self._security,
            self._lab,
            self._settings_page,
        ):
            self._pages.addWidget(page)
        self._nav.currentRowChanged.connect(self._pages.setCurrentIndex)
        self._nav.setCurrentRow(0)

        container = QWidget()
        row = QHBoxLayout(container)
        row.addWidget(self._nav)
        row.addWidget(self._pages, 1)
        self.setCentralWidget(container)

        self._connect_signals()
        self._worker.start()
        self._worker.start_listening(settings.listen_host, settings.listen_port)
        self._worker.refresh_contacts()

    # --- Wiring ------------------------------------------------------------------------

    def _connect_signals(self) -> None:
        w = self._worker
        w.listening_changed.connect(self._on_listening)
        w.contacts_changed.connect(self._on_contacts)
        w.session_changed.connect(self._on_session)
        w.message_received.connect(self._on_received)
        w.message_sent.connect(self._chat.add_record)
        w.message_status.connect(self._chat.update_status)
        w.file_offer_requested.connect(self._on_offer)
        w.file_transfer_done.connect(self._on_file_done)
        w.pairing_requested.connect(self._on_pairing_requested)
        w.pairing_window_changed.connect(self._contacts_page.set_window)
        w.pairing_finished.connect(self._on_pairing_finished)
        w.security_event.connect(self._security.add_event)
        w.error.connect(self._on_error)

        d = self._dashboard
        d.listen_toggled.connect(self._on_listen_toggled)
        d.pairing_requested.connect(self._open_pairing_from_dashboard)
        d.copy_requested.connect(self._copy_code)

        c = self._contacts_page
        c.pair_with_address.connect(self._on_pair_with_address)
        c.pairing_window_toggled.connect(self._on_pairing_window_toggled)
        c.connect_requested.connect(self._connect_contact)
        c.address_requested.connect(self._on_set_address)
        c.block_requested.connect(self._worker.set_blocked)
        c.remove_requested.connect(self._on_remove)

        ch = self._chat
        ch.send_requested.connect(self._worker.send_text)
        ch.send_file_requested.connect(self._on_send_file)
        ch.connect_requested.connect(self._connect_contact)

        self._lab.run_requested.connect(self._run_lab)
        s = self._settings_page
        s.settings_changed.connect(self._on_settings_changed)
        s.reset_requested.connect(self._on_reset_identity)

    # --- Security Lab ------------------------------------------------------------------

    def _run_lab(self) -> None:
        self._lab.set_running(True)
        self._lab_thread = _LabRunner()
        self._lab_thread.finished_with.connect(self._on_lab_done)
        self._lab_thread.start()

    def _on_lab_done(self, results: list) -> None:
        self._lab.show_results(results)
        self._lab.set_running(False)
        passed = sum(1 for r in results if r.passed)
        self.statusBar().showMessage(f"Security Lab: {passed} of {len(results)} passed.", 10000)

    # --- Network state -----------------------------------------------------------------

    def _on_listening(self, on: bool, port: int) -> None:
        self._dashboard.set_listening(on, port)
        if on:
            self.statusBar().showMessage(f"Listening on port {port}.", 5000)
        else:
            self.statusBar().showMessage("Not listening.", 5000)

    def _on_contacts(self, contacts: list[Contact]) -> None:
        self._contacts = list(contacts)
        self._contacts_page.set_contacts(self._contacts)
        self._chat.set_contacts(self._contacts)

    def _on_session(self, fingerprint: str, connected: bool) -> None:
        self._contacts_page.set_online(fingerprint, connected)
        self._chat.set_online(fingerprint, connected)
        self._chat.add_note(fingerprint, "Connected." if connected else "Disconnected.")

    def _name_for(self, fingerprint: str) -> str:
        for contact in self._contacts:
            if contact.fingerprint == fingerprint:
                return contact.display_name
        return "Contact"

    def _on_received(self, record: object) -> None:
        if not isinstance(record, ChatRecord):
            return
        self._chat.add_record(record)
        if self._pages.currentIndex() != 2:
            self.statusBar().showMessage(
                f"New message from {self._name_for(record.peer_fingerprint)}.", 8000
            )

    def _on_error(self, text: str) -> None:
        self.statusBar().showMessage(text, 10000)

    # --- Dashboard and pairing ---------------------------------------------------------

    def _on_listen_toggled(self, on: bool) -> None:
        if on:
            self._worker.start_listening(self._settings.listen_host, self._settings.listen_port)
        else:
            self._worker.stop_listening()

    def _open_pairing_from_dashboard(self) -> None:
        self._nav.setCurrentRow(1)
        self._on_pairing_window_toggled(True)

    def _copy_code(self) -> None:
        QApplication.clipboard().setText(fingerprint_for_display(self._identity.fingerprint))
        self.statusBar().showMessage("Identity code copied.", 4000)

    def _on_pairing_window_toggled(self, open_: bool) -> None:
        if open_:
            self._worker.open_pairing_window(self._settings.listen_host, 0)
        else:
            self._worker.close_pairing_window()

    def _on_pair_with_address(self) -> None:
        target = ask_address(self, "Pair with another device")
        if target is not None:
            self._worker.pair_with_address(*target)

    def _on_pairing_requested(self, card: object) -> None:
        if not isinstance(card, PublicCard):
            self._worker.answer_pairing(False)
            return
        box = QMessageBox(self)
        box.setWindowTitle("Confirm pairing")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(
            f"{card.display_name} wants to pair with you.\n\n"
            f"Their code:\n{fingerprint_for_display(card.fingerprint)}\n\n"
            f"Your code:\n{fingerprint_for_display(self._identity.fingerprint)}\n\n"
            "Accept only if both codes are identical on both screens. Decline if they differ "
            "or if you did not start this pairing."
        )
        accept = box.addButton("Accept", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Decline", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(box.buttons()[-1])
        box.exec()
        self._worker.answer_pairing(box.clickedButton() is accept)

    def _on_pairing_finished(self, ok: bool, text: str) -> None:
        self.statusBar().showMessage(text, 10000)
        if ok:
            QMessageBox.information(self, "Paired", text)

    # --- Contacts ----------------------------------------------------------------------

    def _connect_contact(self, fingerprint: str) -> None:
        current = self._settings.peer_addresses.get(fingerprint, "")
        address = parse_address(current) if current else None
        if address is None:
            address = ask_address(self, "Connect to contact", current)
            if address is None:
                return
            self._remember_address(fingerprint, f"{address[0]}:{address[1]}")
        self._worker.connect_contact(fingerprint, *address)

    def _on_set_address(self, fingerprint: str) -> None:
        current = self._settings.peer_addresses.get(fingerprint, "")
        address = ask_address(self, "Contact address", current)
        if address is not None:
            self._remember_address(fingerprint, f"{address[0]}:{address[1]}")

    def _remember_address(self, fingerprint: str, address: str) -> None:
        addresses = dict(self._settings.peer_addresses)
        addresses[fingerprint] = address
        self._settings = dataclasses.replace(self._settings, peer_addresses=addresses).sanitized()
        save_settings(self._settings_path, self._settings)
        self._contacts_page.set_addresses(addresses)

    def _on_remove(self, fingerprint: str) -> None:
        name = self._name_for(fingerprint)
        if not ask_confirm(
            self,
            "Remove contact",
            f"Remove {name}? You will need to pair again to reconnect.",
        ):
            return
        addresses = dict(self._settings.peer_addresses)
        addresses.pop(fingerprint, None)
        self._settings = dataclasses.replace(self._settings, peer_addresses=addresses).sanitized()
        save_settings(self._settings_path, self._settings)
        self._contacts_page.set_addresses(addresses)
        self._worker.remove_contact(fingerprint)

    # --- Chat and files ----------------------------------------------------------------

    def _on_send_file(self, fingerprint: str, path: str) -> None:
        self._worker.send_file(fingerprint, Path(path))

    def _on_offer(self, peer: str, offer: object) -> None:
        if not isinstance(offer, FileOffer):
            self._worker.answer_offer("", False)
            return
        box = QMessageBox(self)
        box.setWindowTitle("Incoming file")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(
            f"{self._name_for(peer)} wants to send you a file.\n\n"
            f"File: {offer.name}\n"
            f"Size: {human_size(offer.size)}\n\n"
            "Accept only if you expected this file. An accepted file is checked against the "
            "sender's fingerprint and saved to your downloads folder, where Windows will ask "
            "before you open it."
        )
        accept = box.addButton("Accept", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Decline", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(box.buttons()[-1])
        box.exec()
        self._worker.answer_offer(offer.transfer_id, box.clickedButton() is accept)

    def _on_file_done(self, peer: str, ok: bool, text: str) -> None:
        if ok:
            self._chat.add_note(peer, f"File sent: {text}")
        else:
            self._chat.add_note(peer, f"File not sent: {text}")

    # --- Settings ----------------------------------------------------------------------

    def _on_settings_changed(self, settings: object) -> None:
        if not isinstance(settings, Settings):
            return
        previous = self._settings
        self._settings = settings.sanitized()
        save_settings(self._settings_path, self._settings)
        listen_changed = (
            previous.listen_host != self._settings.listen_host
            or previous.listen_port != self._settings.listen_port
        )
        if listen_changed and self._dashboard.is_listening():
            self._worker.stop_listening()
            self._worker.start_listening(self._settings.listen_host, self._settings.listen_port)
        if previous.max_file_mb != self._settings.max_file_mb or (
            previous.downloads_dir != self._settings.downloads_dir
        ):
            self.statusBar().showMessage("File settings apply after you restart GhostLink.", 10000)

    def _on_reset_identity(self) -> None:
        if not ask_confirm(
            self,
            "Erase identity",
            "Erase your identity and private key? This cannot be undone.",
        ):
            return
        self._worker.shutdown()
        reset_identity(self._identity_path)
        QMessageBox.information(self, "GhostLink", "Identity erased. GhostLink will now close.")
        self.close()

    def closeEvent(self, event: object) -> None:  # noqa: N802 - Qt naming
        self._worker.shutdown()
        super().closeEvent(event)  # type: ignore[arg-type]
