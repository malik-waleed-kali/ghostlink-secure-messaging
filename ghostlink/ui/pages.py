"""The main pages: dashboard, contacts, chat, security center, and settings.

Pages never touch networking or the trust store directly. They show what the main window
gives them and emit requests that the main window forwards to the network worker.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ghostlink.core.certificates import fingerprint_for_display
from ghostlink.core.events import SecurityEvent
from ghostlink.database.message_store import (
    DIRECTION_IN,
    STATUS_DELIVERED,
    STATUS_PENDING,
    STATUS_RECEIVED,
    STATUS_UNDELIVERED,
    ChatRecord,
)
from ghostlink.database.trust_store import STATUS_BLOCKED, Contact
from ghostlink.security.validation import MAX_MESSAGE_CHARS
from ghostlink.ui.config import (
    ALL_INTERFACES_HOST,
    DEFAULT_PORT,
    LOCAL_ONLY_HOST,
    MAX_FILE_MB_LIMIT,
    THEMES,
    Settings,
)

EVENT_DESCRIPTIONS = {
    "peer_rejected": "A device was refused because it is not a trusted contact.",
    "pairing_failed": "A pairing attempt did not complete.",
    "chat_ended": "A chat session ended because of an error.",
    "file_received": "A file arrived, passed its checks, and was saved.",
    "file_rejected": "A file was refused before it was saved.",
    "transfer_aborted": "A file transfer was cancelled.",
}

STATUS_TEXT = {
    STATUS_PENDING: "sending",
    STATUS_DELIVERED: "delivered",
    STATUS_UNDELIVERED: "not delivered",
    STATUS_RECEIVED: "received",
}


def _heading(text: str) -> QLabel:
    label = QLabel(text)
    label.setStyleSheet("font-size: 18px; font-weight: 600;")
    return label


class DashboardPage(QWidget):
    listen_toggled = Signal(bool)
    pairing_requested = Signal()
    copy_requested = Signal()

    def __init__(self, display_name: str, fingerprint: str, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.addWidget(_heading("Your identity"))

        self._name = QLabel(display_name)
        self._name.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._code = QLabel(fingerprint_for_display(fingerprint))
        self._code.setStyleSheet("font-family: monospace; font-size: 15px;")
        self._code.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        copy = QPushButton("Copy code")
        copy.clicked.connect(self.copy_requested.emit)
        code_row = QHBoxLayout()
        code_row.addWidget(self._code)
        code_row.addWidget(copy)
        code_row.addStretch(1)

        form = QFormLayout()
        form.addRow("Name", self._name)
        form.addRow("Identity code", code_row)
        layout.addLayout(form)

        note = QLabel(
            "Share this code only by reading it aloud or comparing it in person. "
            "Anyone who knows it can check that they are talking to you, not to them."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        listening = QGroupBox("Connections")
        box = QVBoxLayout(listening)
        self._listen_status = QLabel("Not listening.")
        self._listen_button = QPushButton("Start listening")
        self._listen_button.clicked.connect(lambda: self.listen_toggled.emit(not self._on))
        self._pair_button = QPushButton("Open pairing window…")
        self._pair_button.clicked.connect(self.pairing_requested.emit)
        box.addWidget(self._listen_status)
        box.addWidget(self._listen_button)
        box.addWidget(self._pair_button)
        layout.addWidget(listening)
        layout.addStretch(1)
        self._on = False

    def is_listening(self) -> bool:
        return self._on

    def set_listening(self, on: bool, port: int) -> None:
        self._on = on
        if on:
            self._listen_status.setText(
                f"Listening on port {port}. Trusted contacts can connect to this computer "
                "on that port."
            )
            self._listen_button.setText("Stop listening")
        else:
            self._listen_status.setText("Not listening. Contacts cannot reach you right now.")
            self._listen_button.setText("Start listening")


class ContactsPage(QWidget):
    pair_with_address = Signal()
    pairing_window_toggled = Signal(bool)
    connect_requested = Signal(str)
    address_requested = Signal(str)
    block_requested = Signal(str, bool)
    remove_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._contacts: list[Contact] = []
        self._addresses: dict[str, str] = {}
        self._online: set[str] = set()
        self._window_open = False

        layout = QVBoxLayout(self)
        layout.addWidget(_heading("Contacts"))
        intro = QLabel(
            "Only people you have paired with can connect. To pair, open a pairing window on "
            "one device, then pair from the other device using its address. Both screens show "
            "a code. Accept only when the two codes are identical."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self._table = QTableWidget(0, 4)
        self._table.setHorizontalHeaderLabels(["Name", "Identity code", "Status", "Address"])
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._table.verticalHeader().setVisible(False)
        self._table.itemSelectionChanged.connect(self._update_buttons)
        layout.addWidget(self._table)

        row = QHBoxLayout()
        self._pair = QPushButton("Pair with another device…")
        self._pair.clicked.connect(self.pair_with_address.emit)
        self._window = QPushButton("Open pairing window")
        self._window.clicked.connect(self._toggle_window)
        self._connect = QPushButton("Connect")
        self._connect.clicked.connect(self._on_connect)
        self._address = QPushButton("Set address…")
        self._address.clicked.connect(self._on_address)
        self._block = QPushButton("Block")
        self._block.clicked.connect(self._toggle_block)
        self._remove = QPushButton("Remove")
        self._remove.clicked.connect(self._on_remove)
        for button in (
            self._pair,
            self._window,
            self._connect,
            self._address,
            self._block,
            self._remove,
        ):
            row.addWidget(button)
        row.addStretch(1)
        layout.addLayout(row)

        self._window_label = QLabel("")
        self._window_label.setWordWrap(True)
        layout.addWidget(self._window_label)
        self._update_buttons()

    def set_contacts(self, contacts: list[Contact]) -> None:
        selected = self.selected_fingerprint()
        self._contacts = list(contacts)
        self._table.setRowCount(len(contacts))
        for row, contact in enumerate(contacts):
            address = self._addresses.get(contact.fingerprint, "")
            status = "blocked" if contact.status == STATUS_BLOCKED else "trusted"
            if contact.fingerprint in self._online:
                status += ", connected"
            values = [
                contact.display_name,
                fingerprint_for_display(contact.fingerprint),
                status,
                address,
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, contact.fingerprint)
                self._table.setItem(row, column, item)
        self._reselect(selected)
        self._update_buttons()

    def set_addresses(self, addresses: dict[str, str]) -> None:
        self._addresses = dict(addresses)
        self.set_contacts(self._contacts)

    def set_online(self, fingerprint: str, online: bool) -> None:
        if online:
            self._online.add(fingerprint)
        else:
            self._online.discard(fingerprint)
        self.set_contacts(self._contacts)

    def set_window(self, open_: bool, port: int) -> None:
        self._window_open = open_
        self._window.setText("Close pairing window" if open_ else "Open pairing window")
        if open_:
            self._window_label.setText(
                f"Pairing window open on port {port} for two minutes. The other device pairs "
                "using this computer's address and this port. Compare codes before accepting."
            )
        else:
            self._window_label.setText("")

    def selected_fingerprint(self) -> str | None:
        items = self._table.selectedItems()
        if not items:
            return None
        return str(items[0].data(Qt.ItemDataRole.UserRole))

    def _reselect(self, fingerprint: str | None) -> None:
        if fingerprint is None:
            return
        for row in range(self._table.rowCount()):
            item = self._table.item(row, 0)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == fingerprint:
                self._table.selectRow(row)
                return

    def _toggle_window(self) -> None:
        self.pairing_window_toggled.emit(not self._window_open)

    def _on_connect(self) -> None:
        fingerprint = self.selected_fingerprint()
        if fingerprint is not None:
            self.connect_requested.emit(fingerprint)

    def _on_address(self) -> None:
        fingerprint = self.selected_fingerprint()
        if fingerprint is not None:
            self.address_requested.emit(fingerprint)

    def _on_remove(self) -> None:
        fingerprint = self.selected_fingerprint()
        if fingerprint is not None:
            self.remove_requested.emit(fingerprint)

    def _toggle_block(self) -> None:
        fingerprint = self.selected_fingerprint()
        if fingerprint is None:
            return
        contact = next((c for c in self._contacts if c.fingerprint == fingerprint), None)
        if contact is not None:
            self.block_requested.emit(fingerprint, contact.status != STATUS_BLOCKED)

    def _update_buttons(self) -> None:
        selected = self.selected_fingerprint() is not None
        contact = None
        if selected:
            fingerprint = self.selected_fingerprint()
            contact = next((c for c in self._contacts if c.fingerprint == fingerprint), None)
        blocked = contact is not None and contact.status == STATUS_BLOCKED
        self._connect.setEnabled(selected and not blocked)
        self._address.setEnabled(selected)
        self._block.setEnabled(selected)
        self._block.setText("Unblock" if blocked else "Block")
        self._remove.setEnabled(selected)


class ChatPage(QWidget):
    send_requested = Signal(str, str)  # fingerprint, text
    send_file_requested = Signal(str, str)  # fingerprint, local path
    connect_requested = Signal(str)  # fingerprint

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._names: dict[str, str] = {}
        self._online: set[str] = set()
        self._records: dict[str, list[ChatRecord]] = {}
        self._notes: dict[str, list[str]] = {}
        self._current: str | None = None

        layout = QHBoxLayout(self)
        left = QVBoxLayout()
        left.addWidget(_heading("Chats"))
        self._list = QListWidget()
        self._list.currentItemChanged.connect(self._on_selected)
        left.addWidget(self._list)
        layout.addLayout(left, 1)

        right = QVBoxLayout()
        self._title = QLabel("Select a contact.")
        self._title.setStyleSheet("font-size: 16px; font-weight: 600;")
        right.addWidget(self._title)
        self._transcript = QPlainTextEdit()
        self._transcript.setReadOnly(True)
        right.addWidget(self._transcript, 1)

        controls = QHBoxLayout()
        self._input = QLineEdit()
        self._input.setMaxLength(MAX_MESSAGE_CHARS)
        self._input.setPlaceholderText("Type a message")
        self._input.returnPressed.connect(self._send_text)
        self._send = QPushButton("Send")
        self._send.clicked.connect(self._send_text)
        self._file = QPushButton("Send file…")
        self._file.clicked.connect(self._pick_file)
        self._connect = QPushButton("Connect")
        self._connect.clicked.connect(self._on_connect)
        controls.addWidget(self._input, 1)
        for button in (self._send, self._file, self._connect):
            controls.addWidget(button)
        right.addLayout(controls)
        hint = QLabel(
            "Messages are kept only while GhostLink is open. Received files are checked and "
            "saved to your downloads folder, where Windows marks them as downloaded."
        )
        hint.setWordWrap(True)
        right.addWidget(hint)
        layout.addLayout(right, 3)
        self._update_controls()

    def set_contacts(self, contacts: list[Contact]) -> None:
        selected = self._current
        self._names = {
            c.fingerprint: c.display_name for c in contacts if c.status != STATUS_BLOCKED
        }
        self._list.blockSignals(True)
        self._list.clear()
        for fingerprint, name in self._names.items():
            label = f"{name}  (connected)" if fingerprint in self._online else name
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, fingerprint)
            self._list.addItem(item)
            if fingerprint == selected:
                self._list.setCurrentItem(item)
        self._list.blockSignals(False)
        if selected not in self._names:
            self._current = None
            self._render()

    def set_online(self, fingerprint: str, online: bool) -> None:
        if online:
            self._online.add(fingerprint)
        else:
            self._online.discard(fingerprint)
        for row in range(self._list.count()):
            item = self._list.item(row)
            if item.data(Qt.ItemDataRole.UserRole) == fingerprint:
                name = self._names.get(fingerprint, "")
                item.setText(f"{name}  (connected)" if online else name)
        self._update_controls()

    def add_record(self, record: ChatRecord) -> None:
        self._records.setdefault(record.peer_fingerprint, []).append(record)
        if record.peer_fingerprint == self._current:
            self._render()

    def update_status(self, message_id: str, status: str) -> None:
        for records in self._records.values():
            for index, record in enumerate(records):
                if record.id == message_id:
                    records[index] = dataclasses.replace(record, status=status)
                    if record.peer_fingerprint == self._current:
                        self._render()
                    return

    def add_note(self, fingerprint: str, text: str) -> None:
        self._notes.setdefault(fingerprint, []).append(text)
        if fingerprint == self._current:
            self._render()

    def _on_selected(self, current: QListWidgetItem | None, _previous: object) -> None:
        self._current = None if current is None else str(current.data(Qt.ItemDataRole.UserRole))
        self._render()

    def _render(self) -> None:
        self._update_controls()
        if self._current is None:
            self._title.setText("Select a contact.")
            self._transcript.setPlainText("")
            return
        name = self._names.get(self._current, "Contact")
        state = "connected" if self._current in self._online else "not connected"
        self._title.setText(f"{name} ({state})")
        lines: list[str] = []
        for record in self._records.get(self._current, []):
            when = datetime.fromisoformat(record.sent_at).astimezone().strftime("%H:%M")
            if record.direction == DIRECTION_IN:
                lines.append(f"[{when}] {name}: {record.body}")
            else:
                state_text = STATUS_TEXT.get(record.status, record.status)
                lines.append(f"[{when}] You: {record.body}  ({state_text})")
        lines.extend(f"— {note}" for note in self._notes.get(self._current, []))
        self._transcript.setPlainText("\n".join(lines))

    def _update_controls(self) -> None:
        has_peer = self._current is not None
        connected = has_peer and self._current in self._online
        self._input.setEnabled(connected)
        self._send.setEnabled(connected)
        self._file.setEnabled(connected)
        self._connect.setEnabled(has_peer and not connected)

    def _on_connect(self) -> None:
        if self._current is not None:
            self.connect_requested.emit(self._current)

    def _send_text(self) -> None:
        text = self._input.text()
        if self._current is None or not text.strip():
            return
        self.send_requested.emit(self._current, text)
        self._input.clear()

    def _pick_file(self) -> None:
        if self._current is None:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file to send")
        if path:
            self.send_file_requested.emit(self._current, path)


class SecurityPage(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._events: list[SecurityEvent] = []
        layout = QVBoxLayout(self)
        layout.addWidget(_heading("Security center"))

        protections = QLabel(
            "GhostLink only connects with TLS 1.3, requires both sides to present a certificate, "
            "and accepts only identities you have paired with. Message bodies and private keys "
            "are never written to this log."
        )
        protections.setWordWrap(True)
        layout.addWidget(protections)

        limits = QLabel(
            "Known limits: this build does not hide who talks to whom, does not keep an offline "
            "queue, and does not yet show failed handshakes in this log. Passing tests do not "
            "prove the software is secure; see the security documentation."
        )
        limits.setWordWrap(True)
        layout.addWidget(limits)

        self._table = QTableWidget(0, 3)
        self._table.setHorizontalHeaderLabels(["Time", "What happened", "Code"])
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._table.verticalHeader().setVisible(False)
        layout.addWidget(self._table, 1)

        clear = QPushButton("Clear log")
        clear.clicked.connect(self.clear)
        layout.addWidget(clear, alignment=Qt.AlignmentFlag.AlignRight)

    def add_event(self, event: SecurityEvent) -> None:
        self._events.append(event)
        self._events = self._events[-500:]
        self._table.setRowCount(len(self._events))
        for row, item in enumerate(self._events):
            when = item.occurred_at.astimezone().strftime("%Y-%m-%d %H:%M:%S")
            description = EVENT_DESCRIPTIONS.get(item.code, "A security check ran.")
            for column, value in enumerate((when, description, item.code)):
                self._table.setItem(row, column, QTableWidgetItem(value))

    def clear(self) -> None:
        self._events.clear()
        self._table.setRowCount(0)

    def events(self) -> list[SecurityEvent]:
        return list(self._events)


class SettingsPage(QWidget):
    settings_changed = Signal(object)  # Settings
    reset_requested = Signal()

    def __init__(
        self, settings: Settings, downloads_default: Path, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        self._default_downloads = downloads_default
        layout = QVBoxLayout(self)
        layout.addWidget(_heading("Settings"))

        appearance = QGroupBox("Appearance")
        form = QFormLayout(appearance)
        self._theme = QComboBox()
        self._theme.addItems(["Light", "Dark"])
        self._theme.setCurrentIndex(THEMES.index(settings.theme))
        self._theme.currentIndexChanged.connect(self._apply)
        form.addRow("Theme", self._theme)
        layout.addWidget(appearance)

        network = QGroupBox("Network")
        net_form = QFormLayout(network)
        self._local_only = QRadioButton("This computer only")
        self._lan = QRadioButton("Other devices on my network")
        if settings.listen_host == LOCAL_ONLY_HOST:
            self._local_only.setChecked(True)
        else:
            self._lan.setChecked(True)
        net_form.addRow(self._local_only)
        net_form.addRow(self._lan)
        self._port = QSpinBox()
        self._port.setRange(0, 65535)
        self._port.setValue(settings.listen_port if settings.listen_port else DEFAULT_PORT)
        self._port.setToolTip("0 lets the system pick a free port each time.")
        net_form.addRow("Listening port", self._port)
        note = QLabel("Changes to the network take effect the next time you start listening.")
        note.setWordWrap(True)
        net_form.addRow(note)
        layout.addWidget(network)

        files = QGroupBox("Files")
        file_form = QFormLayout(files)
        self._max_mb = QSpinBox()
        self._max_mb.setRange(1, MAX_FILE_MB_LIMIT)
        self._max_mb.setValue(settings.max_file_mb)
        file_form.addRow("Largest file to accept (MB)", self._max_mb)
        self._downloads = QLineEdit(settings.downloads_dir or str(downloads_default))
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        row = QHBoxLayout()
        row.addWidget(self._downloads, 1)
        row.addWidget(browse)
        file_form.addRow("Downloads folder", row)
        layout.addWidget(files)

        history = QGroupBox("Message history")
        hist = QVBoxLayout(history)
        self._history = QCheckBox("Keep message history on disk")
        self._history.setChecked(False)
        self._history.setEnabled(False)
        self._history.setToolTip("Not available yet. Messages stay in memory only.")
        hist.addWidget(self._history)
        hint = QLabel("Off by default. Messages are kept only while GhostLink is open.")
        hint.setWordWrap(True)
        hist.addWidget(hint)
        layout.addWidget(history)

        save = QPushButton("Save settings")
        save.clicked.connect(self._save)
        layout.addWidget(save, alignment=Qt.AlignmentFlag.AlignLeft)

        danger = QGroupBox("Identity")
        danger_box = QVBoxLayout(danger)
        warning = QLabel(
            "Erasing your identity deletes your private key. Contacts will no longer recognize "
            "you, and you will need to pair again with everyone."
        )
        warning.setWordWrap(True)
        erase = QPushButton("Erase identity…")
        erase.clicked.connect(self.reset_requested.emit)
        danger_box.addWidget(warning)
        danger_box.addWidget(erase, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(danger)
        layout.addStretch(1)

    def _apply(self, index: int) -> None:
        theme = THEMES[index]
        app = QApplication.instance()
        if isinstance(app, QApplication):
            from ghostlink.ui.theme import apply_theme

            apply_theme(app, theme)
        self._settings = dataclasses.replace(self._settings, theme=theme)
        self.settings_changed.emit(self._settings)

    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self, "Choose downloads folder", self._downloads.text()
        )
        if folder:
            self._downloads.setText(folder)

    def _save(self) -> None:
        host = LOCAL_ONLY_HOST if self._local_only.isChecked() else ALL_INTERFACES_HOST
        updated = dataclasses.replace(
            self._settings,
            theme=THEMES[self._theme.currentIndex()],
            listen_host=host,
            listen_port=self._port.value(),
            max_file_mb=self._max_mb.value(),
            downloads_dir=self._downloads.text().strip(),
        )
        self._settings = updated.sanitized()
        self.settings_changed.emit(self._settings)
        QMessageBox.information(self, "GhostLink", "Settings saved.")


def ask_confirm(parent: QWidget, title: str, text: str) -> bool:
    answer = QMessageBox.question(
        parent,
        title,
        text,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    return answer == QMessageBox.StandardButton.Yes


class LabPage(QWidget):
    """Runs the Security Lab in a background thread and shows each result."""

    run_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.addWidget(_heading("Security Lab"))
        intro = QLabel(
            "These tests attack GhostLink itself, on this computer only, using identities the "
            "tests create. They never contact other systems. A pass means the defense held in "
            "these tests; it does not prove the software is secure."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        self._run = QPushButton("Run the Security Lab")
        layout.addWidget(self._run, alignment=Qt.AlignmentFlag.AlignLeft)
        self._table = QTableWidget(0, 4)
        self._table.setHorizontalHeaderLabels(["Test", "Result", "What it checks", "Detail"])
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._table.verticalHeader().setVisible(False)
        layout.addWidget(self._table, 1)
        self._run.clicked.connect(self.run_requested.emit)

    def set_running(self, running: bool) -> None:
        self._run.setEnabled(not running)
        self._run.setText("Running…" if running else "Run the Security Lab")

    def show_results(self, results: list) -> None:  # list[LabResult]
        self._table.setRowCount(len(results))
        for row, result in enumerate(results):
            cells = [
                f"{result.number}. {result.name}",
                "PASS" if result.passed else "FAIL",
                f"{result.checks}\nDefense: {result.defense}",
                result.detail,
            ]
            for column, value in enumerate(cells):
                item = QTableWidgetItem(value)
                if column == 1:
                    item.setForeground(QColor("#1e7b34") if result.passed else QColor("#b42318"))
                self._table.setItem(row, column, item)
        self._table.resizeRowsToContents()
