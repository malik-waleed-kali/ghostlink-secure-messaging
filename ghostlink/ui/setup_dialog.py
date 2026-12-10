"""First-run identity creation and unlock."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from ghostlink.core.errors import GhostLinkError, ValidationError
from ghostlink.core.identity import Identity, load_identity, save_identity
from ghostlink.security import key_storage
from ghostlink.security.validation import validate_passphrase

_KEY_PROTECTION_NOTE = (
    "Choose a passphrase of at least 12 characters. It protects your private key on disk "
    "and is needed every time GhostLink starts. There is no way to recover it."
)


class SetupDialog(QDialog):
    """Creates a new identity or unlocks the existing one. Sets self.identity on success."""

    def __init__(
        self,
        identity_path: Path,
        protector: key_storage.LocalProtector | None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("GhostLink")
        self.setModal(True)
        self._path = identity_path
        self._protector = protector
        self.identity: Identity | None = None
        self._creating = not identity_path.exists()
        self._mode: int | None = None
        if not self._creating:
            self._mode = key_storage.file_mode(identity_path.read_bytes())

        layout = QVBoxLayout(self)
        form = QFormLayout()
        self._name = QLineEdit()
        self._name.setMaxLength(32)
        self._name.setPlaceholderText("Shown to your contacts")
        self._passphrase = QLineEdit()
        self._passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)

        needs_passphrase = self._needs_passphrase()
        if self._creating:
            layout.addWidget(QLabel("Create your GhostLink identity."))
            form.addRow("Display name", self._name)
        else:
            layout.addWidget(QLabel("Unlock GhostLink."))

        if needs_passphrase:
            form.addRow("Passphrase", self._passphrase)
            if self._creating:
                form.addRow("Confirm passphrase", self._confirm)
                help_label = QLabel(_KEY_PROTECTION_NOTE)
                help_label.setWordWrap(True)
                layout.addWidget(help_label)
        elif self._creating:
            note = QLabel("Your private key will be protected by Windows for your user account.")
            note.setWordWrap(True)
            layout.addWidget(note)

        layout.addLayout(form)
        self._error = QLabel("")
        self._error.setWordWrap(True)
        layout.addWidget(self._error)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText(
            "Create" if self._creating else "Unlock"
        )
        buttons.accepted.connect(self._submit)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        if not self._creating and not needs_passphrase:
            self._error.setText(
                "This identity was made on another computer and cannot be opened here."
            )

    def _needs_passphrase(self) -> bool:
        if self._creating:
            return self._protector is None
        return self._mode == key_storage.MODE_PASSPHRASE

    def _submit(self) -> None:
        self._error.setText("")
        try:
            if self._creating:
                self.identity = self._create()
            else:
                self.identity = self._unlock()
        except ValidationError as exc:
            self._error.setText(str(exc))
            return
        except GhostLinkError:
            self._error.setText("Could not open the identity. Check the passphrase and try again.")
            return
        self.accept()

    def _create(self) -> Identity:
        passphrase: str | None = None
        if self._needs_passphrase():
            passphrase = self._passphrase.text()
            if passphrase != self._confirm.text():
                raise ValidationError("The two passphrases do not match.")
            validate_passphrase(passphrase)
        identity = Identity.generate(self._name.text())
        save_identity(identity, self._path, passphrase=passphrase, protector=self._protector)
        return identity

    def _unlock(self) -> Identity:
        if self._mode == key_storage.MODE_LOCAL and self._protector is None:
            raise ValidationError("This identity was made on another computer.")
        passphrase = self._passphrase.text() if self._needs_passphrase() else None
        if self._needs_passphrase() and not passphrase:
            raise ValidationError("Enter your passphrase.")
        return load_identity(self._path, passphrase=passphrase, protector=self._protector)
