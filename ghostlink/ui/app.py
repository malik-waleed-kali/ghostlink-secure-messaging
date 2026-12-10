"""Application entry point: theme, identity unlock, then the main window."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication, QDialog

from ghostlink.security.key_storage import default_local_protector
from ghostlink.ui.config import IDENTITY_FILE, SETTINGS_FILE, data_dir, load_settings
from ghostlink.ui.main_window import MainWindow
from ghostlink.ui.setup_dialog import SetupDialog
from ghostlink.ui.theme import apply_theme


def main(argv: list[str] | None = None) -> int:
    app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName("GhostLink")
    base = data_dir()
    settings_path = base / SETTINGS_FILE
    settings = load_settings(settings_path)
    apply_theme(app, settings.theme)

    setup = SetupDialog(base / IDENTITY_FILE, default_local_protector())
    if setup.exec() != QDialog.DialogCode.Accepted or setup.identity is None:
        return 0

    window = MainWindow(setup.identity, settings, base, settings_path)
    window.show()
    return app.exec()
