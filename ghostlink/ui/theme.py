"""Light and dark palettes. Built on Qt's Fusion style so contrast follows the palette."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from ghostlink.ui.config import THEMES

_PALETTES: dict[str, dict[QPalette.ColorRole, str]] = {
    "light": {
        QPalette.ColorRole.Window: "#f5f6f8",
        QPalette.ColorRole.WindowText: "#1b1f24",
        QPalette.ColorRole.Base: "#ffffff",
        QPalette.ColorRole.AlternateBase: "#eef1f5",
        QPalette.ColorRole.Text: "#1b1f24",
        QPalette.ColorRole.Button: "#e6e9ee",
        QPalette.ColorRole.ButtonText: "#1b1f24",
        QPalette.ColorRole.Highlight: "#2f5fd0",
        QPalette.ColorRole.HighlightedText: "#ffffff",
        QPalette.ColorRole.ToolTipBase: "#ffffff",
        QPalette.ColorRole.ToolTipText: "#1b1f24",
        QPalette.ColorRole.Link: "#2f5fd0",
        QPalette.ColorRole.PlaceholderText: "#6b7280",
    },
    "dark": {
        QPalette.ColorRole.Window: "#1d2026",
        QPalette.ColorRole.WindowText: "#e7e9ee",
        QPalette.ColorRole.Base: "#15181d",
        QPalette.ColorRole.AlternateBase: "#1f232b",
        QPalette.ColorRole.Text: "#e7e9ee",
        QPalette.ColorRole.Button: "#2a2f38",
        QPalette.ColorRole.ButtonText: "#e7e9ee",
        QPalette.ColorRole.Highlight: "#5b8def",
        QPalette.ColorRole.HighlightedText: "#0d0f12",
        QPalette.ColorRole.ToolTipBase: "#2a2f38",
        QPalette.ColorRole.ToolTipText: "#e7e9ee",
        QPalette.ColorRole.Link: "#8fb0ff",
        QPalette.ColorRole.PlaceholderText: "#9aa3b2",
    },
}


def build_palette(name: str) -> QPalette:
    if name not in THEMES:
        name = "light"
    palette = QPalette()
    for role, value in _PALETTES[name].items():
        palette.setColor(role, QColor(value))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor("#8a919c"))
    return palette


def apply_theme(app: QApplication, name: str) -> None:
    app.setStyle("Fusion")
    app.setPalette(build_palette(name))
