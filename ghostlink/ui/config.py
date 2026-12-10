"""Local data locations and user settings.

Nothing in this module is secret or sent over the network. The settings file holds only
preferences and the last known address of each contact. Identity material lives in its
own sealed file and never goes into settings.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path

THEMES = ("light", "dark")
DEFAULT_PORT = 47600
MAX_FILE_MB_LIMIT = 1024
DEFAULT_FILE_MB = 50
LOCAL_ONLY_HOST = "127.0.0.1"
# Listening on all interfaces is an explicit user choice for LAN use. Every peer must still
# present a pinned certificate, so binding wider never means accepting strangers.
ALL_INTERFACES_HOST = "0.0.0.0"  # noqa: S104 # nosec B104
IDENTITY_FILE = "identity.glk"
TRUST_FILE = "trust.db"
SETTINGS_FILE = "settings.json"
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_ADDRESS_MAX_CHARS = 300


def data_dir() -> Path:
    """Return the per-user data folder, creating it if needed.

    GHOSTLINK_HOME overrides the location, which is useful for tests and for portable use.
    """
    override = os.environ.get("GHOSTLINK_HOME")
    if override:
        base = Path(override)
    elif sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "GhostLink"
    else:
        base = Path.home() / ".ghostlink"
    base.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(base, 0o700)
    return base


@dataclass
class Settings:
    theme: str = "light"
    listen_host: str = ALL_INTERFACES_HOST
    listen_port: int = DEFAULT_PORT
    downloads_dir: str = ""
    max_file_mb: int = DEFAULT_FILE_MB
    peer_addresses: dict[str, str] = field(default_factory=dict)

    def sanitized(self) -> Settings:
        """Return a copy with every value forced into its allowed range or shape."""
        theme = self.theme if self.theme in THEMES else "light"
        host = self.listen_host
        if host not in (LOCAL_ONLY_HOST, ALL_INTERFACES_HOST):
            host = ALL_INTERFACES_HOST
        port = self.listen_port if 0 <= self.listen_port <= 65535 else DEFAULT_PORT
        max_mb = min(max(int(self.max_file_mb), 1), MAX_FILE_MB_LIMIT)
        addresses = {
            fp: addr
            for fp, addr in self.peer_addresses.items()
            if isinstance(fp, str)
            and _FINGERPRINT.fullmatch(fp)
            and isinstance(addr, str)
            and 0 < len(addr) <= _ADDRESS_MAX_CHARS
        }
        return Settings(
            theme=theme,
            listen_host=host,
            listen_port=port,
            downloads_dir=str(self.downloads_dir or ""),
            max_file_mb=max_mb,
            peer_addresses=addresses,
        )


def load_settings(path: Path) -> Settings:
    """Read settings. A missing or damaged file gives defaults rather than an error."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Settings()
    if not isinstance(raw, dict):
        return Settings()
    defaults = Settings()
    values: dict[str, object] = {}
    for item in fields(Settings):
        value = raw.get(item.name)
        if value is not None and type(value) is type(getattr(defaults, item.name)):
            values[item.name] = value
    return Settings(**values).sanitized()  # type: ignore[arg-type]


def save_settings(path: Path, settings: Settings) -> None:
    """Write settings atomically so a crash cannot leave a half-written file."""
    temporary = path.with_suffix(".tmp")
    payload = json.dumps(settings.sanitized().__dict__, indent=2, sort_keys=True)
    temporary.write_text(payload, encoding="utf-8")
    os.replace(temporary, path)


def downloads_folder(settings: Settings, base: Path) -> Path:
    """The folder received files are saved into."""
    if settings.downloads_dir:
        return Path(settings.downloads_dir)
    return base / "downloads"
