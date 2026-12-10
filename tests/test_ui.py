"""Desktop UI tests. They run offscreen, so no display is needed."""

import hashlib
import os
from collections.abc import Iterator
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402

pytest.importorskip("pytestqt")
from PySide6.QtWidgets import QApplication  # noqa: E402

from ghostlink.core.identity import Identity, load_identity  # noqa: E402
from ghostlink.database.message_store import DIRECTION_IN  # noqa: E402
from ghostlink.security import key_storage  # noqa: E402
from ghostlink.ui.config import (  # noqa: E402
    ALL_INTERFACES_HOST,
    DEFAULT_PORT,
    LOCAL_ONLY_HOST,
    Settings,
    load_settings,
    save_settings,
)
from ghostlink.ui.main_window import MainWindow, parse_address  # noqa: E402
from ghostlink.ui.setup_dialog import SetupDialog  # noqa: E402
from ghostlink.ui.theme import build_palette  # noqa: E402
from ghostlink.ui.worker import NetworkWorker  # noqa: E402

pytestmark = pytest.mark.ui

PASSPHRASE = "correct horse battery"
WAIT = 15_000


# --- Settings and parsing (no event loop needed) -------------------------------------------


def test_missing_or_damaged_settings_fall_back_to_defaults(tmp_path: Path) -> None:
    assert load_settings(tmp_path / "absent.json") == Settings()
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert load_settings(broken) == Settings()
    broken.write_text("[1, 2, 3]", encoding="utf-8")
    assert load_settings(broken) == Settings()


def test_settings_round_trip_and_are_clamped(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    save_settings(
        path,
        Settings(
            theme="dark",
            listen_host=LOCAL_ONLY_HOST,
            listen_port=50000,
            max_file_mb=9999,
            peer_addresses={"a" * 64: "10.0.0.5:47600"},
        ),
    )
    loaded = load_settings(path)
    assert loaded.theme == "dark"
    assert loaded.listen_host == LOCAL_ONLY_HOST
    assert loaded.listen_port == 50000
    assert loaded.max_file_mb == 1024
    assert loaded.peer_addresses == {"a" * 64: "10.0.0.5:47600"}


def test_out_of_range_values_are_replaced(tmp_path: Path) -> None:
    cleaned = Settings(
        theme="neon",
        listen_host="8.8.8.8",
        listen_port=70000,
        max_file_mb=0,
        peer_addresses={"not-a-fingerprint": "1.2.3.4:1", "b" * 64: ""},
    ).sanitized()
    assert cleaned.theme == "light"
    assert cleaned.listen_host == ALL_INTERFACES_HOST
    assert cleaned.listen_port == DEFAULT_PORT
    assert cleaned.max_file_mb == 1
    assert cleaned.peer_addresses == {}


def test_wrong_type_in_file_uses_default_for_that_field(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"theme": 7, "max_file_mb": 20}', encoding="utf-8")
    loaded = load_settings(path)
    assert loaded.theme == "light"
    assert loaded.max_file_mb == 20


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("192.168.1.20:47600", ("192.168.1.20", 47600)),
        (" laptop.local:1 ", ("laptop.local", 1)),
        ("192.168.1.20", None),
        (":47600", None),
        ("host:0", None),
        ("host:70000", None),
        ("host:port", None),
        ("bad host:80", None),
    ],
)
def test_address_parsing(text: str, expected: tuple[str, int] | None) -> None:
    assert parse_address(text) == expected


def test_palettes_build_for_both_themes(qapp: QApplication) -> None:
    light = build_palette("light")
    dark = build_palette("dark")
    assert light.window().color() != dark.window().color()
    assert build_palette("unknown").window().color() == light.window().color()


# --- Identity dialog ----------------------------------------------------------------------


def test_setup_creates_an_identity_protected_by_passphrase(qtbot, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "identity.glk"
    dialog = SetupDialog(path, protector=None)
    qtbot.addWidget(dialog)
    dialog._name.setText("Alice")
    dialog._passphrase.setText(PASSPHRASE)
    dialog._confirm.setText(PASSPHRASE)
    dialog._submit()
    assert dialog.identity is not None
    assert dialog.identity.display_name == "Alice"
    assert key_storage.file_mode(path.read_bytes()) == key_storage.MODE_PASSPHRASE
    assert "passphrase" not in path.read_text(errors="ignore").lower()


def test_setup_refuses_mismatched_passphrases(qtbot, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "identity.glk"
    dialog = SetupDialog(path, protector=None)
    qtbot.addWidget(dialog)
    dialog._name.setText("Alice")
    dialog._passphrase.setText(PASSPHRASE)
    dialog._confirm.setText(PASSPHRASE + "x")
    dialog._submit()
    assert dialog.identity is None
    assert not path.exists()


def test_unlock_with_wrong_passphrase_reports_failure(qtbot, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "identity.glk"
    identity = Identity.generate("Alice")
    from ghostlink.core.identity import save_identity

    save_identity(identity, path, passphrase=PASSPHRASE)
    dialog = SetupDialog(path, protector=None)
    qtbot.addWidget(dialog)
    dialog._passphrase.setText("wrong passphrase here")
    dialog._submit()
    assert dialog.identity is None
    assert "Could not open" in dialog._error.text()

    dialog._passphrase.setText(PASSPHRASE)
    dialog._submit()
    assert dialog.identity is not None
    assert load_identity(path, passphrase=PASSPHRASE).fingerprint == identity.fingerprint


# --- Two devices through the real worker threads -------------------------------------------


@pytest.fixture
def two_devices(qtbot, tmp_path: Path) -> Iterator[tuple[NetworkWorker, NetworkWorker, Path, Path]]:  # type: ignore[no-untyped-def]
    workers: list[NetworkWorker] = []
    dirs: list[Path] = []
    for name in ("Alice", "Bob"):
        base = tmp_path / name.lower()
        base.mkdir()
        dirs.append(base)
        worker = NetworkWorker(
            Identity.generate(name),
            trust_path=base / "trust.db",
            downloads_dir=base / "downloads",
            max_file_bytes=10 * 1024 * 1024,
        )
        workers.append(worker)
        worker.start()
        # Both sides confirm pairing automatically here. The comparison itself is a human step.
        worker.pairing_requested.connect(lambda _card, w=worker: w.answer_pairing(True))
    for worker in workers:
        worker.file_offer_requested.connect(
            lambda _peer, offer, w=worker: w.answer_offer(offer.transfer_id, True)
        )
    yield workers[0], workers[1], dirs[0], dirs[1]
    for worker in workers:
        worker.shutdown()


def _contacts_of(worker: NetworkWorker, qtbot) -> list:  # type: ignore[no-untyped-def]
    seen: list = []
    worker.contacts_changed.connect(lambda c: seen.append(list(c)))
    worker.refresh_contacts()
    qtbot.waitUntil(lambda: bool(seen), timeout=WAIT)
    return seen[-1]


def test_pair_connect_chat_and_send_file(qtbot, two_devices) -> None:  # type: ignore[no-untyped-def]
    alice, bob, alice_dir, _bob_dir = two_devices

    # Pairing: Alice opens a window, Bob pairs using its address.
    window: list[int] = []
    alice.pairing_window_changed.connect(
        lambda is_open, port: window.append(port) if is_open else None
    )
    finished: list[tuple[bool, str]] = []
    alice.pairing_finished.connect(lambda ok, text: finished.append((ok, text)))
    bob.pairing_finished.connect(lambda ok, text: finished.append((ok, text)))
    alice.open_pairing_window("127.0.0.1", 0)
    qtbot.waitUntil(lambda: bool(window), timeout=WAIT)
    bob.pair_with_address("127.0.0.1", window[0])
    qtbot.waitUntil(lambda: len(finished) == 2, timeout=WAIT)
    assert all(ok for ok, _ in finished)

    alice_contacts = _contacts_of(alice, qtbot)
    bob_contacts = _contacts_of(bob, qtbot)
    assert len(alice_contacts) == 1 and len(bob_contacts) == 1
    # Each side's contact list holds the other device, so the fingerprints cross over.
    bob_fp = alice_contacts[0].fingerprint
    alice_fp = bob_contacts[0].fingerprint

    # Connection: Alice listens, Bob connects to her pinned identity.
    listening: list[tuple[bool, int]] = []
    alice.listening_changed.connect(lambda on, port: listening.append((on, port)))
    alice.start_listening("127.0.0.1", 0)
    qtbot.waitUntil(lambda: any(on for on, _ in listening), timeout=WAIT)
    port = [p for on, p in listening if on][-1]

    sessions: list[tuple[str, bool]] = []
    alice.session_changed.connect(lambda fp, on: sessions.append((fp, on)))
    bob.session_changed.connect(lambda fp, on: sessions.append((fp, on)))
    bob.connect_contact(alice_fp, "127.0.0.1", port)
    qtbot.waitUntil(
        lambda: (bob_fp, True) in sessions and (alice_fp, True) in sessions, timeout=WAIT
    )

    # Chat: a message arrives marked as incoming and as delivered on the sender side.
    received = []
    statuses = []
    sent = []
    alice.message_received.connect(received.append)
    bob.message_sent.connect(sent.append)
    bob.message_status.connect(lambda mid, status: statuses.append((mid, status)))
    bob.send_text(alice_fp, "hello from bob")
    qtbot.waitUntil(lambda: bool(received), timeout=WAIT)
    assert received[0].body == "hello from bob"
    assert received[0].direction == DIRECTION_IN
    qtbot.waitUntil(lambda: any(s == "delivered" for _, s in statuses), timeout=WAIT)

    # File: Bob sends a file, Alice accepts, and the bytes are verified and stored.
    source = bob_dir_file(two_devices, b"bob's report contents" * 4000)
    transfers: list[tuple[str, bool, str]] = []
    bob.file_transfer_done.connect(lambda fp, ok, text: transfers.append((fp, ok, text)))
    bob.send_file(alice_fp, source)
    qtbot.waitUntil(lambda: bool(transfers), timeout=WAIT)
    assert transfers[0][1] is True
    stored = alice_dir / "downloads" / "report.bin"
    qtbot.waitUntil(stored.exists, timeout=WAIT)
    assert stored.read_bytes() == source.read_bytes()
    assert (
        hashlib.sha256(stored.read_bytes()).hexdigest()
        == hashlib.sha256(source.read_bytes()).hexdigest()
    )


def bob_dir_file(two_devices: tuple[NetworkWorker, NetworkWorker, Path, Path], data: bytes) -> Path:
    _alice, _bob, _alice_dir, bob_dir = two_devices
    path = bob_dir / "report.bin"
    path.write_bytes(data)
    return path


def test_blocking_a_contact_refuses_their_connection(qtbot, two_devices) -> None:  # type: ignore[no-untyped-def]
    alice, bob, _a, _b = two_devices
    window: list[int] = []
    alice.pairing_window_changed.connect(
        lambda is_open, port: window.append(port) if is_open else None
    )
    finished: list[bool] = []
    alice.pairing_finished.connect(lambda ok, _t: finished.append(ok))
    bob.pairing_finished.connect(lambda ok, _t: finished.append(ok))
    alice.open_pairing_window("127.0.0.1", 0)
    qtbot.waitUntil(lambda: bool(window), timeout=WAIT)
    bob.pair_with_address("127.0.0.1", window[0])
    qtbot.waitUntil(lambda: len(finished) == 2, timeout=WAIT)

    bob_fp = _contacts_of(alice, qtbot)[0].fingerprint  # Alice's contact is Bob
    listening: list[tuple[bool, int]] = []
    alice.listening_changed.connect(lambda on, port: listening.append((on, port)))
    alice.start_listening("127.0.0.1", 0)
    qtbot.waitUntil(lambda: any(on for on, _ in listening), timeout=WAIT)
    port = [p for on, p in listening if on][-1]

    alice.set_blocked(bob_fp, True)
    qtbot.wait(300)
    # Blocking is enforced in the TLS handshake, so the refusal is seen only on Bob's side.
    errors: list[str] = []
    opened: list[bool] = []
    bob.error.connect(errors.append)
    alice.session_changed.connect(lambda _fp, connected: opened.append(connected))
    bob.connect_contact(_contacts_of(bob, qtbot)[0].fingerprint, "127.0.0.1", port)
    qtbot.waitUntil(lambda: bool(errors), timeout=WAIT)
    qtbot.wait(300)
    assert True not in opened


# --- Main window --------------------------------------------------------------------------


def test_main_window_builds_and_shuts_down_cleanly(
    qtbot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("GHOSTLINK_HOME", str(tmp_path))
    identity = Identity.generate("Alice")
    settings_path = tmp_path / "settings.json"
    window = MainWindow(
        identity, Settings(listen_host=LOCAL_ONLY_HOST, listen_port=0), tmp_path, settings_path
    )
    qtbot.addWidget(window)
    assert window._nav.count() == 6
    qtbot.waitUntil(window._dashboard.is_listening, timeout=WAIT)
    window._nav.setCurrentRow(5)
    assert window._pages.currentIndex() == 5
    window.close()
    assert not window._worker.isRunning()
