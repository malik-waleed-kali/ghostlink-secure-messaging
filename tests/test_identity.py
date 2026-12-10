import base64
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ghostlink.core.certificates import build_self_signed_certificate
from ghostlink.core.errors import IdentityError, KeyStorageError, ValidationError
from ghostlink.core.identity import (
    Identity,
    load_identity,
    reset_identity,
    save_identity,
)

ROOT = Path(__file__).resolve().parent.parent
PASSPHRASE = "a long enough test passphrase"
NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.UTC)


class FakeProtector:
    """Stands in for DPAPI in tests. Exercises the local-mode code path only."""

    def protect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x3C for b in data)

    def unprotect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x3C for b in data)


@pytest.fixture
def identity() -> Identity:
    return Identity.generate("Alice", now=NOW)


def _raw_private(identity: Identity) -> bytes:
    return identity.private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def test_generated_identity_has_normalized_name_and_fingerprint(identity: Identity) -> None:
    assert identity.display_name == "Alice"
    assert len(identity.fingerprint) == 64


def test_two_identities_never_share_a_fingerprint() -> None:
    a = Identity.generate("Alice", now=NOW)
    b = Identity.generate("Alice", now=NOW)
    assert a.fingerprint != b.fingerprint


def test_invalid_display_name_is_rejected_at_generation() -> None:
    with pytest.raises(ValidationError):
        Identity.generate("bad​name", now=NOW)


def test_public_card_contains_no_private_key_material(identity: Identity) -> None:
    card = identity.public_card()
    raw_private = _raw_private(identity)
    assert card.fingerprint == identity.fingerprint
    assert card.display_name == identity.display_name
    assert raw_private not in card.certificate_pem
    assert base64.b64encode(raw_private) not in card.certificate_pem


def test_repr_does_not_expose_the_key(identity: Identity) -> None:
    text = repr(identity)
    assert "Alice" in text
    assert base64.b64encode(_raw_private(identity)).decode() not in text


def test_payload_round_trip_preserves_identity(identity: Identity) -> None:
    restored = Identity.from_payload(identity.to_payload(), now=NOW)
    assert restored.display_name == identity.display_name
    assert restored.fingerprint == identity.fingerprint


def test_payload_with_mismatched_key_and_certificate_is_rejected(identity: Identity) -> None:
    other_key = Ed25519PrivateKey.generate()
    other_cert = build_self_signed_certificate(other_key, now=NOW)
    body = json.loads(identity.to_payload())
    body["private_key"] = base64.b64encode(_raw_private(Identity.generate("x", now=NOW))).decode()
    body["certificate"] = other_cert.public_bytes(serialization.Encoding.PEM).decode()
    with pytest.raises(IdentityError, match="does not match"):
        Identity.from_payload(json.dumps(body).encode(), now=NOW)


@pytest.mark.parametrize(
    "payload",
    [
        b"not json at all",
        b"[]",
        json.dumps({"format": 99}).encode(),
        json.dumps({"format": 1, "display_name": "x"}).encode(),
        json.dumps(
            {"format": 1, "display_name": "x", "private_key": "!!!", "certificate": ""}
        ).encode(),
    ],
)
def test_malformed_payloads_are_rejected(payload: bytes) -> None:
    with pytest.raises(IdentityError):
        Identity.from_payload(payload, now=NOW)


def test_oversized_payload_is_rejected() -> None:
    with pytest.raises(IdentityError, match="larger than expected"):
        Identity.from_payload(b"{" + b" " * (64 * 1024), now=NOW)


def test_passphrase_save_and_load_round_trip(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    loaded = load_identity(path, passphrase=PASSPHRASE, now=NOW)
    assert loaded.fingerprint == identity.fingerprint
    assert loaded.display_name == identity.display_name


def test_stored_file_contains_no_plaintext_key(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    stored = path.read_bytes()
    assert _raw_private(identity) not in stored
    assert b"Alice" not in stored
    assert b"private_key" not in stored


def test_wrong_passphrase_does_not_load(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    with pytest.raises(KeyStorageError, match="wrong passphrase"):
        load_identity(path, passphrase="definitely the wrong passphrase", now=NOW)


def test_passphrase_protected_file_requires_a_passphrase(
    identity: Identity, tmp_path: Path
) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    with pytest.raises(KeyStorageError, match="protected by a passphrase"):
        load_identity(path, now=NOW)


def test_save_refuses_to_replace_an_existing_identity(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    other = Identity.generate("Bob", now=NOW)
    with pytest.raises(IdentityError, match="refusing to replace"):
        save_identity(other, path, passphrase=PASSPHRASE)
    # The original identity must still load unchanged.
    assert load_identity(path, passphrase=PASSPHRASE, now=NOW).fingerprint == identity.fingerprint


def test_overwrite_flag_allows_deliberate_replacement(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    other = Identity.generate("Bob", now=NOW)
    save_identity(other, path, passphrase=PASSPHRASE, overwrite=True)
    assert load_identity(path, passphrase=PASSPHRASE, now=NOW).fingerprint == other.fingerprint


def test_local_protector_save_and_load(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "local.glks"
    save_identity(identity, path, protector=FakeProtector())
    assert _raw_private(identity) not in path.read_bytes()
    loaded = load_identity(path, protector=FakeProtector(), now=NOW)
    assert loaded.fingerprint == identity.fingerprint


def test_local_mode_without_any_protector_is_refused_off_windows(
    identity: Identity, tmp_path: Path
) -> None:
    if sys.platform == "win32":
        pytest.skip("DPAPI is available on Windows")
    with pytest.raises(KeyStorageError, match="provide a passphrase"):
        save_identity(identity, tmp_path / "x.glks")


def test_fingerprint_is_identical_after_a_real_process_restart(
    identity: Identity, tmp_path: Path
) -> None:
    """The phase 3 exit criterion: the same identity in a new process has the same fingerprint."""
    # Generated with the real clock, because the child process validates against the real
    # clock. Using the fixed NOW fixture here would make the certificate look not-yet-valid.
    real_identity = Identity.generate("Alice")
    path = tmp_path / "identity.glks"
    save_identity(real_identity, path, passphrase=PASSPHRASE)

    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from ghostlink.core.identity import load_identity\n"
        "passphrase = sys.stdin.read()\n"
        "identity = load_identity(Path(sys.argv[1]), passphrase=passphrase)\n"
        "print(identity.fingerprint)\n"
    )
    result = subprocess.run(  # noqa: S603 - fixed interpreter and script; secret goes via stdin
        [sys.executable, "-c", script, str(path)],
        input=PASSPHRASE,
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == real_identity.fingerprint


def test_reset_deletes_the_stored_identity(identity: Identity, tmp_path: Path) -> None:
    path = tmp_path / "identity.glks"
    save_identity(identity, path, passphrase=PASSPHRASE)
    reset_identity(path)
    assert not path.exists()
    with pytest.raises(KeyStorageError, match="does not exist"):
        load_identity(path, passphrase=PASSPHRASE, now=NOW)
