import os
import sys
from pathlib import Path

import pytest

from ghostlink.core.errors import KeyStorageError
from ghostlink.security import key_storage
from ghostlink.security.key_storage import (
    MODE_LOCAL,
    MODE_PASSPHRASE,
    destroy_secret_file,
    file_mode,
    open_with_local_protector,
    open_with_passphrase,
    read_secret_file,
    seal_with_local_protector,
    seal_with_passphrase,
    write_secret_file,
)

PASSPHRASE = "correct horse battery staple"
SECRET = b"private key material for testing only"


class FakeProtector:
    """Test double for DPAPI. Proves the local-mode code path, not the Windows API."""

    def protect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x5A for b in data)

    def unprotect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x5A for b in data)


def test_passphrase_seal_and_open_round_trip() -> None:
    blob = seal_with_passphrase(SECRET, PASSPHRASE)
    assert open_with_passphrase(blob, PASSPHRASE) == SECRET


def test_sealed_blob_does_not_contain_plaintext() -> None:
    blob = seal_with_passphrase(SECRET, PASSPHRASE)
    assert SECRET not in blob


def test_each_seal_uses_fresh_salt_and_nonce() -> None:
    first = seal_with_passphrase(SECRET, PASSPHRASE)
    second = seal_with_passphrase(SECRET, PASSPHRASE)
    assert first != second


def test_wrong_passphrase_is_rejected() -> None:
    blob = seal_with_passphrase(SECRET, PASSPHRASE)
    with pytest.raises(KeyStorageError, match="wrong passphrase"):
        open_with_passphrase(blob, "a different passphrase entirely")


def test_any_flipped_ciphertext_byte_is_detected() -> None:
    blob = bytearray(seal_with_passphrase(SECRET, PASSPHRASE))
    blob[-1] ^= 0x01
    with pytest.raises(KeyStorageError):
        open_with_passphrase(bytes(blob), PASSPHRASE)


def test_tampered_kdf_parameter_is_detected_by_authentication() -> None:
    # Raise the time cost within bounds. The header is authenticated, so this must fail.
    blob = bytearray(seal_with_passphrase(SECRET, PASSPHRASE))
    blob[6 + 3] ^= 0x01  # low byte of the big-endian time cost
    with pytest.raises(KeyStorageError):
        open_with_passphrase(bytes(blob), PASSPHRASE)


def test_out_of_bounds_kdf_parameters_are_refused_before_derivation() -> None:
    blob = bytearray(seal_with_passphrase(SECRET, PASSPHRASE))
    blob[6:10] = (0).to_bytes(4, "big")  # time cost 0 is below the allowed minimum
    with pytest.raises(KeyStorageError, match="outside the allowed range"):
        open_with_passphrase(bytes(blob), PASSPHRASE)


def test_huge_memory_cost_is_refused_before_derivation() -> None:
    blob = bytearray(seal_with_passphrase(SECRET, PASSPHRASE))
    blob[10:14] = (4 * 1024 * 1024 * 1024 - 1).to_bytes(4, "big")  # roughly 4 TiB
    with pytest.raises(KeyStorageError, match="memory cost"):
        open_with_passphrase(bytes(blob), PASSPHRASE)


def test_truncated_blob_is_rejected() -> None:
    blob = seal_with_passphrase(SECRET, PASSPHRASE)
    with pytest.raises(KeyStorageError, match="truncated"):
        open_with_passphrase(blob[:40], PASSPHRASE)


def test_bad_magic_is_rejected() -> None:
    blob = b"XXXX" + seal_with_passphrase(SECRET, PASSPHRASE)[4:]
    with pytest.raises(KeyStorageError, match="not a GhostLink key file"):
        file_mode(blob)


def test_unsupported_version_is_rejected() -> None:
    blob = bytearray(seal_with_passphrase(SECRET, PASSPHRASE))
    blob[4] = 99
    with pytest.raises(KeyStorageError, match="unsupported key file version"):
        file_mode(bytes(blob))


def test_mode_mismatch_is_reported() -> None:
    passphrase_blob = seal_with_passphrase(SECRET, PASSPHRASE)
    with pytest.raises(KeyStorageError, match="not protected by the local protector"):
        open_with_local_protector(passphrase_blob, FakeProtector())

    local_blob = seal_with_local_protector(SECRET, FakeProtector())
    with pytest.raises(KeyStorageError, match="not protected by a passphrase"):
        open_with_passphrase(local_blob, PASSPHRASE)


def test_file_mode_identifies_both_modes() -> None:
    assert file_mode(seal_with_passphrase(SECRET, PASSPHRASE)) == MODE_PASSPHRASE
    assert file_mode(seal_with_local_protector(SECRET, FakeProtector())) == MODE_LOCAL


def test_local_protector_round_trip_with_test_double() -> None:
    blob = seal_with_local_protector(SECRET, FakeProtector())
    assert SECRET not in blob
    assert open_with_local_protector(blob, FakeProtector()) == SECRET


def test_local_protector_failure_is_reported_as_storage_error() -> None:
    class Broken:
        def protect(self, data: bytes) -> bytes:
            return data

        def unprotect(self, data: bytes) -> bytes:
            raise OSError("access denied")

    blob = seal_with_local_protector(SECRET, FakeProtector())
    with pytest.raises(KeyStorageError, match="could not unlock"):
        open_with_local_protector(blob, Broken())


def test_write_and_read_secret_file(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "identity.bin"
    write_secret_file(target, SECRET)
    assert read_secret_file(target) == SECRET


def test_write_replaces_atomically_and_leaves_no_temp_files(tmp_path: Path) -> None:
    target = tmp_path / "identity.bin"
    write_secret_file(target, b"first")
    write_secret_file(target, b"second")
    assert read_secret_file(target) == b"second"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["identity.bin"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_secret_file_is_owner_only_on_posix(tmp_path: Path) -> None:
    target = tmp_path / "identity.bin"
    write_secret_file(target, SECRET)
    assert target.stat().st_mode & 0o077 == 0


def test_read_rejects_oversized_file(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    target.write_bytes(b"\x00" * (key_storage.MAX_SEALED_BYTES + 1))
    with pytest.raises(KeyStorageError, match="larger than expected"):
        read_secret_file(target)


def test_read_missing_file_is_storage_error(tmp_path: Path) -> None:
    with pytest.raises(KeyStorageError, match="does not exist"):
        read_secret_file(tmp_path / "missing.bin")


def test_destroy_removes_file_and_tolerates_absence(tmp_path: Path) -> None:
    target = tmp_path / "identity.bin"
    write_secret_file(target, SECRET)
    destroy_secret_file(target)
    assert not target.exists()
    destroy_secret_file(target)  # second call is a no-op


def test_destroy_overwrites_before_unlinking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "identity.bin"
    write_secret_file(target, SECRET)
    seen: list[bytes] = []
    real_unlink = os.unlink

    def spy_unlink(path: str | os.PathLike[str]) -> None:
        seen.append(Path(path).read_bytes())
        real_unlink(path)

    monkeypatch.setattr(key_storage.os, "unlink", spy_unlink)
    destroy_secret_file(target)
    assert len(seen) == 1
    assert seen[0] != SECRET
    assert len(seen[0]) == len(SECRET)


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI exists only on Windows")
def test_dpapi_round_trip_on_windows() -> None:
    protector = key_storage.DpapiProtector()
    blob = seal_with_local_protector(SECRET, protector)
    assert open_with_local_protector(blob, protector) == SECRET


@pytest.mark.skipif(sys.platform == "win32", reason="only meaningful off Windows")
def test_dpapi_is_refused_off_windows() -> None:
    with pytest.raises(KeyStorageError, match="only on Windows"):
        key_storage.DpapiProtector()
