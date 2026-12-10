"""Encryption at rest for GhostLink's local secrets.

Every sealed file begins with a fixed header:

    MAGIC (4 bytes, b"GLKS") | VERSION (1) | MODE (1) | mode-specific body

MODE_PASSPHRASE body:
    Argon2id time cost (4, big-endian) | memory cost in KiB (4) | parallelism (1)
    | salt (16) | nonce (12) | AES-256-GCM ciphertext and 16-byte tag

    The whole header is passed to AES-GCM as associated data. Changing any byte of it,
    including an Argon2 parameter, makes decryption fail.

MODE_LOCAL body:
    Output of an operating-system protector. On Windows this is DPAPI, which ties the
    data to the current Windows user account on this machine.

Plaintext is never written to disk by this module. Secret files are written atomically
with owner-only permissions where the platform supports them.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import struct
import sys
from pathlib import Path
from typing import Protocol

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ghostlink.core.errors import KeyStorageError

MAGIC = b"GLKS"
FORMAT_VERSION = 1
MODE_PASSPHRASE = ord("P")
MODE_LOCAL = ord("L")

_HEADER = struct.Struct(">4sBB")
_KDF_PARAMS = struct.Struct(">IIB")
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
TAG_BYTES = 16

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 64 * 1024
ARGON2_PARALLELISM = 4

# Bounds applied when reading a file, so a crafted file cannot force huge memory or CPU use.
ARGON2_TIME_BOUNDS = (1, 10)
ARGON2_MEMORY_BOUNDS_KIB = (8 * 1024, 1024 * 1024)
ARGON2_PARALLELISM_BOUNDS = (1, 16)

MAX_SEALED_BYTES = 64 * 1024
DPAPI_ENTROPY = b"ghostlink-local-key-v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x1  # never prompt the user from inside a protect/unprotect call


class LocalProtector(Protocol):
    """Operating-system protection for data that should not need a passphrase."""

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, data: bytes) -> bytes: ...


class DpapiProtector:
    """Windows DPAPI: encrypts under the current Windows user's credentials.

    The data cannot be read by another Windows account or on another machine, so a copied
    file is useless without the original user profile. Use a passphrase-protected export
    to move an identity between machines.
    """

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise KeyStorageError("DPAPI is available only on Windows")

    def protect(self, data: bytes) -> bytes:
        import win32crypt  # pywin32; imported lazily so the module loads on other platforms

        protected: bytes = win32crypt.CryptProtectData(
            data,
            "GhostLink identity",
            DPAPI_ENTROPY,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
        )
        return protected

    def unprotect(self, data: bytes) -> bytes:
        import win32crypt

        _description, plaintext = win32crypt.CryptUnprotectData(
            data,
            DPAPI_ENTROPY,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
        )
        result: bytes = plaintext
        return result


def default_local_protector() -> LocalProtector | None:
    """Return DPAPI on Windows; None elsewhere, where a passphrase is required."""
    return DpapiProtector() if sys.platform == "win32" else None


def file_mode(blob: bytes) -> int:
    """Return the protection mode of a sealed blob after checking its header."""
    if len(blob) < _HEADER.size:
        raise KeyStorageError("key file is too short to be valid")
    magic, version, mode = _HEADER.unpack_from(blob)
    if magic != MAGIC:
        raise KeyStorageError("not a GhostLink key file")
    if version != FORMAT_VERSION:
        raise KeyStorageError(f"unsupported key file version {version}")
    if mode not in (MODE_PASSPHRASE, MODE_LOCAL):
        raise KeyStorageError("key file has an unknown protection mode")
    return mode


def _derive_key(
    passphrase: str,
    salt: bytes,
    time_cost: int,
    memory_kib: int,
    parallelism: int,
) -> bytes:
    key: bytes = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )
    return key


def _check_bounds(name: str, value: int, bounds: tuple[int, int]) -> None:
    low, high = bounds
    if not low <= value <= high:
        raise KeyStorageError(f"Argon2 {name} {value} is outside the allowed range")


def seal_with_passphrase(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt plaintext under a key derived from a passphrase.

    The caller must validate the passphrase first (see security.validation).
    """
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    header = _HEADER.pack(MAGIC, FORMAT_VERSION, MODE_PASSPHRASE) + _KDF_PARAMS.pack(
        ARGON2_TIME_COST, ARGON2_MEMORY_COST_KIB, ARGON2_PARALLELISM
    )
    key = _derive_key(
        passphrase, salt, ARGON2_TIME_COST, ARGON2_MEMORY_COST_KIB, ARGON2_PARALLELISM
    )
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header + salt + nonce)
    return header + salt + nonce + ciphertext


def open_with_passphrase(blob: bytes, passphrase: str) -> bytes:
    """Decrypt a passphrase-sealed blob. Wrong passphrases and tampered files look the same."""
    if file_mode(blob) != MODE_PASSPHRASE:
        raise KeyStorageError("key file is not protected by a passphrase")
    fixed_len = _HEADER.size + _KDF_PARAMS.size + SALT_BYTES + NONCE_BYTES
    if len(blob) < fixed_len + TAG_BYTES:
        raise KeyStorageError("key file is truncated")

    time_cost, memory_kib, parallelism = _KDF_PARAMS.unpack_from(blob, _HEADER.size)
    _check_bounds("time cost", time_cost, ARGON2_TIME_BOUNDS)
    _check_bounds("memory cost", memory_kib, ARGON2_MEMORY_BOUNDS_KIB)
    _check_bounds("parallelism", parallelism, ARGON2_PARALLELISM_BOUNDS)

    salt_start = _HEADER.size + _KDF_PARAMS.size
    nonce_start = salt_start + SALT_BYTES
    salt = blob[salt_start:nonce_start]
    nonce = blob[nonce_start:fixed_len]
    associated = blob[:fixed_len]
    ciphertext = blob[fixed_len:]

    key = _derive_key(passphrase, salt, time_cost, memory_kib, parallelism)
    try:
        plaintext: bytes = AESGCM(key).decrypt(nonce, ciphertext, associated)
    except InvalidTag as exc:
        raise KeyStorageError("wrong passphrase, or the key file was modified") from exc
    return plaintext


def seal_with_local_protector(plaintext: bytes, protector: LocalProtector) -> bytes:
    return _HEADER.pack(MAGIC, FORMAT_VERSION, MODE_LOCAL) + protector.protect(plaintext)


def open_with_local_protector(blob: bytes, protector: LocalProtector) -> bytes:
    if file_mode(blob) != MODE_LOCAL:
        raise KeyStorageError("key file is not protected by the local protector")
    try:
        plaintext: bytes = protector.unprotect(blob[_HEADER.size :])
    except Exception as exc:  # pywin32 raises its own error type; treat any failure alike
        raise KeyStorageError(
            "could not unlock the local key; it may belong to another Windows account or machine"
        ) from exc
    return plaintext


def write_secret_file(path: Path, data: bytes) -> None:
    """Atomically write data with owner-only permissions where the platform supports them.

    The data is written to a temporary file in the same directory, flushed to disk, and
    then moved into place, so an interrupted write never leaves a truncated key file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise


def read_secret_file(path: Path) -> bytes:
    try:
        size = path.stat().st_size
    except FileNotFoundError as exc:
        raise KeyStorageError("key file does not exist") from exc
    if size > MAX_SEALED_BYTES:
        raise KeyStorageError("key file is larger than expected")
    return path.read_bytes()


def destroy_secret_file(path: Path) -> None:
    """Overwrite a file with random bytes, then delete it.

    The file holds ciphertext, so deletion is the guarantee that matters. Overwriting is a
    best-effort extra: SSDs and journaling filesystems may keep old blocks, and this
    function cannot promise otherwise.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    with open(path, "r+b") as handle:
        handle.write(os.urandom(size))
        handle.flush()
        os.fsync(handle.fileno())
    os.unlink(path)
