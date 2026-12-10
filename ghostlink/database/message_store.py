"""Conversation storage: in memory by default, optional encrypted SQLite history.

Default: MemoryMessageStore. Messages exist only while the app is running and never touch
disk.

Opt-in: EncryptedSqliteMessageStore. Message bodies are encrypted with AES-256-GCM under a
random history key. That key is itself sealed, either with a passphrase or with the local
OS protector. Each ciphertext is bound to its message ID, peer fingerprint, and direction as
associated data, so a row cannot be moved to another conversation without decryption
failing. Metadata (who, when, direction, status) is stored in the clear. The README
documents that trade-off.
"""

from __future__ import annotations

import datetime as dt
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ghostlink.core.errors import IdentityError, KeyStorageError, TrustStoreError
from ghostlink.security import key_storage
from ghostlink.security.key_storage import LocalProtector, default_local_protector
from ghostlink.security.validation import validate_passphrase

DIRECTION_IN = "in"
DIRECTION_OUT = "out"
STATUS_PENDING = "pending"
STATUS_DELIVERED = "delivered"
STATUS_UNDELIVERED = "undelivered"
STATUS_RECEIVED = "received"

_NONCE_BYTES = 12
_HISTORY_KEY_BYTES = 32


@dataclass(frozen=True)
class ChatRecord:
    id: str
    peer_fingerprint: str
    direction: str
    body: str
    sent_at: str
    received_at: str | None
    status: str


class MessageStore(Protocol):
    def add(self, record: ChatRecord) -> None: ...

    def has_incoming(self, peer_fingerprint: str, message_id: str) -> bool: ...

    def set_status(self, message_id: str, status: str) -> None: ...

    def conversation(self, peer_fingerprint: str) -> list[ChatRecord]: ...

    def delete_conversation(self, peer_fingerprint: str) -> None: ...

    def close(self) -> None: ...


def now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds")


class MemoryMessageStore:
    """Keeps messages in RAM only. Nothing is persisted when the process exits."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str, str], ChatRecord] = {}

    def add(self, record: ChatRecord) -> None:
        key = (record.id, record.peer_fingerprint, record.direction)
        if key in self._records:
            raise TrustStoreError("message already stored")
        self._records[key] = record

    def has_incoming(self, peer_fingerprint: str, message_id: str) -> bool:
        return (message_id, peer_fingerprint, DIRECTION_IN) in self._records

    def set_status(self, message_id: str, status: str) -> None:
        for key, record in list(self._records.items()):
            if record.id == message_id and record.direction == DIRECTION_OUT:
                self._records[key] = _with_status(record, status)

    def conversation(self, peer_fingerprint: str) -> list[ChatRecord]:
        records = [r for r in self._records.values() if r.peer_fingerprint == peer_fingerprint]
        return sorted(records, key=lambda r: (r.sent_at, r.id))

    def delete_conversation(self, peer_fingerprint: str) -> None:
        for key in [k for k in self._records if k[1] == peer_fingerprint]:
            del self._records[key]

    def close(self) -> None:
        self._records.clear()


def _with_status(record: ChatRecord, status: str) -> ChatRecord:
    return ChatRecord(
        id=record.id,
        peer_fingerprint=record.peer_fingerprint,
        direction=record.direction,
        body=record.body,
        sent_at=record.sent_at,
        received_at=record.received_at,
        status=status,
    )


_SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id               TEXT NOT NULL CHECK (length(id) = 32),
    peer_fingerprint TEXT NOT NULL CHECK (length(peer_fingerprint) = 64),
    direction        TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    sent_at          TEXT NOT NULL,
    received_at      TEXT,
    status           TEXT NOT NULL,
    body             BLOB NOT NULL,
    PRIMARY KEY (id, peer_fingerprint, direction)
)
"""


class EncryptedSqliteMessageStore:
    def __init__(self, path: str | Path, history_key: bytes) -> None:
        if len(history_key) != _HISTORY_KEY_BYTES:
            raise KeyStorageError("history key has the wrong length")
        self._aead = AESGCM(history_key)
        self._db = sqlite3.connect(str(path))
        self._db.execute(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    @staticmethod
    def _associated(message_id: str, peer_fingerprint: str, direction: str) -> bytes:
        return f"{message_id}|{peer_fingerprint}|{direction}".encode("ascii")

    def add(self, record: ChatRecord) -> None:
        nonce = secrets.token_bytes(_NONCE_BYTES)
        sealed = nonce + self._aead.encrypt(
            nonce,
            record.body.encode("utf-8"),
            self._associated(record.id, record.peer_fingerprint, record.direction),
        )
        self._db.execute(
            "INSERT INTO messages (id, peer_fingerprint, direction, sent_at, received_at, "
            "status, body) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                record.id,
                record.peer_fingerprint,
                record.direction,
                record.sent_at,
                record.received_at,
                record.status,
                sealed,
            ),
        )
        self._db.commit()

    def has_incoming(self, peer_fingerprint: str, message_id: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM messages WHERE id = ? AND peer_fingerprint = ? AND direction = 'in'",
            (message_id, peer_fingerprint),
        ).fetchone()
        return row is not None

    def set_status(self, message_id: str, status: str) -> None:
        self._db.execute(
            "UPDATE messages SET status = ? WHERE id = ? AND direction = 'out'",
            (status, message_id),
        )
        self._db.commit()

    def conversation(self, peer_fingerprint: str) -> list[ChatRecord]:
        rows = self._db.execute(
            "SELECT id, peer_fingerprint, direction, sent_at, received_at, status, body "
            "FROM messages WHERE peer_fingerprint = ? ORDER BY sent_at, id",
            (peer_fingerprint,),
        ).fetchall()
        return [self._decrypt_row(row) for row in rows]

    def delete_conversation(self, peer_fingerprint: str) -> None:
        self._db.execute("DELETE FROM messages WHERE peer_fingerprint = ?", (peer_fingerprint,))
        self._db.commit()

    def _decrypt_row(self, row: tuple[object, ...]) -> ChatRecord:
        message_id, peer, direction, sent_at, received_at, status, sealed = row
        raw = bytes(sealed)  # type: ignore[arg-type]
        nonce, ciphertext = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
        associated = self._associated(str(message_id), str(peer), str(direction))
        try:
            body = self._aead.decrypt(nonce, ciphertext, associated).decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise KeyStorageError("stored message could not be decrypted") from exc
        return ChatRecord(
            id=str(message_id),
            peer_fingerprint=str(peer),
            direction=str(direction),
            body=body,
            sent_at=str(sent_at),
            received_at=None if received_at is None else str(received_at),
            status=str(status),
        )


def open_message_store(
    path: str | Path | None,
    history_key: bytes | None,
) -> MessageStore:
    """Return an encrypted SQLite store only when both a path and a key are given."""
    if path is None or history_key is None:
        return MemoryMessageStore()
    return EncryptedSqliteMessageStore(path, history_key)


def create_history_key(
    path: Path,
    *,
    passphrase: str | None = None,
    protector: LocalProtector | None = None,
) -> bytes:
    """Generate and seal a new history key. Refuses to replace an existing one."""
    path = Path(path)
    if path.exists():
        raise IdentityError("a history key already exists; refusing to replace it")
    key = secrets.token_bytes(_HISTORY_KEY_BYTES)
    key_storage.write_secret_file(path, _seal_key(key, passphrase, protector))
    return key


def load_history_key(
    path: Path,
    *,
    passphrase: str | None = None,
    protector: LocalProtector | None = None,
) -> bytes:
    blob = key_storage.read_secret_file(Path(path))
    if key_storage.file_mode(blob) == key_storage.MODE_PASSPHRASE:
        if passphrase is None:
            raise KeyStorageError("the history key is protected by a passphrase")
        key = key_storage.open_with_passphrase(blob, validate_passphrase(passphrase))
    else:
        chosen = protector or default_local_protector()
        if chosen is None:
            raise KeyStorageError("the history key needs a local protector on this platform")
        key = key_storage.open_with_local_protector(blob, chosen)
    if len(key) != _HISTORY_KEY_BYTES:
        raise KeyStorageError("history key file is malformed")
    return key


def _seal_key(
    key: bytes,
    passphrase: str | None,
    protector: LocalProtector | None,
) -> bytes:
    if passphrase is not None:
        return key_storage.seal_with_passphrase(key, validate_passphrase(passphrase))
    chosen = protector or default_local_protector()
    if chosen is None:
        raise KeyStorageError("no OS-level key protection on this platform; provide a passphrase")
    return key_storage.seal_with_local_protector(key, chosen)
