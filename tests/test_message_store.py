import sqlite3
from pathlib import Path

import pytest

from ghostlink.core.errors import IdentityError, KeyStorageError, TrustStoreError
from ghostlink.database.message_store import (
    DIRECTION_IN,
    DIRECTION_OUT,
    STATUS_DELIVERED,
    STATUS_RECEIVED,
    ChatRecord,
    EncryptedSqliteMessageStore,
    MemoryMessageStore,
    create_history_key,
    load_history_key,
    open_message_store,
)

PEER = "ab" * 32
OTHER_PEER = "cd" * 32
MSG_ID = "0" * 32
SECRET_TEXT = "the meeting moved to the north gate xyzzy"


def record(
    msg_id: str = MSG_ID,
    *,
    peer: str = PEER,
    direction: str = DIRECTION_OUT,
    body: str = SECRET_TEXT,
    sent_at: str = "2026-12-10T10:00:00.000+00:00",
    status: str = "pending",
) -> ChatRecord:
    return ChatRecord(
        id=msg_id,
        peer_fingerprint=peer,
        direction=direction,
        body=body,
        sent_at=sent_at,
        received_at=None if direction == DIRECTION_OUT else sent_at,
        status=status,
    )


class FakeProtector:
    def protect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x77 for b in data)

    def unprotect(self, data: bytes) -> bytes:
        return bytes(b ^ 0x77 for b in data)


# --- Memory store --------------------------------------------------------------------------


def test_memory_store_round_trip_and_status_update() -> None:
    store = MemoryMessageStore()
    store.add(record())
    store.set_status(MSG_ID, STATUS_DELIVERED)
    [stored] = store.conversation(PEER)
    assert stored.body == SECRET_TEXT
    assert stored.status == STATUS_DELIVERED


def test_memory_store_detects_incoming_duplicates_by_id() -> None:
    store = MemoryMessageStore()
    assert store.has_incoming(PEER, MSG_ID) is False
    store.add(record(direction=DIRECTION_IN, status=STATUS_RECEIVED))
    assert store.has_incoming(PEER, MSG_ID) is True
    assert store.has_incoming(OTHER_PEER, MSG_ID) is False


def test_memory_store_rejects_a_second_insert_of_the_same_record() -> None:
    store = MemoryMessageStore()
    store.add(record())
    with pytest.raises(TrustStoreError):
        store.add(record())


def test_memory_store_conversations_are_separated_by_peer() -> None:
    store = MemoryMessageStore()
    store.add(record())
    store.add(record("1" * 32, peer=OTHER_PEER))
    assert len(store.conversation(PEER)) == 1
    store.delete_conversation(PEER)
    assert store.conversation(PEER) == []
    assert len(store.conversation(OTHER_PEER)) == 1


# --- Encrypted SQLite store ----------------------------------------------------------------


@pytest.fixture
def history_key() -> bytes:
    return bytes(range(32))


def test_encrypted_store_round_trip(tmp_path: Path, history_key: bytes) -> None:
    store = EncryptedSqliteMessageStore(tmp_path / "history.sqlite3", history_key)
    try:
        store.add(record())
        store.set_status(MSG_ID, STATUS_DELIVERED)
        [stored] = store.conversation(PEER)
        assert stored.body == SECRET_TEXT
        assert stored.status == STATUS_DELIVERED
        assert stored.direction == DIRECTION_OUT
    finally:
        store.close()


def test_message_body_is_absent_from_the_database_file(tmp_path: Path, history_key: bytes) -> None:
    path = tmp_path / "history.sqlite3"
    store = EncryptedSqliteMessageStore(path, history_key)
    store.add(record())
    store.close()
    raw = path.read_bytes()
    assert b"xyzzy" not in raw
    assert b"north gate" not in raw


def test_same_body_twice_produces_different_ciphertext(tmp_path: Path, history_key: bytes) -> None:
    path = tmp_path / "history.sqlite3"
    store = EncryptedSqliteMessageStore(path, history_key)
    store.add(record("1" * 32))
    store.add(record("2" * 32))
    store.close()
    conn = sqlite3.connect(path)
    blobs = [row[0] for row in conn.execute("SELECT body FROM messages ORDER BY id")]
    conn.close()
    assert blobs[0] != blobs[1]


def test_moving_a_row_to_another_conversation_is_detected(
    tmp_path: Path, history_key: bytes
) -> None:
    path = tmp_path / "history.sqlite3"
    store = EncryptedSqliteMessageStore(path, history_key)
    store.add(record())
    conn = sqlite3.connect(path)
    conn.execute("UPDATE messages SET peer_fingerprint = ?", (OTHER_PEER,))
    conn.commit()
    conn.close()
    with pytest.raises(KeyStorageError, match="could not be decrypted"):
        store.conversation(OTHER_PEER)
    store.close()


def test_flipping_a_stored_byte_is_detected(tmp_path: Path, history_key: bytes) -> None:
    path = tmp_path / "history.sqlite3"
    store = EncryptedSqliteMessageStore(path, history_key)
    store.add(record())
    conn = sqlite3.connect(path)
    blob = bytearray(conn.execute("SELECT body FROM messages").fetchone()[0])
    blob[-1] ^= 0x01
    conn.execute("UPDATE messages SET body = ?", (bytes(blob),))
    conn.commit()
    conn.close()
    with pytest.raises(KeyStorageError):
        store.conversation(PEER)
    store.close()


def test_wrong_history_key_cannot_read_messages(tmp_path: Path, history_key: bytes) -> None:
    path = tmp_path / "history.sqlite3"
    store = EncryptedSqliteMessageStore(path, history_key)
    store.add(record())
    store.close()
    other = EncryptedSqliteMessageStore(path, bytes(32))
    with pytest.raises(KeyStorageError):
        other.conversation(PEER)
    other.close()


def test_history_key_must_be_32_bytes(tmp_path: Path) -> None:
    with pytest.raises(KeyStorageError, match="wrong length"):
        EncryptedSqliteMessageStore(tmp_path / "h.sqlite3", b"short")


def test_incoming_duplicate_check_works_in_encrypted_store(
    tmp_path: Path, history_key: bytes
) -> None:
    store = EncryptedSqliteMessageStore(tmp_path / "h.sqlite3", history_key)
    store.add(record(direction=DIRECTION_IN, status=STATUS_RECEIVED))
    assert store.has_incoming(PEER, MSG_ID) is True
    assert store.has_incoming(PEER, "1" * 32) is False
    store.close()


def test_open_message_store_defaults_to_memory() -> None:
    assert isinstance(open_message_store(None, None), MemoryMessageStore)
    assert isinstance(open_message_store("ignored.sqlite3", None), MemoryMessageStore)


# --- History key --------------------------------------------------------------------------


def test_history_key_round_trip_with_passphrase(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    created = create_history_key(path, passphrase="a long enough history passphrase")
    loaded = load_history_key(path, passphrase="a long enough history passphrase")
    assert created == loaded
    assert len(loaded) == 32


def test_history_key_file_does_not_contain_the_key(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    key = create_history_key(path, passphrase="a long enough history passphrase")
    assert key not in path.read_bytes()


def test_history_key_round_trip_with_local_protector(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    created = create_history_key(path, protector=FakeProtector())
    assert load_history_key(path, protector=FakeProtector()) == created


def test_history_key_is_never_silently_replaced(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    create_history_key(path, passphrase="a long enough history passphrase")
    with pytest.raises(IdentityError, match="refusing to replace"):
        create_history_key(path, passphrase="a long enough history passphrase")


def test_history_key_wrong_passphrase_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    create_history_key(path, passphrase="a long enough history passphrase")
    with pytest.raises(KeyStorageError, match="wrong passphrase"):
        load_history_key(path, passphrase="a different passphrase entirely")


def test_history_key_passphrase_file_needs_a_passphrase(tmp_path: Path) -> None:
    path = tmp_path / "history.key"
    create_history_key(path, passphrase="a long enough history passphrase")
    with pytest.raises(KeyStorageError, match="protected by a passphrase"):
        load_history_key(path)
