"""Trusted-contact store: pinned certificates and their status.

Only certificates added through a completed pairing (or an explicit import) appear here.
Discovery and incoming connections never add entries. Blocked contacts remain in the table
so that the user can see them and unblock them, but they are excluded from the trusted set
used to build TLS contexts.

Stored contact names are personal data. They are not encrypted yet; encryption at rest for
history and contacts is part of Phase 5.
"""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from ghostlink.core.certificates import (
    load_certificate_pem,
    spki_fingerprint,
    validate_certificate,
)
from ghostlink.core.errors import CertificateError, TrustStoreError
from ghostlink.core.identity import PublicCard
from ghostlink.security.validation import normalize_display_name

STATUS_TRUSTED = "trusted"
STATUS_BLOCKED = "blocked"

_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS contacts (
    fingerprint     TEXT PRIMARY KEY CHECK (length(fingerprint) = 64),
    display_name    TEXT NOT NULL,
    certificate_pem BLOB NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('trusted', 'blocked')),
    added_at        TEXT NOT NULL
)
"""


@dataclass(frozen=True)
class Contact:
    fingerprint: str
    display_name: str
    certificate_pem: bytes
    status: str
    added_at: str


class TrustStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._db = sqlite3.connect(str(path))
        self._db.execute(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def add_trusted(self, card: PublicCard) -> Contact:
        """Trust a card's certificate. Re-pairing an existing contact re-enables trust."""
        certificate = load_certificate_pem(card.certificate_pem)
        validate_certificate(certificate)
        if spki_fingerprint(certificate) != card.fingerprint:
            raise CertificateError("card fingerprint does not match its certificate")
        name = normalize_display_name(card.display_name)
        added_at = dt.datetime.now(dt.UTC).isoformat()
        self._db.execute(
            """
            INSERT INTO contacts (fingerprint, display_name, certificate_pem, status, added_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (fingerprint) DO UPDATE SET
                display_name = excluded.display_name,
                certificate_pem = excluded.certificate_pem,
                status = excluded.status
            """,
            (card.fingerprint, name, card.certificate_pem, STATUS_TRUSTED, added_at),
        )
        self._db.commit()
        contact = self.get(card.fingerprint)
        if contact is None:  # pragma: no cover - the row was just written
            raise TrustStoreError("contact was not stored")
        return contact

    def get(self, fingerprint: str) -> Contact | None:
        if not _FINGERPRINT.fullmatch(fingerprint):
            return None
        row = self._db.execute(
            "SELECT fingerprint, display_name, certificate_pem, status, added_at "
            "FROM contacts WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        return _row_to_contact(row) if row else None

    def contacts(self) -> list[Contact]:
        rows = self._db.execute(
            "SELECT fingerprint, display_name, certificate_pem, status, added_at "
            "FROM contacts ORDER BY display_name, fingerprint"
        ).fetchall()
        return [_row_to_contact(row) for row in rows]

    def trusted_pems(self) -> list[bytes]:
        rows = self._db.execute(
            "SELECT certificate_pem FROM contacts WHERE status = ? ORDER BY fingerprint",
            (STATUS_TRUSTED,),
        ).fetchall()
        return [bytes(row[0]) for row in rows]

    def set_blocked(self, fingerprint: str, blocked: bool) -> None:
        status = STATUS_BLOCKED if blocked else STATUS_TRUSTED
        cursor = self._db.execute(
            "UPDATE contacts SET status = ? WHERE fingerprint = ?",
            (status, fingerprint),
        )
        self._db.commit()
        if cursor.rowcount == 0:
            raise TrustStoreError("no such contact")

    def remove(self, fingerprint: str) -> None:
        self._db.execute("DELETE FROM contacts WHERE fingerprint = ?", (fingerprint,))
        self._db.commit()


def _row_to_contact(row: tuple[object, ...]) -> Contact:
    fingerprint, display_name, certificate_pem, status, added_at = row
    return Contact(
        fingerprint=str(fingerprint),
        display_name=str(display_name),
        certificate_pem=bytes(certificate_pem),  # type: ignore[arg-type]
        status=str(status),
        added_at=str(added_at),
    )
