"""The local identity: display name, Ed25519 private key, and self-signed certificate.

The private key never leaves this module except as sealed ciphertext. Public material is
exposed only through PublicCard.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ghostlink.core.certificates import (
    build_self_signed_certificate,
    certificate_to_pem,
    load_certificate_pem,
    spki_fingerprint,
    validate_certificate,
)
from ghostlink.core.errors import GhostLinkError, IdentityError, KeyStorageError
from ghostlink.security import key_storage
from ghostlink.security.key_storage import LocalProtector, default_local_protector
from ghostlink.security.validation import normalize_display_name, validate_passphrase

PAYLOAD_FORMAT = 1
MAX_PAYLOAD_BYTES = 16 * 1024


@dataclass(frozen=True)
class PublicCard:
    """Everything a peer may see about this identity. Contains no secret material."""

    display_name: str
    fingerprint: str
    certificate_pem: bytes


@dataclass(frozen=True)
class Identity:
    display_name: str
    private_key: Ed25519PrivateKey = field(repr=False)
    certificate: x509.Certificate = field(repr=False)

    @classmethod
    def generate(
        cls,
        display_name: str,
        *,
        now: dt.datetime | None = None,
    ) -> Identity:
        name = normalize_display_name(display_name)
        key = Ed25519PrivateKey.generate()
        certificate = build_self_signed_certificate(key, now=now)
        return cls(display_name=name, private_key=key, certificate=certificate)

    @property
    def fingerprint(self) -> str:
        return spki_fingerprint(self.certificate)

    def public_card(self) -> PublicCard:
        return PublicCard(
            display_name=self.display_name,
            fingerprint=self.fingerprint,
            certificate_pem=certificate_to_pem(self.certificate),
        )

    def to_payload(self) -> bytes:
        """Serialize to the plaintext that gets sealed. Callers must never write this bare."""
        raw_key = self.private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        body = {
            "format": PAYLOAD_FORMAT,
            "display_name": self.display_name,
            "private_key": base64.b64encode(raw_key).decode("ascii"),
            "certificate": certificate_to_pem(self.certificate).decode("ascii"),
        }
        return json.dumps(body, sort_keys=True).encode("utf-8")

    @classmethod
    def from_payload(cls, payload: bytes, *, now: dt.datetime | None = None) -> Identity:
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise IdentityError("identity data is larger than expected")
        try:
            body = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IdentityError("identity data is not valid JSON") from exc
        if not isinstance(body, dict) or body.get("format") != PAYLOAD_FORMAT:
            raise IdentityError("unsupported identity data format")

        try:
            name = normalize_display_name(body["display_name"])
            raw_key = base64.b64decode(body["private_key"], validate=True)
            key = Ed25519PrivateKey.from_private_bytes(raw_key)
            certificate = load_certificate_pem(str(body["certificate"]).encode("ascii"))
        except (KeyError, TypeError, ValueError, AttributeError, GhostLinkError) as exc:
            raise IdentityError("identity data is incomplete or malformed") from exc

        validate_certificate(certificate, now=now)
        if _raw_public(key.public_key()) != _raw_public(certificate.public_key()):
            raise IdentityError("certificate does not match the private key")
        return cls(display_name=name, private_key=key, certificate=certificate)


def _raw_public(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def save_identity(
    identity: Identity,
    path: Path,
    *,
    passphrase: str | None = None,
    protector: LocalProtector | None = None,
    overwrite: bool = False,
) -> None:
    """Seal and write an identity.

    With a passphrase, the file is portable (use it for export). Without one, the file is
    protected by the local OS protector and is readable only on this machine and account.
    """
    path = Path(path)
    if path.exists() and not overwrite:
        raise IdentityError("an identity already exists at this path; refusing to replace it")

    payload = identity.to_payload()
    if passphrase is not None:
        blob = key_storage.seal_with_passphrase(payload, validate_passphrase(passphrase))
    else:
        chosen = protector or default_local_protector()
        if chosen is None:
            raise KeyStorageError(
                "no OS-level key protection on this platform; provide a passphrase"
            )
        blob = key_storage.seal_with_local_protector(payload, chosen)
    key_storage.write_secret_file(path, blob)


def load_identity(
    path: Path,
    *,
    passphrase: str | None = None,
    protector: LocalProtector | None = None,
    now: dt.datetime | None = None,
) -> Identity:
    blob = key_storage.read_secret_file(Path(path))
    mode = key_storage.file_mode(blob)
    if mode == key_storage.MODE_PASSPHRASE:
        if passphrase is None:
            raise KeyStorageError("this identity is protected by a passphrase")
        payload = key_storage.open_with_passphrase(blob, validate_passphrase(passphrase))
    else:
        chosen = protector or default_local_protector()
        if chosen is None:
            raise KeyStorageError(
                "this identity needs the Windows account that created it; "
                "no local protector is available here"
            )
        payload = key_storage.open_with_local_protector(blob, chosen)
    return Identity.from_payload(payload, now=now)


def reset_identity(path: Path) -> None:
    """Delete a stored identity. This is irreversible; export first if it may be needed."""
    key_storage.destroy_secret_file(Path(path))
