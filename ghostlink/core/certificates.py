"""Self-signed Ed25519 identity certificates and fingerprint pinning.

Design notes:

- Certificates carry no personal data. The display name travels separately, so a
  certificate shared with a peer does not leak a name the user did not choose to share.
- The fingerprint is SHA-256 over the SubjectPublicKeyInfo, not over the whole
  certificate. Reissuing a certificate for the same key keeps the fingerprint stable.
- The full 256-bit fingerprint is used for pinning. Humans compare only the first 128 bits
  (see fingerprint_for_display), which is still far beyond practical second-preimage reach.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

from ghostlink.core.errors import CertificateError

CERTIFICATE_VALIDITY = dt.timedelta(days=3650)
CLOCK_SKEW_ALLOWANCE = dt.timedelta(minutes=5)
COMMON_NAME = "GhostLink peer"
DISPLAY_FINGERPRINT_HEX_CHARS = 32  # 128 bits, shown to users for comparison

_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def build_self_signed_certificate(
    private_key: Ed25519PrivateKey,
    *,
    now: dt.datetime | None = None,
) -> x509.Certificate:
    """Create a self-signed, non-CA certificate for the given Ed25519 key."""
    issued_at = now or dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, COMMON_NAME)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued_at - CLOCK_SKEW_ALLOWANCE)
        .not_valid_after(issued_at + CERTIFICATE_VALIDITY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
    )
    # Ed25519 signs without a separate digest, so algorithm must be None.
    return builder.sign(private_key=private_key, algorithm=None)


def spki_fingerprint(certificate: x509.Certificate) -> str:
    """Lowercase hex SHA-256 of the certificate's SubjectPublicKeyInfo."""
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


def fingerprint_for_display(fingerprint: str) -> str:
    """Format the first 128 bits as groups of four hex characters for human comparison."""
    if not _HEX_DIGEST.fullmatch(fingerprint):
        raise CertificateError("fingerprint must be 64 lowercase hex characters")
    shown = fingerprint[:DISPLAY_FINGERPRINT_HEX_CHARS].upper()
    return " ".join(shown[i : i + 4] for i in range(0, len(shown), 4))


def pins_match(expected: str, actual: str) -> bool:
    """Constant-time comparison of two full fingerprints.

    Malformed input returns False rather than raising, so a bad pin can never be
    mistaken for a match.
    """
    if not (_HEX_DIGEST.fullmatch(expected) and _HEX_DIGEST.fullmatch(actual)):
        return False
    return hmac.compare_digest(expected.encode("ascii"), actual.encode("ascii"))


def validate_certificate(
    certificate: x509.Certificate,
    *,
    now: dt.datetime | None = None,
) -> None:
    """Reject certificates that GhostLink must never accept as an identity."""
    if not isinstance(certificate.public_key(), Ed25519PublicKey):
        raise CertificateError("identity certificate must use an Ed25519 key")
    if certificate.signature_algorithm_oid != SignatureAlgorithmOID.ED25519:
        raise CertificateError("identity certificate must be signed with Ed25519")

    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise CertificateError("identity certificate lacks BasicConstraints") from exc
    if constraints.value.ca:
        raise CertificateError("identity certificate must not be a CA certificate")

    current = now or dt.datetime.now(dt.UTC)
    if current + CLOCK_SKEW_ALLOWANCE < certificate.not_valid_before_utc:
        raise CertificateError("identity certificate is not yet valid")
    if current - CLOCK_SKEW_ALLOWANCE > certificate.not_valid_after_utc:
        raise CertificateError("identity certificate has expired")


def certificate_to_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def load_certificate_pem(data: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise CertificateError("certificate data is not valid PEM") from exc
