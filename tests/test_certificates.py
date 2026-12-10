import datetime as dt
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ghostlink.core.certificates import (
    CERTIFICATE_VALIDITY,
    build_self_signed_certificate,
    fingerprint_for_display,
    load_certificate_pem,
    pins_match,
    spki_fingerprint,
    validate_certificate,
)
from ghostlink.core.errors import CertificateError

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.UTC)


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def cert(key: Ed25519PrivateKey) -> x509.Certificate:
    return build_self_signed_certificate(key, now=NOW)


def test_certificate_is_ed25519_and_self_signed(cert: x509.Certificate) -> None:
    assert cert.signature_algorithm_oid == x509.oid.SignatureAlgorithmOID.ED25519
    assert cert.issuer == cert.subject


def test_certificate_is_not_a_ca(cert: x509.Certificate) -> None:
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca is False


def test_certificate_allows_both_tls_roles(cert: x509.Certificate) -> None:
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in usage
    assert ExtendedKeyUsageOID.CLIENT_AUTH in usage


def test_certificate_contains_no_personal_name(cert: x509.Certificate) -> None:
    common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    assert [attr.value for attr in common_names] == ["GhostLink peer"]


def test_certificate_validity_period(cert: x509.Certificate) -> None:
    # Starts CLOCK_SKEW_ALLOWANCE early to tolerate peers with slightly fast clocks.
    span = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert span == CERTIFICATE_VALIDITY + dt.timedelta(minutes=5)


def test_fingerprint_is_sha256_of_spki(cert: x509.Certificate) -> None:
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert spki_fingerprint(cert) == hashlib.sha256(spki).hexdigest()


def test_fingerprint_survives_reissuing_for_the_same_key(key: Ed25519PrivateKey) -> None:
    first = build_self_signed_certificate(key, now=NOW)
    reissued = build_self_signed_certificate(key, now=NOW + dt.timedelta(days=30))
    assert first.serial_number != reissued.serial_number
    assert spki_fingerprint(first) == spki_fingerprint(reissued)


def test_different_keys_give_different_fingerprints() -> None:
    a = build_self_signed_certificate(Ed25519PrivateKey.generate(), now=NOW)
    b = build_self_signed_certificate(Ed25519PrivateKey.generate(), now=NOW)
    assert spki_fingerprint(a) != spki_fingerprint(b)


def test_display_fingerprint_shows_128_bits_in_groups() -> None:
    fp = "ab" * 32
    shown = fingerprint_for_display(fp)
    assert shown == "ABAB ABAB ABAB ABAB ABAB ABAB ABAB ABAB"


def test_display_fingerprint_rejects_malformed_input() -> None:
    with pytest.raises(CertificateError):
        fingerprint_for_display("not-a-fingerprint")


def test_pins_match_accepts_identical_fingerprints() -> None:
    fp = "0f" * 32
    assert pins_match(fp, fp)


@pytest.mark.parametrize(
    ("expected", "actual"),
    [
        ("0f" * 32, "0e" * 32),
        ("0f" * 32, "0f" * 31),
        ("0F" * 32, "0f" * 32),  # uppercase is not a valid stored form
        ("zz" * 32, "zz" * 32),  # malformed input never matches
        ("", ""),
    ],
)
def test_pins_match_rejects_mismatch_and_malformed(expected: str, actual: str) -> None:
    assert pins_match(expected, actual) is False


def test_valid_certificate_passes_validation(cert: x509.Certificate) -> None:
    validate_certificate(cert, now=NOW)


def test_expired_certificate_is_rejected(cert: x509.Certificate) -> None:
    later = NOW + CERTIFICATE_VALIDITY + dt.timedelta(days=1)
    with pytest.raises(CertificateError, match="expired"):
        validate_certificate(cert, now=later)


def test_not_yet_valid_certificate_is_rejected(cert: x509.Certificate) -> None:
    earlier = NOW - dt.timedelta(days=1)
    with pytest.raises(CertificateError, match="not yet valid"):
        validate_certificate(cert, now=earlier)


def test_ca_certificate_is_rejected(key: Ed25519PrivateKey) -> None:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key=key, algorithm=None)
    )
    with pytest.raises(CertificateError, match="CA"):
        validate_certificate(ca_cert, now=NOW)


def test_rsa_certificate_is_rejected() -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa")])
    rsa_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=rsa_key, algorithm=hashes.SHA256())
    )
    with pytest.raises(CertificateError, match="Ed25519"):
        validate_certificate(rsa_cert, now=NOW)


def test_pem_round_trip(cert: x509.Certificate) -> None:
    pem = cert.public_bytes(serialization.Encoding.PEM)
    assert spki_fingerprint(load_certificate_pem(pem)) == spki_fingerprint(cert)


def test_invalid_pem_is_rejected() -> None:
    with pytest.raises(CertificateError):
        load_certificate_pem(b"-----BEGIN CERTIFICATE-----\nnot base64\n")
