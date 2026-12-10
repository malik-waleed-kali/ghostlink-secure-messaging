import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ghostlink.core.certificates import certificate_to_pem, spki_fingerprint
from ghostlink.core.errors import CertificateError, TrustStoreError, ValidationError
from ghostlink.core.identity import Identity, PublicCard
from ghostlink.database.trust_store import STATUS_BLOCKED, STATUS_TRUSTED, TrustStore


@pytest.fixture
def store() -> TrustStore:
    trust = TrustStore(":memory:")
    yield trust
    trust.close()


@pytest.fixture
def bob() -> Identity:
    return Identity.generate("Bob")


def test_add_and_get_trusted_contact(store: TrustStore, bob: Identity) -> None:
    contact = store.add_trusted(bob.public_card())
    assert contact.status == STATUS_TRUSTED
    assert contact.display_name == "Bob"
    assert store.get(bob.fingerprint) == contact


def test_unknown_fingerprint_returns_none(store: TrustStore) -> None:
    assert store.get("ab" * 32) is None


def test_malformed_fingerprint_lookup_returns_none(store: TrustStore) -> None:
    assert store.get("not hex") is None
    assert store.get("") is None


def test_card_with_mismatched_fingerprint_is_refused(store: TrustStore, bob: Identity) -> None:
    card = bob.public_card()
    forged = PublicCard(card.display_name, "cd" * 32, card.certificate_pem)
    with pytest.raises(CertificateError, match="does not match"):
        store.add_trusted(forged)
    assert store.contacts() == []


def test_card_with_invalid_name_is_refused(store: TrustStore, bob: Identity) -> None:
    card = bob.public_card()
    bad = PublicCard("bad​name", card.fingerprint, card.certificate_pem)
    with pytest.raises(ValidationError):
        store.add_trusted(bad)


def test_ca_certificate_is_refused(store: TrustStore) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    card = PublicCard("rsa", spki_fingerprint(cert), certificate_to_pem(cert))
    with pytest.raises(CertificateError, match="Ed25519"):
        store.add_trusted(card)


def test_block_excludes_contact_from_trusted_set(store: TrustStore, bob: Identity) -> None:
    store.add_trusted(bob.public_card())
    assert store.trusted_pems() == [certificate_to_pem(bob.certificate)]

    store.set_blocked(bob.fingerprint, blocked=True)
    assert store.get(bob.fingerprint).status == STATUS_BLOCKED  # type: ignore[union-attr]
    assert store.trusted_pems() == []

    store.set_blocked(bob.fingerprint, blocked=False)
    assert store.trusted_pems() == [certificate_to_pem(bob.certificate)]


def test_block_unknown_contact_raises(store: TrustStore) -> None:
    with pytest.raises(TrustStoreError, match="no such contact"):
        store.set_blocked("ab" * 32, blocked=True)


def test_remove_contact(store: TrustStore, bob: Identity) -> None:
    store.add_trusted(bob.public_card())
    store.remove(bob.fingerprint)
    assert store.get(bob.fingerprint) is None


def test_repairing_reenables_a_blocked_contact(store: TrustStore, bob: Identity) -> None:
    store.add_trusted(bob.public_card())
    store.set_blocked(bob.fingerprint, blocked=True)
    store.add_trusted(bob.public_card())
    assert store.get(bob.fingerprint).status == STATUS_TRUSTED  # type: ignore[union-attr]


def test_contacts_persist_across_reopen(tmp_path: Path, bob: Identity) -> None:
    path = tmp_path / "trust.sqlite3"
    first = TrustStore(path)
    first.add_trusted(bob.public_card())
    first.close()

    second = TrustStore(path)
    try:
        contact = second.get(bob.fingerprint)
        assert contact is not None
        assert contact.display_name == "Bob"
    finally:
        second.close()
