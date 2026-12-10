"""TLS context construction. The only module that configures ssl for GhostLink.

Four contexts exist, and their trust rules are deliberately different:

- server_context: mutual TLS. Clients must present a certificate that is in the trusted-
  contact store, or the handshake fails before any application data moves.
- client_context: mutual TLS to one pinned contact. The server certificate must match the
  pinned certificate, and the client presents its own identity.
- pairing_server_context and pairing_client_context: no certificate verification. They
  exist only for the user-started pairing window, where each side learns the other's
  certificate and the users compare fingerprints out of band. Nothing is trusted from
  these connections until that comparison succeeds.

Every context is TLS 1.3 only, with session tickets disabled so that resumption cannot
weaken forward secrecy.
"""

from __future__ import annotations

import shutil
import ssl
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from ghostlink.core.certificates import certificate_to_pem
from ghostlink.core.identity import Identity
from ghostlink.security.key_storage import destroy_secret_file, write_secret_file

# Placeholder name for SNI. Peers are identified by pinned keys, never by DNS names.
SERVER_NAME = "ghostlink.peer"


@contextmanager
def _identity_on_disk(identity: Identity) -> Iterator[tuple[str, str]]:
    """Expose identity files for ssl.load_cert_chain, which accepts paths only.

    The private key is written to a fresh private directory for the duration of the load
    and deleted immediately afterwards. Once loaded, OpenSSL keeps the key in memory for
    the life of the context. The window in which the key sits on disk is kept as short as
    the code can make it, but it is not zero, and the README documents that.
    """
    workdir = Path(tempfile.mkdtemp(prefix="ghostlink-tls-"))
    cert_path = workdir / "identity.crt"
    key_path = workdir / "identity.key"
    try:
        cert_path.write_bytes(certificate_to_pem(identity.certificate))
        key_pem = identity.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        write_secret_file(key_path, key_pem)
        yield str(cert_path), str(key_path)
    finally:
        with suppress(OSError):
            destroy_secret_file(key_path)
        shutil.rmtree(workdir, ignore_errors=True)


def _tls13_only(context: ssl.SSLContext) -> ssl.SSLContext:
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_TICKET | ssl.OP_NO_COMPRESSION
    return context


def _load_trust(context: ssl.SSLContext, pems: Sequence[bytes]) -> None:
    if pems:
        bundle = "\n".join(pem.decode("ascii").strip() for pem in pems)
        context.load_verify_locations(cadata=bundle)


def server_context(identity: Identity, trusted_pems: Sequence[bytes]) -> ssl.SSLContext:
    context = _tls13_only(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    with _identity_on_disk(identity) as (cert, key):
        context.load_cert_chain(cert, key)
    context.verify_mode = ssl.CERT_REQUIRED
    _load_trust(context, trusted_pems)
    return context


def client_context(identity: Identity, pinned_pem: bytes) -> ssl.SSLContext:
    context = _tls13_only(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    _load_trust(context, [pinned_pem])
    with _identity_on_disk(identity) as (cert, key):
        context.load_cert_chain(cert, key)
    return context


def pairing_server_context(identity: Identity) -> ssl.SSLContext:
    context = _tls13_only(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    with _identity_on_disk(identity) as (cert, key):
        context.load_cert_chain(cert, key)
    context.verify_mode = ssl.CERT_NONE
    return context


def pairing_client_context() -> ssl.SSLContext:
    context = _tls13_only(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context
