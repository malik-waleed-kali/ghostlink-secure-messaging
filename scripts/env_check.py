"""GhostLink Phase 2 environment check.

Verifies, on the machine that runs it, that the TLS behaviour GhostLink depends on
actually works:

1. The Python build supports TLS 1.3 and reports its OpenSSL version.
2. Self-signed Ed25519 certificates are accepted for TLS 1.3 handshakes.
3. Mutual authentication succeeds between two trusted (pinned) identities.
4. A normal listener rejects a client whose certificate is not trusted.
5. A client rejects a server whose certificate it has not pinned.
6. Pairing mode (no client certificate) gives the client the server certificate it
   needs for out-of-band fingerprint confirmation.

All certificates are throwaway and live only in a temporary directory that is deleted
when the check finishes. They are not GhostLink identities.

Run:  python scripts/env_check.py
Exit code 0 means every check passed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import socket
import ssl
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

TIMEOUT_SECONDS = 5.0


@dataclass
class Identity:
    name: str
    key: Ed25519PrivateKey
    cert: x509.Certificate

    @property
    def fingerprint(self) -> str:
        return spki_fingerprint(self.cert)


@dataclass
class Check:
    name: str
    passed: bool
    detail: str


@dataclass
class ServerResult:
    handshake_ok: bool = False
    error: str | None = None
    peer_fingerprint: str | None = None
    version: str | None = None


@dataclass
class ClientResult:
    handshake_ok: bool = False
    error: str | None = None
    server_der: bytes | None = None
    version: str | None = None
    cipher: str | None = None


def spki_fingerprint(cert: x509.Certificate) -> str:
    """SHA-256 over the SubjectPublicKeyInfo. Survives reissuing a cert for the same key."""
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def make_identity(name: str) -> Identity:
    key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=key, algorithm=None)  # Ed25519 takes no separate hash
    )
    return Identity(name=name, key=key, cert=cert)


def write_identity(identity: Identity, directory: Path) -> tuple[str, str]:
    cert_path = directory / f"{identity.name}.crt"
    key_path = directory / f"{identity.name}.key"
    cert_path.write_bytes(identity.cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        identity.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _tls13_server_context(
    certfile: str,
    keyfile: str,
    trusted_client_pem: str | None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET  # no session tickets: keeps forward secrecy clean
    ctx.load_cert_chain(certfile, keyfile)
    if trusted_client_pem is None:
        ctx.verify_mode = ssl.CERT_NONE  # pairing mode: do not request a client cert
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=trusted_client_pem)
    return ctx


def _tls13_client_context(
    trusted_server_pem: str | None,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False  # peers are identified by pinned keys, not DNS names
    if trusted_server_pem is None:
        ctx.verify_mode = ssl.CERT_NONE  # pairing mode: fingerprint is checked by the user
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=trusted_server_pem)
    if certfile and keyfile:
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


def _serve_once(
    listener: socket.socket,
    ctx: ssl.SSLContext,
    result: ServerResult,
) -> None:
    try:
        conn, _ = listener.accept()
    except OSError as exc:
        result.error = f"accept failed: {exc}"
        return
    conn.settimeout(TIMEOUT_SECONDS)
    try:
        with ctx.wrap_socket(conn, server_side=True) as tls:
            result.handshake_ok = True
            result.version = tls.version()
            der = tls.getpeercert(binary_form=True)
            if der:
                result.peer_fingerprint = spki_fingerprint(x509.load_der_x509_certificate(der))
    except (ssl.SSLError, OSError) as exc:
        result.error = str(exc)
    finally:
        conn.close()


def run_handshake(
    server_ctx: ssl.SSLContext,
    client_ctx: ssl.SSLContext,
) -> tuple[ServerResult, ClientResult]:
    """Run one server thread and one client against 127.0.0.1 on an ephemeral port."""
    server_result = ServerResult()
    client_result = ClientResult()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(TIMEOUT_SECONDS)
        port = listener.getsockname()[1]

        thread = threading.Thread(
            target=_serve_once, args=(listener, server_ctx, server_result), daemon=True
        )
        thread.start()

        try:
            with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT_SECONDS) as raw:
                with client_ctx.wrap_socket(raw, server_side=False) as tls:
                    client_result.handshake_ok = True
                    client_result.version = tls.version()
                    client_result.cipher = tls.cipher()[0] if tls.cipher() else None
                    client_result.server_der = tls.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError) as exc:
            client_result.error = str(exc)

        thread.join(TIMEOUT_SECONDS + 1)
    finally:
        listener.close()
    return server_result, client_result


def run_checks() -> list[Check]:
    checks: list[Check] = []

    checks.append(
        Check(
            "python_version",
            sys.version_info >= (3, 11),
            f"Python {sys.version.split()[0]} (need >= 3.11)",
        )
    )
    checks.append(
        Check(
            "tls13_support",
            ssl.HAS_TLSv1_3,
            f"{ssl.OPENSSL_VERSION}; HAS_TLSv1_3={ssl.HAS_TLSv1_3}",
        )
    )
    if not ssl.HAS_TLSv1_3:
        return checks  # nothing else can pass without TLS 1.3

    with tempfile.TemporaryDirectory(prefix="ghostlink-envcheck-") as tmp:
        directory = Path(tmp)

        server = make_identity("server")
        known_client = make_identity("known-client")
        unknown_client = make_identity("unknown-client")
        other_server = make_identity("other-server")

        ed25519_oid = SignatureAlgorithmOID.ED25519
        checks.append(
            Check(
                "ed25519_certificates",
                server.cert.signature_algorithm_oid == ed25519_oid,
                f"server fingerprint {server.fingerprint[:16]}...",
            )
        )

        s_cert, s_key = write_identity(server, directory)
        kc_cert, kc_key = write_identity(known_client, directory)
        uc_cert, uc_key = write_identity(unknown_client, directory)
        os_cert, _ = write_identity(other_server, directory)

        server_pem = server.cert.public_bytes(serialization.Encoding.PEM).decode()
        known_pem = known_client.cert.public_bytes(serialization.Encoding.PEM).decode()
        other_server_pem = other_server.cert.public_bytes(serialization.Encoding.PEM).decode()

        # 3. Mutual authentication between two pinned identities.
        srv, cli = run_handshake(
            server_ctx=_tls13_server_context(s_cert, s_key, trusted_client_pem=known_pem),
            client_ctx=_tls13_client_context(server_pem, kc_cert, kc_key),
        )
        mutual_ok = (
            srv.handshake_ok
            and cli.handshake_ok
            and srv.version == "TLSv1.3"
            and cli.version == "TLSv1.3"
            and srv.peer_fingerprint == known_client.fingerprint
            and cli.server_der is not None
            and spki_fingerprint(x509.load_der_x509_certificate(cli.server_der))
            == server.fingerprint
        )
        checks.append(
            Check(
                "mutual_tls13_pinned",
                mutual_ok,
                f"server={srv.error or srv.version}, client={cli.error or cli.version}, "
                f"cipher={cli.cipher}",
            )
        )

        # 4. Normal listener rejects an unknown client certificate.
        srv, cli = run_handshake(
            server_ctx=_tls13_server_context(s_cert, s_key, trusted_client_pem=known_pem),
            client_ctx=_tls13_client_context(server_pem, uc_cert, uc_key),
        )
        rejected = not srv.handshake_ok
        checks.append(
            Check(
                "reject_unknown_client",
                rejected,
                f"server handshake_ok={srv.handshake_ok}, error={srv.error}",
            )
        )

        # 5. Client rejects a server it has not pinned.
        srv, cli = run_handshake(
            server_ctx=_tls13_server_context(s_cert, s_key, trusted_client_pem=None),
            client_ctx=_tls13_client_context(other_server_pem),
        )
        rejected = not cli.handshake_ok
        checks.append(
            Check(
                "reject_unpinned_server",
                rejected,
                f"client handshake_ok={cli.handshake_ok}, error={cli.error}",
            )
        )

        # 6. Pairing mode: the client can obtain the server certificate to compare fingerprints.
        srv, cli = run_handshake(
            server_ctx=_tls13_server_context(s_cert, s_key, trusted_client_pem=None),
            client_ctx=_tls13_client_context(None),
        )
        pairing_fp = (
            spki_fingerprint(x509.load_der_x509_certificate(cli.server_der))
            if cli.server_der
            else None
        )
        checks.append(
            Check(
                "pairing_mode_exposes_server_cert",
                cli.handshake_ok and pairing_fp == server.fingerprint,
                f"client handshake_ok={cli.handshake_ok}, fingerprint match="
                f"{pairing_fp == server.fingerprint}",
            )
        )

    return checks


def main() -> int:
    print("GhostLink environment check")
    print("-" * 60)
    checks = run_checks()
    width = max(len(c.name) for c in checks)
    for c in checks:
        status = "PASS" if c.passed else "FAIL"
        print(f"[{status}] {c.name.ljust(width)}  {c.detail}")
    failed = [c for c in checks if not c.passed]
    print("-" * 60)
    if failed:
        print(f"{len(failed)} check(s) failed. Do not start Phase 4 until these pass.")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
