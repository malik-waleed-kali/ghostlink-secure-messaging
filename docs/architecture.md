# Architecture

GhostLink is a Windows-first desktop app written in Python 3.11+. It talks directly to other GhostLink instances on the same local network. There is no server, no account, and no cloud component.

## Layers

| Package | Responsibility |
| --- | --- |
| `ghostlink/core/` | Identities, certificates, TLS contexts, the wire protocol, sessions, chat, file transfer, networking, errors, security events. |
| `ghostlink/security/` | Passphrase and OS-protected key sealing, input validation, the Security Lab. |
| `ghostlink/database/` | Trust store (contacts), message store (in memory, or encrypted SQLite when enabled). |
| `ghostlink/ui/` | PySide6 desktop app: setup, pages, network worker thread, theme, settings. |
| `scripts/env_check.py` | Standalone check that the Python build supports the required TLS and certificate behavior. |

The UI never touches sockets, the trust store, or sessions directly. A `NetworkWorker` runs all networking on a private asyncio loop in its own thread. The GUI sends requests to that thread and receives results through Qt signals.

## Connection lifecycle

1. **Identity.** On first run the user creates an identity: an Ed25519 key pair, a self-signed certificate, and a display name. The private key is stored sealed on disk (see `security.md`).
2. **Pairing (first contact only).** One device opens a short pairing window. The other device connects to it using `host:port`. Both devices show a code derived from the other's certificate. Each user accepts only if the two codes match. Both sides then store the other's certificate in the trust store.
3. **Trusted connection.** A listener accepts TLS 1.3 connections only from certificates in the trust store. An outbound connection is made only to the pinned certificate of a trusted contact. Each side must present a valid certificate, and each side checks the other's certificate against its trust store.
4. **Session.** After the handshake, both sides exchange a `hello` frame. A session carries chat messages, acknowledgements, keepalives, and file transfers. Sequence numbers must strictly increase within a session.
5. **Teardown.** A session ends on `bye`, on error, or on idle timeout. Messages not yet acknowledged are marked undelivered. Partial file transfers are removed.

## Design decisions

### Unknown peers are refused at the handshake

An early design allowed an unknown device to complete the normal handshake and wait in a "pending trust" state. This was wrong: it let any device on the network reach the application layer. The current design has two separate modes that are never mixed:

- **Trusted mode** (`CERT_REQUIRED`). The listener refuses unknown or blocked clients during the TLS handshake. No application data is read from them.
- **Pairing mode** (user-started, single use, 120 seconds). Certificates are exchanged without a trust decision, and nothing becomes trusted until the user compares codes on both screens.

### Identity-based pinning, not a directory

There is no discovery service and no directory of users. Contacts are added by pairing and addressed by `host:port`. This keeps the system working without any infrastructure, at the cost of the user typing an address.

### Delivery is acknowledged, not queued

A message counts as delivered only after the peer's `ack`. There is no offline queue: if a peer is not connected, the message is not delivered and is marked undelivered.

### Message history is off by default

Messages live in memory and disappear when the app closes. Encrypted history storage exists in the codebase (`EncryptedSqliteMessageStore`), but the settings toggle that enables it is not yet connected in the UI.

## Wire protocol

- Each frame is a 4-byte big-endian length followed by a UTF-8 JSON object with a `type` field.
- Frames are at most 16 KiB.
- Each message type has a strict schema: required fields, no extra fields, and type-checked values. Booleans are rejected where integers are expected.
- Text is Unicode-normalized (NFC). Control, format, and bidirectional-override characters are rejected, except newline, tab, and the zero-width joiner and non-joiner.
- Timing: handshake timeout 10 s, idle timeout 120 s, keepalive every idle-timeout/3 seconds, pairing window 120 s.

## Module map for contributors

- `core/tls.py`: the only module that configures `ssl`. Four contexts, all TLS 1.3 only, session tickets disabled.
- `core/certificates.py`: certificate creation and validation (Ed25519, not a CA, within its validity window). Fingerprints are SHA-256 over the public key (SPKI).
- `core/secure_connection.py`: handshake helpers and `PeerSession`.
- `core/networking.py`: `TrustedListener`, `connect_trusted`, `PairingListener`, `pair_with`.
- `core/chat.py`: `ChatSession` (send, receive, acknowledge, keepalive, replay checks).
- `core/files.py`: `FileTransfers` (offer, chunking, quarantine, verification, placement).
- `ui/worker.py`: the bridge between the GUI and the network thread.
