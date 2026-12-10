# Security design

This describes the security mechanisms in GhostLink and how each was checked. It is not a claim that GhostLink is secure. Passing tests do not establish that. GhostLink has not had an independent audit. Read `threat_model.md` for what is and is not protected.

## Cryptography

No new algorithms are invented. GhostLink uses standard primitives from the `cryptography` library and `argon2-cffi`.

| Purpose | Mechanism |
| --- | --- |
| Identity keys | Ed25519, generated with `cryptography`. |
| Certificates | Self-signed X.509, Ed25519, 10-year validity, `CA=FALSE` (critical), `KeyUsage: digitalSignature` only, `ExtendedKeyUsage: serverAuth, clientAuth`. Common name is the fixed string `GhostLink peer`; no personal data. |
| Transport | TLS 1.3 only (minimum and maximum version both TLS 1.3). Session tickets disabled to preserve forward secrecy. Compression disabled. Mutual authentication. |
| Peer identity | SHA-256 over the certificate's SubjectPublicKeyInfo. The full 256-bit value pins the peer. The display code is the first 128 bits in groups of four hex characters. Comparisons use `hmac.compare_digest`. |
| Key sealing, passphrase | Argon2id (time 3, memory 64 MiB, parallelism 4) derives a key. A 16-byte random salt and a 12-byte random nonce are used. Ciphertext is AES-256-GCM with the entire file header as associated data. Parameters read from a file are bounds-checked before use. |
| Key sealing, Windows | DPAPI (`CryptProtectData`) with a fixed entropy label and no UI prompt. Ties the key to the Windows user account on that machine. |
| History at rest (when enabled) | A random 32-byte history key, sealed with the same mechanisms. Each message body is AES-256-GCM with associated data `id|peer|direction`, so a row cannot be moved to another conversation. Metadata columns are plaintext. |
| Message and file integrity | TLS record authentication. Files additionally carry SHA-256, checked before placement. |

## Key file format

The identity file begins with the magic bytes `GLKS`, a format version, and a mode byte: `P` for passphrase, `L` for local (DPAPI). The mode is read before any decryption is attempted. Unknown modes are refused.

## Input validation

- Display names: 1 to 32 characters, outer whitespace trimmed, inner control and invisible characters rejected.
- Passphrases: 12 to 1024 characters.
- Messages: up to 4000 characters.
- File names: basename only; both separators removed; control, format, and private-use characters removed; forbidden Windows characters replaced; trailing dots and spaces removed; reserved device names (`CON`, `NUL`, `COM1`…) prefixed with an underscore; at most 128 characters plus an extension of at most 16.
- Files: default limit 50 MiB (configurable up to 1 GiB). Offers over the limit are refused before the user is asked.

## Files received

1. Written to `downloads/.incoming/` with an exclusive create. Nothing reaches the downloads folder early.
2. Verified: byte count and SHA-256 must match the offer.
3. Placed into the downloads folder with an exclusive create, so an existing file is never overwritten; a numbered name is used instead.
4. Marked on Windows with the Mark of the Web (`Zone.Identifier`, zone 3). If marking fails, the file is deleted (fail closed).
5. Never opened, executed, or previewed by GhostLink.

## Pairing

Pairing uses the two-sided code comparison described in `architecture.md`. The comparison is a human step. GhostLink shows both codes and records no decision that a user did not make.

## Security events

Events are recorded for: peer rejected, pairing failed, chat ended with an error, file received, file rejected, and transfer aborted. Each event carries a code and a short detail. Events never contain message bodies, keys, or full fingerprints.

## Security Lab

The Security Lab (`ghostlink/security/lab.py`, run from the app or `tests/test_security_lab.py`) runs ten defensive tests against GhostLink itself, on loopback, with identities the tests create. The ten are: invalid certificate, untrusted peer, modified message, malformed packets, unauthorized connection, file integrity, replay, disconnection, invalid file, and key storage. Each test states what it covers and which defense it exercises.

The lab's limits:

- Tests use fixed scenarios. For example, the modified-message test flips one byte at one offset, so it demonstrates detection in one case, not all cases.
- The replay test covers sequence regression within one session. It does not cover replay across sessions, because there is no cross-session nonce store.
- The key-storage test checks owner-only permissions on POSIX only. Windows ACLs are not checked.

## Known limitations

These are open security and product gaps. Each is also in the threat model where it matters.

1. **Windows is not yet verified.** DPAPI, the Mark of the Web, pywin32, and the Qt UI on Windows have not been run on a Windows machine in this project. Continuous integration on Windows is configured but its results must be checked.
2. **No independent audit.** The protocol and code have not been reviewed by a third party.
3. **Handshake failures are not visible in the UI.** A refused handshake produces no security event on the listening side.
4. **Pairing blocks the network thread while the codes are compared**, for up to two minutes. Existing connections stall during that time.
5. **No offline queue.** A message to a disconnected peer is not delivered.
6. **Message history is not exposed in the UI.** Messages are kept in memory only.
7. **Trust store and history metadata are not encrypted.** Contact names, fingerprints, and message timestamps and status are readable by anyone with access to the files.
8. **No identity rotation or revocation.** A compromised identity cannot be replaced for existing contacts without re-pairing.
9. **No discovery.** Peers are reached by typed address. This avoids a discovery attack surface but is less convenient.
10. **No rate limiting or connection cap** on the listening port.
11. **No code signing or release signing** yet.
12. **Limited control of memory.** Secret material in Python memory cannot be reliably erased.
13. **Traffic metadata is visible** on the network, including endpoints, timing, and sizes.
14. **QR-code pairing is not implemented.** This was an open question from the original idea and is not part of the current build.
15. **Auto-deletion of messages is not implemented.** It was in the original idea, but it was not part of the agreed design.
16. **Windows file ACLs for key files are not enforced**, only POSIX permissions.

## Reporting a vulnerability

See `SECURITY.md` in the repository root. Do not open a public issue for a security problem.
