# Changelog

## 0.1.0

First release candidate.

- Trusted-only TLS 1.3 connections with mutual certificate authentication and pinned identities.
- Two-sided code comparison for first pairing.
- One-to-one encrypted chat with delivery acknowledgements and replay checks.
- File transfer with size limits, sanitized names, SHA-256 verification, quarantine, and the Windows Mark of the Web.
- Desktop app: setup, dashboard, contacts and pairing, chat, security center, Security Lab, settings.
- Identity protected by DPAPI on Windows, or by a passphrase elsewhere (Argon2id and AES-256-GCM).
- Ten-test Security Lab against the application's own defenses.

Known limitations are listed in `docs/security.md`. Windows builds have not yet been verified on Windows.
