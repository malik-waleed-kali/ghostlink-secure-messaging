# GhostLink: Secure Offline Messaging

GhostLink is an offline, peer-to-peer messaging application for Windows. It lets devices on the same local network (Wi-Fi, a mobile hotspot, or a LAN) exchange encrypted messages and files without internet access, cloud servers, or a central messaging service.

> **Status: early development. Core features are built, but Windows has not been verified and the code has not been audited.** Read [`docs/security.md`](docs/security.md) and [`docs/threat_model.md`](docs/threat_model.md) before relying on it. Passing tests do not make the software secure.

## What it does

- Pair two devices by comparing a short code on both screens, once.
- Chat with trusted contacts over TLS 1.3 with mutual certificate authentication.
- Send files that are hash-checked, given safe names, quarantined until verified, and marked as downloaded on Windows.
- Run the built-in Security Lab, which tests the app's own defenses.

It does not hide who talks to whom, does not queue messages for offline peers, and does not discover devices automatically. See the limitations in [`docs/security.md`](docs/security.md).

## Quick start

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m ghostlink
```

Full instructions, including Linux development setup and troubleshooting, are in [`docs/installation.md`](docs/installation.md).

## Documentation

- [`docs/architecture.md`](docs/architecture.md): layers, connection lifecycle, design decisions, wire protocol.
- [`docs/security.md`](docs/security.md): cryptography, key storage, input validation, file handling, known limitations.
- [`docs/threat_model.md`](docs/threat_model.md): what is protected, what is not, and what the user must do.
- [`docs/installation.md`](docs/installation.md): installing, running, and testing.
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability.

## Development

```bash
pip install -r requirements-dev.txt
python scripts/env_check.py   # confirms TLS 1.3 and Ed25519 support
pytest                        # full test suite
ruff check .
bandit -r ghostlink
pip-audit -r requirements.txt
```

## License

MIT. See [LICENSE](LICENSE).
