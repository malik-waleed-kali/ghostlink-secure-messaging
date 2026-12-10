# Installation and running

GhostLink targets Windows 10 and 11 with Python 3.11 or newer. Development also runs on Linux, where Windows-only features (DPAPI, the Mark of the Web) are skipped or are no-ops.

## Windows

Open PowerShell in the project folder.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts\env_check.py
python -m ghostlink
```

The first run asks you to create an identity: a display name, and on Windows no passphrase because the key is protected by your Windows account. Your identity file is stored in `%LOCALAPPDATA%\GhostLink`.

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and try again.

Windows Defender Firewall may ask whether GhostLink can accept connections on private networks. Allow it on private networks only, and do not allow it on public networks.

## Linux or macOS (development only)

```bash
python3.11 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/env_check.py
python -m ghostlink
```

Outside Windows there is no OS-protected key storage, so the identity is always protected by a passphrase of at least 12 characters. The identity is stored in `~/.ghostlink`.

## Environment variables

- `GHOSTLINK_HOME`: overrides the data folder. Useful for tests and for keeping several identities separate.

## Running the tests

```bash
pytest
ruff check .
bandit -r ghostlink
pip-audit -r requirements.txt
```

The DPAPI test is skipped outside Windows. Tests that open network sockets use only 127.0.0.1.

## Building a Windows executable

PyInstaller is pinned in `requirements-dev.txt`. The release build is planned for Phase 10. Until then, run from source.

## Troubleshooting

- **"Could not open the identity."** The passphrase is wrong. There is no recovery if it is lost.
- **Another device cannot connect.** Check that both devices are on the same network, that listening is enabled on the Dashboard, that the listening address in Settings is "Other devices on my network", and that the firewall allows the port.
- **Pairing window does not appear to work.** The pairing window lasts two minutes. Open it again if it expired.
- **A file was refused.** Check the size limit in Settings, and check the file name. The Security center shows the reason.
