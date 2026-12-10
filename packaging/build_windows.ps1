# Builds GhostLink.exe on Windows. Run from the repository root in PowerShell:
#   .\packaging\build_windows.ps1
# Requires Python 3.11+ and the dev requirements installed in .venv.
$ErrorActionPreference = "Stop"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts\env_check.py
.\.venv\Scripts\pyinstaller.exe --noconfirm packaging\ghostlink.spec
$exe = "dist\GhostLink.exe"
if (-not (Test-Path $exe)) { throw "Build did not produce $exe" }
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
"SHA-256 of ${exe}: $hash" | Tee-Object -FilePath "dist\GhostLink.exe.sha256.txt"
