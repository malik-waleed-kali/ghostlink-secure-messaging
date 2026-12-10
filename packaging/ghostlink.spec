# PyInstaller spec for GhostLink. Build from the repository root:
#   pyinstaller --noconfirm packaging/ghostlink.spec
# The result is a single windowed executable in dist/.

block_cipher = None

a = Analysis(
    ["../ghostlink/__main__.py"],
    pathex=[".."],
    binaries=[],
    datas=[],
    hiddenimports=["win32crypt"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pytest"],
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="GhostLink",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
