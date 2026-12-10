"""Allow `python -m ghostlink` to start the desktop app."""

from ghostlink.ui.app import main

if __name__ == "__main__":
    raise SystemExit(main())
