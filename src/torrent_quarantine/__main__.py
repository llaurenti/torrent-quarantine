"""Module entrypoint for ``python3 -m torrent_quarantine``."""

from __future__ import annotations

from torrent_quarantine.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
