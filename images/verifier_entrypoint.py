#!/usr/bin/env python3
"""Minimal Stage 2 verifier container entrypoint immune to env-stripping."""

from __future__ import annotations

import sys

_OPT_TQ = "/opt/tq"
if _OPT_TQ not in sys.path:
    sys.path.insert(0, _OPT_TQ)

from torrent_quarantine.adapters.verifier_worker import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
