"""Initial scaffold verification test."""

from __future__ import annotations

import unittest

import torrent_quarantine


class TestScaffold(unittest.TestCase):
    def test_version_present(self) -> None:
        self.assertEqual(torrent_quarantine.__version__, "0.2.0")


if __name__ == "__main__":
    unittest.main()
