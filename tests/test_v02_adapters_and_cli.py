"""Tests for v0.2 adapters and CLI (S30 part 1: binary non-blocking pipe drain)."""

from __future__ import annotations

import sys
import time
import unittest

from torrent_quarantine.adapters import SubprocessProcess, SubprocessRunner
from torrent_quarantine.domain.progress import parse_aria2_progress_tail
from torrent_quarantine.ports.system import PeekableRunningProcess


class TestSubprocessBinaryDrainS30Part1(unittest.TestCase):
    def test_peek_stdout_tail_immediately_observes_sub_200_bytes_while_child_runs(self) -> None:
        runner = SubprocessRunner()
        line = "[#1a2b3c 12.0MiB/100.0MiB(12%) CN:5 SD:2 DL:1.5MiB ETA:58s]"
        self.assertLess(len(line.encode("utf-8")), 200)

        child_code = (
            "import sys, time; "
            f"sys.stdout.buffer.write({(line + '\\r').encode('utf-8')!r}); "
            "sys.stdout.buffer.flush(); "
            "time.sleep(5.0)"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        self.assertIsInstance(proc, SubprocessProcess)
        self.assertIsInstance(proc, PeekableRunningProcess)
        try:
            deadline = time.monotonic() + 2.0
            observed = ""
            while time.monotonic() < deadline:
                observed = proc.peek_stdout_tail()
                if "[#1a2b3c" in observed:
                    break
                time.sleep(0.01)

            # Child must STILL be alive when we observe the <200-byte chunk.
            self.assertIsNone(proc.poll())
            self.assertIn(line, observed)
            parsed = parse_aria2_progress_tail(observed)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed.gid, "1a2b3c")
            self.assertEqual(parsed.connections, 5)
            self.assertEqual(parsed.seeders, 2)
            self.assertEqual(parsed.eta_seconds, 58)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout_s=2.0)
            except Exception:  # allow-silent-except: ensure test child is killed if terminate times out
                proc.kill()
                proc.wait(timeout_s=2.0)

    def test_drains_over_300kib_without_deadlock_and_bounds_tail_to_256kib(self) -> None:
        runner = SubprocessRunner()
        marker = "END-MARKER-300KIB-OK\n"
        child_code = (
            "import sys\n"
            "out = sys.stdout.buffer\n"
            "err = sys.stderr.buffer\n"
            "chunk = b'A' * 4096\n"
            "for _ in range(80):\n"
            "    out.write(chunk)\n"
            "for _ in range(30):\n"
            "    err.write(b'E' * 4096)\n"
            f"out.write({marker.encode('utf-8')!r})\n"
            "out.flush()\n"
            "err.flush()\n"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        result = proc.wait(timeout_s=10.0)

        self.assertEqual(result.returncode, 0)
        self.assertLessEqual(len(result.stdout), 256 * 1024)
        self.assertEqual(len(result.stdout), 256 * 1024)
        self.assertTrue(result.stdout.endswith(marker))
        self.assertEqual(len(result.stderr), 30 * 4096)
        self.assertEqual(proc.peek_stdout_tail(len(marker)), marker)
        self.assertEqual(proc.peek_stdout_tail(0), "")

    def test_incremental_utf8_decoder_handles_multibyte_and_invalid_bytes(self) -> None:
        runner = SubprocessRunner()
        # Write a multi-byte UTF-8 sequence split across separate writes + invalid 0xff byte.
        child_code = (
            "import sys; "
            "buf = sys.stdout.buffer; "
            "raw = 'hello-✓-λ'.encode('utf-8'); "
            "buf.write(raw[:7]); buf.flush(); "
            "buf.write(raw[7:] + b'\\xff' + b'-done'); buf.flush()"
        )
        proc = runner.spawn([sys.executable, "-c", child_code])
        result = proc.wait(timeout_s=5.0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "hello-✓-λ\ufffd-done")


if __name__ == "__main__":
    unittest.main()
