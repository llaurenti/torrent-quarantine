"""Deterministic tests for StderrProgressRenderer and NullProgressReporter (S25)."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime
import io
import unittest

from torrent_quarantine.adapters import (
    DEFAULT_NON_TTY_INTERVAL_SECONDS,
    DEFAULT_TTY_INTERVAL_SECONDS,
    NullProgressReporter,
    StderrProgressRenderer,
)
from torrent_quarantine.domain.job_state import JobStage
from torrent_quarantine.domain.progress import ProgressEvent
from torrent_quarantine.ports.state import ProgressReporterPort


class FakeClock:
    """Deterministic ClockPort for progress renderer throttle tests."""

    def __init__(self, start: float = 10.0) -> None:
        self._now = start

    def now_utc(self) -> datetime:
        return datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)

    def monotonic(self) -> float:
        return self._now

    def sleep(self, seconds: float) -> None:
        self._now += seconds

    def advance(self, seconds: float) -> None:
        self._now += seconds


class _FakeTtyStringIO(io.StringIO):
    """In-memory text stream reporting isatty() == True."""

    def isatty(self) -> bool:
        return True


class TestProgressRenderer(unittest.TestCase):
    def test_protocol_conformance_and_null_reporter(self) -> None:
        null_reporter = NullProgressReporter()
        renderer = StderrProgressRenderer(stream=io.StringIO(), clock=FakeClock())
        self.assertIsInstance(null_reporter, ProgressReporterPort)
        self.assertIsInstance(renderer, ProgressReporterPort)

        event = ProgressEvent(stage=JobStage.FETCHING_METADATA, job_id="tq-0123456789ab")
        null_reporter.emit(event)
        null_reporter.close()

    def test_default_stream_writes_strictly_to_stderr_never_stdout(self) -> None:
        fake_stdout = io.StringIO()
        fake_stderr = io.StringIO()
        clock = FakeClock()

        with contextlib.redirect_stdout(fake_stdout), contextlib.redirect_stderr(fake_stderr):
            renderer = StderrProgressRenderer(clock=clock)
            renderer.emit(ProgressEvent(stage=JobStage.FETCHING_METADATA, job_id="tq-0123456789ab"))
            renderer.emit(
                ProgressEvent(
                    stage=JobStage.COMPLETED,
                    job_id="tq-0123456789ab",
                    file_count=2,
                    output_dir="/tmp/clean-out",
                )
            )
            renderer.close()

        self.assertEqual(fake_stdout.getvalue(), "")
        stderr_out = fake_stderr.getvalue()
        self.assertIn("[1a metadata]", stderr_out)
        self.assertIn("[done]", stderr_out)

    def test_tty_mode_redraws_in_place_truncates_and_closes_with_single_newline(self) -> None:
        stream = _FakeTtyStringIO()
        clock = FakeClock(start=0.0)
        renderer = StderrProgressRenderer(
            stream=stream,
            clock=clock,
            terminal_width_fn=lambda: 40,
        )
        self.assertTrue(renderer.is_tty)

        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=1_500_000_000,
                total_bytes=10_000_000_000,
                percent=15.0,
                speed_bps=7_130_316,
                peers=14,
                seeders=6,
                eta_seconds=1280,
            )
        )
        raw_before_close = stream.getvalue()
        self.assertTrue(raw_before_close.startswith("\r\x1b[2K"))
        self.assertNotIn("\n", raw_before_close)
        visible = raw_before_close.removeprefix("\r\x1b[2K")
        self.assertEqual(len(visible), 39)  # columns - 1

        # Close emits exactly one trailing newline and is idempotent.
        renderer.close()
        renderer.close()
        raw_after_close = stream.getvalue()
        self.assertTrue(raw_after_close.endswith("\n"))
        self.assertEqual(raw_after_close.count("\n"), 1)

        # Emitting after close is ignored.
        renderer.emit(ProgressEvent(stage=JobStage.COMPLETED, job_id="tq-0123456789ab"))
        self.assertEqual(stream.getvalue(), raw_after_close)

    def test_tty_close_without_emit_writes_nothing(self) -> None:
        stream = _FakeTtyStringIO()
        renderer = StderrProgressRenderer(stream=stream, clock=FakeClock())
        renderer.close()
        self.assertEqual(stream.getvalue(), "")

    def test_tty_throttling_and_immediate_flush_on_stage_change(self) -> None:
        stream = _FakeTtyStringIO()
        clock = FakeClock(start=100.0)
        renderer = StderrProgressRenderer(
            stream=stream,
            clock=clock,
            terminal_width_fn=lambda: 120,
        )

        # First event always emits.
        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=1024,
                total_bytes=10240,
                percent=10.0,
            )
        )
        self.assertEqual(stream.getvalue().count("\r\x1b[2K"), 1)

        # Within 0.5s window: suppressed.
        clock.advance(DEFAULT_TTY_INTERVAL_SECONDS - 0.05)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=2048,
                total_bytes=10240,
                percent=20.0,
            )
        )
        self.assertEqual(stream.getvalue().count("\r\x1b[2K"), 1)
        self.assertNotIn("20.0%", stream.getvalue())

        # At >= 0.5s: emitted.
        clock.advance(0.05)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=3072,
                total_bytes=10240,
                percent=30.0,
            )
        )
        self.assertEqual(stream.getvalue().count("\r\x1b[2K"), 2)
        self.assertIn("30.0%", stream.getvalue())

        # Stage change immediately flushes even 0.01s later.
        clock.advance(0.01)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.STAGE2A_REMUX,
                job_id="tq-0123456789ab",
                file_count=2,
            )
        )
        self.assertEqual(stream.getvalue().count("\r\x1b[2K"), 3)
        self.assertIn("[2a remux]", stream.getvalue())
        renderer.close()

    def test_non_tty_mode_zero_ansi_zero_cr_throttling_and_stage_flush(self) -> None:
        stream = io.StringIO()
        clock = FakeClock(start=50.0)
        renderer = StderrProgressRenderer(stream=stream, clock=clock)
        self.assertFalse(renderer.is_tty)

        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=1024,
                total_bytes=10240,
                percent=10.0,
            )
        )
        # Within 5.0s window: suppressed.
        clock.advance(DEFAULT_NON_TTY_INTERVAL_SECONDS - 0.1)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=2048,
                total_bytes=10240,
                percent=20.0,
            )
        )
        # At >= 5.0s: emitted.
        clock.advance(0.1)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.DOWNLOADING,
                job_id="tq-0123456789ab",
                downloaded_bytes=5120,
                total_bytes=10240,
                percent=50.0,
            )
        )
        # Stage transition flushes immediately even 0.01s later.
        clock.advance(0.01)
        renderer.emit(
            ProgressEvent(
                stage=JobStage.STAGE2B_AUDIT,
                job_id="tq-0123456789ab",
                file_count=2,
            )
        )
        renderer.close()

        output = stream.getvalue()
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\r", output)
        lines = output.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("10.0%", lines[0])
        self.assertIn("50.0%", lines[1])
        self.assertIn("[2b audit]", lines[2])
        self.assertTrue(output.endswith("\n"))
        self.assertFalse(output.endswith("\n\n"))

    def test_strips_ansi_control_and_bidi_in_both_modes(self) -> None:
        poisoned_event = ProgressEvent(
            stage=JobStage.FAILED,
            job_id="tq-abc\x1b[31m123\u202e",
            error_code="bad\x07code\r\n",
            message="\x1b]0;evil-title\x07boom\x9b31m\u2066hidden\u200f\x00end",
        )

        # Non-TTY check: zero ESC, zero CR, zero BiDi, zero C0/C1 controls.
        non_tty_stream = io.StringIO()
        non_tty_renderer = StderrProgressRenderer(stream=non_tty_stream, clock=FakeClock(), is_tty=False)
        non_tty_renderer.emit(poisoned_event)
        non_tty_renderer.close()
        non_tty_out = non_tty_stream.getvalue()
        self.assertNotIn("\x1b", non_tty_out)
        self.assertNotIn("\r", non_tty_out)
        self.assertNotIn("\x07", non_tty_out)
        self.assertNotIn("\x00", non_tty_out)
        self.assertNotIn("\x9b", non_tty_out)
        for bidi in ("\u202e", "\u2066", "\u200f"):
            self.assertNotIn(bidi, non_tty_out)
        self.assertIn("tq-abc123", non_tty_out)
        self.assertIn("[badcode]", non_tty_out)
        self.assertIn("boomhiddenend", non_tty_out)

        # TTY check: only the renderer's own leading \r\x1b[2K exists.
        tty_stream = _FakeTtyStringIO()
        tty_renderer = StderrProgressRenderer(
            stream=tty_stream,
            clock=FakeClock(),
            terminal_width_fn=lambda: 120,
        )
        tty_renderer.emit(poisoned_event)
        tty_renderer.close()
        tty_out = tty_stream.getvalue()
        self.assertTrue(tty_out.startswith("\r\x1b[2K"))
        payload = tty_out.removeprefix("\r\x1b[2K").removesuffix("\n")
        self.assertNotIn("\x1b", payload)
        self.assertNotIn("\r", payload)
        self.assertNotIn("\n", payload)
        for bidi in ("\u202e", "\u2066", "\u200f"):
            self.assertNotIn(bidi, payload)
        self.assertIn("boomhiddenend", payload)


if __name__ == "__main__":
    unittest.main()
