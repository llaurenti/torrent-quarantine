"""Stderr-only single-line progress renderer and no-op reporter adapters."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable
from typing import TextIO

from torrent_quarantine.adapters.system_std import SystemClock
from torrent_quarantine.domain.job_state import JobStage, sanitize_terminal_text
from torrent_quarantine.domain.progress import ProgressEvent, format_progress_event
from torrent_quarantine.ports.system import ClockPort

DEFAULT_TTY_INTERVAL_SECONDS = 0.5
DEFAULT_NON_TTY_INTERVAL_SECONDS = 5.0
DEFAULT_TERMINAL_COLUMNS = 80
_TTY_CLEAR_LINE = "\r\x1b[2K"


def _detect_isatty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _detect_terminal_columns(stream: TextIO) -> int:
    try:
        size = os.get_terminal_size(stream.fileno())
        if size.columns > 0:
            return size.columns
    except (AttributeError, OSError, ValueError):
        pass  # allow-silent-except: non-fd or non-tty streams fall back to shutil.get_terminal_size
    fallback = shutil.get_terminal_size(fallback=(DEFAULT_TERMINAL_COLUMNS, 24)).columns
    return fallback if fallback > 0 else DEFAULT_TERMINAL_COLUMNS


class NullProgressReporter:
    """No-op progress reporter implementing ``ProgressReporterPort``."""

    def emit(self, event: ProgressEvent) -> None:
        """Discard a progress event."""
        del event

    def close(self) -> None:
        """No-op close."""


class StderrProgressRenderer:
    """Stderr-only progress renderer implementing ``ProgressReporterPort``.

    In TTY mode, redraws a single line in place using ``\\r\\x1b[2K``, truncates
    to ``columns - 1``, throttles repeated same-stage updates (default 0.5s),
    and writes one trailing ``\\n`` on ``close()``.
    In non-TTY mode, emits zero ANSI escapes and zero ``\\r``, writing throttled
    (default 5.0s) newline-terminated lines. Stage transitions always flush
    immediately in both modes.
    """

    def __init__(
        self,
        *,
        stream: TextIO | None = None,
        clock: ClockPort | None = None,
        is_tty: bool | None = None,
        tty_interval_s: float = DEFAULT_TTY_INTERVAL_SECONDS,
        non_tty_interval_s: float = DEFAULT_NON_TTY_INTERVAL_SECONDS,
        terminal_width_fn: Callable[[], int] | None = None,
    ) -> None:
        self._stream: TextIO = sys.stderr if stream is None else stream
        self._clock: ClockPort = SystemClock() if clock is None else clock
        self._is_tty: bool = _detect_isatty(self._stream) if is_tty is None else bool(is_tty)
        self._tty_interval_s = max(0.0, float(tty_interval_s))
        self._non_tty_interval_s = max(0.0, float(non_tty_interval_s))
        self._terminal_width_fn = terminal_width_fn
        self._last_stage: JobStage | None = None
        self._last_emit_monotonic: float | None = None
        self._tty_line_open = False
        self._closed = False

    @property
    def is_tty(self) -> bool:
        """Return whether the renderer is operating in TTY single-line mode."""
        return self._is_tty

    def _columns(self) -> int:
        if self._terminal_width_fn is not None:
            cols = int(self._terminal_width_fn())
            return cols if cols > 0 else DEFAULT_TERMINAL_COLUMNS
        return _detect_terminal_columns(self._stream)

    def emit(self, event: ProgressEvent) -> None:
        """Render a sanitized progress event to stderr, subject to stage-aware throttling."""
        if self._closed:
            return
        now = self._clock.monotonic()
        stage_changed = self._last_stage is None or event.stage is not self._last_stage
        interval = self._tty_interval_s if self._is_tty else self._non_tty_interval_s
        if not stage_changed and self._last_emit_monotonic is not None and (now - self._last_emit_monotonic) < interval:
            return

        line = sanitize_terminal_text(format_progress_event(event))
        if self._is_tty:
            max_width = max(1, self._columns() - 1)
            if len(line) > max_width:
                line = line[:max_width]
            self._stream.write(f"{_TTY_CLEAR_LINE}{line}")
            self._stream.flush()
            self._tty_line_open = True
        else:
            self._stream.write(f"{line}\n")
            self._stream.flush()

        self._last_stage = event.stage
        self._last_emit_monotonic = now

    def flush_line(self) -> None:
        """Terminate an open TTY progress line without closing the renderer."""
        if self._is_tty and self._tty_line_open:
            self._stream.write("\n")
            self._stream.flush()
            self._tty_line_open = False

    def close(self) -> None:
        """Emit one trailing newline if a TTY progress line is currently open."""
        if self._closed:
            return
        self._closed = True
        if self._is_tty and self._tty_line_open:
            self._stream.write("\n")
            self._stream.flush()
            self._tty_line_open = False
