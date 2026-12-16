"""System boundary protocols for deterministic time, IDs, and subprocess execution."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from torrent_quarantine.domain.models import ProcessResult


@runtime_checkable
class ClockPort(Protocol):
    """Injected clock boundary enabling deterministic unit tests without wall sleeps."""

    def now_utc(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        ...

    def monotonic(self) -> float:
        """Return a monotonic clock reading in seconds."""
        ...

    def sleep(self, seconds: float) -> None:
        """Suspend execution for the requested number of seconds."""
        ...


@runtime_checkable
class IdGeneratorPort(Protocol):
    """Injected job identifier generator (format: tq-<12-hex>)."""

    def new_job_id(self) -> str:
        """Return a fresh job identifier matching ``tq-<12-hex>``."""
        ...


@runtime_checkable
class RunningProcess(Protocol):
    """Handle to a spawned child process that can be polled, waited on, or killed."""

    @property
    def pid(self) -> int:
        """Return the operating system process identifier."""
        ...

    def poll(self) -> int | None:
        """Return the process exit code if terminated, or ``None`` if still running."""
        ...

    def wait(self, timeout_s: float | None = None) -> ProcessResult:
        """Wait for the process to exit and return its captured output."""
        ...

    def terminate(self) -> None:
        """Send a polite termination signal to the process."""
        ...

    def kill(self) -> None:
        """Forcefully kill the process."""
        ...


@runtime_checkable
class PeekableRunningProcess(RunningProcess, Protocol):
    """RunningProcess extension exposing non-blocking stdout tail inspection."""

    def peek_stdout_tail(self, max_chars: int = 8192) -> str:
        """Return up to ``max_chars`` of the latest captured stdout without blocking."""
        ...


@runtime_checkable
class ProcessRunnerPort(Protocol):
    """Subprocess execution boundary supporting synchronous runs and background spawns."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_s: float | None = None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        """Execute a command to completion and return its captured result."""
        ...

    def spawn(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunningProcess:
        """Start a command without blocking so callers can poll external invariants."""
        ...
