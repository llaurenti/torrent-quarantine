"""Standard-library system adapters: clock, job ID generator, and subprocess runner."""

from __future__ import annotations

import subprocess
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from torrent_quarantine.domain.models import ProcessResult


class SystemClock:
    """Wall and monotonic clock adapter implementing ``ClockPort``."""

    def now_utc(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        return datetime.now(UTC)

    def monotonic(self) -> float:
        """Return a monotonic clock reading in seconds."""
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        """Suspend execution for ``seconds`` seconds."""
        if seconds > 0:
            time.sleep(seconds)


class UuidIdGenerator:
    """UUIDv4-backed job identifier generator implementing ``IdGeneratorPort``."""

    def new_job_id(self) -> str:
        """Return a fresh job identifier matching ``tq-<12-hex>``."""
        return f"tq-{uuid.uuid4().hex[:12]}"


class SubprocessProcess:
    """Spawned child process handle implementing ``RunningProcess``."""

    def __init__(self, proc: subprocess.Popen[str], argv: tuple[str, ...]) -> None:
        self._proc = proc
        self._argv = argv

    @property
    def pid(self) -> int:
        """Return the operating system process identifier."""
        return self._proc.pid

    def poll(self) -> int | None:
        """Return the exit code if terminated, or ``None`` if still running."""
        return self._proc.poll()

    def wait(self, timeout_s: float | None = None) -> ProcessResult:
        """Wait for the process to exit and return captured stdout/stderr."""
        stdout, stderr = self._proc.communicate(timeout=timeout_s)
        returncode = self._proc.returncode
        return ProcessResult(
            argv=self._argv,
            returncode=0 if returncode is None else returncode,
            stdout=stdout or "",
            stderr=stderr or "",
        )

    def terminate(self) -> None:
        """Send SIGTERM to the child process."""
        self._proc.terminate()

    def kill(self) -> None:
        """Send SIGKILL to the child process."""
        self._proc.kill()


def _normalize_argv(argv: Sequence[str]) -> tuple[str, ...]:
    if not argv:
        raise ValueError("argv must not be empty")
    return tuple(str(arg) for arg in argv)


class SubprocessRunner:
    """Non-shell subprocess runner implementing ``ProcessRunnerPort``."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_s: float | None = None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        """Execute a command directly (``shell=False``) and capture its output."""
        cmd = _normalize_argv(argv)
        completed = subprocess.run(
            list(cmd),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            cwd=cwd,
            env=dict(env) if env is not None else None,
            check=False,
        )
        return ProcessResult(
            argv=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )

    def spawn(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> SubprocessProcess:
        """Spawn a child process directly (``shell=False``) without blocking."""
        cmd = _normalize_argv(argv)
        proc = subprocess.Popen(
            list(cmd),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
            env=dict(env) if env is not None else None,
        )
        return SubprocessProcess(proc, cmd)
