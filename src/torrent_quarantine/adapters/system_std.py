"""Standard-library system adapters: clock, job ID generator, and subprocess runner."""

from __future__ import annotations

import codecs
from collections import deque
import os
import subprocess
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

from torrent_quarantine.domain.models import ProcessResult

_MAX_DRAIN_CHARS = 256 * 1024
_DRAIN_READ_BYTES = 4096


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


class _StreamDrainer:
    """Continuously drain a child binary pipe via os.read into a bounded tail buffer."""

    def __init__(self, stream: IO[bytes] | None, *, max_chars: int = _MAX_DRAIN_CHARS) -> None:
        self._stream = stream
        self._max_chars = max(0, max_chars)
        self._chunks: deque[str] = deque()
        self._buffered_chars = 0
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        if stream is not None:
            self._thread = threading.Thread(target=self._drain, daemon=True)
            self._thread.start()

    def _append_text(self, text: str) -> None:
        if not text or self._max_chars == 0:
            return
        with self._lock:
            if len(text) >= self._max_chars:
                tail = text[-self._max_chars :]
                self._chunks.clear()
                self._chunks.append(tail)
                self._buffered_chars = len(tail)
                return
            self._chunks.append(text)
            self._buffered_chars += len(text)
            overflow = self._buffered_chars - self._max_chars
            while overflow > 0 and self._chunks:
                head = self._chunks[0]
                if len(head) <= overflow:
                    self._chunks.popleft()
                    self._buffered_chars -= len(head)
                    overflow -= len(head)
                else:
                    self._chunks[0] = head[overflow:]
                    self._buffered_chars -= overflow
                    overflow = 0

    def _drain(self) -> None:
        stream = self._stream
        if stream is None:
            return
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            fd = stream.fileno()
            while True:
                raw = os.read(fd, _DRAIN_READ_BYTES)
                if not raw:
                    break
                text = decoder.decode(raw, final=False)
                if text:
                    self._append_text(text)
            trailing = decoder.decode(b"", final=True)
            if trailing:
                self._append_text(trailing)
        except OSError:
            pass  # allow-silent-except: pipe may close concurrently when child is killed
        finally:
            try:
                stream.close()
            except OSError:
                pass  # allow-silent-except: ignore close race on terminated child pipe

    def peek_tail(self, max_chars: int = 8192) -> str:
        """Return up to ``max_chars`` of the latest buffered text without blocking."""
        if max_chars <= 0:
            return ""
        with self._lock:
            if self._buffered_chars <= max_chars:
                return "".join(self._chunks)
            needed = max_chars
            parts: list[str] = []
            for chunk in reversed(self._chunks):
                if len(chunk) >= needed:
                    parts.append(chunk[-needed:])
                    break
                parts.append(chunk)
                needed -= len(chunk)
            parts.reverse()
            return "".join(parts)

    def collect(self, *, join_timeout_s: float = 2.0) -> str:
        if self._thread is not None:
            self._thread.join(timeout=join_timeout_s)
        return self.peek_tail(self._max_chars)


class SubprocessProcess:
    """Spawned child process handle implementing ``PeekableRunningProcess``."""

    def __init__(self, proc: subprocess.Popen[bytes], argv: tuple[str, ...]) -> None:
        self._proc = proc
        self._argv = argv
        self._stdout_drain = _StreamDrainer(proc.stdout)
        self._stderr_drain = _StreamDrainer(proc.stderr)

    @property
    def pid(self) -> int:
        """Return the operating system process identifier."""
        return self._proc.pid

    def poll(self) -> int | None:
        """Return the exit code if terminated, or ``None`` if still running."""
        return self._proc.poll()

    def peek_stdout_tail(self, max_chars: int = 8192) -> str:
        """Return up to ``max_chars`` of the latest captured stdout without blocking."""
        return self._stdout_drain.peek_tail(max_chars)

    def wait(self, timeout_s: float | None = None) -> ProcessResult:
        """Wait for the process to exit and return bounded drained stdout/stderr."""
        returncode = self._proc.wait(timeout=timeout_s)
        stdout = self._stdout_drain.collect()
        stderr = self._stderr_drain.collect()
        return ProcessResult(
            argv=self._argv,
            returncode=0 if returncode is None else returncode,
            stdout=stdout,
            stderr=stderr,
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
            text=False,
            bufsize=0,
            cwd=cwd,
            env=dict(env) if env is not None else None,
        )
        return SubprocessProcess(proc, cmd)
