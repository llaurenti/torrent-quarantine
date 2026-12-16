"""Host job state persistence, kernel flock ownership, and progress reporting ports."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from torrent_quarantine.domain.job_state import JobState
from torrent_quarantine.domain.progress import ProgressEvent


@runtime_checkable
class JobLockHandle(Protocol):
    """Releasable exclusive kernel flock handle guarding a live job."""

    @property
    def job_id(self) -> str:
        """Return the job identifier guarded by this lock."""
        ...

    def release(self) -> None:
        """Idempotently unlock and close the underlying lock file descriptor."""
        ...

    def __enter__(self) -> JobLockHandle:
        """Enter context manager returning this lock handle."""
        ...

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        """Release the lock when exiting the context manager."""
        ...


@runtime_checkable
class JobStateStorePort(Protocol):
    """Host-owned atomic state, history ledger, pause flag, and flock boundary."""

    @property
    def work_root(self) -> Path:
        """Return the host work root directory containing job dirs and history."""
        ...

    def job_dir(self, job_id: str) -> Path:
        """Return the validated host directory path for ``job_id``."""
        ...

    def write_active_state(self, state: JobState) -> Path:
        """Atomically persist ``<job_dir>/state.json`` with mode 0600."""
        ...

    def read_active_state(self, job_id: str) -> JobState | None:
        """Strictly read ``<job_dir>/state.json``, or return ``None`` if absent."""
        ...

    def list_active_states(self) -> list[JobState]:
        """List all valid active/paused job states under ``work_root``."""
        ...

    def write_history_state(self, state: JobState) -> Path:
        """Atomically persist ``<work_root>/history/<job_id>.json`` with mode 0600."""
        ...

    def read_history_state(self, job_id: str) -> JobState | None:
        """Strictly read ``history/<job_id>.json``, or return ``None`` if absent."""
        ...

    def list_history_states(self, *, limit: int | None = 20) -> tuple[list[JobState], int]:
        """Return ``(states, total_count)`` for top-``limit`` history files by mtime desc."""
        ...

    def acquire_job_lock(self, job_id: str) -> JobLockHandle:
        """Acquire exclusive non-blocking flock on ``<job_dir>/.lock``."""
        ...

    def is_job_locked(self, job_id: str) -> bool:
        """Non-destructively probe ``<job_dir>/.lock`` without creating it."""
        ...

    def request_pause(self, job_id: str) -> Path:
        """Atomically create ``<job_dir>/.pause-requested`` with mode 0600."""
        ...

    def is_pause_requested(self, job_id: str) -> bool:
        """Return True iff ``<job_dir>/.pause-requested`` exists as a regular file."""
        ...

    def clear_pause_request(self, job_id: str) -> None:
        """Remove ``<job_dir>/.pause-requested`` if present."""
        ...


@runtime_checkable
class ProgressReporterPort(Protocol):
    """Live single-line progress reporting boundary (stderr-only in CLI)."""

    def emit(self, event: ProgressEvent) -> None:
        """Render or record a pipeline progress event."""
        ...

    def close(self) -> None:
        """Flush final newline or release output resources."""
        ...
