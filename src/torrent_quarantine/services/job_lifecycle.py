"""Job lifecycle tracking, state throttling, flock management, and signal guards."""

from __future__ import annotations

import os
import signal
import stat
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from torrent_quarantine import domain
from torrent_quarantine.domain.job_state import JobStage, JobState, PolicySnapshot, sanitize_terminal_text
from torrent_quarantine.domain.models import JobMode, NetguardHandle
from torrent_quarantine.domain.progress import DownloadProgressSample, ProgressEvent
from torrent_quarantine.ports.runtime import DownloaderRuntimePort, NetworkPlanePort, ObservableDownloaderPort
from torrent_quarantine.ports.state import JobLockHandle, JobStateStorePort, ProgressReporterPort
from torrent_quarantine.ports.system import ClockPort
from torrent_quarantine.services.promotion import safe_rmtree

STATE_WRITE_INTERVAL_SECONDS: float = 2.0
_INTERRUPT_SIGNALS: tuple[int, ...] = tuple(
    sig for sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)) if sig is not None
)


@contextmanager
def mask_interrupt_signals() -> Iterator[None]:
    """Mask SIGINT/SIGTERM on the main thread during atomic pause/cleanup transitions."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = {sig: signal.getsignal(sig) for sig in _INTERRUPT_SIGNALS}
    for sig in previous:
        signal.signal(sig, signal.SIG_IGN)
    try:
        yield
    finally:
        for sig, prev in previous.items():
            signal.signal(sig, prev)


@contextmanager
def defer_interrupt_signals() -> Iterator[None]:
    """Defer SIGINT/SIGTERM on the main thread until a critical section completes."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    received: list[int] = []
    previous: dict[int, Any] = {}

    def _defer(signum: int, _frame: Any) -> None:
        if signum not in received:
            received.append(signum)

    for sig in _INTERRUPT_SIGNALS:
        prev = signal.getsignal(sig)
        if prev is not signal.SIG_IGN:
            previous[sig] = prev
            signal.signal(sig, _defer)
    exc_raised = False
    try:
        yield
    except BaseException:
        exc_raised = True
        raise
    finally:
        for sig, prev in previous.items():
            signal.signal(sig, prev)
        if received and not exc_raised:
            signal.raise_signal(received[0])


def ensure_target_dir_available(target_dir: Path) -> None:
    """Fail closed if target_dir or its parent is a symlink or target_dir already exists."""
    parent = target_dir.parent
    if os.path.lexists(parent):
        pst = os.lstat(parent)
        if stat.S_ISLNK(pst.st_mode):
            raise domain.PathSecurityError("output_dir parent symlink is forbidden", code="path_symlink_forbidden")
        if not stat.S_ISDIR(pst.st_mode):
            raise domain.PathSecurityError("output_dir parent must be a directory", code="path_not_directory")
    if os.path.lexists(target_dir):
        tst = os.lstat(target_dir)
        if stat.S_ISLNK(tst.st_mode):
            raise domain.PathSecurityError("output_dir symlink is forbidden", code="path_symlink_forbidden")
        raise domain.PromotionError(
            f"refusing to overwrite existing output directory: {target_dir.name}",
            code="promotion_target_exists",
            details={"output_dir": str(target_dir)},
        )


def resolve_target_output_dir(
    base_output_dir: Path, raw_name: str, *, strip_media_ext: bool = False, strict: bool = False
) -> Path:
    """Resolve and pre-check dedicated per-run subfolder inside base_output_dir."""
    folder = domain.sanitize_output_dirname(raw_name, strip_media_ext=strip_media_ext, strict=strict)
    target = base_output_dir / folder
    ensure_target_dir_available(target)
    return target


def create_exclusive_output_dir(target_dir: Path) -> None:
    """Atomically create dedicated per-run output directory, failing closed if it exists."""
    ensure_target_dir_available(target_dir)
    if not os.path.lexists(target_dir.parent):
        target_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(target_dir, 0o755)
    except FileExistsError as exc:
        raise domain.PromotionError(
            f"refusing to overwrite existing output directory: {target_dir.name}",
            code="promotion_target_exists",
            details={"output_dir": str(target_dir)},
        ) from exc


def _clean_text(value: str | None) -> str | None:
    return sanitize_terminal_text(value) if value is not None else None


def _build_error_dict(exc: BaseException, *, code: str | None = None, message: str | None = None) -> dict[str, Any]:
    if isinstance(exc, domain.TorrentQuarantineError):
        payload: dict[str, Any] = {
            "code": code or exc.code,
            "message": sanitize_terminal_text(message if message is not None else exc.message),
        }
        if exc.details:
            payload["details"] = dict(exc.details)
        return payload
    err_code = code or ("job_interrupted" if isinstance(exc, KeyboardInterrupt) else "unexpected_error")
    raw_msg = message if message is not None else (str(exc) or type(exc).__name__)
    return {"code": err_code, "message": sanitize_terminal_text(raw_msg)}


class JobTracker:
    """Manages optional state persistence, flock ownership, and progress reporting for a job."""

    def __init__(
        self, *, job_id: str, mode: JobMode, output_dir: Path, policy: domain.PolicyConfig, clock: ClockPort,
        state_store: JobStateStorePort | None = None, progress_reporter: ProgressReporterPort | None = None,
        btih: str | None = None, title: str | None = None, initial_state: JobState | None = None,
        lock_handle: JobLockHandle | None = None, state_write_interval_s: float = STATE_WRITE_INTERVAL_SECONDS,
    ) -> None:
        self._job_id, self._output_dir, self._clock = job_id, output_dir, clock
        self._state_store, self._progress_reporter, self._lock_handle = state_store, progress_reporter, lock_handle
        self._state_write_interval_s = max(0.0, float(state_write_interval_s))
        self._last_state_write_mono: float | None = None
        now_iso = clock.now_utc().isoformat()
        self._state: JobState = initial_state if initial_state is not None else JobState(
            schema_version=domain.SCHEMA_VERSION, job_id=job_id, mode=mode, btih=btih, title=_clean_text(title),
            stage=JobStage.FETCHING_METADATA if mode == "fetch" else JobStage.STAGE2A_REMUX,
            started_at_utc=now_iso, updated_at_utc=now_iso, output_dir=str(output_dir),
            policy_snapshot=PolicySnapshot.from_policy_config(policy), pid=os.getpid(),
        )

    @property
    def state(self) -> JobState:
        return self._state

    def acquire_lock(self) -> None:
        if self._state_store is not None and self._lock_handle is None:
            self._lock_handle = self._state_store.acquire_job_lock(self._job_id)

    def release_lock(self) -> None:
        handle, self._lock_handle = self._lock_handle, None
        if handle is not None:
            handle.release()

    def close(self) -> None:
        try:
            self.release_lock()
        finally:
            if self._progress_reporter is not None:
                try:
                    self._progress_reporter.close()
                except OSError:
                    pass

    def is_pause_requested(self) -> bool:
        return False if self._state_store is None else self._state_store.is_pause_requested(self._job_id)

    def _emit(self, event: ProgressEvent) -> None:
        if self._progress_reporter is not None:
            try:
                self._progress_reporter.emit(event)
            except OSError:
                return

    def _write_active(self, *, throttled: bool = False) -> None:
        if self._state_store is None:
            return
        now_mono = self._clock.monotonic()
        if throttled and self._last_state_write_mono is not None and (now_mono - self._last_state_write_mono) < self._state_write_interval_s:
            return
        self._state_store.write_active_state(self._state)
        self._last_state_write_mono = now_mono

    def _write_history_resilient(self) -> None:
        if self._state_store is None:
            return
        try:
            self._state_store.write_history_state(self._state)
        except (OSError, domain.JobStateError, domain.PathSecurityError):
            return

    def _transition(self, stage: JobStage, *, persist: bool = True, **changes: Any) -> JobState:
        self._state = replace(self._state, stage=stage, updated_at_utc=self._clock.now_utc().isoformat(), **changes)
        if persist:
            self._write_active(throttled=False)
        return self._state

    def start_fetching_metadata(self, *, btih: str, title: str | None = None) -> JobState:
        state = self._transition(JobStage.FETCHING_METADATA, btih=btih, title=_clean_text(title), resumable=False, pid=os.getpid())
        self._emit(ProgressEvent(stage=JobStage.FETCHING_METADATA, job_id=self._job_id))
        return state

    def record_preflight(self, preflight: domain.PreflightDecision, *, output_dir: Path | None = None) -> JobState:
        changes: dict[str, Any] = {
            "btih": preflight.infohash_hex,
            "title": _clean_text(preflight.torrent_name),
            "total_bytes": preflight.selected_total_bytes,
            "resumable": False,
            "pid": os.getpid(),
        }
        if output_dir is not None:
            self._output_dir = output_dir
            changes["output_dir"] = str(output_dir)
        state = self._transition(JobStage.PREFLIGHT, **changes)
        self._emit(ProgressEvent(stage=JobStage.PREFLIGHT, job_id=self._job_id, mkv_count=preflight.mkv_count, srt_count=preflight.srt_count, total_bytes=preflight.selected_total_bytes))
        return state

    def start_downloading(self, *, total_bytes: int | None = None) -> JobState:
        updates: dict[str, Any] = {"resumable": True, "pid": os.getpid()}
        if total_bytes is not None:
            updates["total_bytes"] = total_bytes
        state = self._transition(JobStage.DOWNLOADING, persist=not self.is_pause_requested(), **updates)
        self._emit(ProgressEvent(stage=JobStage.DOWNLOADING, job_id=self._job_id, downloaded_bytes=state.downloaded_bytes, total_bytes=state.total_bytes, percent=state.percent))
        return state

    def update_download_progress(self, sample: DownloadProgressSample) -> JobState:
        total = sample.total_bytes if sample.total_bytes is not None else self._state.total_bytes
        self._state = replace(
            self._state, stage=JobStage.DOWNLOADING, updated_at_utc=self._clock.now_utc().isoformat(),
            downloaded_bytes=sample.downloaded_bytes, total_bytes=total, percent=sample.percent,
            speed_bps=sample.speed_bps, eta_seconds=sample.eta_seconds, peers=sample.peers, seeders=sample.seeders,
            resumable=True, pid=os.getpid(),
        )
        if not self.is_pause_requested():
            self._write_active(throttled=True)
        self._emit(ProgressEvent(
            stage=JobStage.DOWNLOADING, job_id=self._job_id, downloaded_bytes=self._state.downloaded_bytes,
            total_bytes=self._state.total_bytes, percent=self._state.percent, speed_bps=self._state.speed_bps,
            eta_seconds=self._state.eta_seconds, peers=self._state.peers, seeders=self._state.seeders,
        ))
        return self._state

    def mark_paused(self) -> JobState:
        state = self._transition(JobStage.PAUSED, resumable=True, pid=None, speed_bps=None, eta_seconds=None)
        self._emit(ProgressEvent(stage=JobStage.PAUSED, job_id=self._job_id, downloaded_bytes=state.downloaded_bytes, total_bytes=state.total_bytes, percent=state.percent))
        return state

    def start_stage2a(self, file_count: int) -> JobState:
        state = self._transition(JobStage.STAGE2A_REMUX, resumable=False, pid=os.getpid(), speed_bps=None, eta_seconds=None)
        self._emit(ProgressEvent(stage=JobStage.STAGE2A_REMUX, job_id=self._job_id, file_count=file_count))
        return state

    def start_stage2b(self, file_count: int) -> JobState:
        state = self._transition(JobStage.STAGE2B_AUDIT, resumable=False, pid=os.getpid())
        self._emit(ProgressEvent(stage=JobStage.STAGE2B_AUDIT, job_id=self._job_id, file_count=file_count))
        return state

    def start_promoting(self, file_count: int) -> JobState:
        state = self._transition(JobStage.PROMOTING, resumable=False, pid=os.getpid())
        self._emit(ProgressEvent(stage=JobStage.PROMOTING, job_id=self._job_id, file_count=file_count, output_dir=str(self._output_dir)))
        return state

    def record_completed(self, report_path: Path, promoted_paths: Sequence[Path]) -> JobState:
        self._state = replace(
            self._state, stage=JobStage.COMPLETED, updated_at_utc=self._clock.now_utc().isoformat(),
            resumable=False, pid=None, speed_bps=None, eta_seconds=None, percent=100.0,
            report_path=str(report_path), promoted_files=tuple(str(p) for p in promoted_paths), error=None,
        )
        self._write_history_resilient()
        self._emit(ProgressEvent(stage=JobStage.COMPLETED, job_id=self._job_id, file_count=len(promoted_paths), output_dir=str(self._output_dir)))
        return self._state

    def record_failed(self, exc: BaseException, *, code: str | None = None, message: str | None = None) -> JobState:
        error_dict = _build_error_dict(exc, code=code, message=message)
        self._state = replace(
            self._state, stage=JobStage.FAILED, updated_at_utc=self._clock.now_utc().isoformat(),
            resumable=False, pid=None, speed_bps=None, eta_seconds=None, error=error_dict,
        )
        self._write_history_resilient()
        self._emit(ProgressEvent(stage=JobStage.FAILED, job_id=self._job_id, error_code=error_dict["code"], message=error_dict["message"]))
        return self._state


def run_stage1b_download(
    *, job_id: str, downloader: DownloaderRuntimePort, network_plane: NetworkPlanePort, netguard: NetguardHandle,
    minimal_torrent: Path, selected_indices: tuple[int, ...], dl_dir: Path, policy: domain.PolicyConfig,
    expected_total_bytes: int | None, tracker: JobTracker, resume: bool = False,
) -> None:
    """Run Stage 1b download with observed fallback, cooperative pause, and signal-masked auto-pause."""
    tracker.start_downloading(total_bytes=expected_total_bytes)
    try:
        if isinstance(downloader, ObservableDownloaderPort):
            downloader.download_selected_observed(
                job_id, minimal_torrent, selected_indices, dl_dir, netguard, policy,
                expected_total_bytes=expected_total_bytes, resume=resume,
                on_progress=tracker.update_download_progress, should_pause=tracker.is_pause_requested,
            )
        else:
            downloader.download_selected(job_id, minimal_torrent, selected_indices, dl_dir, netguard, policy)
        if tracker.is_pause_requested():
            raise domain.JobPausedError(f"Stage 1b download paused for '{job_id}'", details={"job_id": job_id, "resumable": True})
    except (KeyboardInterrupt, domain.JobPausedError) as exc:
        with mask_interrupt_signals():
            tracker.mark_paused()
            network_plane.stop_netguard(netguard)
        if isinstance(exc, domain.JobPausedError):
            raise
        raise domain.JobPausedError(f"Stage 1b download paused for '{job_id}'", details={"job_id": job_id, "resumable": True}) from exc
    except domain.TorrentQuarantineError as exc:
        if not tracker.is_pause_requested():
            raise
        with mask_interrupt_signals():
            tracker.mark_paused()
            network_plane.stop_netguard(netguard)
        raise domain.JobPausedError(f"Stage 1b download paused for '{job_id}'", details={"job_id": job_id, "resumable": True}) from exc


@contextmanager
def lifecycle_scope(tracker: JobTracker, job_dir: Path, *, keep_on_fail: bool) -> Iterator[None]:
    """Acquire job flock, record terminal failures/interrupts, close tracker, and finalize job_dir."""
    succeeded, paused = False, False
    try:
        tracker.acquire_lock()
        yield
        succeeded = True
    except domain.JobPausedError:
        paused = True
        raise
    except KeyboardInterrupt as exc:
        tracker.record_failed(exc, code="job_interrupted", message="job interrupted by signal")
        raise
    except Exception as exc:
        tracker.record_failed(exc)
        raise
    finally:
        try:
            tracker.close()
        finally:
            if not paused and (succeeded or not keep_on_fail):
                safe_rmtree(job_dir)
            elif os.path.lexists(job_dir):
                os.chmod(job_dir, 0o700)
