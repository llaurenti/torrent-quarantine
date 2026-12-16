"""Job lifecycle control use-cases: status, pause, resume, and cancel (I13, I14, I15)."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from torrent_quarantine import domain
from torrent_quarantine.domain.job_state import (
    ACTIVE_STAGES, PAUSABLE_STAGES, RESUMABLE_STAGES, TERMINAL_STAGES,
    JobStage, JobState, JobStatusSource, JobStatusView, PolicySnapshot, validate_btih, validate_job_id,
)
from torrent_quarantine.ports.runtime import (
    ContainerControlPort, DownloaderRuntimePort, NetworkPlanePort, SandboxVerifierPort,
)
from torrent_quarantine.ports.state import JobStateStorePort, ProgressReporterPort
from torrent_quarantine.ports.system import ClockPort
from torrent_quarantine.services import promotion as promo
from torrent_quarantine.services.job_lifecycle import JobTracker, lifecycle_scope, run_stage1b_download
from torrent_quarantine.services.pipeline import PipelineResult, isolate_and_promote_fetched_files

DEFAULT_HISTORY_LIMIT = 20
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class JobStatusListResult:
    """Result of read-only job status discovery across active and history stores."""

    jobs: tuple[JobStatusView, ...]
    history_total: int
    history_truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {"jobs": [j.to_dict() for j in self.jobs], "history_total": self.history_total, "history_truncated": self.history_truncated}


@dataclass(frozen=True)
class PauseJobResult:
    """Result of an external pause_job request."""

    job_id: str
    state: JobState
    already_paused: bool
    stopped_containers: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id, "stage": self.state.stage.value, "resumable": self.state.resumable,
            "already_paused": self.already_paused, "stopped_containers": list(self.stopped_containers), "state": self.state.to_dict(),
        }


@dataclass(frozen=True)
class CancelJobResult:
    """Result of a safe cancel_job request."""

    job_id: str
    state: JobState
    stopped_containers: tuple[str, ...]
    removed_job_dir: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id, "stage": self.state.stage.value,
            "stopped_containers": list(self.stopped_containers), "removed_job_dir": self.removed_job_dir, "state": self.state.to_dict(),
        }


@dataclass(frozen=True)
class ResumePreconditions:
    """Verified zero-trust preconditions required before launching resume containers."""

    job_id: str
    job_dir: Path
    minimal_torrent: Path
    dl_dir: Path
    output_dir: Path
    state: JobState
    policy: domain.PolicyConfig
    preflight: domain.PreflightDecision
    dl_bytes: int


def _lstat_real_dir(path: Path) -> os.stat_result:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise domain.PathSecurityError(f"directory does not exist: {path.name}", code="path_not_found") from exc
    except OSError as exc:
        raise domain.PathSecurityError(f"unable to stat '{path.name}': {exc}", code="path_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode):
        raise domain.PathSecurityError(f"symlink directory is forbidden: {path.name}", code="path_symlink_forbidden")
    if not stat.S_ISDIR(st.st_mode):
        raise domain.PathSecurityError(f"expected directory, found non-directory: {path.name}", code="path_not_directory")
    return st


def _has_resumable_artifacts(job_dir: Path) -> bool:
    try:
        mc_st, tor_st, dl_st = os.lstat(job_dir / "meta-clean"), os.lstat(job_dir / "meta-clean" / "job.torrent"), os.lstat(job_dir / "dl")
    except OSError:
        return False
    return (
        not stat.S_ISLNK(mc_st.st_mode) and stat.S_ISDIR(mc_st.st_mode)
        and not stat.S_ISLNK(tor_st.st_mode) and stat.S_ISREG(tor_st.st_mode)
        and not stat.S_ISLNK(dl_st.st_mode) and stat.S_ISDIR(dl_st.st_mode)
    )


def _read_regular_torrent_bytes(path: Path, *, max_bytes: int) -> bytes:
    promo.lstat_regular_file(path)
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        raise domain.PathSecurityError(f"unable to open torrent '{path.name}': {exc}", code="path_open_failed") from exc
    chunks, total = [], 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise domain.PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
        while chunk := os.read(fd, min(promo.DEFAULT_CHUNK_BYTES, max_bytes - total + 1)):
            total += len(chunk)
            if total > max_bytes:
                raise domain.BencodeError(f"torrent '{path.name}' exceeds limit of {max_bytes} bytes", code="bencode_size_exceeded")
            chunks.append(chunk)
    finally:
        os.close(fd)
    if total == 0:
        raise domain.BencodeError(f"torrent '{path.name}' is empty", code="bencode_empty")
    return b"".join(chunks)


def _validate_output_dir(raw_output_dir: str) -> Path:
    if not raw_output_dir or "\x00" in raw_output_dir:
        raise domain.PathSecurityError("invalid output_dir in job state", code="invalid_output_dir")
    output_dir = Path(raw_output_dir)
    try:
        st = os.lstat(output_dir)
    except FileNotFoundError:
        return output_dir
    except OSError as exc:
        raise domain.PathSecurityError(f"unable to stat output_dir: {exc}", code="path_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode):
        raise domain.PathSecurityError("output_dir symlink is forbidden", code="path_symlink_forbidden")
    if not stat.S_ISDIR(st.st_mode):
        raise domain.PathSecurityError("output_dir must be a directory", code="path_not_directory")
    return output_dir


def _require_active_state(state_store: JobStateStorePort, job_id: str, *, terminal_code: str | None = None) -> JobState:
    state = state_store.read_active_state(job_id)
    if state is None:
        hist = state_store.read_history_state(job_id)
        if hist is not None:
            code = terminal_code or ("job_already_completed" if hist.stage == JobStage.COMPLETED else "job_already_failed")
            raise domain.JobControlError(f"job '{job_id}' is already in terminal stage '{hist.stage.value}'", code=code, details={"job_id": job_id, "stage": hist.stage.value})
        raise domain.JobControlError(f"job '{job_id}' not found", code="job_not_found", details={"job_id": job_id})
    if state.stage in TERMINAL_STAGES:
        code = terminal_code or ("job_already_completed" if state.stage == JobStage.COMPLETED else "job_already_failed")
        raise domain.JobControlError(f"job '{job_id}' is already in terminal stage '{state.stage.value}'", code=code, details={"job_id": job_id, "stage": state.stage.value})
    return state


def _build_status_view(state: JobState, *, source: JobStatusSource, state_store: JobStateStorePort) -> JobStatusView:
    if source == "history":
        return JobStatusView(state=state, source="history", locked=False, stale=False, effective_resumable=False)
    locked = state_store.is_job_locked(state.job_id)
    stale = state.stage in ACTIVE_STAGES and not locked
    effective_resumable = (
        state.mode == "fetch" and state.stage in RESUMABLE_STAGES and not locked and _has_resumable_artifacts(state_store.job_dir(state.job_id))
    )
    return JobStatusView(state=state, source="active", locked=locked, stale=stale, effective_resumable=effective_resumable)


def list_jobs_status(
    state_store: JobStateStorePort, *, include_all: bool = False, history_limit: int = DEFAULT_HISTORY_LIMIT
) -> JobStatusListResult:
    """Discover active, paused, and terminal jobs read-only with flock stale detection (I13)."""
    active_states = state_store.list_active_states()
    limit = None if include_all else history_limit
    history_states, history_total = state_store.list_history_states(limit=limit)
    seen: set[str] = set()
    views: list[JobStatusView] = []
    for state in active_states:
        seen.add(state.job_id)
        views.append(_build_status_view(state, source="active", state_store=state_store))
    for state in history_states:
        if state.job_id not in seen:
            seen.add(state.job_id)
            views.append(_build_status_view(state, source="history", state_store=state_store))
    views.sort(key=lambda view: (view.state.updated_at_utc, view.state.job_id), reverse=True)
    return JobStatusListResult(jobs=tuple(views), history_total=history_total, history_truncated=limit is not None and history_total > len(history_states))


def get_job_status(state_store: JobStateStorePort, job_id: str) -> JobStatusView:
    """Return a single job's read-only status view or fail closed with job_not_found (I13)."""
    validated = validate_job_id(job_id)
    active = state_store.read_active_state(validated)
    if active is not None:
        return _build_status_view(active, source="active", state_store=state_store)
    hist = state_store.read_history_state(validated)
    if hist is not None:
        return _build_status_view(hist, source="history", state_store=state_store)
    raise domain.JobControlError(f"job '{validated}' not found", code="job_not_found", details={"job_id": validated})


def pause_job(
    job_id: str, *, state_store: JobStateStorePort, container_control: ContainerControlPort, clock: ClockPort, stop_timeout_s: int = 5
) -> PauseJobResult:
    """Atomically mark a Stage 1b job paused before stopping its Stage 1 containers (I14.1)."""
    validated = validate_job_id(job_id)
    state = _require_active_state(state_store, validated, terminal_code="job_not_pausable")
    if state.mode != "fetch" or state.stage not in PAUSABLE_STAGES:
        raise domain.JobControlError(
            f"job '{validated}' in mode '{state.mode}' stage '{state.stage.value}' cannot be paused",
            code="job_not_pausable", details={"job_id": validated, "mode": state.mode, "stage": state.stage.value},
        )
    job_dir = state_store.job_dir(validated)
    _lstat_real_dir(job_dir)
    _lstat_real_dir(job_dir / "meta-clean")
    promo.lstat_regular_file(job_dir / "meta-clean" / "job.torrent")
    _lstat_real_dir(job_dir / "dl")
    if state.stage == JobStage.PAUSED:
        os.chmod(job_dir, 0o700)
        return PauseJobResult(job_id=validated, state=state, already_paused=True, stopped_containers=())
    state_store.request_pause(validated)
    paused_state = replace(state, stage=JobStage.PAUSED, updated_at_utc=clock.now_utc().isoformat(), resumable=True, pid=None, speed_bps=None, eta_seconds=None)
    state_store.write_active_state(paused_state)
    stopped = tuple(container_control.stop_job_containers(validated, timeout_s=stop_timeout_s))
    os.chmod(job_dir, 0o700)
    return PauseJobResult(job_id=validated, state=paused_state, already_paused=False, stopped_containers=stopped)


def cancel_job(
    job_id: str, *, state_store: JobStateStorePort, container_control: ContainerControlPort, clock: ClockPort, stop_timeout_s: int = 5
) -> CancelJobResult:
    """Safely cancel a paused or stale non-promoting job under exclusive flock (I14.3)."""
    validated = validate_job_id(job_id)
    _require_active_state(state_store, validated)
    try:
        lock_handle = state_store.acquire_job_lock(validated)
    except domain.JobControlError as exc:
        if exc.code == "job_already_running":
            raise domain.JobControlError(f"job '{validated}' is currently running; pause it before cancelling", code="job_running", details={"job_id": validated}) from exc
        raise
    try:
        state = _require_active_state(state_store, validated)
        if state.stage == JobStage.PROMOTING:
            raise domain.JobControlError(f"job '{validated}' was interrupted during promotion and cannot be safely cancelled", code="job_promoting_ambiguous", details={"job_id": validated, "stage": state.stage.value})
        state_store.request_pause(validated)
        stopped = tuple(container_control.stop_job_containers(validated, timeout_s=stop_timeout_s))
        cancelled = replace(
            state, stage=JobStage.FAILED, updated_at_utc=clock.now_utc().isoformat(), resumable=False, pid=None,
            speed_bps=None, eta_seconds=None, error={"code": "job_cancelled", "message": f"job '{validated}' cancelled by user"},
        )
        state_store.write_history_state(cancelled)
        lock_handle.release()
        promo.safe_rmtree(state_store.job_dir(validated))
        return CancelJobResult(job_id=validated, state=cancelled, stopped_containers=stopped, removed_job_dir=True)
    finally:
        lock_handle.release()


def verify_resume_preconditions(
    job_id: str, *, state_store: JobStateStorePort, timeout_seconds: int | None = None, keep_quarantine_on_fail: bool | None = None
) -> ResumePreconditions:
    """Run zero-trust cryptographic, preflight, dl/ hygiene, and staging checks before resume (I15)."""
    validated = validate_job_id(job_id)
    state = _require_active_state(state_store, validated, terminal_code="job_not_resumable")
    if state.mode != "fetch" or state.stage not in RESUMABLE_STAGES or not state.resumable:
        raise domain.JobControlError(
            f"job '{validated}' in mode '{state.mode}' stage '{state.stage.value}' is not resumable",
            code="job_not_resumable", details={"job_id": validated, "mode": state.mode, "stage": state.stage.value, "resumable": state.resumable},
        )
    btih = validate_btih(state.btih)
    output_dir = _validate_output_dir(state.output_dir)
    if timeout_seconds is not None and (isinstance(timeout_seconds, bool) or timeout_seconds < 1):
        raise domain.JobControlError("timeout_seconds must be a positive integer", code="invalid_timeout")
    cfg = state.policy_snapshot.to_policy_config(timeout_seconds=timeout_seconds, keep_quarantine_on_fail=keep_quarantine_on_fail)
    job_dir = state_store.job_dir(validated)
    _lstat_real_dir(job_dir)
    _lstat_real_dir(job_dir / "meta-clean")
    minimal_torrent = job_dir / "meta-clean" / "job.torrent"
    raw_torrent = _read_regular_torrent_bytes(minimal_torrent, max_bytes=cfg.max_torrent_bytes)
    parsed = domain.parse_torrent_bytes(raw_torrent, max_bytes=cfg.max_torrent_bytes, max_depth=cfg.max_bencode_depth, max_items=cfg.max_bencode_items)
    preflight = domain.evaluate_preflight(parsed, cfg, expected_infohash_hex=btih)
    dl_dir = job_dir / "dl"
    _lstat_real_dir(dl_dir)
    dl_bytes = sum(st.st_size for _, _, st in promo.walk_regular_files_no_symlinks(dl_dir))
    budget = cfg.max_total_bytes + cfg.disk_watchdog_slack_bytes
    if dl_bytes > budget:
        raise domain.PromotionError(f"quarantine dl/ size {dl_bytes} exceeds budget {budget}", code="resume_dl_budget_exceeded", details={"dl_bytes": dl_bytes, "budget_bytes": budget})
    stage2a_dir = job_dir / "stage2a"
    if os.path.lexists(stage2a_dir):
        _lstat_real_dir(stage2a_dir)
        if os.path.lexists(stage2a_dir / "staging"):
            raise domain.PathSecurityError("unexpected pre-existing stage2a/staging directory on resume", code="resume_unexpected_staging")
    return ResumePreconditions(
        job_id=validated, job_dir=job_dir, minimal_torrent=minimal_torrent, dl_dir=dl_dir,
        output_dir=output_dir, state=state, policy=cfg, preflight=preflight, dl_bytes=dl_bytes,
    )


def resume_job(
    job_id: str, *, state_store: JobStateStorePort, container_control: ContainerControlPort, network_plane: NetworkPlanePort,
    downloader: DownloaderRuntimePort, sandbox: SandboxVerifierPort, clock: ClockPort,
    progress_reporter: ProgressReporterPort | None = None, timeout_seconds: int | None = None, keep_quarantine_on_fail: bool | None = None,
) -> PipelineResult:
    """Acquire exclusive flock, re-verify job artifacts, resume Stage 1b, and run shared Stage 2/promotion (I15)."""
    validated = validate_job_id(job_id)
    _require_active_state(state_store, validated, terminal_code="job_not_resumable")
    lock_handle = state_store.acquire_job_lock(validated)
    try:
        pre = verify_resume_preconditions(validated, state_store=state_store, timeout_seconds=timeout_seconds, keep_quarantine_on_fail=keep_quarantine_on_fail)
        container_control.stop_job_containers(validated)
        state_store.clear_pause_request(validated)
        resumed_state = replace(pre.state, policy_snapshot=PolicySnapshot.from_policy_config(pre.policy))
        tracker = JobTracker(
            job_id=validated, mode="fetch", output_dir=pre.output_dir, policy=pre.policy, clock=clock,
            state_store=state_store, progress_reporter=progress_reporter, btih=pre.preflight.infohash_hex,
            title=pre.state.title, initial_state=resumed_state, lock_handle=lock_handle,
        )
    except BaseException:
        lock_handle.release()
        if progress_reporter is not None:
            try:
                progress_reporter.close()
            except OSError:
                pass
        raise
    with lifecycle_scope(tracker, pre.job_dir, keep_on_fail=pre.policy.keep_quarantine_on_fail):
        netguard = network_plane.start_netguard(validated, pre.policy)
        netguard_stopped = False
        try:
            network_plane.verify_netguard_ready(netguard, float(pre.policy.metadata_timeout_seconds))
            try:
                run_stage1b_download(
                    job_id=validated, downloader=downloader, network_plane=network_plane, netguard=netguard,
                    minimal_torrent=pre.minimal_torrent, selected_indices=pre.preflight.selected_indices,
                    dl_dir=pre.dl_dir, policy=pre.policy, expected_total_bytes=pre.preflight.selected_total_bytes,
                    tracker=tracker, resume=True,
                )
            except domain.JobPausedError:
                netguard_stopped = True
                raise
        finally:
            if not netguard_stopped:
                network_plane.stop_netguard(netguard)
        return isolate_and_promote_fetched_files(
            job_id=validated, job_dir=pre.job_dir, dl_dir=pre.dl_dir, output_dir=pre.output_dir,
            preflight=pre.preflight, sandbox=sandbox, clock=clock, policy=pre.policy, tracker=tracker,
        )
