"""Pipeline orchestration use-cases: inspect_torrent, fetch_magnet, and verify_local."""

from __future__ import annotations

import json
import math
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from torrent_quarantine import domain
from torrent_quarantine.domain.models import JobMode
from torrent_quarantine.ports.runtime import DownloaderRuntimePort, NetworkPlanePort, SandboxVerifierPort
from torrent_quarantine.ports.state import JobStateStorePort, ProgressReporterPort
from torrent_quarantine.ports.system import ClockPort, IdGeneratorPort
from torrent_quarantine.services import promotion as promo
from torrent_quarantine.services.job_lifecycle import JobTracker, create_exclusive_output_dir, defer_interrupt_signals, ensure_target_dir_available, lifecycle_scope, resolve_target_output_dir, run_stage1b_download

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass(frozen=True)
class PipelineResult:
    """Result of a completed fetch_magnet or verify_local quarantine job."""

    job_id: str
    mode: JobMode
    report: domain.QuarantineReport
    promotion: promo.PromotionResult
    preflight: domain.PreflightDecision | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "job_id": self.job_id,
            "mode": self.mode,
            "promoted_paths": [str(path) for path in self.promotion.promoted_paths],
            "report_path": str(self.promotion.report_path),
            "report": self.report.to_dict(),
        }
        if self.preflight is not None:
            payload["preflight"] = self.preflight.to_dict()
        return payload


def _write_all_fd(fd: int, data: bytes) -> None:
    view, written = memoryview(data), 0
    while written < len(data):
        written += os.write(fd, view[written:])


def _read_regular_bytes(
    path: Path, *, max_bytes: int, error_cls: type[domain.TorrentQuarantineError], empty_code: str, too_large_code: str
) -> bytes:
    promo.lstat_regular_file(path)
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        raise domain.PathSecurityError(f"unable to open regular file '{path.name}': {exc}", code="path_open_failed") from exc
    chunks: list[bytes] = []
    total = 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise domain.PathSecurityError(f"non-regular file is forbidden: {path.name}", code="path_not_regular_file")
        while chunk := os.read(fd, min(promo.DEFAULT_CHUNK_BYTES, max_bytes - total + 1)):
            total += len(chunk)
            if total > max_bytes:
                raise error_cls(f"file '{path.name}' exceeds limit of {max_bytes} bytes", code=too_large_code)
            chunks.append(chunk)
    finally:
        os.close(fd)
    if total == 0:
        raise error_cls(f"file '{path.name}' is empty", code=empty_code)
    return b"".join(chunks)


def _write_regular_bytes(path: Path, payload: bytes, *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        _write_all_fd(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy_regular_file(source: Path, dest: Path, *, mode: int) -> None:
    promo.lstat_regular_file(source)
    dest.parent.mkdir(parents=True, exist_ok=True)
    src_fd = os.open(source, os.O_RDONLY | _O_NOFOLLOW)
    dst_fd: int | None = None
    try:
        if not stat.S_ISREG(os.fstat(src_fd).st_mode):
            raise domain.PathSecurityError(f"non-regular file is forbidden: {source.name}", code="path_not_regular_file")
        dst_fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, mode)
        os.fchmod(dst_fd, mode)
        while chunk := os.read(src_fd, promo.DEFAULT_CHUNK_BYTES):
            _write_all_fd(dst_fd, chunk)
        os.fsync(dst_fd)
    finally:
        os.close(src_fd)
        if dst_fd is not None:
            os.close(dst_fd)


def _create_job_dir(work_root: Path, job_id: str) -> Path:
    if work_root.exists():
        st = os.lstat(work_root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise domain.PathSecurityError("work_root must be a real directory", code="path_not_directory")
    else:
        work_root.mkdir(parents=True, exist_ok=True)
    job_dir = work_root / job_id
    try:
        os.mkdir(job_dir, 0o700)
        os.chmod(job_dir, 0o700)
    except FileExistsError as exc:
        raise domain.PromotionError(f"job directory already exists: {job_id}", code="job_dir_exists") from exc
    return job_dir


def _require_single_regular_torrent(meta_dir: Path) -> Path:
    with os.scandir(meta_dir) as it:
        entries = sorted(it, key=lambda entry: entry.name)
    if len(entries) != 1:
        raise domain.PreflightPolicyError(f"expected exactly 1 .torrent file in meta/, found {len(entries)}", code="meta_invalid_file_count", details={"count": len(entries)})
    candidate = meta_dir / entries[0].name
    promo.lstat_regular_file(candidate)
    if domain.extract_extension(entries[0].name) != ".torrent":
        raise domain.PreflightPolicyError(f"unexpected non-.torrent file in meta/: {entries[0].name}", code="meta_not_torrent_file", details={"filename": entries[0].name})
    return candidate


def _run_sandbox_phase(
    *,
    sandbox: SandboxVerifierPort,
    phase_job_id: str,
    mode: str,
    stage_dir: Path,
    raw_dir: Path,
    policy_toml: Path,
    state_dir: Path,
    mkv_names: Sequence[str],
    policy: domain.PolicyConfig,
    stage_code: str,
    stage_label: str,
) -> tuple[dict[str, tuple[str, int]], Mapping[str, Any]]:
    raw_hashes = promo.snapshot_directory_hashes(raw_dir)
    manifest = {
        "schema_version": domain.SCHEMA_VERSION,
        "job_id": phase_job_id,
        "mode": mode,
        "files": list(mkv_names),
        "policy": {
            "allow_bitmap_subs": policy.allow_bitmap_subs,
            "max_duration_seconds": policy.max_duration_seconds,
            "max_file_bytes": policy.max_file_bytes,
        },
    }
    _write_regular_bytes(stage_dir / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o444)
    result = sandbox.run_stage2(
        phase_job_id, stage_dir, policy_toml, state_dir, ("--mode", mode, "--manifest", "/workspace/manifest.json"), float(policy.timeout_seconds)
    )
    promo.verify_directory_hashes(raw_dir, raw_hashes)
    if not isinstance(result, Mapping) or result.get("ok") is not True:
        raise domain.MediaVerificationError(f"{stage_label} verification failed", code=stage_code, details={"stage": stage_label})
    files = result.get("files")
    if not isinstance(files, Mapping):
        raise domain.MediaVerificationError(f"{stage_label} worker response missing 'files' map", code=stage_code)
    return raw_hashes, files


def _sanitize_decode_probes(raw_probes: Any) -> tuple[float, ...]:
    if not isinstance(raw_probes, (list, tuple)):
        return ()
    return tuple(float(v) for v in raw_probes if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v))


def _check_file_size(rel_name: str, kind: str, size_bytes: int, policy: domain.PolicyConfig, *, for_download: bool) -> None:
    if size_bytes <= 0:
        if for_download:
            raise domain.PromotionError(f"downloaded file '{rel_name}' is empty", code="download_empty_file")
        raise (domain.MediaVerificationError if kind == "mkv" else domain.SubtitleVerificationError)(f"local file '{rel_name}' is empty")
    if size_bytes > policy.max_file_bytes:
        if for_download:
            raise domain.PromotionError(f"downloaded file '{rel_name}' exceeds max_file_bytes", code="download_file_too_large")
        raise domain.PreflightPolicyError(f"local file '{rel_name}' exceeds max_file_bytes", code="preflight_max_file_bytes_exceeded")
    if kind == "srt" and size_bytes > policy.max_srt_bytes:
        raise domain.SubtitleVerificationError(f"SRT file '{rel_name}' exceeds max_srt_bytes", code="srt_too_large")


def _process_srt_files(
    srt_items: Sequence[tuple[str, Path]], srt_clean_dir: Path, policy: domain.PolicyConfig
) -> tuple[list[promo.PromotionItem], list[domain.FileReportEntry]]:
    promotion_items: list[promo.PromotionItem] = []
    report_entries: list[domain.FileReportEntry] = []
    for promoted_name, raw_path in srt_items:
        raw_sha256, raw_size = promo.compute_file_sha256(raw_path)
        raw_bytes = _read_regular_bytes(
            raw_path, max_bytes=policy.max_srt_bytes, error_cls=domain.SubtitleVerificationError, empty_code="srt_empty", too_large_code="srt_too_large"
        )
        clean_path = srt_clean_dir / promoted_name
        _write_regular_bytes(clean_path, domain.sanitize_srt_bytes(raw_bytes, max_bytes=policy.max_srt_bytes), mode=0o644)
        clean_sha256, clean_size = promo.compute_file_sha256(clean_path)
        promotion_items.append(promo.PromotionItem(source_path=clean_path, promoted_filename=promoted_name))
        report_entries.append(
            domain.FileReportEntry(
                kind="srt", promoted_filename=promoted_name, raw_sha256=raw_sha256, clean_sha256=clean_sha256,
                raw_size_bytes=raw_size, clean_size_bytes=clean_size,
            )
        )
    return promotion_items, report_entries


def _process_mkv_files(
    job_id: str, job_dir: Path, mkv_names: Sequence[str], sandbox: SandboxVerifierPort, policy: domain.PolicyConfig,
    tracker: JobTracker | None = None,
) -> tuple[list[promo.PromotionItem], list[domain.FileReportEntry]]:
    stage2a_dir, stage2b_dir = job_dir / "stage2a", job_dir / "stage2b"
    stage2a_raw_dir, stage2a_staging_dir, stage2b_raw_dir = stage2a_dir / "raw", stage2a_dir / "staging", stage2b_dir / "raw"
    stage2a_staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(stage2a_staging_dir, 0o755)
    stage2b_raw_dir.mkdir(parents=True, exist_ok=True)
    policy_toml = promo.write_sandbox_policy_toml(job_dir / "policy.toml", (stage2a_dir, stage2b_dir), policy)
    for name in mkv_names:
        os.chmod(stage2a_raw_dir / name, 0o444)

    if tracker is not None:
        tracker.start_stage2a(len(mkv_names))
    raw_2a_hashes, stage2a_files = _run_sandbox_phase(
        sandbox=sandbox, phase_job_id=f"{job_id}-2a", mode="remux", stage_dir=stage2a_dir, raw_dir=stage2a_raw_dir,
        policy_toml=policy_toml, state_dir=job_dir / "sandbox-state-2a", mkv_names=mkv_names, policy=policy,
        stage_code="stage2a_remux_failed", stage_label="Stage 2a",
    )
    staged_map = promo.validate_mkv_staging_dir(stage2a_staging_dir, mkv_names, max_file_bytes=policy.max_file_bytes)
    for name in mkv_names:
        _copy_regular_file(staged_map[name][0], stage2b_raw_dir / name, mode=0o444)

    if tracker is not None:
        tracker.start_stage2b(len(mkv_names))
    raw_2b_hashes, stage2b_files = _run_sandbox_phase(
        sandbox=sandbox, phase_job_id=f"{job_id}-2b", mode="audit", stage_dir=stage2b_dir, raw_dir=stage2b_raw_dir,
        policy_toml=policy_toml, state_dir=job_dir / "sandbox-state-2b", mkv_names=mkv_names, policy=policy,
        stage_code="stage2b_audit_failed", stage_label="Stage 2b",
    )

    promotion_items: list[promo.PromotionItem] = []
    report_entries: list[domain.FileReportEntry] = []
    for name in mkv_names:
        audit_entry = stage2b_files.get(name)
        if not isinstance(audit_entry, Mapping) or audit_entry.get("ok") is not True:
            raise domain.MediaVerificationError(f"Stage 2b post-CDR audit failed for '{name}'", code="stage2b_audit_failed", details={"filename": name})
        remux_entry = stage2a_files.get(name)
        if not isinstance(remux_entry, Mapping) or remux_entry.get("ok") is not True:
            raise domain.MediaVerificationError(f"Stage 2a remux metadata failed for '{name}'", code="stage2a_remux_failed", details={"filename": name})
        raw_sha256, raw_size = raw_2a_hashes[name]
        clean_sha256, clean_size = raw_2b_hashes[name]
        raw_stripped, raw_converted = remux_entry.get("stripped_streams", ()), remux_entry.get("converted_subtitles", ())
        promotion_items.append(promo.PromotionItem(source_path=stage2b_raw_dir / name, promoted_filename=name))
        report_entries.append(
            domain.FileReportEntry(
                kind="mkv", promoted_filename=name, raw_sha256=raw_sha256, clean_sha256=clean_sha256,
                raw_size_bytes=raw_size, clean_size_bytes=clean_size,
                stripped_streams=promo.sanitize_worker_strings(raw_stripped) if isinstance(raw_stripped, (list, tuple)) else (),
                converted_subtitles=promo.sanitize_worker_strings(raw_converted) if isinstance(raw_converted, (list, tuple)) else (),
                decode_probes=_sanitize_decode_probes(remux_entry.get("decode_probes", ())),
            )
        )
    return promotion_items, report_entries


def _run_stage2_and_promote(
    *, job_id: str, mode: JobMode, job_dir: Path, output_dir: Path, mkv_names: Sequence[str],
    srt_items: Sequence[tuple[str, Path]], sandbox: SandboxVerifierPort, clock: ClockPort,
    policy: domain.PolicyConfig, preflight: domain.PreflightDecision | None, tracker: JobTracker | None = None,
) -> PipelineResult:
    promotion_items: list[promo.PromotionItem] = []
    report_entries: list[domain.FileReportEntry] = []
    if srt_items:
        srt_promos, srt_reports = _process_srt_files(srt_items, job_dir / "srt-clean", policy)
        promotion_items.extend(srt_promos)
        report_entries.extend(srt_reports)
    if mkv_names:
        mkv_promos, mkv_reports = _process_mkv_files(job_id, job_dir, mkv_names, sandbox, policy, tracker=tracker)
        promotion_items.extend(mkv_promos)
        report_entries.extend(mkv_reports)

    report = domain.QuarantineReport(
        schema_version=domain.SCHEMA_VERSION, job_id=job_id, mode=mode, created_at_utc=clock.now_utc().isoformat(),
        policy=policy.to_dict(), files=tuple(report_entries), preflight=preflight.to_dict() if preflight is not None else None,
    )
    if tracker is not None:
        tracker.start_promoting(len(promotion_items))
    with defer_interrupt_signals():
        create_exclusive_output_dir(output_dir)
        try:
            promotion_result = promo.promote_files_atomically(promotion_items, output_dir, job_id, report)
        except BaseException:
            try:
                os.rmdir(output_dir)
            except OSError:
                pass  # allow-silent-except: best-effort cleanup of empty exclusive dir on promotion failure
            raise
    if tracker is not None:
        tracker.record_completed(promotion_result.report_path, promotion_result.promoted_paths)
    return PipelineResult(job_id=job_id, mode=mode, report=report, promotion=promotion_result, preflight=preflight)


def isolate_and_promote_fetched_files(
    *, job_id: str, job_dir: Path, dl_dir: Path, output_dir: Path, preflight: domain.PreflightDecision,
    sandbox: SandboxVerifierPort, clock: ClockPort, policy: domain.PolicyConfig, tracker: JobTracker | None = None,
) -> PipelineResult:
    """Move only preflight-approved files out of dl/, wipe dl/, run Stage 2a/2b/SRT, and promote atomically."""
    stage2a_raw_dir, srt_raw_dir = job_dir / "stage2a" / "raw", job_dir / "srt-raw"
    stage2a_raw_dir.mkdir(parents=True, exist_ok=True)
    srt_raw_dir.mkdir(parents=True, exist_ok=True)
    mkv_names: list[str] = []
    srt_items: list[tuple[str, Path]] = []
    total_actual_bytes = 0
    for entry in preflight.selected_files:
        assert entry.promoted_name is not None
        src_path, st = promo.verify_regular_file_no_symlinks(dl_dir, entry.rel_path)
        _check_file_size(entry.rel_path, entry.kind, st.st_size, policy, for_download=True)
        total_actual_bytes += st.st_size
        if total_actual_bytes > policy.max_total_bytes:
            raise domain.PromotionError("downloaded total bytes exceed max_total_bytes", code="download_total_too_large")
        if entry.kind == "mkv":
            os.replace(src_path, stage2a_raw_dir / entry.promoted_name)
            mkv_names.append(entry.promoted_name)
        else:
            dst = srt_raw_dir / entry.promoted_name
            os.replace(src_path, dst)
            srt_items.append((entry.promoted_name, dst))
    promo.safe_rmtree(dl_dir)
    return _run_stage2_and_promote(
        job_id=job_id, mode="fetch", job_dir=job_dir, output_dir=output_dir, mkv_names=mkv_names,
        srt_items=srt_items, sandbox=sandbox, clock=clock, policy=policy, preflight=preflight, tracker=tracker,
    )


def inspect_torrent(
    torrent_path: Path, *, policy: domain.PolicyConfig | None = None, expected_infohash_hex: str | None = None
) -> domain.PreflightDecision:
    """Parse a local .torrent file with strict bencode caps and run the preflight policy gate."""
    cfg = policy if policy is not None else domain.PolicyConfig()
    raw_bytes = _read_regular_bytes(
        torrent_path, max_bytes=cfg.max_torrent_bytes, error_cls=domain.BencodeError, empty_code="bencode_empty", too_large_code="bencode_size_exceeded"
    )
    parsed = domain.parse_torrent_bytes(raw_bytes, max_bytes=cfg.max_torrent_bytes, max_depth=cfg.max_bencode_depth, max_items=cfg.max_bencode_items)
    return domain.evaluate_preflight(parsed, cfg, expected_infohash_hex=expected_infohash_hex)


def fetch_magnet(
    magnet_uri: str, output_dir: Path, *, work_root: Path, network_plane: NetworkPlanePort,
    downloader: DownloaderRuntimePort, sandbox: SandboxVerifierPort, clock: ClockPort,
    id_generator: IdGeneratorPort, policy: domain.PolicyConfig | None = None,
    state_store: JobStateStorePort | None = None, progress_reporter: ProgressReporterPort | None = None,
    output_name: str | None = None, confirm_preflight: Callable[[domain.PreflightDecision, Path], bool] | None = None,
) -> PipelineResult:
    """Execute the full two-stage quarantined magnet download, CDR, audit, and promotion pipeline."""
    cfg = policy if policy is not None else domain.PolicyConfig()
    parsed_magnet = domain.parse_magnet(magnet_uri)
    explicit_target = resolve_target_output_dir(output_dir, output_name, strict=True) if output_name is not None else None
    job_id = id_generator.new_job_id()
    job_dir = _create_job_dir(work_root, job_id)
    tracker = JobTracker(
        job_id=job_id, mode="fetch", output_dir=explicit_target or output_dir, policy=cfg, clock=clock,
        state_store=state_store, progress_reporter=progress_reporter,
        btih=parsed_magnet.infohash_hex, title=parsed_magnet.display_name,
    )
    with lifecycle_scope(tracker, job_dir, keep_on_fail=cfg.keep_quarantine_on_fail):
        meta_dir, meta_clean_dir, dl_dir = job_dir / "meta", job_dir / "meta-clean", job_dir / "dl"
        for subdir in (meta_dir, meta_clean_dir, dl_dir):
            subdir.mkdir(mode=0o755)
        tracker.start_fetching_metadata(btih=parsed_magnet.infohash_hex, title=parsed_magnet.display_name)
        netguard_1a = network_plane.start_netguard(job_id, cfg)
        try:
            network_plane.verify_netguard_ready(netguard_1a, float(cfg.metadata_timeout_seconds))
            downloader.fetch_metadata(job_id, parsed_magnet.canonical_uri, meta_dir, netguard_1a, cfg)
        finally:
            network_plane.stop_netguard(netguard_1a)
        torrent_path = _require_single_regular_torrent(meta_dir)
        raw_torrent = _read_regular_bytes(
            torrent_path, max_bytes=cfg.max_torrent_bytes, error_cls=domain.BencodeError, empty_code="bencode_empty", too_large_code="bencode_size_exceeded"
        )
        parsed_torrent = domain.parse_torrent_bytes(
            raw_torrent, max_bytes=cfg.max_torrent_bytes, max_depth=cfg.max_bencode_depth, max_items=cfg.max_bencode_items
        )
        preflight = domain.evaluate_preflight(parsed_torrent, cfg, expected_infohash_hex=parsed_magnet.infohash_hex)
        if explicit_target is not None:
            ensure_target_dir_available(explicit_target)
            target_output_dir = explicit_target
        else:
            target_output_dir = resolve_target_output_dir(output_dir, preflight.torrent_name, strip_media_ext=True, strict=False)
        tracker.record_preflight(preflight, output_dir=target_output_dir)
        if confirm_preflight is not None and not confirm_preflight(preflight, target_output_dir):
            raise domain.JobControlError("download aborted by user after preflight review", code="preflight_declined", details={"job_id": job_id, "infohash_hex": preflight.infohash_hex})
        trackers = domain.collect_torrent_trackers(parsed_magnet.trackers, parsed_torrent)
        minimal_bytes = domain.build_minimal_torrent(
            parsed_torrent.raw_info_bytes, announce_list=trackers,
            max_bytes=cfg.max_torrent_bytes, max_depth=cfg.max_bencode_depth, max_items=cfg.max_bencode_items,
        )
        minimal_torrent = meta_clean_dir / "job.torrent"
        _write_regular_bytes(minimal_torrent, minimal_bytes, mode=0o444)
        netguard_1b = network_plane.start_netguard(job_id, cfg)
        netguard_stopped = False
        try:
            network_plane.verify_netguard_ready(netguard_1b, float(cfg.metadata_timeout_seconds))
            try:
                run_stage1b_download(
                    job_id=job_id, downloader=downloader, network_plane=network_plane, netguard=netguard_1b,
                    minimal_torrent=minimal_torrent, selected_indices=preflight.selected_indices,
                    dl_dir=dl_dir, policy=cfg, expected_total_bytes=preflight.selected_total_bytes, tracker=tracker,
                )
            except domain.JobPausedError:
                netguard_stopped = True
                raise
        finally:
            if not netguard_stopped:
                network_plane.stop_netguard(netguard_1b)
        return isolate_and_promote_fetched_files(
            job_id=job_id, job_dir=job_dir, dl_dir=dl_dir, output_dir=target_output_dir,
            preflight=preflight, sandbox=sandbox, clock=clock, policy=cfg, tracker=tracker,
        )


def _collect_local_inputs(input_path: Path, policy: domain.PolicyConfig) -> list[tuple[str, str, Path]]:
    try:
        st = os.lstat(input_path)
    except FileNotFoundError as exc:
        raise domain.PathSecurityError(f"input path does not exist: {input_path.name}", code="path_not_found") from exc
    if stat.S_ISLNK(st.st_mode):
        raise domain.PathSecurityError(f"symlink input is forbidden: {input_path.name}", code="path_symlink_forbidden")
    if stat.S_ISREG(st.st_mode):
        raw_items = [(input_path.name, input_path, st)]
    elif stat.S_ISDIR(st.st_mode):
        raw_items = promo.walk_regular_files_no_symlinks(input_path)
        if not raw_items:
            raise domain.PreflightPolicyError("local input directory contains no files", code="verify_local_empty_input")
    else:
        raise domain.PathSecurityError(f"non-regular input is forbidden: {input_path.name}", code="path_not_regular_file")

    if len(raw_items) > policy.max_files:
        raise domain.PreflightPolicyError(f"local input count {len(raw_items)} exceeds max_files {policy.max_files}", code="preflight_max_files_exceeded")

    total_bytes = 0
    classified: list[tuple[str, str, Path]] = []
    for rel_name, path, file_st in raw_items:
        ext = domain.extract_extension(rel_name)
        if ext not in {".mkv", ".srt"}:
            raise domain.PreflightPolicyError(f"unsupported local file extension '{ext or '<none>'}': {rel_name}", code="verify_local_unsupported_file")
        kind = "mkv" if ext == ".mkv" else "srt"
        _check_file_size(rel_name, kind, file_st.st_size, policy, for_download=False)
        total_bytes += file_st.st_size
        if total_bytes > policy.max_total_bytes:
            raise domain.PreflightPolicyError("local input total size exceeds max_total_bytes", code="preflight_max_total_bytes_exceeded")
        classified.append((kind, rel_name, path))
    return classified


def verify_local(
    input_path: Path, output_dir: Path, *, work_root: Path, sandbox: SandboxVerifierPort,
    clock: ClockPort, id_generator: IdGeneratorPort, policy: domain.PolicyConfig | None = None,
    state_store: JobStateStorePort | None = None, progress_reporter: ProgressReporterPort | None = None,
    output_name: str | None = None,
) -> PipelineResult:
    """Copy local untrusted .mkv/.srt files without mutation, run CDR + audit, and promote atomically."""
    cfg = policy if policy is not None else domain.PolicyConfig()
    collected = _collect_local_inputs(input_path, cfg)
    is_reg = stat.S_ISREG(os.lstat(input_path).st_mode)
    target_output_dir = resolve_target_output_dir(output_dir, output_name, strict=True) if output_name is not None else resolve_target_output_dir(output_dir, input_path.name, strip_media_ext=is_reg, strict=False)
    promoted_names = domain.disambiguate_flat_filenames([rel_name for _, rel_name, _ in collected])
    job_id = id_generator.new_job_id()
    job_dir = _create_job_dir(work_root, job_id)
    tracker = JobTracker(
        job_id=job_id, mode="verify-local", output_dir=target_output_dir, policy=cfg, clock=clock,
        state_store=state_store, progress_reporter=progress_reporter, title=input_path.name,
    )
    with lifecycle_scope(tracker, job_dir, keep_on_fail=cfg.keep_quarantine_on_fail):
        stage2a_raw_dir, srt_raw_dir = job_dir / "stage2a" / "raw", job_dir / "srt-raw"
        mkv_names, srt_items = [], []
        for (kind, _, src_path), promoted_name in zip(collected, promoted_names, strict=True):
            if kind == "mkv":
                _copy_regular_file(src_path, stage2a_raw_dir / promoted_name, mode=0o444)
                mkv_names.append(promoted_name)
            else:
                dst = srt_raw_dir / promoted_name
                _copy_regular_file(src_path, dst, mode=0o600)
                srt_items.append((promoted_name, dst))
        return _run_stage2_and_promote(
            job_id=job_id, mode="verify-local", job_dir=job_dir, output_dir=target_output_dir,
            mkv_names=mkv_names, srt_items=srt_items, sandbox=sandbox, clock=clock, policy=cfg, preflight=None, tracker=tracker,
        )
