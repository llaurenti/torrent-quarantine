"""Live container verification probe orchestrator (Q1..Q5 + optional live magnet)."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from torrent_quarantine import domain
from torrent_quarantine.ports.runtime import DownloaderRuntimePort, NetworkPlanePort, SandboxVerifierPort
from torrent_quarantine.ports.system import ClockPort, IdGeneratorPort
from torrent_quarantine.services import pipeline
from torrent_quarantine.services import promotion as promo

_CLEAN_SRT_BYTES = b"1\n00:00:00,000 --> 00:00:01,500\nClean subtitle line.\n"
_BAD_SRT_BYTES = b"1\n00:00:00,000 --> 00:00:01,500\nEvil\x00\xe2\x80\xaeLine\n"
_BAD_MKV_BYTES = b"NOT_AN_EBML_MATROSKA_FILE"
_VALID_EBML_STUB = domain.EBML_MAGIC + b"\x9f\x42\x86\x81\x01TAMPER_PROBE_STUB"
_PUBLIC_CONTROL_TARGET = ("1.1.1.1", 443)


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of a single live verification probe (Q1..Q5 or LIVE)."""

    id: str
    name: str
    passed: bool
    details: dict[str, Any]
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"id": self.id, "name": self.name, "passed": self.passed, "details": dict(self.details)}
        if self.error is not None:
            payload["error"] = dict(self.error)
        return payload


@dataclass(frozen=True)
class VerifySuiteResult:
    """Aggregate result of running the live verification suite."""

    passed: int
    failed: int
    probes: tuple[ProbeResult, ...]

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "passed": self.passed, "failed": self.failed, "probes": [p.to_dict() for p in self.probes]}


def _detect_rfc1918_host_ip() -> str | None:
    """Best-effort detection of host RFC1918 IPv4 address for Q1 negative control."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        local_ip = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    try:
        addr = ipaddress.IPv4Address(local_ip)
    except ValueError:
        return None
    if addr.is_private and not addr.is_loopback and not addr.is_link_local:
        return local_ip
    return None


def _build_suspicious_torrent_bytes() -> bytes:
    """Build a valid v1 multi-file .torrent containing an .mkv and a suspicious .exe sibling."""
    info: dict[bytes, Any] = {
        b"files": [
            {b"length": 1024, b"path": [b"movie.mkv"]},
            {b"length": 256, b"path": [b"installer.exe"]},
        ],
        b"name": b"VerifyProbeRelease",
        b"piece length": 16384,
        b"pieces": b"\x00" * 20,
    }
    return domain.bencode({b"announce": b"https://tracker.example/announce", b"info": info})


class _TamperingSandboxProxy:
    """Sandbox wrapper that mutates raw input bytes mid-Stage-2a to prove host SHA-256 rejection."""

    def __init__(self, target_filename: str) -> None:
        self._target_filename = target_filename

    def run_stage2(
        self, job_id: str, stage_dir: Path, policy_toml: Path, state_dir: Path, args: Sequence[str], timeout_s: float
    ) -> dict[str, Any]:
        raw_file = stage_dir / "raw" / self._target_filename
        os.chmod(raw_file, 0o644)
        raw_file.write_bytes(_VALID_EBML_STUB + b"TAMPERED")
        os.chmod(raw_file, 0o444)
        return {"schema_version": domain.SCHEMA_VERSION, "job_id": job_id, "mode": "remux", "ok": True, "files": {self._target_filename: {"ok": True}}}


def _generate_fixture_in_sandbox(
    *, job_id: str, kind: str, output_filename: str, work_dir: Path, sandbox: SandboxVerifierPort, policy: domain.PolicyConfig, timeout_s: float
) -> Path:
    stage_dir, state_dir = work_dir / f"gen-{kind}-stage", work_dir / f"gen-{kind}-state"
    stage_dir.mkdir(parents=True, exist_ok=True)
    policy_toml = promo.write_sandbox_policy_toml(work_dir / f"gen-{kind}-policy.toml", stage_dir, policy)
    res = sandbox.run_stage2(
        job_id, stage_dir, policy_toml, state_dir, ("--mode", "generate-fixture", "--kind", kind, "--output", f"/workspace/{output_filename}"), timeout_s
    )
    if not isinstance(res, Mapping) or res.get("ok") is not True:
        raise domain.MediaVerificationError(f"synthetic {kind} MKV fixture generation failed", code="verify_fixture_failed")
    fixture_path = stage_dir / output_filename
    promo.lstat_regular_file(fixture_path)
    return fixture_path


def _probe_q1_netguard(
    *, network_plane: NetworkPlanePort, id_generator: IdGeneratorPort, policy: domain.PolicyConfig, timeout_s: float
) -> dict[str, Any]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        ephemeral_port = int(listener.getsockname()[1])
        blocked_targets: list[tuple[str, int]] = [
            ("127.0.0.1", ephemeral_port), ("10.0.0.1", 80), ("192.168.0.1", 80), ("169.254.169.254", 80)
        ]
        host_lan_ip = _detect_rfc1918_host_ip()
        if host_lan_ip is not None and host_lan_ip not in {"10.0.0.1", "192.168.0.1"}:
            blocked_targets.append((host_lan_ip, 80))

        handle = network_plane.start_netguard(id_generator.new_job_id(), policy)
        try:
            network_plane.verify_netguard_ready(handle, min(30.0, timeout_s))
            result = network_plane.probe_netguard_isolation(handle, blocked_targets, _PUBLIC_CONTROL_TARGET, timeout_s)
        finally:
            network_plane.stop_netguard(handle)
    finally:
        listener.close()

    if not isinstance(result, Mapping) or result.get("ok") is not True:
        raise domain.ContainerRuntimeError(
            "Q1 net-guard isolation probe failed", code="q1_netguard_failed", details={"probe": dict(result) if isinstance(result, Mapping) else {}}
        )
    if result.get("nft_flush_denied") is not True:
        raise domain.ContainerRuntimeError("Q1 privilege drop check failed: nft flush was not denied", code="q1_nft_flush_not_denied")
    allowed_info = result.get("allowed_target")
    if not isinstance(allowed_info, Mapping) or allowed_info.get("reachable") is not True:
        raise domain.ContainerRuntimeError("Q1 positive public control failed", code="q1_public_control_failed")
    blocked_entries = result.get("blocked_targets")
    if not isinstance(blocked_entries, list) or len(blocked_entries) < len(blocked_targets):
        raise domain.ContainerRuntimeError("Q1 blocked target results incomplete", code="q1_blocked_incomplete")
    if not all(isinstance(entry, Mapping) and entry.get("blocked") is True for entry in blocked_entries):
        raise domain.ContainerRuntimeError("Q1 negative control target was reachable", code="q1_negative_control_breach")
    return {"ephemeral_loopback_port": ephemeral_port, "blocked_count": len(blocked_entries), "nft_flush_denied": True, "allowed_reachable": True}


def _probe_q2_sandbox_and_tamper(
    *,
    suite_root: Path,
    sandbox: SandboxVerifierPort,
    clock: ClockPort,
    id_generator: IdGeneratorPort,
    policy: domain.PolicyConfig,
    timeout_s: float,
) -> dict[str, Any]:
    q2_dir = suite_root / "q2"
    stage_dir, state_dir = q2_dir / "stage", q2_dir / "state"
    stage_dir.mkdir(parents=True, exist_ok=True)
    policy_toml = promo.write_sandbox_policy_toml(q2_dir / "policy.toml", stage_dir, policy)
    probe_job = f"{id_generator.new_job_id()}-q2"
    probe_res = sandbox.run_stage2(probe_job, stage_dir, policy_toml, state_dir, ("--mode", "sandbox-probe"), timeout_s)
    if not isinstance(probe_res, Mapping) or probe_res.get("ok") is not True:
        raise domain.SandboxError("Q2 offline sandbox probe failed", code="q2_sandbox_probe_failed")
    if probe_res.get("opt_tq_readonly") is not True:
        raise domain.SandboxError("Q2 /opt/tq was writable inside Stage 2 sandbox", code="q2_opt_tq_writable")
    routes = probe_res.get("non_loopback_routes")
    if not isinstance(routes, list) or len(routes) != 0:
        raise domain.SandboxError("Q2 Stage 2 sandbox exposed non-loopback routes", code="q2_network_not_isolated", details={"routes": routes})

    tamper_src = q2_dir / "tamper-in" / "tamper.mkv"
    tamper_out = q2_dir / "tamper-out"
    tamper_work = q2_dir / "tamper-work"
    tamper_src.parent.mkdir(parents=True, exist_ok=True)
    tamper_out.mkdir(parents=True, exist_ok=True)
    tamper_src.write_bytes(_VALID_EBML_STUB)

    tamper_rejected = False
    try:
        pipeline.verify_local(
            tamper_src,
            tamper_out,
            work_root=tamper_work,
            sandbox=_TamperingSandboxProxy("tamper.mkv"),
            clock=clock,
            id_generator=id_generator,
            policy=policy,
        )
    except domain.PromotionError as exc:
        if exc.code != "raw_input_tampered":
            raise domain.PromotionError(f"Q2 expected raw_input_tampered, got {exc.code}", code="q2_tamper_wrong_error") from exc
        tamper_rejected = True
    if not tamper_rejected:
        raise domain.PromotionError("Q2 raw tampering was not rejected by host SHA-256 check", code="q2_tamper_not_rejected")
    if list(tamper_out.iterdir()):
        raise domain.PromotionError("Q2 tampered job promoted files to output directory", code="q2_tamper_promoted")
    return {"non_loopback_routes": 0, "opt_tq_readonly": True, "raw_tamper_rejected": True}


def _probe_q3_clean_cdr(
    *,
    suite_root: Path,
    sandbox: SandboxVerifierPort,
    clock: ClockPort,
    id_generator: IdGeneratorPort,
    policy: domain.PolicyConfig,
    timeout_s: float,
) -> dict[str, Any]:
    q3_dir = suite_root / "q3"
    q3_in, q3_out, q3_work = q3_dir / "in", q3_dir / "out", q3_dir / "work"
    q3_in.mkdir(parents=True, exist_ok=True)
    clean_mkv = _generate_fixture_in_sandbox(
        job_id=f"{id_generator.new_job_id()}-q3g",
        kind="clean",
        output_filename="clean.mkv",
        work_dir=q3_dir,
        sandbox=sandbox,
        policy=policy,
        timeout_s=timeout_s,
    )
    shutil.copyfile(clean_mkv, q3_in / "clean.mkv")
    (q3_in / "clean.srt").write_bytes(_CLEAN_SRT_BYTES)

    res = pipeline.verify_local(q3_in, q3_out, work_root=q3_work, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=policy)
    promoted_names = sorted(p.name for p in res.promotion.promoted_paths)
    if promoted_names != ["clean.mkv", "clean.srt"]:
        raise domain.PromotionError(f"Q3 unexpected promoted files: {promoted_names}", code="q3_promoted_mismatch")
    for path in res.promotion.promoted_paths:
        if stat.S_IMODE(os.lstat(path).st_mode) != 0o644:
            raise domain.PromotionError(f"Q3 promoted file '{path.name}' mode is not 0644", code="q3_mode_mismatch")
    report_data = json.loads(res.promotion.report_path.read_text(encoding="utf-8"))
    if report_data.get("schema_version") != domain.SCHEMA_VERSION:
        raise domain.PromotionError("Q3 quarantine report schema_version mismatch", code="q3_report_invalid")
    if (q3_work / res.job_id).exists():
        raise domain.PromotionError("Q3 job directory was not cleaned up after success", code="q3_job_dir_leaked")
    return {"promoted_files": promoted_names, "report_schema_version": report_data["schema_version"], "job_dir_wiped": True}


def _probe_q4_weaponized_cdr(
    *,
    suite_root: Path,
    sandbox: SandboxVerifierPort,
    clock: ClockPort,
    id_generator: IdGeneratorPort,
    policy: domain.PolicyConfig,
    timeout_s: float,
) -> dict[str, Any]:
    q4_dir = suite_root / "q4"
    q4_out, q4_work = q4_dir / "out", q4_dir / "work"
    weaponized_mkv = _generate_fixture_in_sandbox(
        job_id=f"{id_generator.new_job_id()}-q4g",
        kind="weaponized",
        output_filename="weaponized.mkv",
        work_dir=q4_dir,
        sandbox=sandbox,
        policy=policy,
        timeout_s=timeout_s,
    )
    res = pipeline.verify_local(weaponized_mkv, q4_out, work_root=q4_work, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=policy)
    promoted_mkv = res.promotion.promoted_paths[0]
    promo.lstat_regular_file(promoted_mkv)
    if not res.report.files:
        raise domain.MediaVerificationError("Q4 report missing MKV entry", code="q4_report_missing")
    entry = res.report.files[0]
    if not any("ass->srt" in conv for conv in entry.converted_subtitles):
        raise domain.MediaVerificationError("Q4 weaponized ASS subtitle was not converted to SRT", code="q4_ass_not_converted")
    if not entry.stripped_streams:
        raise domain.MediaVerificationError("Q4 weaponized attachments/cover-art were not stripped", code="q4_streams_not_stripped")

    # Independent post-promotion Stage 2b audit over the promoted clean MKV.
    audit_stage = q4_dir / "post-audit-stage"
    audit_raw = audit_stage / "raw"
    audit_raw.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(promoted_mkv, audit_raw / "weaponized.mkv")
    os.chmod(audit_raw / "weaponized.mkv", 0o444)
    manifest = {
        "schema_version": domain.SCHEMA_VERSION,
        "job_id": f"{id_generator.new_job_id()}-q4a",
        "mode": "audit",
        "files": ["weaponized.mkv"],
        "policy": {
            "allow_bitmap_subs": policy.allow_bitmap_subs,
            "max_duration_seconds": policy.max_duration_seconds,
            "max_file_bytes": policy.max_file_bytes,
        },
    }
    (audit_stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(audit_stage / "manifest.json", 0o444)
    policy_toml = promo.write_sandbox_policy_toml(q4_dir / "post-audit-policy.toml", audit_stage, policy)
    audit_res = sandbox.run_stage2(
        manifest["job_id"], audit_stage, policy_toml, q4_dir / "post-audit-state", ("--mode", "audit", "--manifest", "/workspace/manifest.json"), timeout_s
    )
    if not isinstance(audit_res, Mapping) or audit_res.get("ok") is not True:
        raise domain.MediaVerificationError("Q4 independent post-CDR audit failed", code="q4_post_audit_failed")
    file_audit = audit_res.get("files", {}).get("weaponized.mkv") if isinstance(audit_res.get("files"), Mapping) else None
    if not isinstance(file_audit, Mapping) or file_audit.get("ok") is not True or file_audit.get("chapter_count", 0) != 0:
        raise domain.MediaVerificationError("Q4 promoted MKV failed clean post-audit assertions", code="q4_post_audit_failed")
    return {
        "converted_subtitles": list(entry.converted_subtitles),
        "stripped_streams": list(entry.stripped_streams),
        "post_audit_ok": True,
    }


def _probe_q5_negative_rejections(
    *,
    suite_root: Path,
    sandbox: SandboxVerifierPort,
    clock: ClockPort,
    id_generator: IdGeneratorPort,
    policy: domain.PolicyConfig,
) -> dict[str, Any]:
    q5_dir = suite_root / "q5"
    bad_mkv = q5_dir / "in-mkv" / "bad.mkv"
    bad_mkv_out, bad_mkv_work = q5_dir / "out-mkv", q5_dir / "work-mkv"
    bad_mkv.parent.mkdir(parents=True, exist_ok=True)
    bad_mkv_out.mkdir(parents=True, exist_ok=True)
    bad_mkv.write_bytes(_BAD_MKV_BYTES)
    mkv_rejected = False
    try:
        pipeline.verify_local(bad_mkv, bad_mkv_out, work_root=bad_mkv_work, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=policy)
    except domain.TorrentQuarantineError:
        mkv_rejected = True
    if not mkv_rejected or list(bad_mkv_out.iterdir()) or (bad_mkv_work.exists() and list(bad_mkv_work.iterdir())):
        raise domain.MediaVerificationError("Q5 bad MKV was not rejected cleanly", code="q5_bad_mkv_failed")

    bad_srt = q5_dir / "in-srt" / "bad.srt"
    bad_srt_out, bad_srt_work = q5_dir / "out-srt", q5_dir / "work-srt"
    bad_srt.parent.mkdir(parents=True, exist_ok=True)
    bad_srt_out.mkdir(parents=True, exist_ok=True)
    bad_srt.write_bytes(_BAD_SRT_BYTES)
    srt_rejected = False
    try:
        pipeline.verify_local(bad_srt, bad_srt_out, work_root=bad_srt_work, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=policy)
    except domain.SubtitleVerificationError:
        srt_rejected = True
    if not srt_rejected or list(bad_srt_out.iterdir()) or (bad_srt_work.exists() and list(bad_srt_work.iterdir())):
        raise domain.SubtitleVerificationError("Q5 bad SRT was not rejected cleanly", code="q5_bad_srt_failed")

    bad_torrent = q5_dir / "suspicious.torrent"
    bad_torrent.write_bytes(_build_suspicious_torrent_bytes())
    torrent_rejected = False
    try:
        pipeline.inspect_torrent(bad_torrent, policy=policy)
    except domain.PreflightPolicyError as exc:
        if exc.code == "preflight_suspicious_siblings":
            torrent_rejected = True
        else:
            raise
    if not torrent_rejected:
        raise domain.PreflightPolicyError("Q5 suspicious .exe torrent was not rejected", code="q5_bad_torrent_failed")
    return {"bad_mkv_rejected": True, "bad_srt_rejected": True, "suspicious_exe_torrent_rejected": True}


def _run_probe(probe_id: str, name: str, fn: Callable[[], dict[str, Any]]) -> ProbeResult:
    try:
        details = fn()
        return ProbeResult(id=probe_id, name=name, passed=True, details=details)
    except domain.TorrentQuarantineError as exc:
        return ProbeResult(id=probe_id, name=name, passed=False, details={}, error=exc.to_dict())
    except OSError as exc:
        return ProbeResult(
            id=probe_id,
            name=name,
            passed=False,
            details={},
            error={"code": "probe_io_error", "message": str(exc), "details": {}},
        )


def run_verify_suite(
    *,
    work_root: Path,
    network_plane: NetworkPlanePort,
    downloader: DownloaderRuntimePort,
    sandbox: SandboxVerifierPort,
    clock: ClockPort,
    id_generator: IdGeneratorPort,
    policy: domain.PolicyConfig | None = None,
    live_magnet: str | None = None,
) -> VerifySuiteResult:
    """Execute live security and CDR probes Q1..Q5 (plus optional live magnet fetch)."""
    cfg = policy if policy is not None else domain.PolicyConfig()
    probe_timeout = float(min(300, max(10, cfg.timeout_seconds)))
    suite_id = id_generator.new_job_id()
    work_root.mkdir(parents=True, exist_ok=True)
    suite_root = work_root / f"verify-{suite_id}"
    os.mkdir(suite_root, 0o700)
    os.chmod(suite_root, 0o700)

    probes: list[ProbeResult] = []
    try:
        probes.append(_run_probe("Q1", "netguard_isolation", lambda: _probe_q1_netguard(network_plane=network_plane, id_generator=id_generator, policy=cfg, timeout_s=probe_timeout)))
        probes.append(_run_probe("Q2", "sandbox_isolation_and_tamper", lambda: _probe_q2_sandbox_and_tamper(suite_root=suite_root, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=cfg, timeout_s=probe_timeout)))
        probes.append(_run_probe("Q3", "clean_mkv_and_srt_cdr", lambda: _probe_q3_clean_cdr(suite_root=suite_root, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=cfg, timeout_s=probe_timeout)))
        probes.append(_run_probe("Q4", "weaponized_mkv_cdr", lambda: _probe_q4_weaponized_cdr(suite_root=suite_root, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=cfg, timeout_s=probe_timeout)))
        probes.append(_run_probe("Q5", "negative_rejection_and_cleanup", lambda: _probe_q5_negative_rejections(suite_root=suite_root, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=cfg)))
        if live_magnet is not None:
            def _probe_live() -> dict[str, Any]:
                live_dir = suite_root / "live"
                res = pipeline.fetch_magnet(
                    live_magnet, live_dir / "out", work_root=live_dir / "work", network_plane=network_plane,
                    downloader=downloader, sandbox=sandbox, clock=clock, id_generator=id_generator, policy=cfg,
                )
                return {"job_id": res.job_id, "promoted_files": [p.name for p in res.promotion.promoted_paths], "report_path": res.promotion.report_path.name}

            probes.append(_run_probe("LIVE", "live_magnet_fetch", _probe_live))
    finally:
        promo.safe_rmtree(suite_root)

    passed = sum(1 for probe in probes if probe.passed)
    failed = len(probes) - passed
    return VerifySuiteResult(passed=passed, failed=failed, probes=tuple(probes))
