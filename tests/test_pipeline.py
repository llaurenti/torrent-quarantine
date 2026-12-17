"""Deterministic pipeline orchestration tests covering SPEC.md S13, S14, and S15."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from torrent_quarantine.domain import (
    EBML_MAGIC,
    JobControlError,
    MediaVerificationError,
    NetguardHandle,
    PathSecurityError,
    PolicyConfig,
    PreflightPolicyError,
    PromotionError,
    bencode,
    parse_torrent_bytes,
)
from torrent_quarantine.services import (
    fetch_magnet,
    inspect_torrent,
    verify_local,
)

SAMPLE_MKV_RAW = EBML_MAGIC + b"\x9f\x42\x86\x81\x01RAW_MKV_PAYLOAD_WITH_META"
SAMPLE_MKV_CLEAN = EBML_MAGIC + b"\x9f\x42\x86\x81\x01CLEAN_CDR_MKV_PAYLOAD"
SAMPLE_SRT_RAW = "\ufeff9\r\n00:00:01,000 --> 00:00:02,500\r\nHello world\r\n".encode("utf-8")
SAMPLE_SRT_CLEAN = b"1\n00:00:01,000 --> 00:00:02,500\nHello world\n"


class FakeClock:
    def __init__(self) -> None:
        self._now = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
        self._mono = 100.0

    def now_utc(self) -> datetime:
        return self._now

    def monotonic(self) -> float:
        return self._mono

    def sleep(self, seconds: float) -> None:
        self._mono += seconds


class FakeIdGenerator:
    def __init__(self, job_id: str = "tq-0123456789ab") -> None:
        self._job_id = job_id

    def new_job_id(self) -> str:
        return self._job_id


def _make_torrent_bytes(
    *,
    name: bytes = b"MoviePack",
    files: list[dict[bytes, Any]] | None = None,
    extra_root: dict[bytes, Any] | None = None,
) -> tuple[bytes, str]:
    info: dict[bytes, Any] = {
        b"name": name,
        b"piece length": 262144,
        b"pieces": b"\xaa" * 20,
    }
    if files is not None:
        info[b"files"] = files
    else:
        info[b"length"] = len(SAMPLE_MKV_RAW)
    root: dict[bytes, Any] = {
        b"announce": b"https://tracker.example.org/announce",
        b"announce-list": [[b"udp://tracker.example.net:6969/announce"]],
        b"info": info,
    }
    if extra_root:
        root.update(extra_root)
    raw = bencode(root)
    parsed = parse_torrent_bytes(raw)
    return raw, parsed.infohash_hex


class FakeNetworkPlane:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.active = False

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        self.events.append("start_netguard")
        self.active = True
        return NetguardHandle(container_name=f"tq-ng-{job_id}", job_id=job_id)

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        self.events.append("verify_netguard_ready")

    def stop_netguard(self, handle: NetguardHandle) -> None:
        self.events.append("stop_netguard")
        self.active = False

    def probe_netguard_isolation(
        self, handle: NetguardHandle, blocked_targets: Sequence[tuple[str, int]], allowed_target: tuple[str, int], timeout_s: float
    ) -> dict[str, Any]:
        return {"ok": True}


class FakeDownloader:
    def __init__(
        self,
        events: list[str],
        *,
        on_fetch_metadata: Callable[[str, Path], None],
        on_download_selected: Callable[[Path, tuple[int, ...], Path], None] | None = None,
    ) -> None:
        self.events = events
        self.on_fetch_metadata = on_fetch_metadata
        self.on_download_selected = on_download_selected
        self.seen_canonical_magnets: list[str] = []
        self.seen_minimal_torrents: list[bytes] = []
        self.seen_selected_indices: list[tuple[int, ...]] = []

    def build_images(self, repo_root: Path) -> list[str]:
        return []

    def fetch_metadata(
        self, job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self.events.append("fetch_metadata")
        self.seen_canonical_magnets.append(canonical_magnet)
        self.on_fetch_metadata(canonical_magnet, meta_dir)

    def download_selected(
        self, job_id: str, minimal_torrent: Path, selected_indices: tuple[int, ...], dl_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self.events.append("download_selected")
        self.seen_minimal_torrents.append(minimal_torrent.read_bytes())
        self.seen_selected_indices.append(selected_indices)
        if self.on_download_selected is not None:
            self.on_download_selected(minimal_torrent, selected_indices, dl_dir)


class FakeSandbox:
    def __init__(
        self,
        events: list[str],
        *,
        tamper_2a: bool = False,
        tamper_2b: bool = False,
        fail_2b: bool = False,
        unexpected_staging: bool = False,
        bad_ebml_staging: bool = False,
        create_locked_dir: bool = False,
    ) -> None:
        self.events = events
        self.tamper_2a = tamper_2a
        self.tamper_2b = tamper_2b
        self.fail_2b = fail_2b
        self.unexpected_staging = unexpected_staging
        self.bad_ebml_staging = bad_ebml_staging
        self.create_locked_dir = create_locked_dir
        self.calls: list[dict[str, Any]] = []

    def run_stage2(
        self, job_id: str, stage_dir: Path, policy_toml: Path, state_dir: Path, args: Sequence[str], timeout_s: float
    ) -> dict[str, Any]:
        manifest = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
        mode = manifest["mode"]
        self.events.append(f"stage2:{mode}")
        self.calls.append(
            {
                "job_id": job_id,
                "mode": mode,
                "stage_dir": stage_dir,
                "policy_toml": policy_toml,
                "state_dir": state_dir,
                "args": tuple(args),
                "dl_exists": (stage_dir.parent / "dl").exists(),
            }
        )
        if self.create_locked_dir:
            locked = stage_dir / "attacker_locked"
            locked.mkdir(exist_ok=True)
            (locked / "junk").write_bytes(b"x")
            os.chmod(locked, 0o000)

        if mode == "remux":
            files_out: dict[str, Any] = {}
            for name in manifest["files"]:
                raw_file = stage_dir / "raw" / name
                if self.tamper_2a:
                    os.chmod(raw_file, 0o644)
                    raw_file.write_bytes(SAMPLE_MKV_RAW + b"TAMPERED")
                staged = stage_dir / "staging" / name
                staged.write_bytes(b"NOT_EBML_BYTES" if self.bad_ebml_staging else SAMPLE_MKV_CLEAN)
                files_out[name] = {
                    "ok": True,
                    "stripped_streams": ["\x1b[31mattachment:font.ttf\x1b[0m"],
                    "converted_subtitles": ["ass->srt\x00\u202e"],
                    "decode_probes": [0.0, 60.0, 115.0],
                }
            if self.unexpected_staging:
                (stage_dir / "staging" / "extra.mkv").write_bytes(SAMPLE_MKV_CLEAN)
            return {"ok": True, "files": files_out}

        # mode == "audit"
        if self.tamper_2b:
            first = stage_dir / "raw" / manifest["files"][0]
            os.chmod(first, 0o644)
            first.write_bytes(SAMPLE_MKV_CLEAN + b"TAMPERED_2B")
        if self.fail_2b:
            return {"ok": False, "files": {name: {"ok": False} for name in manifest["files"]}}
        return {"ok": True, "files": {name: {"ok": True} for name in manifest["files"]}}


class TestPipelineS13FetchSuccess(unittest.TestCase):
    """S13: full fetch_magnet end-to-end with fakes, bit-boundary isolation, CDR, audit, and cleanup."""

    def test_fetch_magnet_full_pipeline_and_invariants(self) -> None:
        torrent_bytes, btih = _make_torrent_bytes(
            name=b"ReleasePack",
            files=[
                {b"length": len(SAMPLE_MKV_RAW), b"path": [b"video", b"Episode 01.mkv"]},
                {b"length": len(SAMPLE_SRT_RAW), b"path": [b"subs", b"Episode 01.srt"]},
                {b"length": 12, b"path": [b"info.nfo"]},
            ],
            extra_root={
                b"url-list": [b"https://evil.example/webseed"],
                b"httpseeds": [b"https://evil.example/httpseed"],
            },
        )
        magnet = (
            f"magnet:?xt=urn:btih:{btih.upper()}"
            "&dn=My+Release"
            "&tr=https%3A%2F%2Ftracker.magnet.org%2Fannounce"
            "&xs=https%3A%2F%2Fevil.example%2Fmeta.torrent"
            "&ws=https%3A%2F%2Fevil.example%2Fwebseed"
        )
        events: list[str] = []

        def _write_meta(canonical_uri: str, meta_dir: Path) -> None:
            (meta_dir / f"{btih}.torrent").write_bytes(torrent_bytes)

        def _write_dl(minimal_torrent: Path, indices: tuple[int, ...], dl_dir: Path) -> None:
            (dl_dir / "ReleasePack" / "video").mkdir(parents=True)
            (dl_dir / "ReleasePack" / "subs").mkdir(parents=True)
            (dl_dir / "ReleasePack" / "video" / "Episode 01.mkv").write_bytes(SAMPLE_MKV_RAW)
            (dl_dir / "ReleasePack" / "subs" / "Episode 01.srt").write_bytes(SAMPLE_SRT_RAW)
            # Unselected piece-boundary neighbor file that must be completely ignored and wiped.
            (dl_dir / "ReleasePack" / "info.nfo").write_bytes(b"piece-bleed")
            (dl_dir / "ReleasePack" / "unselected_symlink.txt").symlink_to("/etc/hosts")

        net = FakeNetworkPlane(events)
        dl = FakeDownloader(events, on_fetch_metadata=_write_meta, on_download_selected=_write_dl)
        sandbox = FakeSandbox(events)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            result = fetch_magnet(
                magnet,
                output_dir,
                work_root=work_root,
                network_plane=net,
                downloader=dl,
                sandbox=sandbox,
                clock=FakeClock(),
                id_generator=FakeIdGenerator("tq-abcdef123456"),
            )

            # Verify exact lifecycle ordering (Stage 1a netguard stopped before Stage 1b netguard starts).
            self.assertEqual(
                events,
                [
                    "start_netguard",
                    "verify_netguard_ready",
                    "fetch_metadata",
                    "stop_netguard",
                    "start_netguard",
                    "verify_netguard_ready",
                    "download_selected",
                    "stop_netguard",
                    "stage2:remux",
                    "stage2:audit",
                ],
            )
            self.assertFalse(net.active)

            # Canonical magnet stripped xs= and ws=.
            self.assertEqual(len(dl.seen_canonical_magnets), 1)
            self.assertNotIn("xs=", dl.seen_canonical_magnets[0])
            self.assertNotIn("ws=", dl.seen_canonical_magnets[0])
            self.assertIn(f"xt=urn:btih:{btih}", dl.seen_canonical_magnets[0])

            # Minimal rebuilt torrent stripped url-list/httpseeds and preserved SHA-1(info).
            minimal_parsed = parse_torrent_bytes(dl.seen_minimal_torrents[0])
            self.assertEqual(minimal_parsed.infohash_hex, btih)
            self.assertEqual(set(minimal_parsed.root.keys()), {b"announce-list", b"info"})
            self.assertEqual(dl.seen_selected_indices, [(1, 2)])

            # Stage 2a and Stage 2b ran in separate dirs/state dirs, policy.toml outside both, dl/ already wiped.
            self.assertEqual(len(sandbox.calls), 2)
            self.assertFalse(sandbox.calls[0]["dl_exists"])
            self.assertNotEqual(sandbox.calls[0]["stage_dir"], sandbox.calls[1]["stage_dir"])
            self.assertNotEqual(sandbox.calls[0]["state_dir"], sandbox.calls[1]["state_dir"])

            # Promoted outputs live in dedicated ReleasePack/ subfolder: MKV + SRT + report, 0644.
            run_dir = output_dir / "ReleasePack"
            self.assertEqual([p.name for p in output_dir.iterdir()], ["ReleasePack"])
            out_names = sorted(p.name for p in run_dir.iterdir())
            self.assertEqual(out_names, ["Episode_01.mkv", "Episode_01.srt", "tq-abcdef123456.quarantine-report.json"])
            self.assertEqual((run_dir / "Episode_01.mkv").read_bytes(), SAMPLE_MKV_CLEAN)
            self.assertEqual((run_dir / "Episode_01.srt").read_bytes(), SAMPLE_SRT_CLEAN)
            self.assertEqual(stat.S_IMODE(os.lstat(run_dir / "Episode_01.mkv").st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.lstat(run_dir / "Episode_01.srt").st_mode), 0o644)

            # Report has host-computed hashes and sanitized worker strings.
            report_data = json.loads(result.promotion.report_path.read_text(encoding="utf-8"))
            self.assertEqual(report_data["schema_version"], 1)
            self.assertEqual(report_data["mode"], "fetch")
            self.assertIsNotNone(report_data["preflight"])
            by_name = {f["promoted_filename"]: f for f in report_data["files"]}
            self.assertEqual(by_name["Episode_01.mkv"]["raw_sha256"], hashlib.sha256(SAMPLE_MKV_RAW).hexdigest())
            self.assertEqual(by_name["Episode_01.mkv"]["clean_sha256"], hashlib.sha256(SAMPLE_MKV_CLEAN).hexdigest())
            self.assertEqual(by_name["Episode_01.mkv"]["stripped_streams"], ["attachment:font.ttf"])
            self.assertEqual(by_name["Episode_01.mkv"]["converted_subtitles"], ["ass->srt"])
            self.assertEqual(by_name["Episode_01.mkv"]["decode_probes"], [0.0, 60.0, 115.0])
            self.assertEqual(by_name["Episode_01.srt"]["clean_sha256"], hashlib.sha256(SAMPLE_SRT_CLEAN).hexdigest())

            # Job directory wiped on success.
            self.assertFalse((work_root / "tq-abcdef123456").exists())

    def test_fetch_magnet_preflight_decline_stops_stage1a_and_skips_stage1b(self) -> None:
        torrent_bytes, btih = _make_torrent_bytes(
            name=b"DeclinedPack",
            files=[{b"length": len(SAMPLE_MKV_RAW), b"path": [b"movie.mkv"]}],
        )
        magnet = f"magnet:?xt=urn:btih:{btih}"
        events: list[str] = []
        net = FakeNetworkPlane(events)
        dl = FakeDownloader(
            events,
            on_fetch_metadata=lambda _uri, meta_dir: (meta_dir / f"{btih}.torrent").write_bytes(torrent_bytes),
        )
        sandbox = FakeSandbox(events)
        seen_dirs: list[Path] = []

        def _decline(decision: Any, target_dir: Path) -> bool:
            seen_dirs.append(target_dir)
            self.assertEqual(decision.torrent_name, "DeclinedPack")
            return False

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            with self.assertRaises(JobControlError) as ctx:
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                    sandbox=sandbox, clock=FakeClock(), id_generator=FakeIdGenerator("tq-decline001"),
                    confirm_preflight=_decline,
                )
            self.assertEqual(ctx.exception.code, "preflight_declined")
            self.assertEqual(seen_dirs, [output_dir / "DeclinedPack"])
            self.assertEqual(events, ["start_netguard", "verify_netguard_ready", "fetch_metadata", "stop_netguard"])
            self.assertFalse((work_root / "tq-decline001").exists())
            self.assertFalse(output_dir.exists())

    def test_custom_output_name_and_collision_fail_closed_before_stage1b(self) -> None:
        torrent_bytes, btih = _make_torrent_bytes(name=b"Pack")
        magnet = f"magnet:?xt=urn:btih:{btih}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            (output_dir / "ExistingRun").mkdir(parents=True)
            events: list[str] = []
            dl = FakeDownloader(events, on_fetch_metadata=lambda _u, m: (m / f"{btih}.torrent").write_bytes(torrent_bytes))
            with self.assertRaises(PathSecurityError):
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=FakeNetworkPlane(events), downloader=dl,
                    sandbox=FakeSandbox(events), clock=FakeClock(), id_generator=FakeIdGenerator("tq-badname01"),
                    output_name="../escape",
                )
            with self.assertRaises(PromotionError) as ctx:
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=FakeNetworkPlane(events), downloader=dl,
                    sandbox=FakeSandbox(events), clock=FakeClock(), id_generator=FakeIdGenerator("tq-exists001"),
                    output_name="ExistingRun",
                )
            self.assertEqual(ctx.exception.code, "promotion_target_exists")
            self.assertEqual(events, [])


class TestPipelineS14FailureAndHygiene(unittest.TestCase):
    """S14: fail-closed teardown, zero promotion on tamper/audit failure, cleanup vs keep_quarantine_on_fail."""

    def _run_fetch_expecting_error(
        self,
        *,
        sandbox: FakeSandbox,
        policy: PolicyConfig | None = None,
        meta_hook: Callable[[str, Path], None] | None = None,
        expected_exc: type[Exception],
        expected_code: str,
    ) -> tuple[list[str], Path, Path]:
        torrent_bytes, btih = _make_torrent_bytes(name=b"clip.mkv")
        magnet = f"magnet:?xt=urn:btih:{btih}"
        events: list[str] = []

        def _default_meta(uri: str, meta_dir: Path) -> None:
            (meta_dir / f"{btih}.torrent").write_bytes(torrent_bytes)

        def _write_dl(minimal_torrent: Path, indices: tuple[int, ...], dl_dir: Path) -> None:
            (dl_dir / "clip.mkv").write_bytes(SAMPLE_MKV_RAW)

        net = FakeNetworkPlane(events)
        dl = FakeDownloader(events, on_fetch_metadata=meta_hook or _default_meta, on_download_selected=_write_dl)

        tmp_obj = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_obj.cleanup)
        root = Path(tmp_obj.name)
        work_root, output_dir = root / "work", root / "out"
        output_dir.mkdir()
        with self.assertRaises(expected_exc) as ctx:
            fetch_magnet(
                magnet,
                output_dir,
                work_root=work_root,
                network_plane=net,
                downloader=dl,
                sandbox=sandbox,
                clock=FakeClock(),
                id_generator=FakeIdGenerator("tq-111122223333"),
                policy=policy,
            )
        self.assertEqual(getattr(ctx.exception, "code", None), expected_code)
        self.assertIn("stop_netguard", events)
        self.assertFalse(net.active)
        self.assertEqual(list(output_dir.iterdir()), [])
        return events, work_root / "tq-111122223333", output_dir

    def test_stage2a_raw_tamper_aborts_with_zero_promotion_and_wipes_locked_dir(self) -> None:
        _, job_dir, _ = self._run_fetch_expecting_error(
            sandbox=FakeSandbox([], tamper_2a=True, create_locked_dir=True),
            expected_exc=PromotionError,
            expected_code="raw_input_tampered",
        )
        self.assertFalse(job_dir.exists())

    def test_stage2b_raw_tamper_aborts_with_zero_promotion(self) -> None:
        _, job_dir, _ = self._run_fetch_expecting_error(
            sandbox=FakeSandbox([], tamper_2b=True),
            expected_exc=PromotionError,
            expected_code="raw_input_tampered",
        )
        self.assertFalse(job_dir.exists())

    def test_stage2b_audit_failure_retains_0700_job_dir_when_keep_on_fail(self) -> None:
        _, job_dir, _ = self._run_fetch_expecting_error(
            sandbox=FakeSandbox([], fail_2b=True),
            policy=PolicyConfig(keep_quarantine_on_fail=True),
            expected_exc=MediaVerificationError,
            expected_code="stage2b_audit_failed",
        )
        self.assertTrue(job_dir.is_dir())
        self.assertEqual(stat.S_IMODE(os.lstat(job_dir).st_mode), 0o700)

    def test_staging_unexpected_file_and_bad_ebml_rejected(self) -> None:
        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([], unexpected_staging=True),
            expected_exc=PromotionError,
            expected_code="staging_unexpected_file",
        )
        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([], bad_ebml_staging=True),
            expected_exc=PromotionError,
            expected_code="staging_invalid_ebml",
        )

    def test_meta_dir_exact_one_regular_torrent_checks_and_teardown(self) -> None:
        # 0 files in meta/
        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([]),
            meta_hook=lambda uri, meta_dir: None,
            expected_exc=PreflightPolicyError,
            expected_code="meta_invalid_file_count",
        )
        # 2 files in meta/
        def _two_files(uri: str, meta_dir: Path) -> None:
            (meta_dir / "a.torrent").write_bytes(b"d4:infod1:ai1eee")
            (meta_dir / "b.torrent").write_bytes(b"d4:infod1:ai1eee")

        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([]),
            meta_hook=_two_files,
            expected_exc=PreflightPolicyError,
            expected_code="meta_invalid_file_count",
        )
        # symlink in meta/
        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([]),
            meta_hook=lambda uri, meta_dir: (meta_dir / "x.torrent").symlink_to("/etc/hosts"),
            expected_exc=PathSecurityError,
            expected_code="path_symlink_forbidden",
        )
        # btih mismatch
        wrong_torrent, _ = _make_torrent_bytes(name=b"other.mkv")
        self._run_fetch_expecting_error(
            sandbox=FakeSandbox([]),
            meta_hook=lambda uri, meta_dir: (meta_dir / "wrong.torrent").write_bytes(wrong_torrent),
            expected_exc=PreflightPolicyError,
            expected_code="preflight_infohash_mismatch",
        )


class TestPipelineS15VerifyLocalAndInspect(unittest.TestCase):
    """S15: verify_local non-mutation, single/dir support, fail-closed checks, and inspect_torrent."""

    def test_verify_local_directory_does_not_mutate_sources_and_disambiguates(self) -> None:
        events: list[str] = []
        sandbox = FakeSandbox(events)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir, work_root, output_dir = root / "src", root / "work", root / "out"
            (src_dir / "a").mkdir(parents=True)
            (src_dir / "b").mkdir(parents=True)
            mkv_a = src_dir / "a" / "clip.mkv"
            mkv_b = src_dir / "b" / "clip.mkv"
            srt_a = src_dir / "a" / "sub.srt"
            mkv_a.write_bytes(SAMPLE_MKV_RAW)
            mkv_b.write_bytes(SAMPLE_MKV_RAW)
            srt_a.write_bytes(SAMPLE_SRT_RAW)
            before_stat = os.lstat(mkv_a)

            result = verify_local(
                src_dir,
                output_dir,
                work_root=work_root,
                sandbox=sandbox,
                clock=FakeClock(),
                id_generator=FakeIdGenerator("tq-local0000001"),
            )

            self.assertEqual(result.mode, "verify-local")
            self.assertIsNone(result.preflight)
            # Caller sources untouched.
            self.assertEqual(mkv_a.read_bytes(), SAMPLE_MKV_RAW)
            self.assertEqual(srt_a.read_bytes(), SAMPLE_SRT_RAW)
            self.assertEqual(os.lstat(mkv_a).st_mtime_ns, before_stat.st_mtime_ns)
            self.assertEqual(stat.S_IMODE(os.lstat(mkv_a).st_mode), stat.S_IMODE(before_stat.st_mode))

            run_dir = output_dir / "src"
            self.assertEqual([p.name for p in output_dir.iterdir()], ["src"])
            out_names = sorted(p.name for p in run_dir.iterdir())
            self.assertEqual(out_names, ["clip.mkv", "clip__02.mkv", "sub.srt", "tq-local0000001.quarantine-report.json"])
            self.assertFalse((work_root / "tq-local0000001").exists())

    def test_verify_local_single_srt_skips_stage2_sandbox(self) -> None:
        events: list[str] = []
        sandbox = FakeSandbox(events)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            srt_file = root / "solo.srt"
            srt_file.write_bytes(SAMPLE_SRT_RAW)
            result = verify_local(
                srt_file,
                root / "out",
                work_root=root / "work",
                sandbox=sandbox,
                clock=FakeClock(),
                id_generator=FakeIdGenerator("tq-local0000002"),
            )
            self.assertEqual(events, [])
            self.assertEqual((root / "out" / "solo" / "solo.srt").read_bytes(), SAMPLE_SRT_CLEAN)
            self.assertEqual(len(result.report.files), 1)
            self.assertEqual(result.report.files[0].kind, "srt")

    def test_verify_local_rejects_symlinks_unsupported_files_and_retains_on_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            output_dir.mkdir()
            real_mkv = root / "real.mkv"
            real_mkv.write_bytes(SAMPLE_MKV_RAW)

            # Top-level symlink rejected.
            sym = root / "link.mkv"
            sym.symlink_to(real_mkv)
            with self.assertRaises(PathSecurityError) as ctx:
                verify_local(sym, output_dir, work_root=work_root, sandbox=FakeSandbox([]), clock=FakeClock(), id_generator=FakeIdGenerator("tq-local0000003"))
            self.assertEqual(ctx.exception.code, "path_symlink_forbidden")

            # Unsupported extension rejected.
            bad_file = root / "trojan.exe"
            bad_file.write_bytes(b"MZ")
            with self.assertRaises(PreflightPolicyError) as ctx2:
                verify_local(bad_file, output_dir, work_root=work_root, sandbox=FakeSandbox([]), clock=FakeClock(), id_generator=FakeIdGenerator("tq-local0000004"))
            self.assertEqual(ctx2.exception.code, "verify_local_unsupported_file")

            # Stage 2b failure retains 0700 job_dir when keep_quarantine_on_fail=True.
            with self.assertRaises(MediaVerificationError):
                verify_local(
                    real_mkv,
                    output_dir,
                    work_root=work_root,
                    sandbox=FakeSandbox([], fail_2b=True),
                    clock=FakeClock(),
                    id_generator=FakeIdGenerator("tq-local0000005"),
                    policy=PolicyConfig(keep_quarantine_on_fail=True),
                )
            retained = work_root / "tq-local0000005"
            self.assertTrue(retained.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(retained).st_mode), 0o700)
            self.assertEqual(list(output_dir.iterdir()), [])

    def test_inspect_torrent_valid_suspicious_and_symlink(self) -> None:
        raw_clean, btih_clean = _make_torrent_bytes(name=b"video.mkv")
        raw_susp, _ = _make_torrent_bytes(
            name=b"Pack",
            files=[
                {b"length": 100, b"path": [b"movie.mkv"]},
                {b"length": 50, b"path": [b"setup.exe"]},
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_path = root / "clean.torrent"
            susp_path = root / "susp.torrent"
            sym_path = root / "sym.torrent"
            clean_path.write_bytes(raw_clean)
            susp_path.write_bytes(raw_susp)
            sym_path.symlink_to(clean_path)

            decision = inspect_torrent(clean_path, expected_infohash_hex=btih_clean)
            self.assertEqual(decision.infohash_hex, btih_clean)
            self.assertEqual(decision.mkv_count, 1)

            with self.assertRaises(PreflightPolicyError) as ctx:
                inspect_torrent(susp_path)
            self.assertEqual(ctx.exception.code, "preflight_suspicious_siblings")

            allowed = inspect_torrent(susp_path, policy=PolicyConfig(allow_suspicious_siblings=True))
            self.assertEqual(allowed.selected_indices, (1,))

            with self.assertRaises(PathSecurityError) as ctx2:
                inspect_torrent(sym_path)
            self.assertEqual(ctx2.exception.code, "path_symlink_forbidden")


if __name__ == "__main__":
    unittest.main()
