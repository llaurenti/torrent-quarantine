"""Unit tests for v0.2 progress (S22), job state (S23), and FileJobStateStore (S24)."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path

from torrent_quarantine.adapters import (
    HISTORY_DIRNAME,
    LOCK_FILENAME,
    MAX_STATE_FILE_BYTES,
    PAUSE_FLAG_FILENAME,
    STATE_FILENAME,
    FileJobStateStore,
)
from torrent_quarantine.domain import (
    ACTIVE_STAGES,
    PAUSABLE_STAGES,
    RESUMABLE_STAGES,
    SCHEMA_VERSION,
    TERMINAL_STAGES,
    Aria2Progress,
    DownloadProgressSample,
    JobControlError,
    JobPausedError,
    JobStage,
    JobState,
    JobStateError,
    JobStatusView,
    PathSecurityError,
    PolicyConfig,
    PolicySnapshot,
    ProgressEvent,
    TorrentQuarantineError,
    format_byte_pair,
    format_bytes,
    format_eta,
    format_progress_event,
    parse_aria2_progress_line,
    parse_aria2_progress_tail,
    parse_eta_seconds,
    parse_size_bytes,
    sample_from_aria2,
    sample_from_disk_bytes,
    sanitize_terminal_text,
    validate_btih,
    validate_job_id,
)
from torrent_quarantine.ports import (
    ContainerControlPort,
    DownloaderRuntimePort,
    JobLockHandle,
    JobStateStorePort,
    ObservableDownloaderPort,
    PeekableRunningProcess,
    ProgressReporterPort,
    RunningProcess,
)

_SPEC_PATH = Path(__file__).resolve().parents[1] / "SPEC.md"


def _extract_spec_state_json() -> dict[str, object]:
    text = _SPEC_PATH.read_text(encoding="utf-8")
    match = re.search(r"### Example `state\.json`.*?```json\s*(\{.*?\})\s*```", text, re.DOTALL)
    assert match is not None, "Example state.json block not found in SPEC.md"
    return json.loads(match.group(1))


class TestAria2ProgressS22(unittest.TestCase):
    """S22: aria2c parser across B..PiB, KB..TB, CN/SD/DL/UL, ETA, tail scan, formatters."""

    def test_parse_size_bytes_binary_and_decimal_units(self) -> None:
        self.assertEqual(parse_size_bytes("0B"), 0)
        self.assertEqual(parse_size_bytes("512B"), 512)
        self.assertEqual(parse_size_bytes("2KiB"), 2 * 1024)
        self.assertEqual(parse_size_bytes("1.5MiB"), int(round(1.5 * 1024**2)))
        self.assertEqual(parse_size_bytes("10.0GiB"), 10 * 1024**3)
        self.assertEqual(parse_size_bytes("3TiB"), 3 * 1024**4)
        self.assertEqual(parse_size_bytes("1.5PiB"), int(round(1.5 * 1024**5)))
        self.assertEqual(parse_size_bytes("4KB"), 4_000)
        self.assertEqual(parse_size_bytes("2.5MB"), 2_500_000)
        self.assertEqual(parse_size_bytes("1.2GB"), 1_200_000_000)
        self.assertEqual(parse_size_bytes("2TB"), 2_000_000_000_000)
        for bad in ("", "-5B", "10XB", "NaNMiB", "1.2.3GiB", "GiB"):
            self.assertIsNone(parse_size_bytes(bad), bad)

    def test_parse_eta_seconds_compound_and_invalid(self) -> None:
        self.assertEqual(parse_eta_seconds("0s"), 0)
        self.assertEqual(parse_eta_seconds("45s"), 45)
        self.assertEqual(parse_eta_seconds("21m20s"), 21 * 60 + 20)
        self.assertEqual(parse_eta_seconds("1h5m"), 3600 + 300)
        self.assertEqual(parse_eta_seconds("2d3h4m5s"), 2 * 86400 + 3 * 3600 + 4 * 60 + 5)
        for bad in ("", "---", "10x", "5m5m", "1h20", "-5s"):
            self.assertIsNone(parse_eta_seconds(bad), bad)

    def test_parse_aria2_progress_line_full_and_variants(self) -> None:
        line = "[#1A2b3c 1.5GiB/10.0GiB(15%) CN:14 SD:6 DL:6.8MiB UL:512KiB(12MiB) ETA:21m20s]"
        parsed = parse_aria2_progress_line(line)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.gid, "1a2b3c")
        self.assertEqual(parsed.downloaded_bytes, int(round(1.5 * 1024**3)))
        self.assertEqual(parsed.total_bytes, 10 * 1024**3)
        self.assertEqual(parsed.percent, 15.0)
        self.assertEqual(parsed.connections, 14)
        self.assertEqual(parsed.seeders, 6)
        self.assertEqual(parsed.download_speed_bps, int(round(6.8 * 1024**2)))
        self.assertEqual(parsed.upload_speed_bps, 512 * 1024)
        self.assertEqual(parsed.eta_seconds, 1280)

        # Decimal units, UL without total, omitted percent, /s rate suffix
        line2 = "[#deadbeef 500MB/1GB CN:3 DL:2.5MB/s UL:100KB/s ETA:3m]"
        parsed2 = parse_aria2_progress_line(line2)
        self.assertIsNotNone(parsed2)
        assert parsed2 is not None
        self.assertEqual(parsed2.downloaded_bytes, 500_000_000)
        self.assertEqual(parsed2.total_bytes, 1_000_000_000)
        self.assertAlmostEqual(parsed2.percent, 50.0)
        self.assertEqual(parsed2.connections, 3)
        self.assertIsNone(parsed2.seeders)
        self.assertEqual(parsed2.download_speed_bps, 2_500_000)
        self.assertEqual(parsed2.upload_speed_bps, 100_000)
        self.assertEqual(parsed2.eta_seconds, 180)

        # Percent clamping > 100% and 0B/0B
        clamped = parse_aria2_progress_line("[#abcdef 2GiB/1GiB(150%) CN:1 DL:0B]")
        self.assertIsNotNone(clamped)
        assert clamped is not None
        self.assertEqual(clamped.percent, 100.0)

        zero = parse_aria2_progress_line("[#abcdef 0B/0B CN:0 DL:0B ETA:---]")
        self.assertIsNotNone(zero)
        assert zero is not None
        self.assertEqual(zero.percent, 0.0)
        self.assertIsNone(zero.eta_seconds)

    def test_parse_aria2_progress_line_rejects_garbage(self) -> None:
        for garbage in (
            "",
            "Download Results:",
            "[#zzzzzz 1MiB/2MiB(50%) CN:1]",
            "[#12345 1MiB/2MiB(50%)]",  # gid too short (<6)
            "[#123456 foo/bar(10%)]",
            "[#123456 10XB/20XB(50%)]",
            "[#123456 1MiB/2MiB(50%) unclosed",
            "plain log line without brackets",
        ):
            self.assertIsNone(parse_aria2_progress_line(garbage), garbage)

    def test_parse_aria2_progress_tail_scans_backward(self) -> None:
        tail = (
            "[#111111 100MiB/1GiB(10%) CN:2 DL:1MiB ETA:15m]\n"
            "[#111111 500MiB/1GiB(50%) CN:8 SD:3 DL:5MiB ETA:2m]\r"
            "some noisy tracker warning line\n"
            "[#zzzzzz broken/garbage]\n"
        )
        parsed = parse_aria2_progress_tail(tail)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.percent, 50.0)
        self.assertEqual(parsed.connections, 8)
        self.assertEqual(parsed.seeders, 3)
        self.assertIsNone(parse_aria2_progress_tail("no progress lines here\n"))
        self.assertIsNone(parse_aria2_progress_tail(""))

    def test_sample_builders_aria2_and_disk_fallback(self) -> None:
        prog = Aria2Progress(
            gid="1a2b3c",
            downloaded_bytes=512 * 1024**2,
            total_bytes=0,
            percent=0.0,
            connections=5,
            seeders=2,
            download_speed_bps=1024**2,
            eta_seconds=60,
        )
        sample = sample_from_aria2(prog, host_total_bytes=1024**3)
        self.assertEqual(sample.source, "aria2")
        self.assertEqual(sample.total_bytes, 1024**3)
        self.assertAlmostEqual(sample.percent or 0.0, 50.0)

        disk_mid = sample_from_disk_bytes(512 * 1024**2, 1024**3)
        self.assertEqual(disk_mid, DownloadProgressSample(512 * 1024**2, 1024**3, 50.0, source="disk"))
        disk_cap = sample_from_disk_bytes(2 * 1024**3, 1024**3)
        self.assertEqual(disk_cap.percent, 99.9)
        disk_unknown = sample_from_disk_bytes(1024, None)
        self.assertIsNone(disk_unknown.percent)

    def test_format_helpers_and_all_stage_formatters(self) -> None:
        self.assertEqual(format_bytes(500), "500 B")
        self.assertEqual(format_bytes(10 * 1024**3), "10.0 GiB")
        self.assertEqual(format_byte_pair(1610612736, 10737418240), "1.5/10.0 GiB")
        self.assertEqual(format_byte_pair(512, None), "512 B")
        self.assertEqual(format_eta(0), "0s")
        self.assertEqual(format_eta(1280), "21m20s")
        self.assertEqual(format_eta(90061), "1d1h1m1s")

        jid = "tq-0123456789ab"
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.FETCHING_METADATA, jid)),
            "[1a metadata] fetching .torrent...",
        )
        self.assertEqual(
            format_progress_event(
                ProgressEvent(JobStage.PREFLIGHT, jid, mkv_count=2, srt_count=1, total_bytes=10 * 1024**3)
            ),
            "[preflight]   2 mkv, 1 srt (10.0 GiB)",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.PREFLIGHT, jid)),
            "[preflight]   evaluating torrent...",
        )
        self.assertEqual(
            format_progress_event(
                ProgressEvent(
                    JobStage.DOWNLOADING,
                    jid,
                    downloaded_bytes=1610612736,
                    total_bytes=10737418240,
                    percent=15.0,
                    speed_bps=7130316,
                    peers=14,
                    seeders=6,
                    eta_seconds=1280,
                )
            ),
            "[1b download] 1.5/10.0 GiB (15.0%) | 6.8 MiB/s | peers 14 (6 seeds) | ETA 21m20s",
        )
        # Omitting None segments in downloading
        self.assertEqual(
            format_progress_event(
                ProgressEvent(JobStage.DOWNLOADING, jid, downloaded_bytes=512 * 1024**2, total_bytes=1024**3)
            ),
            "[1b download] 0.5/1.0 GiB",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.DOWNLOADING, jid)),
            "[1b download] downloading...",
        )
        self.assertEqual(
            format_progress_event(
                ProgressEvent(
                    JobStage.PAUSED,
                    jid,
                    downloaded_bytes=1610612736,
                    total_bytes=10737418240,
                    percent=15.0,
                )
            ),
            f"[paused]      {jid} (1.5/10.0 GiB, 15.0%) — resume: torrent-quarantine resume {jid}",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.PAUSED, jid)),
            f"[paused]      {jid} — resume: torrent-quarantine resume {jid}",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.STAGE2A_REMUX, jid, file_count=2)),
            "[2a remux]    remuxing 2 file(s)...",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.STAGE2A_REMUX, jid)),
            "[2a remux]    remuxing...",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.STAGE2B_AUDIT, jid, file_count=2)),
            "[2b audit]    auditing 2 file(s)...",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.PROMOTING, jid, file_count=3, output_dir="/clean")),
            "[promote]     3 file(s) -> /clean",
        )
        self.assertEqual(
            format_progress_event(ProgressEvent(JobStage.COMPLETED, jid, file_count=3, output_dir="/clean")),
            f"[done]        {jid} promoted 3 file(s) -> /clean",
        )
        self.assertEqual(
            format_progress_event(
                ProgressEvent(
                    JobStage.FAILED,
                    jid,
                    error_code="media_verification_error",
                    message="\x1b[31mbad\x1b[0m\u202e\r\nmkv",
                )
            ),
            f"[failed]      {jid} [media_verification_error] badmkv",
        )


class TestJobStateAndErrorsS23(unittest.TestCase):
    """S23: job_id, ANSI/BiDi sanitizer, JobState/PolicySnapshot round-trip & validation."""

    def test_v02_error_hierarchy_and_default_codes(self) -> None:
        for cls, expected_code in (
            (JobStateError, "job_state_error"),
            (JobControlError, "job_control_error"),
            (JobPausedError, "job_paused"),
        ):
            err = cls("boom", details={"job_id": "tq-abc123"})
            self.assertIsInstance(err, TorrentQuarantineError)
            self.assertEqual(err.code, expected_code)
            self.assertEqual(err.to_dict()["code"], expected_code)

    def test_stage_sets_are_consistent(self) -> None:
        self.assertEqual(len(JobStage), 9)
        self.assertTrue(ACTIVE_STAGES.isdisjoint(TERMINAL_STAGES))
        self.assertNotIn(JobStage.PAUSED, ACTIVE_STAGES)
        self.assertEqual(RESUMABLE_STAGES, {JobStage.PAUSED, JobStage.DOWNLOADING})
        self.assertEqual(PAUSABLE_STAGES, {JobStage.DOWNLOADING, JobStage.PAUSED})

    def test_validate_job_id_and_btih(self) -> None:
        for good in ("tq-a", "tq-0123456789ab", "tq-A_b-1", "tq-" + "a" * 64):
            self.assertEqual(validate_job_id(good), good)
        for bad in ("", "abc", "tq-", "tq--bad", "tq-_bad", "tq-../evil", "tq-a/b", "tq-" + "a" * 65, 123):
            with self.assertRaises(JobStateError):
                validate_job_id(bad)
        valid_btih = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(validate_btih(valid_btih), valid_btih)
        for bad_btih in ("", "0123456789ABCDEF" + "0" * 24, "g" * 40, "0" * 39, "0" * 41, 42):
            with self.assertRaises(JobStateError):
                validate_btih(bad_btih)

    def test_sanitize_terminal_text_strips_ansi_control_and_bidi(self) -> None:
        dirty = "\x1b[31mRed\x1b[0m\x1b]0;EvilTitle\x07\x9b2K\r\n\t\x00\x7f\x85safe\u202e\u2066\u200f\u061c!"
        self.assertEqual(sanitize_terminal_text(dirty), "Redsafe!")
        self.assertEqual(sanitize_terminal_text("abcdef", max_length=3), "abc")

    def test_policy_snapshot_round_trip_and_strict_types(self) -> None:
        cfg = PolicyConfig(allow_bitmap_subs=True, max_files=8, timeout_seconds=900)
        snap = PolicySnapshot.from_policy_config(cfg)
        self.assertEqual(PolicySnapshot.from_dict(snap.to_dict()), snap)

        restored = snap.to_policy_config(timeout_seconds=1800, keep_quarantine_on_fail=True)
        self.assertEqual(restored.allow_bitmap_subs, True)
        self.assertEqual(restored.max_files, 8)
        self.assertEqual(restored.timeout_seconds, 1800)
        self.assertTrue(restored.keep_quarantine_on_fail)

        bad_bool_as_int = {**snap.to_dict(), "max_files": True}
        with self.assertRaises(JobStateError):
            PolicySnapshot.from_dict(bad_bool_as_int)
        bad_int_as_bool = {**snap.to_dict(), "allow_bitmap_subs": 1}
        with self.assertRaises(JobStateError):
            PolicySnapshot.from_dict(bad_int_as_bool)
        bad_zero = {**snap.to_dict(), "max_files": 0}
        with self.assertRaises(JobStateError):
            PolicySnapshot.from_dict(bad_zero)
        ok_zero_slack = {**snap.to_dict(), "disk_watchdog_slack_bytes": 0}
        self.assertEqual(PolicySnapshot.from_dict(ok_zero_slack).disk_watchdog_slack_bytes, 0)

    def test_spec_example_json_round_trip_and_status_view(self) -> None:
        spec_payload = _extract_spec_state_json()
        state = JobState.from_dict(spec_payload)
        self.assertEqual(state.schema_version, SCHEMA_VERSION)
        self.assertEqual(state.job_id, "tq-0123456789ab")
        self.assertEqual(state.stage, JobStage.DOWNLOADING)
        self.assertEqual(state.to_dict(), spec_payload)

        view = JobStatusView(
            state=state,
            source="active",
            locked=True,
            stale=False,
            effective_resumable=False,
        )
        view_dict = view.to_dict()
        self.assertEqual(view_dict["job_id"], "tq-0123456789ab")
        self.assertEqual(view_dict["source"], "active")
        self.assertTrue(view_dict["locked"])
        self.assertFalse(view_dict["stale"])
        self.assertFalse(view_dict["effective_resumable"])

    def test_job_state_from_dict_rejects_corrupt_fields(self) -> None:
        base = _extract_spec_state_json()

        bad_cases = [
            {**base, "schema_version": 2},
            {**base, "schema_version": True},
            {**base, "job_id": "bad-id"},
            {**base, "mode": "daemon"},
            {**base, "btih": "NOT-HEX"},
            {**base, "stage": "unknown_stage"},
            {**base, "downloaded_bytes": -1},
            {**base, "total_bytes": -10},
            {**base, "speed_bps": -5},
            {**base, "eta_seconds": -1},
            {**base, "peers": -2},
            {**base, "seeders": -1},
            {**base, "pid": 0},
            {**base, "pid": True},
            {**base, "percent": -0.1},
            {**base, "percent": 100.1},
            {**base, "percent": math.nan},
            {**base, "percent": math.inf},
            {**base, "percent": True},
            {**base, "resumable": "yes"},
            {**base, "promoted_files": "not-a-list"},
            {**base, "error": {"code": "", "message": "x"}},
            {**base, "error": "not-a-dict"},
        ]
        for payload in bad_cases:
            with self.assertRaises(JobStateError, msg=f"Expected rejection for {payload}"):
                JobState.from_dict(payload)


def _sample_state(
    job_id: str = "tq-0123456789ab",
    *,
    stage: JobStage = JobStage.DOWNLOADING,
    updated_at_utc: str = "2026-12-16T12:05:12+00:00",
    resumable: bool = True,
) -> JobState:
    return JobState(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        mode="fetch",
        btih="0123456789abcdef0123456789abcdef01234567",
        title="SampleRelease",
        stage=stage,
        started_at_utc="2026-12-16T12:00:00+00:00",
        updated_at_utc=updated_at_utc,
        output_dir="/clean-media",
        policy_snapshot=PolicySnapshot.from_policy_config(PolicyConfig()),
        total_bytes=1024**3,
        downloaded_bytes=1024**2,
        percent=0.1,
        resumable=resumable,
    )


class TestPortsAndFileJobStateStoreS24(unittest.TestCase):
    """S24: v0.2 ports and FileJobStateStore atomic 0600, flock, symlink/size caps, top-N history."""

    def test_v02_ports_are_runtime_checkable_and_backward_compatible(self) -> None:
        for proto in (
            RunningProcess,
            PeekableRunningProcess,
            DownloaderRuntimePort,
            ObservableDownloaderPort,
            ContainerControlPort,
            JobLockHandle,
            JobStateStorePort,
            ProgressReporterPort,
        ):
            self.assertTrue(getattr(proto, "_is_runtime_protocol", False), proto)
        self.assertIn(RunningProcess, PeekableRunningProcess.__mro__)
        self.assertIn(DownloaderRuntimePort, ObservableDownloaderPort.__mro__)
        self.assertIn("peek_stdout_tail", PeekableRunningProcess.__protocol_attrs__)
        self.assertNotIn("peek_stdout_tail", RunningProcess.__protocol_attrs__)
        self.assertIn("download_selected_observed", ObservableDownloaderPort.__protocol_attrs__)
        self.assertNotIn("download_selected_observed", DownloaderRuntimePort.__protocol_attrs__)

    def test_atomic_0600_writes_state_history_and_pause_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            store = FileJobStateStore(work_root)
            self.assertIsInstance(store, JobStateStorePort)

            # Missing work_root is clean and read-only
            self.assertIsNone(store.read_active_state("tq-0123456789ab"))
            self.assertIsNone(store.read_history_state("tq-0123456789ab"))
            self.assertEqual(store.list_active_states(), [])
            self.assertEqual(store.list_history_states(), ([], 0))
            self.assertFalse(store.is_pause_requested("tq-0123456789ab"))
            self.assertFalse(work_root.exists())

            st = _sample_state("tq-0123456789ab")
            state_path = store.write_active_state(st)
            self.assertEqual(state_path, work_root / "tq-0123456789ab" / STATE_FILENAME)
            self.assertEqual(stat.S_IMODE(os.lstat(state_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(state_path.parent).st_mode), 0o700)
            self.assertEqual(store.read_active_state("tq-0123456789ab"), st)
            self.assertEqual(store.list_active_states(), [st])

            # No leftover temp files
            self.assertEqual([p.name for p in state_path.parent.iterdir()], [STATE_FILENAME])

            # History atomic 0600 and history/ dir 0700
            done = _sample_state("tq-0123456789ab", stage=JobStage.COMPLETED, resumable=False)
            hist_path = store.write_history_state(done)
            self.assertEqual(hist_path, work_root / HISTORY_DIRNAME / "tq-0123456789ab.json")
            self.assertEqual(stat.S_IMODE(os.lstat(hist_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(hist_path.parent).st_mode), 0o700)
            self.assertEqual(store.read_history_state("tq-0123456789ab"), done)

            # Pause flag atomic 0600 + clear
            pause_path = store.request_pause("tq-0123456789ab")
            self.assertEqual(pause_path, work_root / "tq-0123456789ab" / PAUSE_FLAG_FILENAME)
            self.assertEqual(stat.S_IMODE(os.lstat(pause_path).st_mode), 0o600)
            self.assertTrue(store.is_pause_requested("tq-0123456789ab"))
            store.clear_pause_request("tq-0123456789ab")
            self.assertFalse(store.is_pause_requested("tq-0123456789ab"))

    def test_flock_exclusivity_and_non_creating_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            store = FileJobStateStore(work_root)
            jid = "tq-locktest01"

            # Probing absent lock must not create work_root, job_dir, or .lock
            self.assertFalse(store.is_job_locked(jid))
            self.assertFalse(work_root.exists())

            handle = store.acquire_job_lock(jid)
            self.assertIsInstance(handle, JobLockHandle)
            self.assertEqual(handle.job_id, jid)
            lock_path = work_root / jid / LOCK_FILENAME
            self.assertEqual(stat.S_IMODE(os.lstat(lock_path).st_mode), 0o600)
            self.assertTrue(store.is_job_locked(jid))

            # Second concurrent acquire fails closed with job_already_running
            with self.assertRaises(JobControlError) as ctx:
                store.acquire_job_lock(jid)
            self.assertEqual(ctx.exception.code, "job_already_running")

            # Release is idempotent and frees the lock
            handle.release()
            handle.release()
            self.assertFalse(store.is_job_locked(jid))

            # Context manager acquires and releases cleanly
            with store.acquire_job_lock(jid) as ctx_handle:
                self.assertEqual(ctx_handle.job_id, jid)
                self.assertTrue(store.is_job_locked(jid))
            self.assertFalse(store.is_job_locked(jid))

    def test_rejects_symlinks_non_regular_files_and_oversized_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_target = base / "outside.json"
            real_target.write_text("{}", encoding="utf-8")

            # Symlink at work_root
            sym_root = base / "sym_work"
            sym_root.symlink_to(base)
            sym_store = FileJobStateStore(sym_root)
            with self.assertRaises(PathSecurityError):
                sym_store.list_active_states()
            with self.assertRaises(PathSecurityError):
                sym_store.is_job_locked("tq-abc123")

            work_root = base / "work"
            store = FileJobStateStore(work_root)
            jid = "tq-symjob01"
            jdir = work_root / jid
            work_root.mkdir(mode=0o700)
            jdir.mkdir(mode=0o700)

            # Symlink at state.json
            (jdir / STATE_FILENAME).symlink_to(real_target)
            with self.assertRaises(PathSecurityError):
                store.read_active_state(jid)
            with self.assertRaises(PathSecurityError):
                store.write_active_state(_sample_state(jid))
            (jdir / STATE_FILENAME).unlink()

            # Symlink at .lock
            (jdir / LOCK_FILENAME).symlink_to(real_target)
            with self.assertRaises(PathSecurityError):
                store.is_job_locked(jid)
            with self.assertRaises(PathSecurityError):
                store.acquire_job_lock(jid)
            (jdir / LOCK_FILENAME).unlink()

            # Symlink at .pause-requested
            (jdir / PAUSE_FLAG_FILENAME).symlink_to(real_target)
            with self.assertRaises(PathSecurityError):
                store.is_pause_requested(jid)
            with self.assertRaises(PathSecurityError):
                store.clear_pause_request(jid)
            (jdir / PAUSE_FLAG_FILENAME).unlink()

            # Symlink at tq-* job dir
            (work_root / "tq-symdir01").symlink_to(jdir)
            with self.assertRaises(PathSecurityError):
                store.list_active_states()
            (work_root / "tq-symdir01").unlink()

            # Symlink at history/ dir
            (work_root / HISTORY_DIRNAME).symlink_to(jdir)
            with self.assertRaises(PathSecurityError):
                store.list_history_states()
            (work_root / HISTORY_DIRNAME).unlink()

            # Symlink inside history/
            (work_root / HISTORY_DIRNAME).mkdir(mode=0o700)
            (work_root / HISTORY_DIRNAME / f"{jid}.json").symlink_to(real_target)
            with self.assertRaises(PathSecurityError):
                store.read_history_state(jid)
            with self.assertRaises(PathSecurityError):
                store.list_history_states()
            (work_root / HISTORY_DIRNAME / f"{jid}.json").unlink()

            # > 1 MiB state.json rejected
            (jdir / STATE_FILENAME).write_bytes(b" " * (MAX_STATE_FILE_BYTES + 1))
            with self.assertRaises(JobStateError) as size_ctx:
                store.read_active_state(jid)
            self.assertEqual(size_ctx.exception.code, "state_file_too_large")

            # Mismatched job_id inside state.json rejected
            wrong = _sample_state("tq-other999")
            (jdir / STATE_FILENAME).write_text(json.dumps(wrong.to_dict()), encoding="utf-8")
            with self.assertRaises(JobStateError) as mismatch_ctx:
                store.read_active_state(jid)
            self.assertEqual(mismatch_ctx.exception.code, "job_id_mismatch")

    def test_list_history_states_reads_only_top_n_by_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            store = FileJobStateStore(work_root)
            history_dir = work_root / HISTORY_DIRNAME
            work_root.mkdir(mode=0o700)
            history_dir.mkdir(mode=0o700)

            # Plant 2 older CORRUPT history files + 3 newer valid history files
            corrupt_ids = ("tq-old001", "tq-old002")
            for idx, cid in enumerate(corrupt_ids, start=1):
                p = history_dir / f"{cid}.json"
                p.write_text("{corrupt-json-never-read", encoding="utf-8")
                os.utime(p, ns=(idx * 1_000_000_000, idx * 1_000_000_000))

            valid_ids = ("tq-new001", "tq-new002", "tq-new003")
            for idx, vid in enumerate(valid_ids, start=10):
                st = _sample_state(vid, stage=JobStage.COMPLETED, resumable=False)
                p = store.write_history_state(st)
                os.utime(p, ns=(idx * 1_000_000_000, idx * 1_000_000_000))

            # limit=2 reads only the 2 newest (never touching the corrupt older files)
            top2, total = store.list_history_states(limit=2)
            self.assertEqual(total, 5)
            self.assertEqual([s.job_id for s in top2], ["tq-new003", "tq-new002"])

            # limit=3 reads all 3 valid files without touching corrupt files
            top3, total3 = store.list_history_states(limit=3)
            self.assertEqual(total3, 5)
            self.assertEqual([s.job_id for s in top3], ["tq-new003", "tq-new002", "tq-new001"])

            # Removing corrupt files and passing limit=None returns all
            for cid in corrupt_ids:
                (history_dir / f"{cid}.json").unlink()
            all_states, total_all = store.list_history_states(limit=None)
            self.assertEqual(total_all, 3)
            self.assertEqual([s.job_id for s in all_states], ["tq-new003", "tq-new002", "tq-new001"])


if __name__ == "__main__":
    unittest.main()
