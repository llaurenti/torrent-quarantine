"""Tests for job lifecycle tracking, signal guards, and job control (S26, S27, S28, S29)."""

from __future__ import annotations

import os
import signal
import stat
import tempfile
import unittest
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from torrent_quarantine.adapters import FileJobStateStore
from torrent_quarantine.domain import (
    EBML_MAGIC,
    SCHEMA_VERSION,
    ContainerRuntimeError,
    DownloadProgressSample,
    JobControlError,
    JobPausedError,
    JobStage,
    JobState,
    JobStateError,
    NetguardHandle,
    PathSecurityError,
    PolicyConfig,
    PolicySnapshot,
    PreflightPolicyError,
    ProgressEvent,
    PromotionError,
    bencode,
    parse_torrent_bytes,
)
from torrent_quarantine.services import (
    JobTracker,
    cancel_job,
    defer_interrupt_signals,
    fetch_magnet,
    get_job_status,
    list_jobs_status,
    mask_interrupt_signals,
    pause_job,
    resume_job,
    verify_local,
    verify_resume_preconditions,
)

SAMPLE_MKV_RAW = EBML_MAGIC + b"\x9f\x42\x86\x81\x01RAW_MKV_PAYLOAD"
SAMPLE_MKV_CLEAN = EBML_MAGIC + b"\x9f\x42\x86\x81\x01CLEAN_MKV_PAYLOAD"


class FakeClock:
    def __init__(self, start_mono: float = 100.0) -> None:
        self._now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
        self._mono = start_mono

    def now_utc(self) -> datetime:
        return self._now

    def monotonic(self) -> float:
        return self._mono

    def sleep(self, seconds: float) -> None:
        self._mono += seconds

    def advance(self, seconds: float) -> None:
        self._mono += seconds


class FakeIdGenerator:
    def __init__(self, job_id: str = "tq-0123456789ab") -> None:
        self._job_id = job_id

    def new_job_id(self) -> str:
        return self._job_id


class RecordingProgressReporter:
    def __init__(self) -> None:
        self.events: list[ProgressEvent] = []
        self.closed = False

    def emit(self, event: ProgressEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


def _make_single_mkv_torrent(name: bytes = b"movie.mkv") -> tuple[bytes, str]:
    raw = bencode(
        {
            b"announce": b"https://tracker.example.org/announce",
            b"info": {
                b"name": name,
                b"piece length": 262144,
                b"pieces": b"\xaa" * 20,
                b"length": len(SAMPLE_MKV_RAW),
            },
        }
    )
    return raw, parse_torrent_bytes(raw).infohash_hex


class FakeNetworkPlane:
    def __init__(self, events: list[str], *, on_stop: Callable[[], None] | None = None) -> None:
        self.events = events
        self._on_stop = on_stop
        self.stop_count = 0

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        self.events.append("start_netguard")
        return NetguardHandle(container_name=f"tq-netguard-{job_id}", job_id=job_id)

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        self.events.append("verify_netguard_ready")

    def stop_netguard(self, handle: NetguardHandle) -> None:
        self.events.append("stop_netguard")
        self.stop_count += 1
        if self._on_stop is not None:
            self._on_stop()

    def probe_netguard_isolation(
        self, handle: NetguardHandle, blocked_targets: Sequence[tuple[str, int]], allowed_target: tuple[str, int], timeout_s: float
    ) -> dict[str, Any]:
        return {"ok": True}


class FakeObservableDownloader:
    def __init__(
        self,
        *,
        on_fetch_metadata: Callable[[str, Path], None],
        on_download_observed: Callable[..., None],
    ) -> None:
        self._on_fetch_metadata = on_fetch_metadata
        self._on_download_observed = on_download_observed
        self.observed_calls = 0
        self.fallback_calls = 0

    def build_images(self, repo_root: Path) -> list[str]:
        return []

    def fetch_metadata(
        self, job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self._on_fetch_metadata(canonical_magnet, meta_dir)

    def download_selected(
        self, job_id: str, minimal_torrent: Path, selected_indices: tuple[int, ...], dl_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self.fallback_calls += 1

    def download_selected_observed(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
        *,
        expected_total_bytes: int | None = None,
        resume: bool = False,
        on_progress: Callable[[DownloadProgressSample], None] | None = None,
        should_pause: Callable[[], bool] | None = None,
    ) -> None:
        self.observed_calls += 1
        self._on_download_observed(
            job_id=job_id,
            dl_dir=dl_dir,
            expected_total_bytes=expected_total_bytes,
            resume=resume,
            on_progress=on_progress,
            should_pause=should_pause,
        )


class FakeLegacyDownloader:
    """v0.1-only downloader without download_selected_observed."""

    def __init__(
        self,
        *,
        on_fetch_metadata: Callable[[str, Path], None],
        on_download_selected: Callable[[Path], None],
    ) -> None:
        self._on_fetch_metadata = on_fetch_metadata
        self._on_download_selected = on_download_selected

    def build_images(self, repo_root: Path) -> list[str]:
        return []

    def fetch_metadata(
        self, job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self._on_fetch_metadata(canonical_magnet, meta_dir)

    def download_selected(
        self, job_id: str, minimal_torrent: Path, selected_indices: tuple[int, ...], dl_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        self._on_download_selected(dl_dir)


class FakeSandbox:
    def __init__(self, *, interrupt_on_mode: str | None = None) -> None:
        self._interrupt_on_mode = interrupt_on_mode

    def run_stage2(
        self, job_id: str, stage_dir: Path, policy_toml: Path, state_dir: Path, args: Sequence[str], timeout_s: float
    ) -> dict[str, Any]:
        mode = args[1]
        if self._interrupt_on_mode == mode:
            raise KeyboardInterrupt(f"interrupted in {mode}")
        import json

        manifest = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
        files_out: dict[str, Any] = {}
        for name in manifest["files"]:
            if mode == "remux":
                (stage_dir / "staging" / name).write_bytes(SAMPLE_MKV_CLEAN)
                files_out[name] = {
                    "ok": True,
                    "stripped_streams": [],
                    "converted_subtitles": [],
                    "decode_probes": [1.0],
                }
            else:
                files_out[name] = {"ok": True}
        return {"ok": True, "files": files_out}


class RecordingStateStore(FileJobStateStore):
    def __init__(self, work_root: Path, clock: FakeClock, *, fail_history_exc: Exception | None = None) -> None:
        super().__init__(work_root)
        self._clock = clock
        self._fail_history_exc = fail_history_exc
        self.active_writes: list[tuple[float, JobStage, int]] = []

    def write_active_state(self, state: JobState) -> Path:
        self.active_writes.append((self._clock.monotonic(), state.stage, state.downloaded_bytes))
        return super().write_active_state(state)

    def write_history_state(self, state: JobState) -> Path:
        if self._fail_history_exc is not None:
            raise self._fail_history_exc
        return super().write_history_state(state)


class JobLifecycleTests(unittest.TestCase):
    def test_stage1b_keyboard_interrupt_auto_pauses_masks_signals_and_preserves_job_dir(self) -> None:
        torrent_bytes, btih = _make_single_mkv_torrent()
        magnet = f"magnet:?xt=urn:btih:{btih}&dn=SampleMovie"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            reporter = RecordingProgressReporter()
            events: list[str] = []
            sigint_during_stop: list[Any] = []

            net = FakeNetworkPlane(events, on_stop=lambda: sigint_during_stop.append(signal.getsignal(signal.SIGINT)))

            def _on_dl(*, dl_dir: Path, on_progress: Any, **_: Any) -> None:
                (dl_dir / "movie.mkv").write_bytes(SAMPLE_MKV_RAW[:8])
                on_progress(DownloadProgressSample(downloaded_bytes=8, total_bytes=len(SAMPLE_MKV_RAW), percent=38.0, speed_bps=4096, eta_seconds=5, peers=3, seeders=1))
                raise KeyboardInterrupt("user Ctrl-C")

            dl = FakeObservableDownloader(
                on_fetch_metadata=lambda _m, meta_dir: (meta_dir / "meta.torrent").write_bytes(torrent_bytes),
                on_download_observed=_on_dl,
            )

            original_sigint = signal.getsignal(signal.SIGINT)
            with self.assertRaises(JobPausedError) as ctx:
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                    sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-pause01"),
                    state_store=store, progress_reporter=reporter,
                )

            self.assertEqual(ctx.exception.code, "job_paused")
            self.assertEqual(ctx.exception.details, {"job_id": "tq-pause01", "resumable": True})
            self.assertEqual(net.stop_count, 2)
            self.assertEqual(sigint_during_stop, [original_sigint, signal.SIG_IGN])
            self.assertIs(signal.getsignal(signal.SIGINT), original_sigint)

            job_dir = work_root / "tq-pause01"
            self.assertTrue(job_dir.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(job_dir).st_mode), 0o700)
            self.assertTrue((job_dir / "meta-clean" / "job.torrent").is_file())
            self.assertTrue((job_dir / "dl" / "movie.mkv").is_file())

            active = store.read_active_state("tq-pause01")
            assert active is not None
            self.assertEqual(active.stage, JobStage.PAUSED)
            self.assertTrue(active.resumable)
            self.assertIsNone(active.pid)
            self.assertIsNone(active.speed_bps)
            self.assertIsNone(active.eta_seconds)
            self.assertEqual(active.downloaded_bytes, 8)
            self.assertIsNone(store.read_history_state("tq-pause01"))
            self.assertFalse(store.is_job_locked("tq-pause01"))
            self.assertTrue(reporter.closed)
            self.assertEqual(reporter.events[-1].stage, JobStage.PAUSED)

    def test_cooperative_external_pause_request_does_not_overwrite_paused_or_wipe(self) -> None:
        torrent_bytes, btih = _make_single_mkv_torrent()
        magnet = f"magnet:?xt=urn:btih:{btih}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = RecordingStateStore(work_root, clock)
            reporter = RecordingProgressReporter()
            net = FakeNetworkPlane([])

            def _on_dl(*, job_id: str, dl_dir: Path, on_progress: Any, should_pause: Any, **_: Any) -> None:
                (dl_dir / "movie.mkv").write_bytes(SAMPLE_MKV_RAW[:10])
                # Simulate external `pause`: write .pause-requested before Stage 1b next writes state.json.
                store.request_pause(job_id)
                clock.advance(5.0)
                writes_before = len(store.active_writes)
                on_progress(DownloadProgressSample(downloaded_bytes=10, total_bytes=len(SAMPLE_MKV_RAW), percent=45.0))
                # Must NOT write DOWNLOADING to state.json once .pause-requested exists!
                self.assertEqual(len(store.active_writes), writes_before)
                self.assertTrue(should_pause())
                raise JobPausedError(f"Stage 1b download paused for '{job_id}'", details={"job_id": job_id, "resumable": True})

            dl = FakeObservableDownloader(
                on_fetch_metadata=lambda _m, meta_dir: (meta_dir / "meta.torrent").write_bytes(torrent_bytes),
                on_download_observed=_on_dl,
            )

            with self.assertRaises(JobPausedError):
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                    sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-coop01"),
                    state_store=store, progress_reporter=reporter,
                )

            job_dir = work_root / "tq-coop01"
            self.assertTrue(job_dir.is_dir())
            self.assertEqual(stat.S_IMODE(os.lstat(job_dir).st_mode), 0o700)
            active = store.read_active_state("tq-coop01")
            assert active is not None
            self.assertEqual(active.stage, JobStage.PAUSED)
            self.assertIsNone(store.read_history_state("tq-coop01"))
            self.assertFalse(store.is_job_locked("tq-coop01"))

    def test_legacy_downloader_fallback_honors_pause_request_on_container_stop(self) -> None:
        torrent_bytes, btih = _make_single_mkv_torrent()
        magnet = f"magnet:?xt=urn:btih:{btih}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            net = FakeNetworkPlane([])

            def _on_legacy_dl(dl_dir: Path) -> None:
                store.request_pause("tq-legacy01")
                raise ContainerRuntimeError("container stopped by external pause", code="downloader_fetch_failed")

            dl = FakeLegacyDownloader(
                on_fetch_metadata=lambda _m, meta_dir: (meta_dir / "meta.torrent").write_bytes(torrent_bytes),
                on_download_selected=_on_legacy_dl,
            )

            with self.assertRaises(JobPausedError):
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                    sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-legacy01"),
                    state_store=store,
                )
            self.assertTrue((work_root / "tq-legacy01").is_dir())
            self.assertIsNone(store.read_history_state("tq-legacy01"))

    def test_stage1a_interrupt_records_job_interrupted_and_cleans_up(self) -> None:
        _, btih = _make_single_mkv_torrent()
        magnet = f"magnet:?xt=urn:btih:{btih}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            reporter = RecordingProgressReporter()
            net = FakeNetworkPlane([])

            def _interrupt_meta(_m: str, _meta_dir: Path) -> None:
                raise KeyboardInterrupt("Ctrl-C in Stage 1a")

            dl = FakeObservableDownloader(on_fetch_metadata=_interrupt_meta, on_download_observed=lambda **_: None)
            with self.assertRaises(KeyboardInterrupt):
                fetch_magnet(
                    magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                    sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-int1a"),
                    state_store=store, progress_reporter=reporter,
                )

            self.assertEqual(net.stop_count, 1)
            self.assertFalse((work_root / "tq-int1a").exists())
            hist = store.read_history_state("tq-int1a")
            assert hist is not None
            self.assertEqual(hist.stage, JobStage.FAILED)
            self.assertFalse(hist.resumable)
            self.assertIsNone(hist.pid)
            assert hist.error is not None
            self.assertEqual(hist.error["code"], "job_interrupted")
            self.assertTrue(reporter.closed)

    def test_stage2_interrupt_records_job_interrupted_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir, local_file = root / "work", root / "out", root / "clip.mkv"
            local_file.write_bytes(SAMPLE_MKV_RAW)
            clock = FakeClock()
            store = FileJobStateStore(work_root)

            with self.assertRaises(KeyboardInterrupt):
                verify_local(
                    local_file, output_dir, work_root=work_root, sandbox=FakeSandbox(interrupt_on_mode="remux"),
                    clock=clock, id_generator=FakeIdGenerator("tq-int2a"), state_store=store,
                )

            self.assertFalse((work_root / "tq-int2a").exists())
            hist = store.read_history_state("tq-int2a")
            assert hist is not None
            self.assertEqual(hist.stage, JobStage.FAILED)
            assert hist.error is not None
            self.assertEqual(hist.error["code"], "job_interrupted")

    def test_history_write_failure_never_masks_primary_error_or_skips_cleanup(self) -> None:
        bad_torrent = bencode(
            {
                b"announce": b"https://tracker.example.org/announce",
                b"info": {
                    b"name": b"evil.exe",
                    b"piece length": 262144,
                    b"pieces": b"\xaa" * 20,
                    b"length": 100,
                },
            }
        )
        btih = parse_torrent_bytes(bad_torrent).infohash_hex
        magnet = f"magnet:?xt=urn:btih:{btih}"

        for failure_exc in (OSError("disk full"), JobStateError("corrupt ledger", code="state_write_failed")):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                work_root, output_dir = root / "work", root / "out"
                clock = FakeClock()
                store = RecordingStateStore(work_root, clock, fail_history_exc=failure_exc)
                reporter = RecordingProgressReporter()
                net = FakeNetworkPlane([])
                dl = FakeObservableDownloader(
                    on_fetch_metadata=lambda _m, meta_dir: (meta_dir / "meta.torrent").write_bytes(bad_torrent),
                    on_download_observed=lambda **_: None,
                )

                with self.assertRaises(PreflightPolicyError):
                    fetch_magnet(
                        magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                        sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-histfail"),
                        state_store=store, progress_reporter=reporter,
                    )

                self.assertFalse((work_root / "tq-histfail").exists())
                self.assertTrue(reporter.closed)

    def test_state_json_two_second_throttle_and_immediate_stage_flush(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock(start_mono=100.0)
            store = RecordingStateStore(work_root, clock)
            reporter = RecordingProgressReporter()
            tracker = JobTracker(
                job_id="tq-throttle01", mode="fetch", output_dir=output_dir, policy=PolicyConfig(),
                clock=clock, state_store=store, progress_reporter=reporter,
            )

            tracker.start_downloading(total_bytes=1000)
            self.assertEqual(len(store.active_writes), 1)

            clock.advance(0.5)
            tracker.update_download_progress(DownloadProgressSample(downloaded_bytes=100, total_bytes=1000, percent=10.0))
            clock.advance(1.4)  # total elapsed = 1.9s < 2.0s
            tracker.update_download_progress(DownloadProgressSample(downloaded_bytes=250, total_bytes=1000, percent=25.0))
            self.assertEqual(len(store.active_writes), 1)
            self.assertEqual(len(reporter.events), 3)  # reporter gets every sample

            clock.advance(0.1)  # total elapsed = 2.0s -> flush!
            tracker.update_download_progress(DownloadProgressSample(downloaded_bytes=500, total_bytes=1000, percent=50.0))
            self.assertEqual(len(store.active_writes), 2)
            self.assertEqual(store.active_writes[-1], (102.0, JobStage.DOWNLOADING, 500))

            clock.advance(0.3)  # < 2.0s, but stage transition must flush immediately!
            tracker.start_stage2a(file_count=1)
            self.assertEqual(len(store.active_writes), 3)
            self.assertEqual(store.active_writes[-1][1], JobStage.STAGE2A_REMUX)
            tracker.close()

    def test_completed_fetch_writes_history_uses_observed_downloader_and_cleans_job_dir(self) -> None:
        torrent_bytes, btih = _make_single_mkv_torrent()
        magnet = f"magnet:?xt=urn:btih:{btih}&dn=CleanFilm"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            reporter = RecordingProgressReporter()
            net = FakeNetworkPlane([])

            def _on_dl(*, dl_dir: Path, on_progress: Any, **_: Any) -> None:
                (dl_dir / "movie.mkv").write_bytes(SAMPLE_MKV_RAW)
                on_progress(DownloadProgressSample(downloaded_bytes=len(SAMPLE_MKV_RAW), total_bytes=len(SAMPLE_MKV_RAW), percent=100.0))

            dl = FakeObservableDownloader(
                on_fetch_metadata=lambda _m, meta_dir: (meta_dir / "meta.torrent").write_bytes(torrent_bytes),
                on_download_observed=_on_dl,
            )

            result = fetch_magnet(
                magnet, output_dir, work_root=work_root, network_plane=net, downloader=dl,
                sandbox=FakeSandbox(), clock=clock, id_generator=FakeIdGenerator("tq-done01"),
                state_store=store, progress_reporter=reporter,
            )

            self.assertEqual(dl.observed_calls, 1)
            self.assertEqual(dl.fallback_calls, 0)
            self.assertFalse((work_root / "tq-done01").exists())
            hist = store.read_history_state("tq-done01")
            assert hist is not None
            self.assertEqual(hist.stage, JobStage.COMPLETED)
            self.assertFalse(hist.resumable)
            self.assertIsNone(hist.pid)
            self.assertEqual(hist.report_path, str(result.promotion.report_path))
            self.assertEqual(hist.promoted_files, tuple(str(p) for p in result.promotion.promoted_paths))
            stages = [e.stage for e in reporter.events]
            self.assertEqual(
                stages,
                [
                    JobStage.FETCHING_METADATA,
                    JobStage.PREFLIGHT,
                    JobStage.DOWNLOADING,
                    JobStage.DOWNLOADING,
                    JobStage.STAGE2A_REMUX,
                    JobStage.STAGE2B_AUDIT,
                    JobStage.PROMOTING,
                    JobStage.COMPLETED,
                ],
            )
            self.assertTrue(reporter.closed)

    def test_signal_mask_and_defer_context_managers(self) -> None:
        original = signal.getsignal(signal.SIGINT)
        with mask_interrupt_signals():
            self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
            os.kill(os.getpid(), signal.SIGINT)
        self.assertIs(signal.getsignal(signal.SIGINT), original)

        finished_critical_section = False
        with self.assertRaises(KeyboardInterrupt):
            with defer_interrupt_signals():
                os.kill(os.getpid(), signal.SIGINT)
                finished_critical_section = True
        self.assertTrue(finished_critical_section)
        self.assertIs(signal.getsignal(signal.SIGINT), original)


class FakeContainerController:
    def __init__(self, *, on_stop: Callable[[str, int], None] | None = None) -> None:
        self._on_stop = on_stop
        self.calls: list[tuple[str, int]] = []

    def stop_job_containers(self, job_id: str, *, timeout_s: int = 5) -> list[str]:
        self.calls.append((job_id, timeout_s))
        if self._on_stop is not None:
            self._on_stop(job_id, timeout_s)
        return [f"tq-dl-fetch-{job_id}", f"tq-netguard-{job_id}"]


def _make_job_state(
    job_id: str,
    *,
    stage: JobStage,
    output_dir: Path,
    btih: str | None = "a" * 40,
    mode: str = "fetch",
    updated_at_utc: str = "2026-12-16T12:00:00+00:00",
    resumable: bool = False,
    pid: int | None = 4242,
    policy: PolicyConfig | None = None,
    error: dict[str, Any] | None = None,
) -> JobState:
    cfg = policy if policy is not None else PolicyConfig()
    return JobState(
        schema_version=SCHEMA_VERSION,
        job_id=job_id,
        mode=mode,  # type: ignore[arg-type]
        btih=btih,
        title=f"Title-{job_id}",
        stage=stage,
        started_at_utc="2026-12-16T11:00:00+00:00",
        updated_at_utc=updated_at_utc,
        output_dir=str(output_dir),
        policy_snapshot=PolicySnapshot.from_policy_config(cfg),
        total_bytes=len(SAMPLE_MKV_RAW),
        downloaded_bytes=8,
        percent=30.0,
        speed_bps=2048 if stage == JobStage.DOWNLOADING else None,
        eta_seconds=10 if stage == JobStage.DOWNLOADING else None,
        resumable=resumable,
        pid=pid,
        error=error,
    )


def _seed_resumable_job(
    store: FileJobStateStore,
    job_id: str,
    output_dir: Path,
    *,
    stage: JobStage = JobStage.PAUSED,
    policy: PolicyConfig | None = None,
    updated_at_utc: str = "2026-12-16T12:00:00+00:00",
    torrent_name: bytes = b"movie.mkv",
    partial_bytes: bytes = SAMPLE_MKV_RAW[:8],
) -> tuple[bytes, str, Path]:
    torrent_bytes, btih = _make_single_mkv_torrent(name=torrent_name)
    job_dir = store.job_dir(job_id)
    (job_dir / "meta-clean").mkdir(parents=True, exist_ok=True)
    (job_dir / "dl").mkdir(parents=True, exist_ok=True)
    os.chmod(job_dir, 0o700)
    (job_dir / "meta-clean" / "job.torrent").write_bytes(torrent_bytes)
    if partial_bytes:
        (job_dir / "dl" / torrent_name.decode("utf-8")).write_bytes(partial_bytes)
    state = _make_job_state(
        job_id,
        stage=stage,
        output_dir=output_dir,
        btih=btih,
        updated_at_utc=updated_at_utc,
        resumable=True,
        pid=None if stage == JobStage.PAUSED else 9999,
        policy=policy,
    )
    store.write_active_state(state)
    return torrent_bytes, btih, job_dir


class JobControlStatusTests(unittest.TestCase):
    """S26: Read-only status discovery, flock stale detection, history cap, and symlink guards."""

    def test_status_missing_work_root_returns_empty_without_creating_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "nonexistent-work"
            store = FileJobStateStore(work_root)
            result = list_jobs_status(store)
            self.assertEqual(result.jobs, ())
            self.assertEqual(result.history_total, 0)
            self.assertFalse(result.history_truncated)
            self.assertFalse(work_root.exists())

    def test_status_deduplicates_sorts_newest_first_and_detects_flock_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)

            # 1. Live locked downloading job
            _seed_resumable_job(store, "tq-live01", output_dir, stage=JobStage.DOWNLOADING, updated_at_utc="2026-12-16T12:03:00+00:00")
            # 2. Stale unlocked downloading job with valid artifacts
            _seed_resumable_job(store, "tq-stale01", output_dir, stage=JobStage.DOWNLOADING, updated_at_utc="2026-12-16T12:02:00+00:00")
            # 3. Paused job with valid artifacts
            _seed_resumable_job(store, "tq-paused01", output_dir, stage=JobStage.PAUSED, updated_at_utc="2026-12-16T12:04:00+00:00")
            # 4. Paused job missing dl/ -> effective_resumable must be False
            _, _, missing_dl_dir = _seed_resumable_job(store, "tq-nodl01", output_dir, stage=JobStage.PAUSED, updated_at_utc="2026-12-16T12:01:00+00:00")
            (missing_dl_dir / "dl" / "movie.mkv").unlink()
            (missing_dl_dir / "dl").rmdir()
            # 5. Stale stage2a job -> stale=True, effective_resumable=False
            store.write_active_state(
                _make_job_state("tq-st2a01", stage=JobStage.STAGE2A_REMUX, output_dir=output_dir, updated_at_utc="2026-12-16T12:00:30+00:00")
            )
            # 6. Duplicate history entry for tq-paused01 (must be deduplicated in favor of active) + unique history job
            store.write_history_state(
                _make_job_state("tq-paused01", stage=JobStage.COMPLETED, output_dir=output_dir, updated_at_utc="2026-12-16T11:59:00+00:00", pid=None)
            )
            store.write_history_state(
                _make_job_state("tq-hist01", stage=JobStage.COMPLETED, output_dir=output_dir, updated_at_utc="2026-12-16T12:05:00+00:00", pid=None)
            )

            with store.acquire_job_lock("tq-live01"):
                result = list_jobs_status(store)
                ids = [view.state.job_id for view in result.jobs]
                self.assertEqual(ids, ["tq-hist01", "tq-paused01", "tq-live01", "tq-stale01", "tq-nodl01", "tq-st2a01"])
                by_id = {view.state.job_id: view for view in result.jobs}

                self.assertEqual(by_id["tq-live01"].source, "active")
                self.assertTrue(by_id["tq-live01"].locked)
                self.assertFalse(by_id["tq-live01"].stale)
                self.assertFalse(by_id["tq-live01"].effective_resumable)

                self.assertFalse(by_id["tq-stale01"].locked)
                self.assertTrue(by_id["tq-stale01"].stale)
                self.assertTrue(by_id["tq-stale01"].effective_resumable)
                # Read-only check: probing stale job must NOT create .lock
                self.assertFalse((work_root / "tq-stale01" / ".lock").exists())

                self.assertEqual(by_id["tq-paused01"].source, "active")
                self.assertFalse(by_id["tq-paused01"].stale)
                self.assertTrue(by_id["tq-paused01"].effective_resumable)

                self.assertFalse(by_id["tq-nodl01"].effective_resumable)
                self.assertTrue(by_id["tq-st2a01"].stale)
                self.assertFalse(by_id["tq-st2a01"].effective_resumable)

                self.assertEqual(by_id["tq-hist01"].source, "history")
                self.assertFalse(by_id["tq-hist01"].locked)
                self.assertFalse(by_id["tq-hist01"].stale)
                self.assertFalse(by_id["tq-hist01"].effective_resumable)

                single = get_job_status(store, "tq-hist01")
                self.assertEqual(single.source, "history")
                self.assertEqual(single.state.stage, JobStage.COMPLETED)

            with self.assertRaises(JobControlError) as ctx:
                get_job_status(store, "tq-doesnotexist")
            self.assertEqual(ctx.exception.code, "job_not_found")

    def test_status_history_cap_20_and_include_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)
            for idx in range(25):
                job_id = f"tq-hist{idx:02d}"
                path = store.write_history_state(
                    _make_job_state(
                        job_id,
                        stage=JobStage.COMPLETED,
                        output_dir=output_dir,
                        updated_at_utc=f"2026-12-16T12:{idx:02d}:00+00:00",
                        pid=None,
                    )
                )
                ts = 1_700_000_000 + idx * 10
                os.utime(path, (ts, ts))

            capped = list_jobs_status(store)
            self.assertEqual(len(capped.jobs), 20)
            self.assertEqual(capped.history_total, 25)
            self.assertTrue(capped.history_truncated)
            self.assertEqual(capped.jobs[0].state.job_id, "tq-hist24")
            self.assertEqual(capped.jobs[-1].state.job_id, "tq-hist05")

            uncapped = list_jobs_status(store, include_all=True)
            self.assertEqual(len(uncapped.jobs), 25)
            self.assertEqual(uncapped.history_total, 25)
            self.assertFalse(uncapped.history_truncated)

    def test_status_fails_closed_on_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real"
            target.mkdir()
            link_root = root / "work-link"
            os.symlink(target, link_root)
            with self.assertRaises(PathSecurityError):
                list_jobs_status(FileJobStateStore(link_root))

            work_root = root / "work"
            work_root.mkdir()
            os.symlink(target, work_root / "tq-symlink01")
            with self.assertRaises(PathSecurityError):
                list_jobs_status(FileJobStateStore(work_root))


class JobControlPauseAndCancelTests(unittest.TestCase):
    """S27 (pause ordering/idempotency/guards) and S28 part 2 (cancel flock/promoting guards)."""

    def test_pause_writes_flag_and_state_before_stopping_containers_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            _, _, job_dir = _seed_resumable_job(store, "tq-pauseme", output_dir, stage=JobStage.DOWNLOADING)

            observed_before_stop: list[tuple[bool, JobStage | None, int | None]] = []

            def _check_ordering(job_id: str, _timeout_s: int) -> None:
                flag_exists = store.is_pause_requested(job_id)
                current = store.read_active_state(job_id)
                observed_before_stop.append((flag_exists, current.stage if current else None, current.pid if current else -1))

            ctrl = FakeContainerController(on_stop=_check_ordering)
            res1 = pause_job("tq-pauseme", state_store=store, container_control=ctrl, clock=clock)

            self.assertFalse(res1.already_paused)
            self.assertEqual(res1.state.stage, JobStage.PAUSED)
            self.assertTrue(res1.state.resumable)
            self.assertIsNone(res1.state.pid)
            self.assertIsNone(res1.state.speed_bps)
            self.assertIsNone(res1.state.eta_seconds)
            self.assertEqual(observed_before_stop, [(True, JobStage.PAUSED, None)])
            self.assertEqual(ctrl.calls, [("tq-pauseme", 5)])
            self.assertEqual(stat.S_IMODE(os.lstat(job_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(job_dir / ".pause-requested").st_mode), 0o600)

            # Second pause is idempotent and does not call stop_job_containers again
            res2 = pause_job("tq-pauseme", state_store=store, container_control=ctrl, clock=clock)
            self.assertTrue(res2.already_paused)
            self.assertEqual(res2.stopped_containers, ())
            self.assertEqual(len(ctrl.calls), 1)

    def test_pause_rejects_non_pausable_stages_and_missing_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            ctrl = FakeContainerController()

            with self.assertRaises(JobControlError) as ctx_missing:
                pause_job("tq-missing01", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_missing.exception.code, "job_not_found")

            for stage in (JobStage.FETCHING_METADATA, JobStage.PREFLIGHT, JobStage.STAGE2A_REMUX, JobStage.PROMOTING):
                jid = f"tq-np-{stage.value[:8]}"
                store.write_active_state(_make_job_state(jid, stage=stage, output_dir=output_dir))
                with self.assertRaises(JobControlError) as ctx:
                    pause_job(jid, state_store=store, container_control=ctrl, clock=clock)
                self.assertEqual(ctx.exception.code, "job_not_pausable")

            store.write_history_state(_make_job_state("tq-donehist", stage=JobStage.COMPLETED, output_dir=output_dir, pid=None))
            with self.assertRaises(JobControlError) as ctx_hist:
                pause_job("tq-donehist", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_hist.exception.code, "job_not_pausable")
            self.assertEqual(ctrl.calls, [])

    def test_cancel_guards_reject_running_promoting_and_terminal_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            ctrl = FakeContainerController()

            with self.assertRaises(JobControlError) as ctx_nf:
                cancel_job("tq-missing01", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_nf.exception.code, "job_not_found")

            store.write_history_state(_make_job_state("tq-comp01", stage=JobStage.COMPLETED, output_dir=output_dir, pid=None))
            with self.assertRaises(JobControlError) as ctx_comp:
                cancel_job("tq-comp01", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_comp.exception.code, "job_already_completed")

            store.write_history_state(_make_job_state("tq-fail01", stage=JobStage.FAILED, output_dir=output_dir, pid=None))
            with self.assertRaises(JobControlError) as ctx_fail:
                cancel_job("tq-fail01", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_fail.exception.code, "job_already_failed")

            # Live locked job -> job_running (never touches state/history/job_dir)
            _, _, live_dir = _seed_resumable_job(store, "tq-run01", output_dir, stage=JobStage.DOWNLOADING)
            with store.acquire_job_lock("tq-run01"):
                with self.assertRaises(JobControlError) as ctx_run:
                    cancel_job("tq-run01", state_store=store, container_control=ctrl, clock=clock)
                self.assertEqual(ctx_run.exception.code, "job_running")
            self.assertTrue(live_dir.is_dir())
            self.assertIsNone(store.read_history_state("tq-run01"))

            # Stale promoting job -> job_promoting_ambiguous (never marks cancelled or deletes job_dir)
            store.write_active_state(_make_job_state("tq-prom01", stage=JobStage.PROMOTING, output_dir=output_dir))
            with self.assertRaises(JobControlError) as ctx_prom:
                cancel_job("tq-prom01", state_store=store, container_control=ctrl, clock=clock)
            self.assertEqual(ctx_prom.exception.code, "job_promoting_ambiguous")
            self.assertTrue((work_root / "tq-prom01").is_dir())
            self.assertIsNone(store.read_history_state("tq-prom01"))
            self.assertEqual(ctrl.calls, [])

    def test_cancel_paused_and_stale_jobs_writes_history_removes_job_dir_and_spares_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            output_dir.mkdir()
            sentinel = output_dir / "existing.mkv"
            sentinel.write_bytes(b"keep-me")
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            ctrl = FakeContainerController()

            for jid, stage in (("tq-canpause", JobStage.PAUSED), ("tq-canstale", JobStage.DOWNLOADING)):
                _seed_resumable_job(store, jid, output_dir, stage=stage)
                res = cancel_job(jid, state_store=store, container_control=ctrl, clock=clock)
                self.assertTrue(res.removed_job_dir)
                self.assertEqual(res.state.stage, JobStage.FAILED)
                self.assertFalse(res.state.resumable)
                self.assertIsNone(res.state.pid)
                assert res.state.error is not None
                self.assertEqual(res.state.error["code"], "job_cancelled")
                self.assertFalse((work_root / jid).exists())
                hist = store.read_history_state(jid)
                assert hist is not None
                self.assertEqual(hist.stage, JobStage.FAILED)
                assert hist.error is not None
                self.assertEqual(hist.error["code"], "job_cancelled")

            self.assertEqual(sentinel.read_bytes(), b"keep-me")


class JobControlResumeTests(unittest.TestCase):
    """S29: Resume happy path and all zero-trust tamper/security rejections."""

    def test_resume_happy_path_verifies_resumes_and_promotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            clock = FakeClock()
            store = FileJobStateStore(work_root)
            reporter = RecordingProgressReporter()
            ctrl = FakeContainerController()
            net = FakeNetworkPlane([])

            _seed_resumable_job(store, "tq-resume01", output_dir, stage=JobStage.PAUSED)
            store.request_pause("tq-resume01")

            seen_resume: list[bool] = []
            locked_during_dl: list[bool] = []
            pause_flag_during_dl: list[bool] = []

            def _on_dl(*, job_id: str, dl_dir: Path, resume: bool, on_progress: Any, **_: Any) -> None:
                seen_resume.append(resume)
                locked_during_dl.append(store.is_job_locked(job_id))
                pause_flag_during_dl.append(store.is_pause_requested(job_id))
                (dl_dir / "movie.mkv").write_bytes(SAMPLE_MKV_RAW)
                on_progress(DownloadProgressSample(downloaded_bytes=len(SAMPLE_MKV_RAW), total_bytes=len(SAMPLE_MKV_RAW), percent=100.0))

            dl = FakeObservableDownloader(on_fetch_metadata=lambda *_: None, on_download_observed=_on_dl)
            result = resume_job(
                "tq-resume01",
                state_store=store,
                container_control=ctrl,
                network_plane=net,
                downloader=dl,
                sandbox=FakeSandbox(),
                clock=clock,
                progress_reporter=reporter,
                timeout_seconds=1800,
                keep_quarantine_on_fail=True,
            )

            self.assertEqual(result.job_id, "tq-resume01")
            self.assertEqual(seen_resume, [True])
            self.assertEqual(locked_during_dl, [True])
            self.assertEqual(pause_flag_during_dl, [False])
            self.assertEqual(ctrl.calls, [("tq-resume01", 5)])
            self.assertEqual(net.stop_count, 1)
            self.assertFalse((work_root / "tq-resume01").exists())
            self.assertFalse(store.is_job_locked("tq-resume01"))
            self.assertTrue((output_dir / "movie.mkv").is_file())
            self.assertEqual((output_dir / "movie.mkv").read_bytes(), SAMPLE_MKV_CLEAN)
            hist = store.read_history_state("tq-resume01")
            assert hist is not None
            self.assertEqual(hist.stage, JobStage.COMPLETED)
            self.assertFalse(hist.resumable)
            self.assertEqual(hist.policy_snapshot.timeout_seconds, 1800)
            self.assertTrue(hist.policy_snapshot.keep_quarantine_on_fail)
            self.assertTrue(reporter.closed)

    def test_resume_rejects_locked_running_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)
            _seed_resumable_job(store, "tq-locked01", output_dir, stage=JobStage.DOWNLOADING)
            net_events: list[str] = []
            with store.acquire_job_lock("tq-locked01"):
                with self.assertRaises(JobControlError) as ctx:
                    resume_job(
                        "tq-locked01",
                        state_store=store,
                        container_control=FakeContainerController(),
                        network_plane=FakeNetworkPlane(net_events),
                        downloader=FakeObservableDownloader(on_fetch_metadata=lambda *_: None, on_download_observed=lambda **_: None),
                        sandbox=FakeSandbox(),
                        clock=FakeClock(),
                    )
            self.assertEqual(ctx.exception.code, "job_already_running")
            self.assertEqual(net_events, [])

    def test_resume_rejects_non_resumable_stages_and_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)

            store.write_active_state(_make_job_state("tq-st2a02", stage=JobStage.STAGE2A_REMUX, output_dir=output_dir, resumable=False))
            with self.assertRaises(JobControlError) as ctx1:
                verify_resume_preconditions("tq-st2a02", state_store=store)
            self.assertEqual(ctx1.exception.code, "job_not_resumable")

            store.write_active_state(
                _make_job_state("tq-vlocal01", mode="verify-local", stage=JobStage.PAUSED, output_dir=output_dir, btih=None, resumable=True)
            )
            with self.assertRaises(JobControlError) as ctx2:
                verify_resume_preconditions("tq-vlocal01", state_store=store)
            self.assertEqual(ctx2.exception.code, "job_not_resumable")

            store.write_history_state(_make_job_state("tq-term01", stage=JobStage.COMPLETED, output_dir=output_dir, pid=None))
            with self.assertRaises(JobControlError) as ctx3:
                verify_resume_preconditions("tq-term01", state_store=store)
            self.assertEqual(ctx3.exception.code, "job_not_resumable")

    def test_resume_rejects_btih_tamper_symlinks_fifo_budget_overrun_and_preplanted_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_root, output_dir = root / "work", root / "out"
            store = FileJobStateStore(work_root)
            net_events: list[str] = []
            dl = FakeObservableDownloader(on_fetch_metadata=lambda *_: None, on_download_observed=lambda **_: None)

            def _run_resume(jid: str) -> None:
                resume_job(
                    jid,
                    state_store=store,
                    container_control=FakeContainerController(),
                    network_plane=FakeNetworkPlane(net_events),
                    downloader=dl,
                    sandbox=FakeSandbox(),
                    clock=FakeClock(),
                )

            # 1. BTIH tamper in meta-clean/job.torrent
            _, _, tamper_dir = _seed_resumable_job(store, "tq-tamper01", output_dir)
            other_torrent, _ = _make_single_mkv_torrent(name=b"different.mkv")
            (tamper_dir / "meta-clean" / "job.torrent").write_bytes(other_torrent)
            with self.assertRaises(PreflightPolicyError) as ctx_btih:
                _run_resume("tq-tamper01")
            self.assertEqual(ctx_btih.exception.code, "preflight_infohash_mismatch")
            self.assertFalse(store.is_job_locked("tq-tamper01"))

            # 2. Symlink planted inside dl/
            _, _, sym_dir = _seed_resumable_job(store, "tq-symdl01", output_dir)
            os.symlink("/etc/hosts", sym_dir / "dl" / "evil.mkv")
            with self.assertRaises(PathSecurityError) as ctx_sym:
                _run_resume("tq-symdl01")
            self.assertEqual(ctx_sym.exception.code, "path_symlink_forbidden")

            # 3. FIFO planted inside dl/
            _, _, fifo_dir = _seed_resumable_job(store, "tq-fifodl01", output_dir)
            os.mkfifo(fifo_dir / "dl" / "pipe.mkv")
            with self.assertRaises(PathSecurityError) as ctx_fifo:
                _run_resume("tq-fifodl01")
            self.assertEqual(ctx_fifo.exception.code, "path_not_regular_file")

            # 4. dl/ disk budget overrun
            tight_policy = PolicyConfig(max_total_bytes=100, max_file_bytes=100, disk_watchdog_slack_bytes=20)
            _, _, budget_dir = _seed_resumable_job(store, "tq-budget01", output_dir, policy=tight_policy)
            (budget_dir / "dl" / "bloat.bin").write_bytes(b"X" * 121)
            with self.assertRaises(PromotionError) as ctx_budget:
                _run_resume("tq-budget01")
            self.assertEqual(ctx_budget.exception.code, "resume_dl_budget_exceeded")

            # 5. Pre-planted stage2a/staging directory
            _, _, stage_dir = _seed_resumable_job(store, "tq-stage01", output_dir)
            (stage_dir / "stage2a" / "staging").mkdir(parents=True)
            with self.assertRaises(PathSecurityError) as ctx_stage:
                _run_resume("tq-stage01")
            self.assertEqual(ctx_stage.exception.code, "resume_unexpected_staging")

            # 6. Symlink output_dir
            real_out = root / "real-out"
            real_out.mkdir()
            link_out = root / "link-out"
            os.symlink(real_out, link_out)
            _seed_resumable_job(store, "tq-symout01", link_out)
            with self.assertRaises(PathSecurityError) as ctx_out:
                _run_resume("tq-symout01")
            self.assertEqual(ctx_out.exception.code, "path_symlink_forbidden")

            # 7. Existing target output subfolder fails closed before launching containers
            existing_target = root / "out" / "ExistingSubfolder"
            existing_target.mkdir(parents=True)
            _seed_resumable_job(store, "tq-existout01", existing_target)
            with self.assertRaises(PromotionError) as ctx_exist:
                _run_resume("tq-existout01")
            self.assertEqual(ctx_exist.exception.code, "promotion_target_exists")

            # Zero containers were ever started across all rejected resume attempts
            self.assertEqual(net_events, [])
            self.assertEqual(dl.observed_calls, 0)


if __name__ == "__main__":
    unittest.main()
