"""Tests for job lifecycle tracking, signal guards, and S28 part 1 pause/interrupt semantics."""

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
    ContainerRuntimeError,
    DownloadProgressSample,
    JobPausedError,
    JobStage,
    JobState,
    JobStateError,
    NetguardHandle,
    PolicyConfig,
    PreflightPolicyError,
    ProgressEvent,
    bencode,
    parse_torrent_bytes,
)
from torrent_quarantine.services import (
    JobTracker,
    defer_interrupt_signals,
    fetch_magnet,
    mask_interrupt_signals,
    verify_local,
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
            self.assertEqual(net.stop_count, 1)
            self.assertEqual(sigint_during_stop, [signal.SIG_IGN])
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


if __name__ == "__main__":
    unittest.main()
