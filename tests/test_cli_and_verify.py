"""Deterministic unit tests for Slice 7 CLI, verify_suite, and README examples (S20, S21)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from torrent_quarantine import cli
from torrent_quarantine.adapters import verifier_worker
from torrent_quarantine.domain import (
    EBML_MAGIC,
    SCHEMA_VERSION,
    ContainerRuntimeError,
    NetguardHandle,
    PolicyConfig,
    TorrentQuarantineError,
    bencode,
)
from torrent_quarantine.services.verify_suite import run_verify_suite

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_MKV_BYTES = EBML_MAGIC + b"\x9f\x42\x86\x81\x01FAKE_MATROSKA_PAYLOAD"
CLEAN_SRT_BYTES = b"1\n00:00:00,000 --> 00:00:01,500\nHello world\n"


class _FakeClock:
    def now_utc(self) -> datetime:
        return datetime(2026, 2, 1, 12, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        return 0.0

    def sleep(self, seconds: float) -> None:
        return None


class _FakeIdGenerator:
    def __init__(self) -> None:
        self._counter = 0

    def new_job_id(self) -> str:
        self._counter += 1
        return f"tq-{self._counter:012x}"


def _build_torrent_bytes(*, include_exe: bool = False) -> tuple[bytes, str]:
    files: list[dict[bytes, Any]] = [
        {b"length": len(VALID_MKV_BYTES), b"path": [b"movie.mkv"]},
        {b"length": len(CLEAN_SRT_BYTES), b"path": [b"movie.srt"]},
    ]
    if include_exe:
        files.append({b"length": 128, b"path": [b"setup.exe"]})
    info: dict[bytes, Any] = {
        b"files": files,
        b"name": b"SampleRelease",
        b"piece length": 16384,
        b"pieces": b"\x00" * 20,
    }
    raw_info = bencode(info)
    infohash_hex = hashlib.sha1(raw_info).hexdigest()
    torrent_bytes = bencode({b"announce": b"https://tracker.example/announce", b"info": info})
    return torrent_bytes, infohash_hex


class _FakeNetworkPlane:
    def __init__(self, *, nft_flush_denied: bool = True, allowed_reachable: bool = True, leak_blocked: bool = False) -> None:
        self.nft_flush_denied = nft_flush_denied
        self.allowed_reachable = allowed_reachable
        self.leak_blocked = leak_blocked
        self.started: list[str] = []
        self.stopped: list[str] = []
        self.last_blocked_targets: list[tuple[str, int]] = []
        self.last_allowed_target: tuple[str, int] | None = None

    def start_netguard(self, job_id: str, policy: PolicyConfig) -> NetguardHandle:
        self.started.append(job_id)
        return NetguardHandle(container_name=f"tq-netguard-{job_id}", job_id=job_id)

    def verify_netguard_ready(self, handle: NetguardHandle, timeout_s: float) -> None:
        return None

    def stop_netguard(self, handle: NetguardHandle) -> None:
        self.stopped.append(handle.container_name)

    def probe_netguard_isolation(
        self,
        handle: NetguardHandle,
        blocked_targets: Sequence[tuple[str, int]],
        allowed_target: tuple[str, int],
        timeout_s: float,
    ) -> dict[str, Any]:
        self.last_blocked_targets = list(blocked_targets)
        self.last_allowed_target = allowed_target
        blocked_results = [
            {"host": host, "port": port, "blocked": (not self.leak_blocked)} for host, port in blocked_targets
        ]
        all_blocked = all(item["blocked"] for item in blocked_results)
        ok = all_blocked and self.nft_flush_denied and self.allowed_reachable
        return {
            "ok": ok,
            "blocked_targets": blocked_results,
            "nft_flush_denied": self.nft_flush_denied,
            "allowed_target": {"host": allowed_target[0], "port": allowed_target[1], "reachable": self.allowed_reachable},
            "returncode": 0,
        }


class _FakeDownloader:
    def __init__(self, *, torrent_bytes: bytes = b"", build_error: bool = False) -> None:
        self.torrent_bytes = torrent_bytes
        self.build_error = build_error
        self.built_roots: list[Path] = []

    def build_images(self, repo_root: Path) -> list[str]:
        self.built_roots.append(repo_root)
        if self.build_error:
            raise ContainerRuntimeError("podman build failed", code="image_build_failed")
        return [
            "torrent-quarantine-netguard:v0.1",
            "torrent-quarantine-downloader:v0.1",
            "torrent-quarantine-verifier:v0.1",
        ]

    def fetch_metadata(
        self, job_id: str, canonical_magnet: str, meta_dir: Path, netguard: NetguardHandle, policy: PolicyConfig
    ) -> None:
        (meta_dir / "meta.torrent").write_bytes(self.torrent_bytes)

    def download_selected(
        self,
        job_id: str,
        minimal_torrent: Path,
        selected_indices: tuple[int, ...],
        dl_dir: Path,
        netguard: NetguardHandle,
        policy: PolicyConfig,
    ) -> None:
        release_dir = dl_dir / "SampleRelease"
        release_dir.mkdir(parents=True, exist_ok=True)
        (release_dir / "movie.mkv").write_bytes(VALID_MKV_BYTES)
        (release_dir / "movie.srt").write_bytes(CLEAN_SRT_BYTES)


class _FakeSandbox:
    def __init__(
        self,
        *,
        opt_tq_readonly: bool = True,
        non_loopback_routes: list[str] | None = None,
        convert_ass: bool = True,
        audit_ok: bool = True,
    ) -> None:
        self.opt_tq_readonly = opt_tq_readonly
        self.non_loopback_routes = [] if non_loopback_routes is None else list(non_loopback_routes)
        self.convert_ass = convert_ass
        self.audit_ok = audit_ok
        self.modes_seen: list[str] = []

    def run_stage2(
        self,
        job_id: str,
        stage_dir: Path,
        policy_toml: Path,
        state_dir: Path,
        args: Sequence[str],
        timeout_s: float,
    ) -> dict[str, Any]:
        mode = args[args.index("--mode") + 1]
        self.modes_seen.append(mode)

        if mode == "sandbox-probe":
            ok = self.opt_tq_readonly and len(self.non_loopback_routes) == 0
            return {
                "schema_version": SCHEMA_VERSION,
                "mode": "sandbox-probe",
                "ok": ok,
                "non_loopback_routes": list(self.non_loopback_routes),
                "opt_tq_readonly": self.opt_tq_readonly,
            }

        if mode == "generate-fixture":
            kind = args[args.index("--kind") + 1]
            out_arg = args[args.index("--output") + 1]
            out_name = Path(out_arg).name
            out_path = stage_dir / out_name
            out_path.write_bytes(VALID_MKV_BYTES)
            return {"schema_version": SCHEMA_VERSION, "mode": "generate-fixture", "ok": True, "kind": kind, "output": out_arg}

        manifest = json.loads((stage_dir / "manifest.json").read_text(encoding="utf-8"))
        files_out: dict[str, Any] = {}
        if mode == "remux":
            for name in manifest["files"]:
                raw_bytes = (stage_dir / "raw" / name).read_bytes()
                if not raw_bytes.startswith(EBML_MAGIC):
                    return {
                        "schema_version": SCHEMA_VERSION,
                        "job_id": job_id,
                        "mode": "remux",
                        "ok": False,
                        "files": {name: {"ok": False}},
                    }
                (stage_dir / "staging" / name).write_bytes(VALID_MKV_BYTES)
                is_weaponized = "weaponized" in name
                files_out[name] = {
                    "ok": True,
                    "stripped_streams": ["stream:4:attached_pic:mjpeg", "stream:5:attachment:ttf"] if is_weaponized else [],
                    "converted_subtitles": ["stream:2:ass->srt"] if (is_weaponized and self.convert_ass) else [],
                    "decode_probes": [0.0, 1.0],
                }
            return {"schema_version": SCHEMA_VERSION, "job_id": job_id, "mode": "remux", "ok": True, "files": files_out}

        if mode == "audit":
            for name in manifest["files"]:
                files_out[name] = {"ok": self.audit_ok, "duration_seconds": 2.0, "stream_count": 3, "chapter_count": 0}
            return {"schema_version": SCHEMA_VERSION, "job_id": job_id, "mode": "audit", "ok": self.audit_ok, "files": files_out}

        raise AssertionError(f"unexpected mode: {mode}")


class TestCliSubcommandsS20(unittest.TestCase):
    """S20: All 5 CLI subcommands, exit codes 0/2, --json envelopes, and __main__.py."""

    def test_parse_size_bytes_valid_and_invalid(self) -> None:
        self.assertEqual(cli.parse_size_bytes("1024"), 1024)
        self.assertEqual(cli.parse_size_bytes("2KiB"), 2048)
        self.assertEqual(cli.parse_size_bytes("10MiB"), 10 * 1024 * 1024)
        self.assertEqual(cli.parse_size_bytes("20GiB"), 20 * 1024 * 1024 * 1024)
        self.assertEqual(cli.parse_size_bytes("1.5GB"), 1_500_000_000)
        for bad in ("0", "-5GiB", "abc", "10XB"):
            with self.assertRaises(TorrentQuarantineError):
                cli.parse_size_bytes(bad)

    def test_build_subcommand_success_and_failure(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        dl = _FakeDownloader()
        rc = cli.main(["build", "--json"], downloader=dl, repo_root=REPO_ROOT, stdout=out, stderr=err)
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["command"], "build")
        self.assertEqual(len(payload["data"]["images"]), 3)

        out2, err2 = io.StringIO(), io.StringIO()
        rc2 = cli.main(["build", "--json"], downloader=_FakeDownloader(build_error=True), repo_root=REPO_ROOT, stdout=out2, stderr=err2)
        self.assertEqual(rc2, 2)
        err_payload = json.loads(out2.getvalue())
        self.assertFalse(err_payload["ok"])
        self.assertEqual(err_payload["error"]["code"], "image_build_failed")

    def test_inspect_torrent_subcommand_pass_and_reject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_bytes, expected_hash = _build_torrent_bytes(include_exe=False)
            clean_torrent = root / "clean.torrent"
            clean_torrent.write_bytes(clean_bytes)

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["inspect-torrent", str(clean_torrent), "--json"], stdout=out, stderr=err)
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["command"], "inspect-torrent")
            self.assertEqual(payload["data"]["infohash_hex"], expected_hash)
            self.assertEqual(payload["data"]["mkv_count"], 1)
            self.assertEqual(payload["data"]["srt_count"], 1)

            bad_bytes, _ = _build_torrent_bytes(include_exe=True)
            bad_torrent = root / "bad.torrent"
            bad_torrent.write_bytes(bad_bytes)

            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(["inspect-torrent", str(bad_torrent), "--json"], stdout=out2, stderr=err2)
            self.assertEqual(rc2, 2)
            payload2 = json.loads(out2.getvalue())
            self.assertFalse(payload2["ok"])
            self.assertEqual(payload2["error"]["code"], "preflight_suspicious_siblings")

            out3, err3 = io.StringIO(), io.StringIO()
            rc3 = cli.main(["inspect-torrent", str(bad_torrent), "--allow-suspicious-siblings", "--json"], stdout=out3, stderr=err3)
            self.assertEqual(rc3, 0)
            self.assertTrue(json.loads(out3.getvalue())["ok"])

    def test_verify_local_subcommand_success_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir, out_dir, work_root = root / "src", root / "out", root / "work"
            src_dir.mkdir()
            (src_dir / "movie.mkv").write_bytes(VALID_MKV_BYTES)
            (src_dir / "movie.srt").write_bytes(CLEAN_SRT_BYTES)

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["verify-local", str(src_dir), "--output-dir", str(out_dir), "--work-root", str(work_root), "--json"],
                sandbox=_FakeSandbox(),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["command"], "verify-local")
            self.assertTrue((out_dir / "src" / "movie.mkv").is_file())
            self.assertTrue((out_dir / "src" / "movie.srt").is_file())

            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(
                ["verify-local", str(root / "missing.mkv"), "--output-dir", str(out_dir), "--json"],
                sandbox=_FakeSandbox(),
                stdout=out2,
                stderr=err2,
            )
            self.assertEqual(rc2, 2)
            self.assertFalse(json.loads(out2.getvalue())["ok"])

    def test_fetch_subcommand_success_and_invalid_magnet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir, work_root = root / "out", root / "work"
            torrent_bytes, infohash_hex = _build_torrent_bytes(include_exe=False)
            magnet = f"magnet:?xt=urn:btih:{infohash_hex}&tr=https://tracker.example/announce"

            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["fetch", magnet, "--output-dir", str(out_dir), "--work-root", str(work_root), "--yes", "--json"],
                network_plane=_FakeNetworkPlane(),
                downloader=_FakeDownloader(torrent_bytes=torrent_bytes),
                sandbox=_FakeSandbox(),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["command"], "fetch")
            self.assertTrue((out_dir / "SampleRelease" / "movie.mkv").is_file())
            self.assertTrue((out_dir / "SampleRelease" / "movie.srt").is_file())

            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(
                ["fetch", "https://not-a-magnet.example", "--output-dir", str(out_dir), "--json"],
                network_plane=_FakeNetworkPlane(),
                downloader=_FakeDownloader(torrent_bytes=torrent_bytes),
                sandbox=_FakeSandbox(),
                stdout=out2,
                stderr=err2,
            )
            self.assertEqual(rc2, 2)
            self.assertFalse(json.loads(out2.getvalue())["ok"])

    def test_verify_subcommand_pass_and_fail_envelopes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                ["verify", "--work-root", str(work_root), "--json"],
                network_plane=_FakeNetworkPlane(),
                downloader=_FakeDownloader(),
                sandbox=_FakeSandbox(),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["command"], "verify")
            self.assertEqual(payload["data"]["passed"], 5)
            self.assertEqual(payload["data"]["failed"], 0)

            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(
                ["verify", "--work-root", str(work_root), "--json"],
                network_plane=_FakeNetworkPlane(nft_flush_denied=False),
                downloader=_FakeDownloader(),
                sandbox=_FakeSandbox(),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
                stdout=out2,
                stderr=err2,
            )
            self.assertEqual(rc2, 2)
            payload2 = json.loads(out2.getvalue())
            self.assertFalse(payload2["ok"])
            self.assertEqual(payload2["error"]["code"], "verify_probes_failed")
            self.assertEqual(payload2["error"]["details"]["failed"], 1)

    def test_cli_usage_error_returns_exit_2_with_json(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(["fetch", "--json"], stdout=out, stderr=err)
        self.assertEqual(rc, 2)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "cli_usage_error")

    def test_module_entrypoint_help_exits_0(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "torrent_quarantine", "--help"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("torrent-quarantine", proc.stdout)


class TestVerifySuiteAndReadmeS21(unittest.TestCase):
    """S21: verify_suite pass/fail semantics, sandbox-probe, and README CLI examples."""

    def test_verify_suite_passes_q1_to_q5_and_optional_live_magnet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            net = _FakeNetworkPlane()
            torrent_bytes, infohash_hex = _build_torrent_bytes(include_exe=False)
            live_magnet = f"magnet:?xt=urn:btih:{infohash_hex}&tr=https://tracker.example/announce"

            suite = run_verify_suite(
                work_root=work_root,
                network_plane=net,
                downloader=_FakeDownloader(torrent_bytes=torrent_bytes),
                sandbox=_FakeSandbox(),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
                live_magnet=live_magnet,
            )
            self.assertTrue(suite.ok)
            self.assertEqual(suite.passed, 6)
            self.assertEqual(suite.failed, 0)
            self.assertEqual([p.id for p in suite.probes], ["Q1", "Q2", "Q3", "Q4", "Q5", "LIVE"])
            # Q1 must include an ephemeral 127.0.0.1 listener + RFC1918 + link-local and 1.1.1.1:443 positive control.
            blocked_hosts = {host for host, _ in net.last_blocked_targets}
            self.assertTrue({"127.0.0.1", "10.0.0.1", "192.168.0.1", "169.254.169.254"}.issubset(blocked_hosts))
            self.assertEqual(net.last_allowed_target, ("1.1.1.1", 443))
            # Suite temp dir cleaned up after run.
            self.assertEqual(list(work_root.iterdir()), [])

    def test_verify_suite_fails_closed_when_any_probe_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp) / "work"
            # Break Q2 (writable /opt/tq) and Q4 (ASS not converted)
            suite = run_verify_suite(
                work_root=work_root,
                network_plane=_FakeNetworkPlane(),
                downloader=_FakeDownloader(),
                sandbox=_FakeSandbox(opt_tq_readonly=False, convert_ass=False),
                clock=_FakeClock(),
                id_generator=_FakeIdGenerator(),
            )
            self.assertFalse(suite.ok)
            self.assertEqual(suite.passed, 3)
            self.assertEqual(suite.failed, 2)
            by_id = {p.id: p for p in suite.probes}
            self.assertTrue(by_id["Q1"].passed)
            self.assertFalse(by_id["Q2"].passed)
            self.assertTrue(by_id["Q3"].passed)
            self.assertFalse(by_id["Q4"].passed)
            self.assertTrue(by_id["Q5"].passed)

    def test_worker_sandbox_probe_detects_routes_and_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            routes = root / "route"
            routes.write_text("Iface\tDestination\nlo\t00000000\n", encoding="utf-8")
            ro_dir = root / "ro"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                res = verifier_worker.run_sandbox_probe(route_table_path=routes, readonly_probe_dir=ro_dir)
                self.assertTrue(res["ok"])
                self.assertEqual(res["non_loopback_routes"], [])
                self.assertTrue(res["opt_tq_readonly"])

                routes.write_text("Iface\tDestination\neth0\t00000000\n", encoding="utf-8")
                res2 = verifier_worker.run_sandbox_probe(route_table_path=routes, readonly_probe_dir=ro_dir)
                self.assertFalse(res2["ok"])
                self.assertEqual(res2["non_loopback_routes"], ["eth0"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_readme_cli_examples_parse_cleanly_and_have_no_home_paths(self) -> None:
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"/(?:home|Users)/[A-Za-z0-9._-]+", readme_text))

        parser = cli.build_parser()
        in_bash = False
        commands_parsed: list[str] = []
        for raw_line in readme_text.splitlines():
            line = raw_line.strip()
            if line.startswith("```bash"):
                in_bash = True
                continue
            if line.startswith("```"):
                in_bash = False
                continue
            if not in_bash or not line or line.startswith("#"):
                continue
            if line.startswith("bin/torrent-quarantine "):
                tokens = shlex.split(line)
                ns = parser.parse_args(tokens[1:])
                commands_parsed.append(ns.command)

        self.assertGreaterEqual(len(commands_parsed), 10)
        self.assertEqual(
            set(commands_parsed),
            {"build", "doctor", "inspect-torrent", "verify-local", "fetch", "verify", "status", "pause", "resume", "cancel"},
        )

    def test_doctor_subcommand_pass_and_fail(self) -> None:
        from torrent_quarantine.adapters import format_doctor_report, resolve_build_context, run_doctor
        from torrent_quarantine.domain.models import ProcessResult

        class _DoctorRunner:
            def __init__(self, *, missing_image: bool = False) -> None:
                self.missing_image = missing_image

            def run(self, argv: Sequence[str], *, timeout_s: float | None = None, cwd: Path | None = None, env=None) -> ProcessResult:
                del timeout_s, cwd, env
                cmd = tuple(argv)
                if "--version" in cmd:
                    return ProcessResult(argv=cmd, returncode=0, stdout="podman version 5.0.0\n", stderr="")
                if "info" in cmd:
                    return ProcessResult(argv=cmd, returncode=0, stdout="true\n", stderr="")
                if "image" in cmd and "exists" in cmd:
                    rc = 1 if (self.missing_image and cmd[-1].endswith("verifier:v0.1")) else 0
                    return ProcessResult(argv=cmd, returncode=rc, stdout="", stderr="")
                return ProcessResult(argv=cmd, returncode=0, stdout="", stderr="")

            def spawn(self, argv: Sequence[str], *, cwd: Path | None = None, env=None):
                raise AssertionError("spawn not expected")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbx = root / "agent-sandbox"
            sbx.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(sbx, 0o755)

            ok_report = run_doctor(
                _DoctorRunner(),
                sandbox_bin=sbx,
                which=lambda name: f"/usr/bin/{name}" if name in {"podman", "pasta"} else None,
                python_version=(3, 12, 0),
            )
            self.assertTrue(ok_report["ok"])
            rendered = format_doctor_report(ok_report)
            self.assertIn("[INFO] ffprobe:", rendered)
            self.assertIn("doctor ok", rendered)

            fail_report = run_doctor(
                _DoctorRunner(missing_image=True),
                env={"PATH": ""},
                which=lambda _name: None,
                python_version=(3, 12, 0),
            )
            self.assertFalse(fail_report["ok"])
            rendered_fail = format_doctor_report(fail_report)
            self.assertIn("install from https://github.com/llaurenti/agent-sandbox", rendered_fail)

            # CLI doctor pass & fail envelopes
            out_ok, err_ok = io.StringIO(), io.StringIO()
            rc_ok = cli.main(
                ["doctor", "--sandbox-bin", str(sbx), "--json"],
                process_runner=_DoctorRunner(),
                env={"PATH": "/usr/bin:/bin"},
                stdout=out_ok,
                stderr=err_ok,
            )
            # Note: host PATH may or may not have podman/pasta; test CLI wiring with explicit failing env.
            del rc_ok
            out_fail, err_fail = io.StringIO(), io.StringIO()
            rc_fail = cli.main(
                ["doctor", "--json"],
                process_runner=_DoctorRunner(),
                env={"PATH": ""},
                stdout=out_fail,
                stderr=err_fail,
            )
            self.assertEqual(rc_fail, 2)
            payload = json.loads(out_fail.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["code"], "doctor_checks_failed")

            # resolve_build_context extracts _images/ when not running from a git checkout.
            fake_pkg = root / "site-packages" / "torrent_quarantine"
            (fake_pkg / "_images" / "netguard").mkdir(parents=True)
            (fake_pkg / "__init__.py").write_text("", encoding="utf-8")
            (fake_pkg / "_images" / "netguard.Containerfile").write_text("FROM alpine:3.21\n", encoding="utf-8")
            (fake_pkg / "_images" / "netguard" / "egress.nft").write_text("flush ruleset\n", encoding="utf-8")
            with resolve_build_context(None, package_root=fake_pkg) as ctx:
                self.assertTrue((ctx / "images" / "netguard.Containerfile").is_file())
                self.assertTrue((ctx / "images" / "netguard" / "egress.nft").is_file())
                self.assertTrue((ctx / "src" / "torrent_quarantine" / "__init__.py").is_file())

    def test_missing_image_errors_include_build_hint(self) -> None:
        from torrent_quarantine.adapters import AgentSandboxCliAdapter, PodmanNetguardAdapter
        from torrent_quarantine.domain.errors import SandboxError
        from torrent_quarantine.domain.models import ProcessResult

        class _ImgFailRunner:
            def run(self, argv: Sequence[str], *, timeout_s: float | None = None, cwd: Path | None = None, env=None) -> ProcessResult:
                del timeout_s, cwd, env
                return ProcessResult(argv=tuple(argv), returncode=125, stdout="", stderr="Error: short-name resolution enforced")

            def spawn(self, argv: Sequence[str], *, cwd: Path | None = None, env=None):
                raise AssertionError("spawn not expected")

        net = PodmanNetguardAdapter(_ImgFailRunner())
        with self.assertRaises(ContainerRuntimeError) as ctx_net:
            net.start_netguard("tq-0123456789ab", PolicyConfig())
        self.assertEqual(ctx_net.exception.code, "netguard_start_failed")
        self.assertIn("torrent-quarantine build", ctx_net.exception.message)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sbx = root / "agent-sandbox"
            sbx.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(sbx, 0o755)
            stage_dir = root / "stage2a"
            stage_dir.mkdir()
            policy_toml = root / "policy.toml"
            policy_toml.write_text('[network]\nmode = "none"\n', encoding="utf-8")
            adapter = AgentSandboxCliAdapter(_ImgFailRunner(), sandbox_bin=sbx)
            with self.assertRaises(SandboxError) as ctx_sbx:
                adapter.run_stage2("tq-0123456789ab", stage_dir, policy_toml, root / "state", (), 10.0)
            self.assertEqual(ctx_sbx.exception.code, "sandbox_up_failed")
            self.assertIn("torrent-quarantine build", ctx_sbx.exception.message)


if __name__ == "__main__":
    unittest.main()
