"""Host environment prerequisite checks for the ``doctor`` CLI subcommand."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from torrent_quarantine.adapters.sandbox_agent_cli import AGENT_SANDBOX_REPO_URL, discover_sandbox_binary
from torrent_quarantine.domain.errors import SandboxError
from torrent_quarantine.domain.models import (
    DEFAULT_DOWNLOADER_IMAGE,
    DEFAULT_NETGUARD_IMAGE,
    DEFAULT_VERIFIER_IMAGE,
)
from torrent_quarantine.ports.system import ProcessRunnerPort

_CHECK_TIMEOUT_SECONDS = 10.0
_REQUIRED_IMAGES: tuple[str, ...] = (
    DEFAULT_NETGUARD_IMAGE,
    DEFAULT_DOWNLOADER_IMAGE,
    DEFAULT_VERIFIER_IMAGE,
)


def _check(
    name: str,
    *,
    ok: bool,
    required: bool,
    detail: str,
    hint: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "ok": ok,
        "required": required,
        "detail": detail,
        "hint": hint,
    }
    if extra:
        entry.update(extra)
    return entry


def _resolve_which(name: str, env_path: str | None, which: Callable[[str], str | None] | None) -> str | None:
    return which(name) if which is not None else shutil.which(name, path=env_path)


def run_doctor(
    runner: ProcessRunnerPort,
    *,
    sandbox_bin: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    python_version: tuple[int, int, int] | None = None,
    podman_bin: str = "podman",
) -> dict[str, Any]:
    """Verify host prerequisites (Python, rootless Podman, pasta, agent-sandbox, images, ffprobe)."""
    environ = os.environ if env is None else env
    env_path = environ.get("PATH")
    checks: list[dict[str, Any]] = []

    py_ver = python_version if python_version is not None else sys.version_info[:3]
    py_ok = py_ver >= (3, 12)
    checks.append(
        _check(
            "python",
            ok=py_ok,
            required=True,
            detail=f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}",
            hint=None if py_ok else "install Python 3.12 or newer",
        )
    )

    podman_path = _resolve_which(podman_bin, env_path, which)
    podman_ok = False
    podman_detail = "podman not found on PATH"
    if podman_path:
        try:
            ver_res = runner.run([podman_path, "--version"], timeout_s=_CHECK_TIMEOUT_SECONDS)
            if ver_res.returncode == 0:
                podman_ok = True
                podman_detail = ver_res.stdout.strip() or podman_path
            else:
                podman_detail = ver_res.stderr.strip() or f"exited {ver_res.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            podman_detail = str(exc)
    checks.append(
        _check(
            "podman",
            ok=podman_ok,
            required=True,
            detail=podman_detail,
            hint=None if podman_ok else "install podman (e.g. pacman -S podman / dnf install podman / apt install podman)",
        )
    )

    rootless_ok = False
    rootless_detail = "skipped (podman unavailable)"
    if podman_ok and podman_path:
        try:
            rl_res = runner.run(
                [podman_path, "info", "--format", "{{.Host.Security.Rootless}}"],
                timeout_s=_CHECK_TIMEOUT_SECONDS,
            )
            val = rl_res.stdout.strip().lower()
            if rl_res.returncode == 0 and val == "true":
                rootless_ok = True
                rootless_detail = "rootless=true"
            elif rl_res.returncode == 0:
                rootless_detail = f"rootless={val or 'unknown'}"
            else:
                rootless_detail = rl_res.stderr.strip() or f"exited {rl_res.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            rootless_detail = str(exc)
    checks.append(
        _check(
            "podman_rootless",
            ok=rootless_ok,
            required=True,
            detail=rootless_detail,
            hint=None if rootless_ok else "configure rootless podman (/etc/subuid and /etc/subgid)",
        )
    )

    pasta_path = _resolve_which("pasta", env_path, which)
    checks.append(
        _check(
            "pasta",
            ok=bool(pasta_path),
            required=True,
            detail=pasta_path or "pasta not found on PATH",
            hint=None if pasta_path else "install the passt package (provides pasta)",
        )
    )

    try:
        resolved_sbx = discover_sandbox_binary(sandbox_bin, env=environ, which=which)
        checks.append(_check("agent_sandbox", ok=True, required=True, detail=resolved_sbx))
    except SandboxError as exc:
        checks.append(
            _check(
                "agent_sandbox",
                ok=False,
                required=True,
                detail=exc.message,
                hint=f"install from {AGENT_SANDBOX_REPO_URL} or pass --sandbox-bin",
            )
        )

    missing_images: list[str] = []
    if podman_ok and podman_path:
        for tag in _REQUIRED_IMAGES:
            try:
                img_res = runner.run([podman_path, "image", "exists", tag], timeout_s=_CHECK_TIMEOUT_SECONDS)
                if img_res.returncode != 0:
                    missing_images.append(tag)
            except (OSError, subprocess.TimeoutExpired):
                missing_images.append(tag)
        images_ok = len(missing_images) == 0
        images_detail = (
            f"all {len(_REQUIRED_IMAGES)} images built"
            if images_ok
            else f"missing {len(missing_images)}/{len(_REQUIRED_IMAGES)} images: {', '.join(missing_images)}"
        )
    else:
        missing_images = list(_REQUIRED_IMAGES)
        images_ok = False
        images_detail = "skipped (podman unavailable)"
    checks.append(
        _check(
            "images",
            ok=images_ok,
            required=True,
            detail=images_detail,
            hint=None if images_ok else "run 'torrent-quarantine build'",
            extra={"missing": missing_images} if missing_images else None,
        )
    )

    ffprobe_path = _resolve_which("ffprobe", env_path, which)
    checks.append(
        _check(
            "ffprobe",
            ok=bool(ffprobe_path),
            required=False,
            detail=ffprobe_path or "not found (optional; only for watermark inspection)",
        )
    )

    return {"ok": all(c["ok"] for c in checks if c["required"]), "checks": checks}


def format_doctor_report(report: Mapping[str, Any]) -> str:
    """Format a ``run_doctor`` report for human-readable CLI output."""
    lines: list[str] = []
    for item in report.get("checks", ()):
        status = "OK" if item.get("ok") else ("FAIL" if item.get("required", True) else "INFO")
        lines.append(f"[{status}] {item.get('name')}: {item.get('detail')}")
        hint = item.get("hint")
        if hint and not item.get("ok"):
            lines.append(f"       hint: {hint}")
    overall = "doctor ok: all required prerequisites satisfied" if report.get("ok") else "doctor failed: missing required prerequisites"
    lines.append(overall)
    return "\n".join(lines) + "\n"
