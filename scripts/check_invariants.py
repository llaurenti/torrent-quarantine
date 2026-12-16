#!/usr/bin/env python3
"""Deterministic invariant gate for Harness Mesh (Python stdlib only).

Pillar mode (pyproject.toml + src/ present) checks one repository.
Umbrella mode checks the umbrella files and then every child pillar.
Exit code 0 = clean, 2 = at least one error. See CONSTITUTION.md.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

TEXT_SUFFIXES = {".py", ".md", ".toml", ".json", ".txt", ".sh"}
SKIP_DIRS = {".git", "__pycache__", "var", ".worktrees", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
PATH_PATTERNS = (
    re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+"),
    re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+"),
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
)
LAYER_FORBIDDEN = {
    "domain": {"ports", "services", "adapters", "cli", "__main__"},
    "ports": {"services", "adapters", "cli", "__main__"},
    "services": {"adapters", "cli", "__main__"},
    "adapters": {"cli", "__main__"},
}
BROAD = {"Exception", "BaseException"}
SILENT_MARK = "# allow-silent-except:"
DEFAULTS: dict[str, Any] = {
    "max_module_lines": 500,
    "driving_adapters": [],
    "secret_scan_ignore": [],
    "line_ratchet": {},
    "allowed_skips": {},
}
RUNNER = """
import json, os, sys, unittest
suite = unittest.TestLoader().discover(sys.argv[1])
with open(os.devnull, "w") as sink:
    res = unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)
bad = [t.id() for t, _ in res.failures] + [t.id() for t, _ in res.errors]
bad += [t.id() for t in res.unexpectedSuccesses]
out = {"run": res.testsRun, "bad": bad, "skipped": [[t.id(), r] for t, r in res.skipped]}
with open(sys.argv[2], "w") as fh:
    json.dump(out, fh)
"""


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.suites: list[dict[str, Any]] = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": not self.errors,
            "errors": self.errors,
            "warnings": self.warnings,
            "suites": self.suites,
        }


def load_config(root: Path, report: Report) -> dict[str, Any]:
    cfg = {k: (v.copy() if hasattr(v, "copy") else v) for k, v in DEFAULTS.items()}
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return cfg
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        report.errors.append(f"pyproject.toml: cannot parse: {exc}")
        return cfg
    table = data.get("tool", {}).get("invariants", {})
    unknown = sorted(set(table) - set(DEFAULTS))
    if unknown:
        report.errors.append(f"pyproject.toml: unknown [tool.invariants] key(s): {', '.join(unknown)}")
    cfg.update({k: v for k, v in table.items() if k in DEFAULTS})
    return cfg


def py_files(root: Path, sub: str) -> list[Path]:
    base = root / sub
    return sorted(base.rglob("*.py")) if base.is_dir() else []


def find_package(root: Path) -> str | None:
    src = root / "src"
    if not src.is_dir():
        return None
    for entry in sorted(src.iterdir()):
        if entry.is_dir() and (entry / "__init__.py").is_file():
            return entry.name
    return None


def layer_targets(node: ast.AST, pkg: str, pkg_path: list[str]) -> list[str]:
    """First-level <pkg> submodules imported by node (absolute or relative)."""
    found: list[str] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            parts = alias.name.split(".")
            if parts[0] == pkg and len(parts) > 1:
                found.append(parts[1])
    elif isinstance(node, ast.ImportFrom):
        base = pkg_path[: max(0, len(pkg_path) - (node.level - 1))] if node.level else []
        full = base + (node.module.split(".") if node.module else [])
        if full and full[0] == pkg:
            found.extend([full[1]] if len(full) > 1 else [a.name for a in node.names])
    return found


def is_silent(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def is_broad(exc_type: ast.expr) -> bool:
    names = exc_type.elts if isinstance(exc_type, ast.Tuple) else [exc_type]
    return any(isinstance(n, ast.Name) and n.id in BROAD for n in names)


def check_exceptions(tree: ast.AST, rel: str, lines: list[str], report: Report) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if node.type is None:
            report.errors.append(f"{rel}:{node.lineno}: bare 'except:'")
        elif is_broad(node.type) and len(node.body) == 1 and is_silent(node.body[0]):
            span = lines[node.lineno - 1 : node.body[-1].end_lineno]
            if not any(SILENT_MARK in line for line in span):
                report.errors.append(f"{rel}:{node.lineno}: silent broad except without '{SILENT_MARK} <reason>'")


def check_imports(tree: ast.AST, rel: str, allowed: set[str], report: Report) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods = [node.module]
        else:
            continue
        for mod in mods:
            top = mod.split(".")[0]
            if top not in sys.stdlib_module_names and top not in allowed:
                report.errors.append(f"{rel}:{node.lineno}: non-stdlib import '{top}'")


def check_layers(tree: ast.AST, rel: str, in_pkg: Path, pkg: str, driving: set[str], report: Report) -> None:
    layer = in_pkg.parts[0].removesuffix(".py")
    forbidden = set(LAYER_FORBIDDEN.get(layer, ()))
    if layer == "adapters":
        adapter = in_pkg.parts[1].removesuffix(".py") if len(in_pkg.parts) > 1 else "__init__"
        if adapter not in driving:
            forbidden.add("services")
    pkg_path = [pkg, *in_pkg.parts[:-1]]
    for node in ast.walk(tree):
        for target in layer_targets(node, pkg, pkg_path):
            if target in forbidden:
                report.errors.append(f"{rel}:{node.lineno}: layer '{layer}' must not import '{target}'")


def check_python(root: Path, cfg: dict[str, Any], report: Report, pkg: str | None) -> None:
    ratchet: dict[str, int] = cfg["line_ratchet"]
    limit: int = cfg["max_module_lines"]
    driving = set(cfg["driving_adapters"])
    helpers = {
        p.relative_to(root / sub).parts[0].removesuffix(".py")
        for sub in ("tests", "scripts")
        for p in py_files(root, sub)
    }
    for sub in ("src", "scripts", "tests"):
        for path in py_files(root, sub):
            rel = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            try:
                tree = ast.parse(text, rel)
            except SyntaxError as exc:
                report.errors.append(f"{rel}: syntax error: {exc}")
                continue
            allowed = {pkg} if pkg else set()
            if sub != "src":
                allowed |= helpers
            check_imports(tree, rel, allowed, report)
            if sub == "tests":
                continue
            count = len(text.splitlines())
            cap = ratchet.get(rel, limit)
            if count > cap:
                report.errors.append(f"{rel}: {count} lines exceeds cap {cap}")
            check_exceptions(tree, rel, text.splitlines(), report)
            if sub == "src" and pkg and path.is_relative_to(root / "src" / pkg):
                in_pkg = path.relative_to(root / "src" / pkg)
                check_layers(tree, rel, in_pkg, pkg, driving, report)
    for rel, cap in ratchet.items():
        target = root / rel
        if not target.is_file():
            report.errors.append(f"line_ratchet entry '{rel}' does not exist")
        elif len(target.read_text(encoding="utf-8").splitlines()) <= limit:
            report.warnings.append(f"line_ratchet entry '{rel}' is obsolete (file is within {limit} lines)")


def scan_files(root: Path, cfg: dict[str, Any], report: Report, skip_top: set[str]) -> None:
    ignore = set(cfg["secret_scan_ignore"])
    for dirpath, dirnames, filenames in os.walk(root):
        top = Path(dirpath) == root
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (top and d in skip_top))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if name == "LICENSE" or path.suffix not in TEXT_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            rel = path.relative_to(root).as_posix()
            for lineno, line in enumerate(text.splitlines(), 1):
                if any(p.search(line) for p in PATH_PATTERNS):
                    report.errors.append(f"{rel}:{lineno}: private host path")
                if rel not in ignore and any(p.search(line) for p in SECRET_PATTERNS):
                    report.errors.append(f"{rel}:{lineno}: secret-like token")


def run_tests(root: Path, cfg: dict[str, Any], report: Report, label: str) -> None:
    tests = root / "tests"
    if not tests.is_dir():
        return
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(root / "src"), env.get("PYTHONPATH", "")]))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "result.json"
        proc = subprocess.run(
            [sys.executable, "-c", RUNNER, str(tests), str(out)],
            cwd=root, env=env, capture_output=True, text=True, timeout=900, check=False,
        )
        if not out.is_file():
            tail = proc.stderr.strip().splitlines()[-1:] or ["no output"]
            report.errors.append(f"{label}: test runner crashed: {tail[0]}")
            return
        data = json.loads(out.read_text(encoding="utf-8"))
    skipped = data["skipped"]
    allowed: dict[str, Any] = cfg["allowed_skips"]
    for test_id in data["bad"]:
        report.errors.append(f"{label}: test failed: {test_id}")
    if data["run"] == 0:
        report.errors.append(f"{label}: no tests were run")
    for test_id, reason in skipped:
        entry = allowed.get(test_id)
        if not (isinstance(entry, dict) and entry.get("reason") and entry.get("remove_by")):
            report.errors.append(f"{label}: unallowlisted skip {test_id}: {reason}")
    for test_id in sorted(set(allowed) - {t for t, _ in skipped}):
        report.warnings.append(f"{label}: allowed_skips entry did not skip (stale?): {test_id}")
    report.suites.append(
        {
            "name": label,
            "run": data["run"],
            "passed": data["run"] - len(data["bad"]) - len(skipped),
            "failed": len(data["bad"]),
            "skipped": len(skipped),
        }
    )


def check_pillar(root: Path, with_tests: bool, label: str) -> Report:
    report = Report()
    cfg = load_config(root, report)
    constitution = root / "CONSTITUTION.md"
    if not constitution.is_file() or not constitution.read_text(encoding="utf-8").strip():
        report.errors.append("CONSTITUTION.md is missing or empty")
    check_python(root, cfg, report, find_package(root))
    scan_files(root, cfg, report, set())
    if with_tests:
        run_tests(root, cfg, report, label)
    return report


def is_pillar(path: Path) -> bool:
    return (path / "pyproject.toml").is_file() and (path / "src").is_dir()


def run_child(root: Path, pillar: Path, with_tests: bool, strict: bool, report: Report) -> None:
    for rel in ("CONSTITUTION.md", "scripts/check_invariants.py"):
        mine, theirs = root / rel, pillar / rel
        if not theirs.is_file() or theirs.read_bytes() != mine.read_bytes():
            msg = f"[{pillar.name}] {rel} is missing or differs from the umbrella canonical copy"
            (report.errors if strict else report.warnings).append(msg)
    checker = pillar / "scripts" / "check_invariants.py"
    if not checker.is_file():
        checker = root / "scripts" / "check_invariants.py"
    cmd = [sys.executable, str(checker), "--root", str(pillar), "--json"]
    proc = subprocess.run(
        cmd + ([] if with_tests else ["--no-tests"]),
        capture_output=True, text=True, timeout=1800, check=False,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        report.errors.append(f"[{pillar.name}] checker produced no JSON (exit {proc.returncode})")
        return
    report.errors += [f"[{pillar.name}] {e}" for e in data["errors"]]
    report.warnings += [f"[{pillar.name}] {w}" for w in data["warnings"]]
    report.suites += data["suites"]


def check_umbrella(root: Path, with_tests: bool, strict: bool) -> Report:
    report = Report()
    cfg = load_config(root, report)
    for name in ("CONSTITUTION.md", "AGENTS.md"):
        if not (root / name).is_file():
            report.errors.append(f"{name} is missing")
    pillars = [p for p in sorted(root.iterdir()) if p.is_dir() and is_pillar(p)]
    check_python(root, cfg, report, None)
    scan_files(root, cfg, report, {p.name for p in pillars})
    if with_tests:
        run_tests(root, cfg, report, "umbrella")
    for pillar in pillars:
        run_child(root, pillar, with_tests, strict, report)
    return report


def render(report: Report) -> str:
    rows = [f"  {s['name']}: {s['passed']} passed, {s['failed']} failed, {s['skipped']} skipped" for s in report.suites]
    rows += [f"WARN  {w}" for w in report.warnings] + [f"ERROR {e}" for e in report.errors]
    rows.append("OK" if not report.errors else f"FAILED ({len(report.errors)} error(s))")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Harness Mesh invariant gate.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--no-tests", action="store_true", help="static checks only")
    parser.add_argument("--strict-sync", action="store_true", help="umbrella: pillar drift is an error")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    with_tests = not args.no_tests
    if is_pillar(root):
        report = check_pillar(root, with_tests, root.name)
    else:
        report = check_umbrella(root, with_tests, args.strict_sync)
    print(json.dumps(report.to_dict(), indent=2) if args.as_json else render(report))
    return 0 if not report.errors else 2


if __name__ == "__main__":
    sys.exit(main())
