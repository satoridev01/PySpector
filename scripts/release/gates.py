#!/usr/bin/env python3
"""Release gates for ``satori``: run them all, write ``gates.json``, exit non-zero on failure.

Gates, in order: ``unit``, ``integration``, ``corpus`` (packaged corpus regression + privacy lint), ``holdout``
(``pyspector.evolve.experiment``), ``smoke`` (end-to-end scan/verify/fix on a throw-away project).

The release tag is the release workflow's to check (``scripts/release/version.py``: PySpector's release tag for the
version its code defines, ``-satori`` appended), as is that its commit is an ancestor of ``origin/satori``.

Invariants:
* Every gate yields exactly one record ``{name, required, status, detail, duration_s}`` with status
  ``passed|failed|skipped``; a gate that raises is recorded as ``failed`` (fail closed).
* The process exit code is 1 iff a *required* gate is not ``passed``; in ``--strict`` mode a gate that
  is ``skipped`` because its implementation is unavailable (holdout, or a smoke test without the
  ``--verify`` option) is a failure.
* Docker-dependent integration tests may skip when Docker is unavailable, but that is always
  reported (``detail.docker_available`` / ``detail.skipped``).
* Gates never touch the network and never write into the packaged corpus.

Hooks into optional modules (probed, never imported at top level):
* ``pyspector.evolve.privacy``: ``lint_corpus(path)`` (or ``lint_path`` / ``lint``) returning ``{path: violations}``
  (as the real module does), a list, a bool or an object with ``ok``; clean when empty/true; absent -> the built-in lint below.
* ``pyspector.evolve.experiment``: ``holdout_gate()`` returning a dict or object with ``passed``.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO = Path(__file__).resolve().parent.parent.parent
GATE_ORDER = ("unit", "integration", "corpus", "holdout", "smoke")

#: Patterns that must never appear in the public corpus (secrets, home paths, e-mail addresses).
PRIVACY_PATTERNS = {
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "home-path": re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+/"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}

SMOKE_SOURCE = (
    "import subprocess\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
    "@app.route('/run')\n"
    "def run():\n"
    "    host = request.args.get('host', '')\n"
    "    subprocess.call('echo ' + host, shell=True)\n"
    "    return 'done'\n\n\n"
    "@app.route('/health')\n"
    "def health():\n"
    "    return 'ok'\n"
)
SMOKE_REQUIREMENTS = "flask\n"


class GateResult(dict):
    """A gate record; a dict so it serialises directly."""

    def __init__(self, name: str, required: bool, status: str, detail: Any, duration_s: float) -> None:
        super().__init__(name=name, required=required, status=status, detail=detail,
                         duration_s=round(duration_s, 3))


def parse_pytest_summary(output: str) -> Dict[str, int]:
    """Counts from pytest's last summary line (``3 passed, 1 skipped, 2 failed in 1.2s``)."""
    counts = {"passed": 0, "failed": 0, "skipped": 0, "error": 0, "deselected": 0}
    for line in reversed(output.splitlines()):
        if " in " in line and re.search(r"\d+ (passed|failed|skipped|error|errors|deselected)", line):
            for number, word in re.findall(r"(\d+) (passed|failed|skipped|errors?|deselected)", line):
                counts["error" if word.startswith("error") else word] += int(number)
            break
    return counts


def run_command(cmd: List[str], *, cwd: Path, env: Optional[Dict[str, str]] = None,
                timeout: int = 3600) -> "subprocess.CompletedProcess[str]":
    """Thin wrapper over ``subprocess.run`` (the single seam tests patch)."""
    return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)


class Gates:
    def __init__(self, repo: Path, python: str, strict: bool, timeout: int = 3600) -> None:
        self.repo = Path(repo)
        self.python = python
        self.strict = strict
        self.timeout = timeout

    # -- helpers ---------------------------------------------------------------------------------
    def _pytest(self, paths: List[str], extra: Optional[List[str]] = None) -> Dict[str, Any]:
        cmd = [self.python, "-m", "pytest", *paths, "-q", "-p", "no:cacheprovider", *(extra or [])]
        proc = run_command(cmd, cwd=self.repo, timeout=self.timeout)
        counts = parse_pytest_summary(proc.stdout)
        return {"returncode": proc.returncode, "counts": counts, "tail": (proc.stdout or "")[-1500:]}

    def _docker_available(self) -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            return run_command(["docker", "info"], cwd=self.repo, timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _package_dir(self) -> Optional[Path]:
        proc = run_command(
            [self.python, "-c",
             "import importlib.util as u;s=u.find_spec('pyspector');"
             "print(list(s.submodule_search_locations)[0] if s and s.submodule_search_locations else '')"],
            cwd=self.repo, timeout=120)
        text = proc.stdout.strip()
        return Path(text) if proc.returncode == 0 and text else None

    # -- gates -----------------------------------------------------------------------------------
    def gate_unit(self) -> Dict[str, Any]:
        res = self._pytest(["tests/unit"])
        ok = res["returncode"] == 0 and res["counts"]["passed"] > 0
        return {"status": "passed" if ok else "failed", "detail": res}

    def gate_integration(self) -> Dict[str, Any]:
        docker = self._docker_available()
        res = self._pytest(["tests/integration"], ["-rs"])
        res["docker_available"] = docker
        # pytest exit code 5 = nothing collected, acceptable only while there is nothing to run
        ok = res["returncode"] in (0, 5) and res["counts"]["failed"] == 0 and res["counts"]["error"] == 0
        if self.strict and not docker:
            ok = False          # without Docker every sandbox test skips: a strict (release) run proves nothing
            res["reason"] = "Docker is not available: the sandbox/e2e tests were skipped"
        res["skipped"] = res["counts"]["skipped"]
        return {"status": "passed" if ok else "failed", "detail": res}

    def privacy_lint(self, corpus: Path) -> List[str]:
        """Problems found in *corpus*: delegates to ``pyspector.evolve.privacy`` when it has a linter."""
        try:
            module = importlib.import_module("pyspector.evolve.privacy")
        except ImportError:
            module = None
        for name in ("lint_corpus", "lint_path", "lint"):
            fn = getattr(module, name, None) if module else None
            if callable(fn):
                result = fn(corpus)
                if isinstance(result, bool):
                    return [] if result else ["pyspector.evolve.privacy.%s rejected the corpus" % name]
                if isinstance(result, dict):  # {relative path: violations}, files with findings only
                    return ["%s: %s" % (key, "; ".join(str(v) for v in value)) for key, value in sorted(result.items()) if value]
                if hasattr(result, "ok"):
                    return [] if result.ok else [str(result)]
                return [str(item) for item in (result or [])]
        return builtin_privacy_lint(corpus)

    def gate_corpus(self) -> Dict[str, Any]:
        corpus = self._package_dir()
        corpus = corpus / "corpus" if corpus else None
        if corpus is None or not corpus.is_dir():
            return {"status": "failed", "detail": {"reason": "packaged corpus directory not found"}}
        bad_json: List[str] = []
        files = sorted(p for p in corpus.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        for path in files:
            if path.suffix == ".json":
                try:
                    json.loads(path.read_text(encoding="utf-8"))
                except (ValueError, OSError):
                    bad_json.append(path.relative_to(corpus).as_posix())
        problems = self.privacy_lint(corpus)
        regression = self._pytest(["tests/unit"], ["-k", "corpus or regression"])
        # exit 5 = no corpus/regression tests exist yet; any collected test must pass
        reg_ok = regression["returncode"] in (0, 5) and regression["counts"]["failed"] == 0
        ok = not bad_json and not problems and reg_ok
        return {"status": "passed" if ok else "failed",
                "detail": {"files": len(files), "invalid_json": bad_json, "privacy_problems": problems[:50],
                           "regression": regression["counts"]}}

    def gate_holdout(self) -> Dict[str, Any]:
        try:
            module = importlib.import_module("pyspector.evolve.experiment")
        except ImportError:
            module = None
        fn = getattr(module, "holdout_gate", None) if module else None
        if not callable(fn):
            detail = {"reason": "pyspector.evolve.experiment.holdout_gate is not available"}
            return {"status": "failed" if self.strict else "skipped", "detail": detail}
        # a non-editable install (the release workflow) has no checkout next to the module: tell the benchmark
        # where the fixtures and the manifest live
        os.environ.setdefault("PYSPECTOR_REPO_ROOT", str(self.repo))
        result = fn()
        passed = bool(result.get("passed")) if isinstance(result, dict) else bool(getattr(result, "passed", False))
        return {"status": "passed" if passed else "failed",
                "detail": result if isinstance(result, dict) else {"result": str(result)}}

    def _cli(self) -> List[str]:
        return [self.python, "-c", "import sys; from pyspector.cli import cli; cli(prog_name='pyspector')"]

    def gate_smoke(self) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="pyspector-smoke-") as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()
            (project / "app.py").write_text(SMOKE_SOURCE, encoding="utf-8")
            (project / "requirements.txt").write_text(SMOKE_REQUIREMENTS, encoding="utf-8")
            env = dict(os.environ, PYSPECTOR_NO_PARALLEL="1", PYSPECTOR_VERIFY_PROGRESS="1")
            scan = run_command(self._cli() + ["scan", str(project), "-f", "json", "--msg=False"],
                               cwd=Path(tmp), env=env, timeout=600)
            report = extract_json(scan.stdout)
            issues = report.get("issues") if isinstance(report, dict) else None
            if scan.returncode not in (0, 1) or not isinstance(issues, list) or not issues:
                return {"status": "failed", "detail": {"stage": "scan", "returncode": scan.returncode,
                                                      "stderr": scan.stderr[-800:]}}
            help_text = run_command(self._cli() + ["scan", "--help"], cwd=Path(tmp), env=env, timeout=120).stdout
            if "--verify" not in help_text:
                detail = {"stage": "verify", "reason": "scan --verify is not available in this build",
                          "scan_issues": len(issues)}
                return {"status": "failed" if self.strict else "skipped", "detail": detail}
            fix_dir = Path(tmp) / "fixproj"
            shutil.copytree(project, fix_dir)
            runtime = "docker" if self._docker_available() else "local"
            env["PYSPECTOR_DISPOSABLE"] = "1"
            cmd = self._cli() + ["scan", str(fix_dir), "-f", "json", "--verify", "strict", "--fix",
                                 "--allow-incomplete", "--runtime", runtime, "--msg=False"]
            full = run_command(cmd, cwd=Path(tmp), env=env, timeout=1800)
            data = extract_json(full.stdout)
            ok = full.returncode in (0, 1) and isinstance(data, dict) and isinstance(data.get("issues"), list)
            outcomes = smoke_outcomes(data)
            if ok and self.strict:
                # A gate that only checks "exit 0 and an issues list" passes a build whose verifiers and fixers
                # are all broken (everything inconclusive).  Strict mode demands the real thing.
                ok = outcomes["verified"] >= 1 and outcomes["proven"] >= 1 and runtime == "docker"
            return {"status": "passed" if ok else "failed",
                    "detail": {"stage": "verify+fix", "runtime": runtime, "returncode": full.returncode,
                               "issues": len(data.get("issues", [])) if isinstance(data, dict) else None,
                               "verified": outcomes["verified"], "fixes_proven": outcomes["proven"],
                               "stderr": full.stderr[-800:]}}


def smoke_outcomes(report: Any) -> Dict[str, int]:
    """How many issues of a v2 report are ``exploitation.outcome == verified`` / ``fix.outcome == proven``."""
    verified = proven = 0
    for issue in (report.get("issues") if isinstance(report, dict) else None) or []:
        if not isinstance(issue, dict):
            continue
        if (issue.get("exploitation") or {}).get("outcome") == "verified":
            verified += 1
        if (issue.get("fix") or {}).get("outcome") == "proven":
            proven += 1
    return {"verified": verified, "proven": proven}


def extract_json(text: str) -> Any:
    """Parse the first top-level JSON object in *text* (the CLI prints a banner before the report)."""
    decoder = json.JSONDecoder()
    index = text.find("{")
    while index != -1:
        try:
            obj, _ = decoder.raw_decode(text[index:])
            return obj
        except ValueError:
            index = text.find("{", index + 1)
    return None


def builtin_privacy_lint(corpus: Path) -> List[str]:
    """Fallback lint: secret-, path- and e-mail-shaped strings in any corpus file."""
    problems: List[str] = []
    for path in sorted(p for p in Path(corpus).rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            problems.append("%s: unreadable" % path.name)
            continue
        for label, pattern in PRIVACY_PATTERNS.items():
            if pattern.search(text):
                problems.append("%s: %s" % (path.relative_to(corpus).as_posix(), label))
    return problems


def run_gates(
    repo: Path = REPO,
    *,
    python: str = sys.executable,
    strict: bool = False,
    only: Optional[List[str]] = None,
    out: Optional[Path] = None,
    timeout: int = 3600,
) -> Dict[str, Any]:
    """Run the selected gates in order and return (and optionally write) the gates.json document."""
    gates = Gates(repo, python, strict, timeout)
    table: Dict[str, Callable[[], Dict[str, Any]]] = {
        "unit": gates.gate_unit, "integration": gates.gate_integration,
        "corpus": gates.gate_corpus, "holdout": gates.gate_holdout, "smoke": gates.gate_smoke,
    }
    selected = [n for n in GATE_ORDER if only is None or n in only]
    records: List[Dict[str, Any]] = []
    for name in selected:
        required = True
        started = time.monotonic()
        try:
            res = table[name]()
        except Exception as exc:  # fail closed
            res = {"status": "failed", "detail": {"error": "%s: %s" % (type(exc).__name__, exc)}}
        records.append(GateResult(name, required, res["status"], res["detail"], time.monotonic() - started))
    passed = all(r["status"] == "passed" or (not r["required"]) or (r["status"] == "skipped" and not strict)
                 for r in records)
    document = {"strict": strict, "passed": passed, "gates": records}
    if out is not None:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run the satori release gates.")
    parser.add_argument("--repo", type=Path, default=REPO)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--strict", action="store_true", help="unavailable holdout/verify FAIL the gate")
    parser.add_argument("--only", action="append", choices=GATE_ORDER, help="run only these gates")
    parser.add_argument("--out", type=Path, default=Path("gates.json"))
    args = parser.parse_args(argv)
    document = run_gates(args.repo, python=args.python, strict=args.strict, only=args.only, out=args.out)
    for rec in document["gates"]:
        print("%-12s %-8s %s" % (rec["name"], rec["status"], "" if rec["required"] else "(optional)"))
    print("gates %s -> %s" % ("PASSED" if document["passed"] else "FAILED", args.out))
    return 0 if document["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
