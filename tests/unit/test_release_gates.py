"""Tests for scripts/release/gates.py with mocked subprocess and optional modules."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("gates_under_test", REPO / "scripts" / "release" / "gates.py")
gates = importlib.util.module_from_spec(spec)
sys.modules["gates_under_test"] = gates
spec.loader.exec_module(gates)

PYTEST_OK = "........\n12 passed, 2 skipped in 1.5s\n"
BANNER_JSON = 'banner text\n{"summary": {"issue_count": 1}, "issues": [{"rule_id": "SHELL602"}]}'


def cp(stdout="", rc=0, stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


class FakeRunner:
    """Routes gates.run_command calls by command content; records every call."""

    def __init__(self, pkg_dir, unit=(PYTEST_OK, 0), integration=(PYTEST_OK, 0), regression=("no tests ran\n", 5),
                 docker=0, scan=(BANNER_JSON, 0), help_text="--verify  mode", full=(BANNER_JSON, 0)):
        self.pkg_dir, self.unit, self.integration, self.regression = pkg_dir, unit, integration, regression
        self.docker, self.scan, self.help_text, self.full = docker, scan, help_text, full
        self.calls = []

    def __call__(self, cmd, *, cwd, env=None, timeout=3600):
        self.calls.append(list(cmd))
        joined = " ".join(cmd)
        if cmd[0] == "docker":
            return cp(rc=self.docker)
        if "find_spec" in joined:
            return cp(str(self.pkg_dir) + "\n")
        if "pytest" in joined:
            if "tests/integration" in joined:
                return cp(*self.integration)
            if "-k" in cmd:
                return cp(*self.regression)
            return cp(*self.unit)
        if "scan" in cmd and "--help" in cmd:
            return cp(self.help_text)
        if "--verify" in cmd:
            return cp(*self.full)
        if "scan" in cmd:
            return cp(*self.scan)
        raise AssertionError("unexpected command %r" % cmd)


@pytest.fixture()
def pkg(tmp_path):
    corpus = tmp_path / "pkg" / "corpus" / "exploit-recipes"
    corpus.mkdir(parents=True)
    (corpus / "r.json").write_text('{"id": "a"}')
    return tmp_path / "pkg"


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    monkeypatch.setattr(gates.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setitem(sys.modules, "pyspector.evolve.privacy", None)  # force built-in lint
    monkeypatch.setitem(sys.modules, "pyspector.evolve.experiment", None)


def run(monkeypatch, tmp_path, runner, **kw):
    monkeypatch.setattr(gates, "run_command", runner)
    return gates.run_gates(REPO, out=tmp_path / "gates.json", **kw)


def status(doc):
    return {g["name"]: g["status"] for g in doc["gates"]}


def test_parse_pytest_summary():
    assert gates.parse_pytest_summary("x\n3 passed, 1 skipped, 2 failed, 1 error in 2s") == {
        "passed": 3, "failed": 2, "skipped": 1, "error": 1, "deselected": 0}
    assert gates.parse_pytest_summary("garbage")["passed"] == 0


def test_all_pass_with_available_holdout(monkeypatch, tmp_path, pkg):
    fake = types.SimpleNamespace(holdout_gate=lambda: {"passed": True, "improvement": 0.1})
    monkeypatch.setitem(sys.modules, "pyspector.evolve.experiment", fake)
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, full=VERIFIED_PROVEN), strict=True)
    assert doc["passed"] is True
    assert status(doc) == {n: "passed" for n in gates.GATE_ORDER}
    on_disk = json.loads((tmp_path / "gates.json").read_text())
    assert on_disk["passed"] is True and on_disk["strict"] is True
    assert all(set(g) == {"name", "required", "status", "detail", "duration_s"} for g in on_disk["gates"])


def test_strict_mode_fails_when_holdout_unavailable(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), strict=True)
    assert doc["passed"] is False
    assert status(doc)["holdout"] == "failed"
    assert gates.main  # CLI entry exists


def test_non_strict_skips_unavailable_holdout(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), strict=False)
    assert status(doc)["holdout"] == "skipped"
    assert doc["passed"] is True


def test_holdout_that_does_not_improve_fails(monkeypatch, tmp_path, pkg):
    monkeypatch.setitem(sys.modules, "pyspector.evolve.experiment", types.SimpleNamespace(holdout_gate=lambda: {"passed": False}))
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["holdout"])
    assert status(doc) == {"holdout": "failed"} and doc["passed"] is False


def test_holdout_exception_fails_closed(monkeypatch, tmp_path, pkg):
    def boom():
        raise RuntimeError("no data")

    monkeypatch.setitem(sys.modules, "pyspector.evolve.experiment", types.SimpleNamespace(holdout_gate=boom))
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["holdout"])
    assert status(doc)["holdout"] == "failed"
    assert "RuntimeError" in doc["gates"][0]["detail"]["error"]


def test_unit_failure_fails_and_exit_code(monkeypatch, tmp_path, pkg):
    runner = FakeRunner(pkg, unit=("1 failed, 5 passed in 1s\n", 1))
    monkeypatch.setattr(gates, "run_command", runner)
    rc = gates.main(["--repo", str(REPO), "--out", str(tmp_path / "g.json"), "--only", "unit"])
    assert rc == 1
    assert json.loads((tmp_path / "g.json").read_text())["gates"][0]["status"] == "failed"


def test_unit_with_zero_tests_is_a_failure(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, unit=("no tests ran in 0.1s\n", 5)), only=["unit"])
    assert status(doc)["unit"] == "failed"


def test_integration_reports_docker_unavailable_but_passes(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, docker=1, integration=("3 skipped in 0.1s\n", 0)), only=["integration"])
    detail = doc["gates"][0]["detail"]
    assert status(doc) == {"integration": "passed"}
    assert detail["docker_available"] is False and detail["skipped"] == 3


def test_integration_failure_fails(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, integration=("1 failed in 1s\n", 1)), only=["integration"])
    assert status(doc) == {"integration": "failed"}


def test_corpus_gate_detects_invalid_json_and_secrets(monkeypatch, tmp_path, pkg):
    corpus = pkg / "corpus" / "exploit-recipes"
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])
    assert status(doc) == {"corpus": "passed"}
    (corpus / "bad.json").write_text("{not json")
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])
    assert status(doc) == {"corpus": "failed"}
    assert doc["gates"][0]["detail"]["invalid_json"] == ["exploit-recipes/bad.json"]
    (corpus / "bad.json").unlink()
    (corpus / "leak.json").write_text('{"note": "see /Users/alice/project and ghp_%s"}' % ("a" * 30))
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])
    problems = doc["gates"][0]["detail"]["privacy_problems"]
    assert status(doc) == {"corpus": "failed"}
    assert any("home-path" in p for p in problems) and any("github-token" in p for p in problems)


def test_corpus_gate_uses_evolve_privacy_when_present(monkeypatch, tmp_path, pkg):
    seen = []
    monkeypatch.setitem(sys.modules, "pyspector.evolve.privacy",
                        types.SimpleNamespace(lint_corpus=lambda path: seen.append(path) or ["private repo name"]))
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])
    assert status(doc) == {"corpus": "failed"} and seen and seen[0] == pkg / "corpus"


def test_corpus_regression_failure_fails(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, regression=("1 failed in 1s\n", 1)), only=["corpus"])
    assert status(doc) == {"corpus": "failed"}


def test_corpus_missing_directory_fails(monkeypatch, tmp_path):
    doc = run(monkeypatch, tmp_path, FakeRunner(tmp_path / "nowhere"), only=["corpus"])
    assert status(doc) == {"corpus": "failed"}


VERIFIED_PROVEN = ('banner\n{"issues": [{"rule_id": "PY103", "exploitation": {"outcome": "verified"}, '
                   '"fix": {"outcome": "proven"}}]}', 0)


def test_smoke_full_pipeline_passes(monkeypatch, tmp_path, pkg):
    runner = FakeRunner(pkg, full=VERIFIED_PROVEN)
    doc = run(monkeypatch, tmp_path, runner, only=["smoke"], strict=True)
    assert status(doc) == {"smoke": "passed"}
    full = [c for c in runner.calls if "--verify" in c][0]
    assert "strict" in full and "--fix" in full and "--allow-incomplete" in full


def test_smoke_without_verify_option_depends_on_strictness(monkeypatch, tmp_path, pkg):
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, help_text="no such option"), only=["smoke"], strict=True)
    assert status(doc) == {"smoke": "failed"}
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg, help_text="no such option"), only=["smoke"], strict=False)
    assert status(doc) == {"smoke": "skipped"} and doc["passed"] is True


def test_smoke_fails_when_scan_finds_nothing_or_output_is_not_json(monkeypatch, tmp_path, pkg):
    empty = ('{"summary": {}, "issues": []}', 0)
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, scan=empty), only=["smoke"])) == {"smoke": "failed"}
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, scan=("Traceback", 2)), only=["smoke"])) == {"smoke": "failed"}
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, full=("garbage", 3)), only=["smoke"])) == {"smoke": "failed"}


def test_extract_json_skips_banner_braces():
    assert gates.extract_json('x {oops} y {"a": 1}') == {"a": 1}
    assert gates.extract_json("nothing") is None


def test_privacy_dict_result_shape_of_evolve_privacy(monkeypatch, tmp_path, pkg):
    clean = types.SimpleNamespace(lint_corpus=lambda path: {})
    monkeypatch.setitem(sys.modules, "pyspector.evolve.privacy", clean)
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])) == {"corpus": "passed"}
    dirty = types.SimpleNamespace(lint_corpus=lambda path: {"a/r.json": ["abs-path"]})
    monkeypatch.setitem(sys.modules, "pyspector.evolve.privacy", dirty)
    doc = run(monkeypatch, tmp_path, FakeRunner(pkg), only=["corpus"])
    assert status(doc) == {"corpus": "failed"}
    assert doc["gates"][0]["detail"]["privacy_problems"] == ["a/r.json: abs-path"]


def test_strict_smoke_requires_a_verified_finding_and_a_proven_fix(monkeypatch, tmp_path, pkg):
    """A build whose verifiers/fixers are all broken (everything inconclusive) must not pass the release gate."""
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg), only=["smoke"], strict=True)) == {"smoke": "failed"}
    only_verified = ('x\n{"issues": [{"exploitation": {"outcome": "verified"}, "fix": {"outcome": "no-safe-fix"}}]}', 0)
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, full=only_verified), only=["smoke"],
                      strict=True)) == {"smoke": "failed"}
    # the non-strict (developer) run keeps the structural check only
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg), only=["smoke"], strict=False)) == {"smoke": "passed"}


def test_strict_integration_gate_needs_docker(monkeypatch, tmp_path, pkg):
    monkeypatch.setattr(gates.shutil, "which", lambda name: None)
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, docker=1), only=["integration"],
                      strict=True)) == {"integration": "failed"}
    assert status(run(monkeypatch, tmp_path, FakeRunner(pkg, docker=1), only=["integration"],
                      strict=False)) == {"integration": "passed"}


def test_holdout_gate_tells_the_benchmark_where_the_checkout_is(monkeypatch, tmp_path, pkg):
    seen = {}

    def gate():
        seen["root"] = os.environ.get("PYSPECTOR_REPO_ROOT")
        return {"passed": True}

    monkeypatch.delenv("PYSPECTOR_REPO_ROOT", raising=False)
    monkeypatch.setitem(sys.modules, "pyspector.evolve.experiment", types.SimpleNamespace(holdout_gate=gate))
    run(monkeypatch, tmp_path, FakeRunner(pkg), only=["holdout"])
    assert seen["root"] == str(REPO)
    os.environ.pop("PYSPECTOR_REPO_ROOT", None)

