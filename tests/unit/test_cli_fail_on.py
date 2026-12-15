"""``pyspector scan --fail-on SEVERITY``: JSSpector's exit codes (1 when a reported finding is at or above the
threshold, 3 when the analysis is incomplete) while a scan without it keeps exiting 0, and the pre-commit hook that
uses it.  Real scans of small projects; the verification pipeline is a fake (no project code runs)."""
from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path

import pytest
from click_compat import CliRunner

import pyspector.cli as cli_module
from pyspector.cli import EXIT_FINDINGS, EXIT_INCOMPLETE, _scan_to_issues, cli
from test_cli_verify_scan import fake_pipeline
from test_report_v2_support import PROJECTS, write_files

REPO = Path(__file__).resolve().parent.parent.parent


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")


@pytest.fixture()
def project(tmp_path_factory):
    """``mixed_static``: three HIGH findings, nothing CRITICAL."""
    return write_files(tmp_path_factory.mktemp("failon") / "app", PROJECTS["mixed_static"])


@pytest.fixture()
def clean(tmp_path_factory):
    return write_files(tmp_path_factory.mktemp("failon") / "app", PROJECTS["clean"])


def scan(*args):
    return CliRunner().invoke(cli, ["scan", *[str(a) for a in args]])


def test_without_fail_on_findings_do_not_change_the_exit_code(project):
    assert scan(project).exit_code == 0


@pytest.mark.parametrize("level", ["HIGH", "high", "LOW"])
def test_a_finding_at_or_above_the_threshold_exits_1(project, level, capfd):
    result = scan(project, "--fail-on", level)
    assert result.exit_code == EXIT_FINDINGS == 1, result.output
    assert "PY001" in capfd.readouterr().out                # the report is still printed (to the process stdout)
    assert "--fail-on %s: 3 findings" % level.upper() in result.stderr


def test_findings_below_the_threshold_exit_0(project):
    assert scan(project, "--fail-on", "CRITICAL").exit_code == 0


def test_only_reported_findings_count(project, tmp_path):
    assert scan(project, "--severity", "CRITICAL", "--fail-on", "LOW").exit_code == 0
    out = tmp_path / "report.json"
    result = scan(project, "-f", "json", "-o", out, "--fail-on", "HIGH")
    assert result.exit_code == 1 and len(json.loads(out.read_text())["issues"]) == 3


def test_findings_accepted_in_the_baseline_do_not_fail(project):
    fingerprints = [issue.get_fingerprint() for issue in _scan_to_issues(project, None, "LOW", False)]
    (project / ".pyspector_baseline.json").write_text(json.dumps({"ignored_fingerprints": fingerprints}))
    assert scan(project, "--fail-on", "LOW").exit_code == 0


def test_a_file_that_cannot_be_read_makes_the_analysis_incomplete(clean):
    (clean / "broken.py").write_bytes(b"\xff")
    assert scan(clean).exit_code == 0                       # default behavior unchanged
    result = scan(clean, "--fail-on", "LOW")
    assert result.exit_code == EXIT_INCOMPLETE == 3
    assert "analysis incomplete" in result.stderr and "--allow-incomplete" in result.stderr
    assert scan(clean, "--fail-on", "LOW", "--allow-incomplete").exit_code == 0


def test_an_engine_failure_is_incomplete_not_clean(project, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("engine down")

    monkeypatch.setattr(cli_module, "run_scan", broken)
    assert scan(project).exit_code == 0                     # default behavior unchanged
    assert scan(project, "--fail-on", "HIGH").exit_code == EXIT_INCOMPLETE


def test_a_verification_infrastructure_failure_wins_over_findings(tmp_path_factory, monkeypatch):
    root = write_files(tmp_path_factory.mktemp("failon") / "app", PROJECTS["flask_cmd"])
    fake_pipeline(monkeypatch, infra=["verification runtime unavailable: docker is down"])
    result = scan(root, "--verify", "--fail-on", "HIGH")
    assert result.exit_code == EXIT_INCOMPLETE and "docker is down" in result.stderr
    fake_pipeline(monkeypatch)
    assert scan(root, "--verify", "--fail-on", "HIGH").exit_code == EXIT_FINDINGS


def test_a_report_that_cannot_be_written_is_not_a_clean_result(clean, tmp_path):
    out = tmp_path / "missing" / "report.json"
    assert scan(clean, "-o", out).exit_code == 0            # default behavior unchanged
    result = scan(clean, "-o", out, "--fail-on", "LOW")
    assert result.exit_code == EXIT_INCOMPLETE and "Error writing to output file" in result.output


def test_a_repository_that_cannot_be_cloned_is_not_a_finding(monkeypatch):
    def no_clone(*args, **kwargs):
        raise subprocess.CalledProcessError(128, ["git", "clone"], stderr="fatal: repository not found")

    monkeypatch.setattr(cli_module.subprocess, "run", no_clone)
    url = "https://github.com/example/app"
    assert scan("--url", url).exit_code == 1                # unchanged without --fail-on
    assert scan("--url", url, "--fail-on", "HIGH").exit_code == EXIT_INCOMPLETE


def test_allow_incomplete_needs_verify_or_fail_on(clean):
    result = scan(clean, "--allow-incomplete")
    assert result.exit_code == 2 and "only applies together with --verify or --fail-on" in result.output
    assert scan(clean, "--allow-incomplete", "--fail-on", "LOW").exit_code == 0


def test_an_unknown_threshold_is_a_usage_error(clean):
    assert scan(clean, "--fail-on", "SEVERE").exit_code == 2


# ---- the pre-commit hooks ------------------------------------------------------------------------------------

def hooks():
    yaml = pytest.importorskip("yaml")
    return {hook["id"]: hook for hook in yaml.safe_load((REPO / ".pre-commit-hooks.yaml").read_text())}


def run_hook(hook, root, monkeypatch):
    """The hook as pre-commit runs it: its entry, from the repository root, with no file names."""
    argv = shlex.split(hook["entry"])
    assert argv[:2] == ["pyspector", "scan"] and hook["pass_filenames"] is False
    monkeypatch.chdir(root)
    return CliRunner().invoke(cli, argv[1:])


def test_the_existing_hook_keeps_reporting_without_blocking(project, monkeypatch):
    hook = hooks()["pyspector"]
    assert hook["entry"] == "pyspector scan ."
    assert run_hook(hook, project, monkeypatch).exit_code == 0


def test_the_fail_on_high_hook_blocks_high_findings_only(project, clean, monkeypatch):
    hook = hooks()["pyspector-fail-on-high"]
    assert run_hook(hook, project, monkeypatch).exit_code == EXIT_FINDINGS
    assert run_hook(hook, clean, monkeypatch).exit_code == 0
