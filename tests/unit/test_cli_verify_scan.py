"""``pyspector scan`` end to end through the CLI with a mocked/gated verification pipeline: report shape, exit
codes, infrastructure failures, recipe wiring into the ruleset.  No project code is executed here."""
from __future__ import annotations

import json
import os
import sys

import pytest
import toml
from click_compat import CliRunner

import pyspector.cli as cli_module
from pyspector.cli import EXIT_VERIFY_INFRASTRUCTURE, cli
from pyspector.config import apply_detection_recipes, get_default_rules
from pyspector.evolve.corpus import save_recipe
from pyspector.fix.models import PROOF_SANDWICH_STEPS, FixResult, ProofStep
from pyspector.verify.models import VerificationResult
from pyspector.verify.pipeline import PipelineResult, summarize
from test_evolve_corpus import stable
from test_evolve_samples import detection_recipe
from test_report_v2_support import PROJECTS, schema_errors, verified_result, write_files


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")
    monkeypatch.delenv("PYSPECTOR_DISPOSABLE", raising=False)
    monkeypatch.delenv("PYSPECTOR_VERIFY_PROGRESS", raising=False)
    for name in list(os.environ):
        if name.startswith("PYSPECTOR_VERIFY_") and name != "PYSPECTOR_VERIFY_PROGRESS":
            monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def flask_project(tmp_path_factory):
    return write_files(tmp_path_factory.mktemp("cliproj") / "app", PROJECTS["flask_cmd"])


@pytest.fixture()
def static_project(tmp_path_factory):
    return write_files(tmp_path_factory.mktemp("cliproj") / "app", PROJECTS["mixed_static"])


def scan(args, out_file):
    result = CliRunner().invoke(cli, ["scan", *args, "-f", "json", "-o", str(out_file)])
    report = json.loads(out_file.read_text()) if out_file.exists() else None
    return result, report


# ---- plain scans keep working --------------------------------------------------------------------------

def test_plain_json_scan_has_descriptors_and_no_verify_block(flask_project, tmp_path):
    result, report = scan([str(flask_project)], tmp_path / "r.json")
    assert result.exit_code == 0, result.output
    assert report["schema_version"] == 2 and "verify" not in report
    assert schema_errors(report) == []
    assert all("finding_id" in i and "exploitation" not in i for i in report["issues"])


def test_json_writes_the_report_alone_to_stdout(flask_project):
    """A tool reading the process output (Satori parses from the first ``{`` to the end) gets the report and nothing
    else: no banner, startup note or contact message before it."""
    import subprocess

    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    proc = subprocess.run([sys.executable, "-c", "from pyspector.cli import cli; cli()", "scan", str(flask_project),
                           "--json", "--msg=True"], capture_output=True, text=True, env=env, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = json.loads(proc.stdout)
    assert isinstance(report.get("findings"), list) and report["issues"]
    assert "Made with <3" not in proc.stdout


def test_sarif_and_console_scans_do_not_need_descriptors(flask_project, tmp_path):
    out = tmp_path / "r.sarif"
    result = CliRunner().invoke(cli, ["scan", str(flask_project), "-f", "sarif", "-o", str(out)])
    assert result.exit_code == 0 and json.loads(out.read_text())["version"] == "2.1.0"
    result = CliRunner().invoke(cli, ["scan", str(flask_project), "-o", str(tmp_path / "c.txt")])
    assert result.exit_code == 0 and "PY103" in (tmp_path / "c.txt").read_text()


# ---- mocked pipeline -------------------------------------------------------------------------------------

def fake_pipeline(monkeypatch, *, fix=True, infra=None, runtime="local"):
    seen = {}

    def run_pipeline(scan_path, issues, options, descriptors=None):
        seen["options"] = options
        seen["scan_path"] = scan_path
        verification, fixes = {}, {}
        for d in descriptors:
            if d.classification == "causal":
                verification[d.finding_id] = verified_result(d.finding_id, runtime=runtime)
                if options.fix:
                    steps = [ProofStep(name=n, passed=True) for n in PROOF_SANDWICH_STEPS]
                    fixes[d.finding_id] = FixResult(finding_id=d.finding_id, outcome="proven", operator="op", file="app.py",
                                                    files=["app.py"], diff="--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n", steps=steps)
            else:
                verification[d.finding_id] = VerificationResult(finding_id=d.finding_id, outcome=d.classification,
                                                                reason=d.classification_reason or "")
        meta = {"mode": options.verify_options.mode, "runtime": runtime, "verified": True, "fix": options.fix,
                "infrastructure_errors": list(infra or []),
                "summary": summarize(descriptors, verification, fixes)}
        return PipelineResult(descriptors=list(descriptors), verification=verification, fixes=fixes, meta=meta)

    import pyspector.verify.pipeline as pipeline_module
    monkeypatch.setattr(pipeline_module, "run_pipeline", run_pipeline)
    return seen


def test_verify_and_fix_results_land_in_the_report(flask_project, tmp_path, monkeypatch):
    seen = fake_pipeline(monkeypatch)
    result, report = scan([str(flask_project), "--verify", "--fix", "--local", "--events-file", str(tmp_path / "e.jsonl")],
                          tmp_path / "r.json")
    assert result.exit_code == 0, result.output
    assert schema_errors(report) == []
    cmd = [i for i in report["issues"] if i["rule_id"] == "PY103"][0]
    assert cmd["exploitation"]["outcome"] == "verified" and cmd["poc"]["command"].startswith("curl")
    assert cmd["fix"]["outcome"] == "proven"
    assert report["verify"]["mode"] == "strict" and report["verify"]["summary"]["verified"] == 1
    assert seen["options"].fix is True and seen["options"].verify_options.runtime == "local"
    assert seen["options"].events_file == str(tmp_path / "e.jsonl")
    assert "[*] Verification (strict, runtime local): 1 of" in result.stderr


def test_verify_without_fix_has_no_fix_fields(flask_project, tmp_path, monkeypatch):
    fake_pipeline(monkeypatch)
    result, report = scan([str(flask_project), "--verify", "lenient"], tmp_path / "r.json")
    assert result.exit_code == 0
    assert report["verify"]["mode"] == "lenient"
    assert all("fix" not in i for i in report["issues"])
    assert "fixes proven" not in result.stderr


def test_stdout_still_carries_only_the_report_for_json(flask_project, tmp_path, monkeypatch):
    """Verification chatter goes to stderr: the report (written to the real stdout) stays parseable."""
    fake_pipeline(monkeypatch)
    result = CliRunner().invoke(cli, ["scan", str(flask_project), "-f", "json", "--verify", "-o", str(tmp_path / "r.json")])
    assert "Verification" not in result.stdout and "Verification" in result.stderr


def test_infrastructure_errors_exit_nonzero_but_still_emit_the_report(flask_project, tmp_path, monkeypatch):
    fake_pipeline(monkeypatch, infra=["verification runtime unavailable: docker is down"])
    result, report = scan([str(flask_project), "--verify"], tmp_path / "r.json")
    assert result.exit_code == EXIT_VERIFY_INFRASTRUCTURE
    assert "docker is down" in result.stderr
    assert report is not None and report["verify"]["infrastructure_errors"] == ["verification runtime unavailable: docker is down"]


def test_pipeline_crash_is_reported_and_the_report_still_written(flask_project, tmp_path, monkeypatch):
    import pyspector.verify.pipeline as pipeline_module

    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(pipeline_module, "run_pipeline", boom)
    result, report = scan([str(flask_project), "--verify"], tmp_path / "r.json")
    assert result.exit_code == EXIT_VERIFY_INFRASTRUCTURE
    assert "kaboom" in result.stderr and report is not None and "verify" not in report
    assert any(i["rule_id"] == "PY103" for i in report["issues"])


def test_exit_code_is_unchanged_when_findings_exist_and_verification_is_fine(flask_project, tmp_path, monkeypatch):
    fake_pipeline(monkeypatch)
    assert scan([str(flask_project), "--verify"], tmp_path / "r.json")[0].exit_code == 0


# ---- real pipeline, local runtime outside a disposable environment ----------------------------------------

@pytest.fixture()
def not_disposable(monkeypatch):
    import pyspector.verify.sandbox.base as sandbox_base

    monkeypatch.setattr(sandbox_base, "require_disposable", lambda: False)


def test_local_runtime_refuses_outside_a_disposable_environment_and_explains(flask_project, tmp_path, not_disposable):
    result, report = scan([str(flask_project), "--verify", "--fix", "--local"], tmp_path / "r.json")
    assert result.exit_code == EXIT_VERIFY_INFRASTRUCTURE
    assert "PYSPECTOR_DISPOSABLE=1" in result.stderr and "disposable" in result.stderr
    assert "--runtime docker" in result.stderr
    cmd = [i for i in report["issues"] if i["rule_id"] == "PY103"][0]
    assert cmd["exploitation"]["outcome"] == "inconclusive" and "not-disposable" in cmd["exploitation"]["reason"]
    assert "poc" not in cmd and "fix" not in cmd
    assert any(i["exploitation"]["outcome"] == "static-only" for i in report["issues"])
    assert report["verify"]["summary"]["verified"] == 0
    assert schema_errors(report) == []


def test_static_only_findings_never_need_a_runtime(static_project, tmp_path, not_disposable):
    result, report = scan([str(static_project), "--verify", "--fix", "--local"], tmp_path / "r.json")
    assert result.exit_code == 0, result.stderr
    assert report["issues"] and all(i["exploitation"]["outcome"] == "static-only" for i in report["issues"])
    assert all("fix" not in i for i in report["issues"])
    assert report["verify"]["summary"]["total"] == len(report["issues"])
    assert schema_errors(report) == []


def test_clean_project_with_verify(tmp_path, tmp_path_factory, not_disposable):
    root = write_files(tmp_path_factory.mktemp("cliproj") / "app", PROJECTS["clean"])
    result, report = scan([str(root), "--verify", "--local"], tmp_path / "r.json")
    assert result.exit_code == 0 and report["issues"] == [] and report["verify"]["summary"]["total"] == 0


def test_events_file_receives_pipeline_events(static_project, tmp_path, not_disposable):
    events = tmp_path / "events" / "e.jsonl"
    result, _ = scan([str(static_project), "--verify", "--events-file", str(events)], tmp_path / "r.json")
    assert result.exit_code == 0
    names = [json.loads(line)["event"] for line in events.read_text().splitlines()]
    assert names[0] == "pipeline.start" and names[-1] == "pipeline.end" and "pipeline.classified" in names


def test_progress_env_streams_events_to_stderr(static_project, tmp_path, not_disposable, monkeypatch):
    monkeypatch.setenv("PYSPECTOR_VERIFY_PROGRESS", "1")
    result, _ = scan([str(static_project), "--verify"], tmp_path / "r.json")
    lines = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
    assert lines and lines[0]["event"] == "pipeline.start"


# ---- detection recipes wired into the ruleset ----------------------------------------------------------------

RECIPE_PROJECT = {
    "v.py": """
        import taskrunner
        from flask import request


        def view():
            taskrunner.run_command(request.args.get("c"))
    """,
}


@pytest.fixture()
def recipe_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    save_recipe(corpus, stable(detection_recipe()))
    return corpus


def test_stable_detection_recipe_extends_the_ruleset(tmp_path_factory, tmp_path, recipe_corpus):
    root = write_files(tmp_path_factory.mktemp("recproj") / "app", RECIPE_PROJECT)
    _, base = scan([str(root), "--no-recipes"], tmp_path / "a.json")
    _, withr = scan([str(root), "--corpus", str(recipe_corpus)], tmp_path / "b.json")
    assert base["summary"]["issue_count"] == 0
    assert withr["summary"]["issue_count"] == 1 and withr["issues"][0]["rule_id"] == "PY102"
    conflict, none = scan([str(root), "--corpus", str(recipe_corpus), "--no-recipes"], tmp_path / "c.json")
    assert conflict.exit_code == 2 and none is None            # contradictory flags are a usage error


def test_empty_corpus_leaves_the_scan_byte_identical(static_project, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    out_a, out_b, out_c = tmp_path / "a.json", tmp_path / "b.json", tmp_path / "c.json"
    scan([str(static_project), "--no-recipes"], out_a)
    scan([str(static_project), "--corpus", str(empty)], out_b)
    scan([str(static_project)], out_c)                      # the packaged corpus (no detection recipes: the rules stay byte-identical)
    assert out_a.read_text() == out_b.read_text() == out_c.read_text()


def test_apply_detection_recipes_is_the_identity_for_empty_and_disabled(tmp_path, recipe_corpus):
    rules = get_default_rules(False)
    empty = tmp_path / "empty"
    empty.mkdir()
    text, fragment = apply_detection_recipes(rules, True, empty)
    assert text is rules and not fragment
    assert apply_detection_recipes(rules, False, recipe_corpus) == (rules, None)
    text, fragment = apply_detection_recipes(rules, True, recipe_corpus)
    assert fragment and text.startswith(rules.rstrip("\n")) and text != rules
    assert toml.loads(text)["taint_sink"][-1]["function_call"] == "taskrunner.run_command"


def test_broken_corpus_directory_never_breaks_the_scan(tmp_path):
    rules = get_default_rules(False)
    text, fragment = apply_detection_recipes(rules, True, tmp_path / "does-not-exist")
    assert text == rules and not fragment
