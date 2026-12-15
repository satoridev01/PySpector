"""End-to-end vertical slice: ``pyspector scan <flask app> -f json --verify strict --fix --runtime local``.

A vulnerable Flask fixture (command injection through a query parameter) is copied OUTSIDE ``tests/fixtures``
(the scanner's default exclusions skip fixtures), the real CLI runs the real scan -> verify (instrumented app in
the local sandbox, oracle, controls) -> fix (shell-free operator + six-step proof sandwich), and the report is
checked against the contract: causal proof and controls for ``verified``, a proven fix whose diff applies cleanly
and, applied, makes the exploit fail while the legitimate request still works.  Safe variants are never verified
or fixed; static-only findings never touch the sandbox.

The ``ping`` command of the upstream fixtures does not exist in minimal sandboxes (and a fix would then turn the
silent "command not found" into an exception - correctly reported as ``regressed``), so the copied app uses
``echo``, which every environment has.  Loopback only; no external network; the local runtime is allowed through
``PYSPECTOR_DISPOSABLE=1`` set by the fixture.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import jsonschema
import pytest
from click.testing import CliRunner

import pyspector.cli as cli_module
from pyspector.cli import cli
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.verify.presentation import TARGET_DEFAULT

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "apps" / "flask"
REPORT_SCHEMA = json.loads((REPO / "src" / "pyspector" / "schemas" / "report-v2.schema.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------------
# helpers (shared with test_e2e_flask_command_docker.py)
# --------------------------------------------------------------------------------------------

def tree_digest(root: Path) -> Dict[str, str]:
    """sha256 of every project file.  The scanner's own incremental AST cache (``.pyspector_cache``, pre-existing
    behaviour of every scan) is not project content."""
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts and ".pyspector_cache" not in p.parts}


def copy_fixture(name: str, dest: Path, *, command_swap: bool = True) -> Path:
    """Copy ``tests/fixtures/apps/flask/<name>`` to ``dest`` (outside tests/fixtures).  ``command_swap`` replaces
    the ``ping`` command by ``echo`` (present in every sandbox image)."""
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    if command_swap:
        for path in dest.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            swapped = text.replace('"ping -c 1 "', '"echo "').replace('["ping", "-c", "1", host]', '["echo", host]')
            swapped = swapped.replace('"ping -c 1 " +', '"echo " +')
            if swapped != text:
                path.write_text(swapped, encoding="utf-8")
    return dest


def validate(report: Dict[str, Any]) -> List[str]:
    validator = jsonschema.Draft202012Validator(REPORT_SCHEMA)
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path), e.message) for e in validator.iter_errors(report)]


def run_cli(args: List[str], report_path: Path) -> Any:
    """Run ``pyspector scan ...`` in process; returns ``(CliRunner result, parsed report or None)``."""
    result = CliRunner().invoke(cli, ["scan", *args, "-f", "json", "-o", str(report_path)])
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
    return result, report


def find(report: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    matches = [i for i in report["issues"] if i["rule_id"] == rule_id]
    assert matches, "no %s finding in %s" % (rule_id, [i["rule_id"] for i in report["issues"]])
    return matches[0]


def apply_diff(diff: str, tree: Path, workdir: Path) -> None:
    """``git apply --check`` then apply (falls back to ``patch`` when git is missing); raises on failure."""
    patch = workdir / "fix.diff"
    patch.write_text(diff, encoding="utf-8")
    if shutil.which("git"):
        subprocess.run(["git", "apply", "--check", str(patch)], cwd=str(tree), check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["git", "apply", str(patch)], cwd=str(tree), check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    else:  # pragma: no cover - git is a prerequisite of the project
        subprocess.run(["patch", "--dry-run", "-p1", "-i", str(patch)], cwd=str(tree), check=True)
        subprocess.run(["patch", "-p1", "-i", str(patch)], cwd=str(tree), check=True)


class LocalProbe:
    """Starts a project copy in the local sandbox and fires one exploit + one legitimate request at it."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def run(self) -> Dict[str, Any]:
        from pyspector.verify.adapters.detect import detect_framework
        from pyspector.verify.models import RequestSpec
        from pyspector.verify.sandbox import LocalSandbox
        from pyspector.verify.sandbox.limits import ResourceLimits

        adapter, detection = detect_framework(self.root)
        launch = adapter.discover(self.root, detection).launch
        prepared = LocalSandbox(install_deps=False, allow_unsafe=True).prepare(
            self.root, launch, limits=ResourceLimits(start_timeout_s=30, request_timeout_s=10), run_id="e2eprobe")
        try:
            running = prepared.start()
            try:
                marker = running.canary_dir.rstrip("/") + "/e2e-marker.txt"
                exploit = running.request(RequestSpec(
                    path="/ping", query={"host": ["localhost; echo pwned > %s" % marker]}, encoding="query"))
                legit = running.request(RequestSpec(path="/ping", query={"host": ["127.0.0.1"]}, encoding="query"))
                return {"exploit_status": exploit.status, "marker": running.file_exists(marker),
                        "legit_status": legit.status, "legit_body": legit.text()}
            finally:
                running.stop()
        finally:
            prepared.cleanup()


# --------------------------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def e2e_env():
    mp = pytest.MonkeyPatch()
    mp.setenv("PYSPECTOR_DISPOSABLE", "1")
    mp.setenv("PYSPECTOR_VERIFY_INSTALL_DEPS", "0")       # use this interpreter's Flask: no network, no venv build
    mp.setenv("PYSPECTOR_VERIFY_ORACLE_WAIT", "1.5")
    mp.setattr(cli_module, "get_startup_note", lambda: "note")   # the banner would fetch a joke from the network
    yield
    mp.undo()


@pytest.fixture(scope="module")
def workspace(tmp_path_factory):
    # NOT tmp_path: a ``test_*`` directory name is excluded by the scanner's default patterns
    return tmp_path_factory.mktemp("e2e")


@pytest.fixture(scope="module")
def vulnerable(e2e_env, workspace):
    """Scan + verify + fix ``cmd_basic`` once; the tests below assert different parts of the outcome."""
    root = copy_fixture("cmd_basic", workspace / "cmd_basic")
    before = tree_digest(root)
    report_path = workspace / "cmd_basic.report.json"
    events_path = workspace / "cmd_basic.events.jsonl"
    result, report = run_cli([str(root), "--verify", "strict", "--fix", "--runtime", "local",
                              "--events-file", str(events_path)], report_path)
    events = [json.loads(line) for line in events_path.read_text().splitlines()] if events_path.exists() else []
    return {"root": root, "before": before, "result": result, "report": report, "events": events,
            "workspace": workspace}


# --------------------------------------------------------------------------------------------
# the vulnerable app
# --------------------------------------------------------------------------------------------

def test_cli_run_succeeded_and_report_validates(vulnerable):
    result, report = vulnerable["result"], vulnerable["report"]
    assert result.exit_code == 0, result.output + result.stderr
    assert report is not None and report["schema_version"] == 2
    assert validate(report) == []
    assert report["verify"]["mode"] == "strict" and report["verify"]["runtime"] == "local"
    assert report["verify"]["summary"]["verified"] == 1 and report["verify"]["summary"]["fixes_proven"] == 1


def test_finding_carries_rust_core_driveable_metadata(vulnerable):
    issue = find(vulnerable["report"], "PY103")
    assert issue["finding_id"].startswith("pys1-") and issue["classification"] == "causal"
    assert issue["family"] == "command-injection" and issue["verifier"] == "command"
    assert issue["source"]["kind"] == "http-query" and issue["source"]["name"] == "host"
    assert issue["sink"]["call"] == "os.system" and issue["sink"]["location"]["line"] == issue["line_number"]
    assert [s["kind"] for s in issue["trace"]][0] == "source" and issue["trace"][-1]["kind"] == "sink"
    assert issue["entry"]["framework"] == "flask" and issue["entry"]["route"]["path"] == "/ping"
    assert issue["entry"]["route"]["methods"] == ["GET"]
    assert issue["inputs"]["encoding"] == "query" and issue["inputs"]["required"][0]["name"] == "host"
    assert issue["flow_shape"] == "concat"


def test_exploitation_is_verified_with_causal_proof_and_controls(vulnerable):
    exploitation = find(vulnerable["report"], "PY103")["exploitation"]
    assert exploitation["outcome"] == "verified" and exploitation["runtime"] == "local"
    assert exploitation["framework"] == "flask" and exploitation["verifier"] == "command"
    controls = {c["name"]: c for c in exploitation["controls"]}
    negatives = [c for c in exploitation["controls"] if c["kind"] == "negative"]
    assert negatives and all(c["passed"] and not c["effect_observed"] for c in negatives)
    assert any(c["kind"] == "legitimate" and c["passed"] for c in controls.values())
    sink = exploitation["evidence"]["sink"]
    assert sink["matched_planned_sink"] is True and sink["carries_canary"] is True
    assert sink["file"] == "app.py" and sink["call"] == "os.system"
    oracle = exploitation["evidence"]["oracle"]
    assert oracle["observed"] is True and oracle["kind"] == "canary-file"


def test_poc_is_a_curl_line(vulnerable):
    poc = find(vulnerable["report"], "PY103")["poc"]
    curl = TARGET_DEFAULT + "; curl "            # the application's address is the TARGET_HOST variable
    assert poc["command"].startswith(curl) and "/ping?host=" in poc["command"]
    assert poc["commands"] and all(c.startswith(curl) for c in poc["commands"])


def test_fix_is_proven_by_the_full_sandwich(vulnerable):
    fix = find(vulnerable["report"], "PY103")["fix"]
    assert fix["outcome"] == "proven" and fix["operator"] == "shell-free-argument-execution"
    steps = fix["validation"]["steps"]
    assert [s["name"] for s in steps] == list(PROOF_SANDWICH_STEPS) and len(steps) == 6
    assert all(s["passed"] for s in steps)
    assert fix["file"] == "app.py" and fix["benign_status"] == 200
    assert "subprocess" in fix["diff"] and "os.system" in fix["diff"]


def test_the_scanned_tree_is_never_modified(vulnerable):
    assert tree_digest(vulnerable["root"]) == vulnerable["before"]


def test_diff_applies_cleanly_and_the_fix_blocks_the_exploit(vulnerable, workspace):
    """Apply the published diff to a copy: the exploit stops working, the legitimate request still does -
    and the unpatched copy is exploitable in the same harness (positive control)."""
    diff = find(vulnerable["report"], "PY103")["fix"]["diff"]
    original = workspace / "probe-original"
    patched = workspace / "probe-patched"
    for target in (original, patched):
        shutil.copytree(vulnerable["root"], target)
    apply_diff(diff, patched, workspace)
    assert tree_digest(patched) != tree_digest(original)
    before = LocalProbe(original).run()
    after = LocalProbe(patched).run()
    assert before["marker"] is True and before["legit_status"] == 200            # vulnerable: exploit works
    assert after["marker"] is False                                              # patched: exploit blocked
    assert after["legit_status"] == 200 and after["legit_body"] == "pinged"      # legitimate use unchanged


def test_reverifying_the_patched_copy_finds_no_verified_exploit(vulnerable, workspace):
    patched = workspace / "rescan-patched"
    shutil.copytree(vulnerable["root"], patched)
    apply_diff(find(vulnerable["report"], "PY103")["fix"]["diff"], patched, workspace)
    result, report = run_cli([str(patched), "--verify", "strict", "--runtime", "local"], workspace / "rescan.json")
    assert result.exit_code == 0, result.output + result.stderr
    assert validate(report) == []
    assert all(i.get("exploitation", {}).get("outcome") != "verified" for i in report["issues"])
    assert not any(i["rule_id"] == "PY103" for i in report["issues"])


def test_static_only_finding_in_the_same_project_never_touches_the_sandbox(vulnerable):
    report, events = vulnerable["report"], vulnerable["events"]
    static = find(report, "FLASK001")
    assert static["classification"] == "static-only"
    assert static["exploitation"]["outcome"] == "static-only" and static["exploitation"]["tried"] == 0
    assert "runtime" not in static["exploitation"] and "poc" not in static and "fix" not in static
    assert static["exploitation"]["reason"]
    # exactly one application was built/started, for exactly the causal finding
    builds = [e for e in events if e["event"] == "verify.build.start"]
    assert len(builds) == 1 and builds[0]["findings"] == 1
    assert all(static["finding_id"] not in json.dumps(e) for e in events if e["event"].startswith(("verify.", "sandbox.")))
    classified = [e for e in events if e["event"] == "pipeline.classified"][0]
    assert classified["causal"] == 1 and classified["other"] >= 1


def test_events_cover_the_whole_run(vulnerable):
    names = [e["event"] for e in vulnerable["events"]]
    assert names[0] == "pipeline.start" and names[-1] == "pipeline.end"
    for expected in ("verify.classify.start", "verify.build.start", "verify.plan.end", "pipeline.fix.end",
                     "fix.proof.end"):
        assert expected in names
    assert sum(1 for n in names if n == "fix.proof.step.end") == 6


def test_v1_fields_are_unchanged_next_to_the_new_ones(vulnerable):
    issue = find(vulnerable["report"], "PY103")
    assert list(issue)[:8] == ["rule_id", "cwe", "description", "file_path", "line_number", "code", "severity",
                               "remediation"]
    assert issue["cwe"] == "CWE-78" and issue["severity"] == "High"
    assert issue["code"].strip().startswith("os.system(")


# --------------------------------------------------------------------------------------------
# safe variants: never verified, never fixed
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("fixture", ["safe_shlex", "safe_allowlist", "safe_argv"])
def test_safe_variants_are_not_verified_and_not_fixed(e2e_env, workspace, fixture):
    root = copy_fixture(fixture, workspace / fixture)
    result, report = run_cli([str(root), "--verify", "strict", "--fix", "--runtime", "local", "--max-attempts", "2"],
                             workspace / (fixture + ".json"))
    assert result.exit_code == 0, result.output + result.stderr
    assert validate(report) == []
    causal = [i for i in report["issues"] if i["classification"] == "causal"]
    assert causal, "the safe variant still has a (false-positive) causal finding to refute"
    for issue in causal:
        # refuted by the sandbox (not-reproduced) or no exploit plan exists for an argv call (skipped)
        assert issue["exploitation"]["outcome"] in ("not-reproduced", "skipped"), issue["exploitation"]
        assert issue["exploitation"]["reason"]
        assert "poc" not in issue and "fix" not in issue
    assert report["verify"]["summary"]["verified"] == 0 and "fixes" not in report["verify"]["summary"]


def test_runtime_refusal_outside_a_disposable_environment(workspace, monkeypatch):
    """The user-facing contract of ``--runtime local``: refuse, explain how/why, still emit the report."""
    import pyspector.verify.sandbox.base as sandbox_base

    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")
    monkeypatch.delenv("PYSPECTOR_DISPOSABLE", raising=False)
    monkeypatch.setattr(sandbox_base, "require_disposable", lambda: False)
    root = copy_fixture("cmd_basic", workspace / "refused")
    result, report = run_cli([str(root), "--verify", "--fix", "--local"], workspace / "refused.json")
    assert result.exit_code == cli_module.EXIT_VERIFY_INFRASTRUCTURE
    assert "PYSPECTOR_DISPOSABLE=1" in result.stderr
    issue = find(report, "PY103")
    assert issue["exploitation"]["outcome"] == "inconclusive" and "fix" not in issue
    assert re.search(r"not-disposable", issue["exploitation"]["reason"])
