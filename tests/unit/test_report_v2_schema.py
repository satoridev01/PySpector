"""JSON report v2: schema validation with/without verification (mocked pipeline results), the additive keys
and the "verified requires complete proof" downgrade."""
from __future__ import annotations

import copy
import json
import subprocess
from types import SimpleNamespace

import pytest

from pyspector.cli import _scan_to_issues
from pyspector.findings.enrich import descriptors_from_issues
from pyspector.fix.models import PROOF_SANDWICH_STEPS, FixResult, ProofStep
from pyspector.reporting import Reporter
from pyspector.verify.models import VerificationResult
from pyspector.verify.pipeline import summarize
from test_report_v2_support import PROJECTS, V1_KEYS, make_descriptor, schema_errors, verified_result, write_files

V2_ISSUE_KEYS = ["finding_id", "fingerprint", "family", "sink_family", "classification", "source", "sink", "trace",
                 "entry", "inputs", "flow_shape"]


def proven_fix(finding_id: str) -> FixResult:
    steps = [ProofStep(name=n, passed=True, detail="ok") for n in PROOF_SANDWICH_STEPS]
    return FixResult(finding_id=finding_id, outcome="proven", operator="shell-free-argument-execution",
                     file="app.py", files=["app.py"], diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
                     steps=steps, benign_status=200)


@pytest.fixture()
def flask_scan(tmp_path_factory):
    # NOTE: not ``tmp_path``: its directory is named after the test (``test_*``) and the scanner's default
    # exclusions skip ``**/test_*.py``-looking paths.
    root = write_files(tmp_path_factory.mktemp("proj") / "app", PROJECTS["flask_cmd"])
    issues = _scan_to_issues(root, None, "LOW", False)
    descriptors = descriptors_from_issues(issues, str(root.resolve()))
    return root, issues, descriptors


def report(flask_scan, **kwargs):
    root, issues, descriptors = flask_scan
    return json.loads(Reporter(issues, "json", scan_root=root, descriptors=descriptors, **kwargs).to_json())


def test_plain_scan_report_has_v2_keys_and_validates(flask_scan):
    out = report(flask_scan)
    assert out["schema_version"] == 2
    assert out["scanner"]["name"] == "pyspector" and out["scanner"]["version"]
    assert "verify" not in out
    assert schema_errors(out) == []
    for issue in out["issues"]:
        assert list(issue)[:8] == V1_KEYS
        for key in V2_ISSUE_KEYS:
            assert key in issue
        assert "exploitation" not in issue and "poc" not in issue and "fix" not in issue
        assert issue["finding_id"].startswith("pys1-")


def test_causal_finding_carries_rust_core_semantics(flask_scan):
    out = report(flask_scan)
    cmd = [i for i in out["issues"] if i["rule_id"] == "PY103"][0]
    assert cmd["classification"] == "causal" and cmd["verifier"] == "command" and cmd["family"] == "command-injection"
    assert cmd["source"]["kind"] == "http-query" and cmd["sink"]["call"] == "os.system"
    assert cmd["entry"]["route"]["path"] == "/ping" and cmd["entry"]["framework"] == "flask"
    assert cmd["trace"] and cmd["trace"][-1]["kind"] == "sink"
    assert cmd["inputs"]["required"][0]["name"] == "host"
    static = [i for i in out["issues"] if i["classification"] == "static-only"]
    assert static and all("verifier" not in i for i in static)


def test_verified_and_fixed_findings_validate(flask_scan):
    _, issues, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    verification = {d.finding_id: VerificationResult(finding_id=d.finding_id, outcome=d.classification,
                                                      reason=d.classification_reason or "") for d in descriptors
                    if d.classification != "causal"}
    verification[cmd.finding_id] = verified_result(cmd.finding_id)
    fixes = {cmd.finding_id: proven_fix(cmd.finding_id)}
    meta = {"mode": "strict", "runtime": "local", "verified": True, "fix": True,
            "summary": summarize(descriptors, verification, fixes)}
    out = report(flask_scan, verification=verification, fixes=fixes, meta=meta)
    assert schema_errors(out) == []
    item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
    assert item["exploitation"]["outcome"] == "verified"
    assert item["exploitation"]["controls"] and item["exploitation"]["evidence"]["sink"]["matched_planned_sink"]
    assert item["exploitation"]["evidence"]["oracle"]["observed"] is True
    # published, the application is the reader's TARGET_HOST, as JSSpector's reproductions name it
    assert item["poc"]["command"].startswith('TARGET_HOST="${TARGET_HOST:-127.0.0.1}"; curl ')
    assert item["fix"]["outcome"] == "proven" and len(item["fix"]["validation"]["steps"]) == 6
    assert out["verify"]["mode"] == "strict" and out["verify"]["runtime"] == "local"
    assert out["verify"]["summary"]["verified"] == 1 and out["verify"]["summary"]["fixes_proven"] == 1
    others = [i for i in out["issues"] if i["finding_id"] != cmd.finding_id]
    assert others and all(i["exploitation"]["outcome"] == "static-only" for i in others)
    assert all("fix" not in i and "poc" not in i for i in others)


def test_verified_without_complete_proof_is_downgraded_and_still_validates(flask_scan):
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    incomplete = verified_result(cmd.finding_id, complete=False)
    assert incomplete.outcome == "verified" and incomplete.proof_errors()
    out = report(flask_scan, verification={cmd.finding_id: incomplete})
    item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
    assert item["exploitation"]["outcome"] == "inconclusive"
    assert "no negative control" in item["exploitation"]["reason"]
    assert "poc" not in item
    assert schema_errors(out) == []


def test_unproven_looking_fix_is_downgraded(flask_scan):
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    fix = proven_fix(cmd.finding_id)
    fix.steps = fix.steps[:4]                       # sandwich incomplete although outcome says proven
    out = report(flask_scan, verification={cmd.finding_id: verified_result(cmd.finding_id)},
                 fixes={cmd.finding_id: fix})
    item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
    assert item["fix"]["outcome"] == "unproven"
    assert schema_errors(out) == []


def test_fixes_judged_against_the_other_spellings_of_the_exploit_validate(flask_scan):
    """The bypass-variant checks and the fix applied again live in the details and data of the six steps."""
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    spelling = {"variant": "absolute-path", "spelling": "the path is written absolutely, with no `..` segment"}
    proven = proven_fix(cmd.finding_id)
    proven.steps[0].data = {"sink_observed": True, "variants": [dict(spelling, effect_observed=True)]}
    proven.steps[3].data = {"sink_observed": False, "variants": [dict(spelling, effect_observed=False)]}
    proven.steps[5].data = {"sink_observed": True, "reapplied": True}
    refused = proven_fix(cmd.finding_id)
    refused.steps = refused.steps[:3] + [ProofStep(
        name="exploit-blocked", passed=False,
        detail="the fix stops the reproduced request, but the attack still works when %s: confine it" % spelling["spelling"],
        data={"variant": "absolute-path", "variants": [dict(spelling, effect_observed=True)]})]
    refused.outcome, refused.reason = "unproven", "exploit-blocked: " + refused.steps[3].detail
    for fix, outcome in ((proven, "proven"), (refused, "unproven")):
        out = report(flask_scan, verification={cmd.finding_id: verified_result(cmd.finding_id)},
                     fixes={cmd.finding_id: fix})
        assert schema_errors(out) == [], outcome
        item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
        assert item["fix"]["outcome"] == outcome
        assert item["fix"]["validation"]["steps"][0]["name"] == "reproduce-original"


def test_schema_itself_rejects_a_forged_verified_report(flask_scan):
    """A hand-edited report claiming ``verified`` without controls/evidence/poc is invalid."""
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    out = report(flask_scan, verification={cmd.finding_id: verified_result(cmd.finding_id)})
    assert schema_errors(out) == []
    forged = copy.deepcopy(out)
    item = [i for i in forged["issues"] if i["finding_id"] == cmd.finding_id][0]
    item["exploitation"].pop("controls")
    assert schema_errors(forged)
    forged = copy.deepcopy(out)
    [i for i in forged["issues"] if i["finding_id"] == cmd.finding_id][0].pop("poc")
    assert schema_errors(forged)
    forged = copy.deepcopy(out)
    fix_item = [i for i in forged["issues"] if i["finding_id"] == cmd.finding_id][0]
    fix_item["fix"] = {"outcome": "proven", "operator": "x", "diff": "d", "validation": {"steps": []}}
    assert schema_errors(forged)


def test_non_verified_outcomes_validate(flask_scan):
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    for outcome in ("not-reproduced", "inconclusive", "skipped", "unsupported-framework", "not-attempted"):
        result = VerificationResult(finding_id=cmd.finding_id, outcome=outcome, reason="because", verifier="command")
        out = report(flask_scan, verification={cmd.finding_id: result})
        assert schema_errors(out) == [], outcome
        item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
        assert item["exploitation"]["outcome"] == outcome and item["exploitation"]["reason"] == "because"
        assert "poc" not in item


def test_no_safe_fix_result_validates(flask_scan):
    _, _, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    fix = FixResult(finding_id=cmd.finding_id, outcome="no-safe-fix", reason="behavioural contract unknown")
    out = report(flask_scan, verification={cmd.finding_id: verified_result(cmd.finding_id)},
                 fixes={cmd.finding_id: fix})
    item = [i for i in out["issues"] if i["finding_id"] == cmd.finding_id][0]
    assert item["fix"] == {"outcome": "no-safe-fix", "reason": "behavioural contract unknown"}
    assert schema_errors(out) == []


def test_meta_without_verification_adds_no_verify_block(flask_scan):
    out = report(flask_scan, meta={"mode": "strict", "runtime": "auto", "verified": False})
    assert "verify" not in out


def test_infrastructure_errors_are_reported_in_the_verify_block(flask_scan):
    out = report(flask_scan, meta={"mode": "strict", "runtime": "local", "verified": True, "fix": False,
                                   "summary": {"total": 2}, "infrastructure_errors": ["docker is down"]})
    assert out["verify"]["infrastructure_errors"] == ["docker is down"]
    assert schema_errors(out) == []


def _git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args], cwd=str(cwd), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def test_git_revision_present_inside_a_work_tree_and_absent_outside(tmp_path):
    root = write_files(tmp_path / "repo", PROJECTS["clean"])
    plain = json.loads(Reporter([], "json", scan_root=root).to_json())
    assert "git" not in plain
    _git(root, "init", "-q")
    out = json.loads(Reporter([], "json", scan_root=root).to_json())
    assert "git" not in out                         # a repository without commits has no revision
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")
    out = json.loads(Reporter([], "json", scan_root=root).to_json())
    assert out["git"]["revision"] == _git(root, "rev-parse", "HEAD")
    assert schema_errors(out) == []
    # also for a subdirectory of the work tree and for a single-file scan path
    sub = root / "sub"
    sub.mkdir()
    assert json.loads(Reporter([], "json", scan_root=sub).to_json())["git"]["revision"] == out["git"]["revision"]
    assert json.loads(Reporter([], "json", scan_root=root / "ok.py").to_json())["git"]["revision"] == out["git"]["revision"]


def test_git_lookup_never_fails_the_report(tmp_path, monkeypatch):
    import pyspector.reporting as reporting

    def boom(*args, **kwargs):
        raise OSError("git is not installed")

    monkeypatch.setattr(reporting.subprocess, "run", boom)
    out = json.loads(Reporter([], "json", scan_root=tmp_path).to_json())
    assert "git" not in out and out["summary"] == {"issue_count": 0}


def test_sarif_gets_verification_properties_only_when_verified(flask_scan):
    root, issues, descriptors = flask_scan
    cmd = [d for d in descriptors if d.rule_id == "PY103"][0]
    verification = {cmd.finding_id: verified_result(cmd.finding_id)}
    plain = json.loads(Reporter(issues, "sarif", scan_root=root, descriptors=descriptors).to_sarif())
    rich = json.loads(Reporter(issues, "sarif", scan_root=root, descriptors=descriptors, verification=verification,
                               fixes={cmd.finding_id: proven_fix(cmd.finding_id)}).to_sarif())
    plain_results, rich_results = plain["runs"][0]["results"], rich["runs"][0]["results"]
    assert len(plain_results) == len(rich_results)
    assert all("properties" not in r for r in plain_results)
    with_props = [r for r in rich_results if "properties" in r]
    assert len(with_props) >= 1
    props = [r for r in rich_results if r["ruleId"] == "PY103"][0]["properties"]["pyspector"]
    assert props["verified"] is True and props["fix"] == "proven" and props["finding_id"] == cmd.finding_id
    for old, new in zip(plain_results, rich_results):      # every existing field is unchanged
        assert {k: v for k, v in new.items() if k != "properties"} == old


def test_summarize_counts_downgrades():
    d1, d2 = make_descriptor("pys1-" + "1" * 16), make_descriptor("pys1-" + "2" * 16, classification="static-only")
    verification = {d1.finding_id: verified_result(d1.finding_id, complete=False),
                    d2.finding_id: VerificationResult(finding_id=d2.finding_id, outcome="static-only")}
    summary = summarize([d1, d2], verification, {})
    assert summary["verified"] == 0 and summary["outcomes"] == {"inconclusive": 1, "static-only": 1}
    assert "fixes" not in summary
    fixes = {d1.finding_id: proven_fix(d1.finding_id)}
    fixes[d1.finding_id].steps = []
    assert summarize([d1, d2], verification, fixes)["fixes"] == {"unproven": 1}
