"""The benchmark of real findings Satori holds advisories for (``pyspector.evolve.satori_bench``), against a fake
Satori: which advisories become cases, the train/holdout split, matching a scan's finding to a case, comparing
recipe configurations with the baseline, resuming an audit, and the private files."""
from __future__ import annotations

import json
import stat
from pathlib import Path

from pyspector.evolve import satori_bench as SB

REV = "a" * 40


def issue(issue_id, rule="PY101", revision=REV, verified=True, fix=None, file="app/db.py", line="12"):
    snapshot = {"ruleId": rule, "filePath": file, "lineNumber": line, "revision": revision, "entry": "GET /search",
                "code": "q", "function": "search", "verification": {"outcome": "verified" if verified else "skipped"}}
    if fix is not None:
        snapshot["fix"] = fix
    return {"id": issue_id, "exploitability": "EXPLOITABLE" if verified else "UNKNOWN", "snapshot": snapshot}


class FakeSatori:
    def __init__(self, advisories, issues):
        self.advisories, self.issues, self.calls = advisories, issues, []

    def query(self, args):
        self.calls.append(list(args))
        if args[0] == "advisories":
            page = int(args[args.index("--page") + 1])
            quantity = int(args[args.index("--quantity") + 1])
            return {"total": len(self.advisories), "items": self.advisories[(page - 1) * quantity:page * quantity]}
        if args[0] == "issue":
            return self.issues[args[1]]
        if args[0] == "issues":
            page = int(args[args.index("--page") + 1])
            listed = [dict(i, repository=r, status="TP") for r, i in getattr(self, "listed", [])]
            return {"total": len(listed), "items": listed if page == 1 else []}
        raise AssertionError(args)


def satori():
    advisories = [
        {"id": "adv1", "finding_id": "I" * 21, "repository": "owner/py-app", "kind": "EMAIL"},
        {"id": "adv2", "finding_id": "J" * 21, "repository": "owner/js-app", "kind": "EMAIL"},
        {"id": "adv3", "finding_id": "K" * 21, "repository": "owner/old-app", "kind": "EMAIL"},
        {"id": "adv4", "finding_id": "L" * 21, "repository": "other/py-app", "kind": "LINKEDIN"},
    ]
    issues = {"I" * 21: issue("I" * 21, fix={"outcome": "proven", "diff": "--- a/app/db.py\n"}),
              "J" * 21: issue("J" * 21, rule="sql-injection", file="server.js"),     # JSSpector's
              "K" * 21: issue("K" * 21, revision=""),                                  # nothing pinned
              "L" * 21: issue("L" * 21, rule="SSTI001", verified=False)}
    return FakeSatori(advisories, issues)


def test_the_reported_pyspector_findings_with_a_pinned_revision_become_cases(tmp_path):
    client = satori()
    manifest = SB.build_manifest(client, cache=tmp_path / "cache", include_verified_issues=False)
    assert ["advisories", "--reported", "--page", "1", "--quantity", "200"] in client.calls
    by_repo = {c["repository"]: c for c in manifest["cases"]}
    assert set(by_repo) == {"owner/py-app", "other/py-app"}
    first = by_repo["owner/py-app"]
    assert first["rule_id"] == "PY101" and first["family"] == "sql-injection" and first["revision"] == REV
    assert first["file"] == "app/db.py" and first["line"] == 12 and first["satori_issue_id"] == "I" * 21
    assert first["label"] == "positive" and first["expected_fix"] is True
    assert by_repo["other/py-app"]["label"] == "unknown" and by_repo["other/py-app"]["expected_fix"] is False
    assert manifest["left_out"] == {"no pinned revision": 1, "not a PySpector finding": 1}
    # the split is the repository's: stable, and the same for every case of it
    again = SB.build_manifest(satori(), cache=tmp_path / "cache")
    assert [c["partition"] for c in again["cases"]] == [c["partition"] for c in manifest["cases"]]
    # findings are read once: the cache answers the second time
    cached = satori()
    SB.build_manifest(cached, cache=tmp_path / "cache")
    assert not any(call[0] == "issue" for call in cached.calls)


def test_the_selection_keeps_positive_cases_and_honours_the_filters(tmp_path):
    manifest = SB.build_manifest(satori(), cache=tmp_path / "cache")
    assert [c["repository"] for c in SB.select(manifest)] == ["owner/py-app"]
    assert SB.select(manifest, repository="OWNER/py-app@" + REV[:7]) and not SB.select(manifest, repository="x/y")
    assert SB.select(manifest, missing_fixes=True) == []
    assert SB.select(manifest, case="I" * 21)[0]["repository"] == "owner/py-app"


def test_a_scan_finding_matches_the_case_by_rule_file_and_then_line_source_and_function():
    case = {"rule_id": "PY101", "file": "app/db.py", "line": 12, "code": "q", "function": "search"}
    findings = [{"finding_id": "a", "rule_id": "PY101", "file": "app/db.py", "line": 30, "source": "x"},
                {"finding_id": "b", "rule_id": "PY101", "file": "app/db.py", "line": 12, "source": "request.args['q']"},
                {"finding_id": "c", "rule_id": "PY102", "file": "app/db.py", "line": 12},
                {"finding_id": "d", "rule_id": "PY101", "file": "app/other.py", "line": 12}]
    assert SB.match(case, findings)["finding_id"] == "b"
    moved = dict(case, line=29)                                # the line moved: the nearest one of the same rule
    assert SB.match(moved, findings[:1] + findings[2:])["finding_id"] == "a"
    assert SB.match(case, findings[2:]) is None


def test_a_configuration_that_loses_a_case_of_the_baseline_is_not_accepted():
    results = {"A": {"c1": {"detected": True, "verified": True, "fix_proven": True},
                     "c2": {"detected": True, "verified": False}},
               "D": {"c1": {"detected": True, "verified": True, "fix_proven": False},
                     "c2": {"detected": True, "verified": True}}}
    compared = SB.compare(results)
    assert compared["A"]["verified"] == 1 and compared["A"]["accepted"] is None
    assert compared["D"]["regressions"] == ["fix_proven:c1"] and compared["D"]["accepted"] is False
    assert compared["D"]["lift"] == {"detected": 0, "verified": 1, "fix_proven": -1}


def test_an_audit_keeps_every_result_privately_and_resumes(tmp_path):
    manifest = SB.build_manifest(satori(), cache=tmp_path / "cache")
    evaluated = []

    def evaluator(case, checkout, config, **kw):
        evaluated.append((case["case_id"], config))
        return {"case_id": case["case_id"], "config": config, "detected": True, "verified": config == "D"}

    out = tmp_path / "audit"
    summary = SB.audit(manifest, out, tmp_path / "cache", configs=("A", "D"), evaluator=evaluator,
                       hydrator=lambda case, cache: tmp_path)
    assert summary["configs"]["D"]["accepted"] is True and summary["configs"]["D"]["lift"]["verified"] == 1
    assert len(evaluated) == 2
    result = out / "D" / ("%s.json" % manifest["cases"][0]["case_id"])
    assert stat.S_IMODE(result.stat().st_mode) == 0o600 and stat.S_IMODE(out.stat().st_mode) == 0o700
    SB.audit(manifest, out, tmp_path / "cache", configs=("A", "D"), evaluator=evaluator,
             hydrator=lambda case, cache: tmp_path)
    assert len(evaluated) == 2                                   # resumed: nothing evaluated twice
    assert json.loads((out / "summary.json").read_text())["cases"] == 1


def test_a_checkout_that_fails_is_an_error_of_its_cases_not_of_the_audit(tmp_path):
    manifest = SB.build_manifest(satori(), cache=tmp_path / "cache")

    def broken(case, cache):
        raise RuntimeError("git fetch failed: not our ref")

    summary = SB.audit(manifest, tmp_path / "audit", tmp_path / "cache", configs=("A",), hydrator=broken,
                       evaluator=lambda *a, **k: {})
    assert summary["configs"]["A"]["errors"] == 1


def test_the_command_writes_the_manifest(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from pyspector.cli import cli
    from pyspector.evolve import evolve_cli

    monkeypatch.setattr(evolve_cli, "_client", lambda profile: satori())
    out = CliRunner().invoke(cli, ["evolve", "manifest", "--advisories-only", "--dir", str(tmp_path / "bench")])
    assert out.exit_code == 0, out.output
    assert "2 case(s) of 2 repositories from 4 advisories" in out.output
    assert json.loads((tmp_path / "bench" / "cases.json").read_text())["kind"] == "satori-regressions"
    missing = CliRunner().invoke(cli, ["evolve", "audit", "--dir", str(tmp_path / "none")])
    assert missing.exit_code != 0 and "evolve manifest" in missing.output


# --------------------------------------------------------------------------------------------
# proven-fix backfill
# --------------------------------------------------------------------------------------------

def _backfill_world(tmp_path):
    import hashlib
    import subprocess

    from pyspector.online.peer_review import (
        PeerReviewConfig, PeerReviewRun, normalize_controller_fields, validate_verdict,
    )
    from test_online_peer_review import DIFF, verdict

    checkout = tmp_path / "checkout"
    (checkout / "app").mkdir(parents=True)
    (checkout / "app" / "db.py").write_text("\n" * 11 + "cursor.execute('select ' + q)\n")
    case = {"case_id": "case-000000000001", "satori_issue_id": "I" * 21, "repository": "owner/py-app",
            "revision": REV, "rule_id": "PY101", "file": "app/db.py", "line": 12, "label": "positive",
            "partition": "train", "expected_fix": False}
    issue = {"rule_id": "PY101", "finding_id": "pys1-0000000000000001", "fingerprint": "f" * 40,
             "file_path": "app/db.py", "line_number": 12, "description": "SQL",
             "sink": {"call": "execute", "location": {"file": "app/db.py", "line": 12}},
             "exploitation": {"outcome": "verified", "how": "sql oracle", "evidence": {}},
             "fix": {"outcome": "proven", "strategy": "sql-param", "diff": DIFF, "file": "app/db.py"}}
    decisions = {"value": "publish_fixed", "over": {}}

    def reviewer(bundle):
        raw = normalize_controller_fields(verdict(bundle, decision=decisions["value"], **decisions["over"]), bundle,
                                          PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    calls = []

    class Client:
        def run(self, args, timeout_s=0):
            calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, stdout="Imported", stderr="")

    class Session:
        """A replay whose fix a retry replaces (the model's next candidate, proved)."""

        def __init__(self, base):
            self.issue, self.feedback, self.closed = dict(base), [], False

        def document(self):
            return {"issues": [json.loads(json.dumps(self.issue))], "schema_version": 2}

        def retry(self, feedback):
            self.feedback.append(json.loads(json.dumps(feedback)))
            self.issue["fix"] = dict(self.issue["fix"], diff=DIFF + "+# keeps the intended feature\n")
            return True

        def close(self):
            self.closed = True

    sessions = []

    def replayer(c, co, **kw):
        sessions.append(Session(issue))
        return sessions[-1], ""

    return dict(case=case, checkout=checkout, reviewer=reviewer, client=Client(), calls=calls, replayer=replayer,
                decisions=decisions, sessions=sessions, issue=issue, Session=Session,
                diff_sha=hashlib.sha256(DIFF.encode()).hexdigest())


def test_an_approved_proven_fix_is_imported_into_the_existing_finding(tmp_path):
    w = _backfill_world(tmp_path)
    out = SB.backfill_case(w["case"], w["checkout"], tmp_path / "backfill", client=w["client"], sync=True,
                           reviewer=w["reviewer"], replayer=w["replayer"])
    assert out["status"] == "imported" and out["imported"] is True
    (args,) = w["calls"]
    assert args[:4] == ["issue", "I" * 21, "import-jsspector-fix", str(tmp_path / "backfill" / "case-000000000001" / "report.json")]
    assert args[4:6] == ["--fingerprint", "f" * 40] and args[6] == "--attestation"
    # what satori-v2 checks: one finding of that fingerprint, verified, a proven diff; a verdict approving that diff
    report = json.loads(Path(args[3]).read_text())
    (finding,) = [f for f in report["findings"] if f["fingerprint"] == "f" * 40]
    assert finding["exploitation"]["outcome"] == "verified" and finding["fix"]["outcome"] == "proven"
    attestation = json.loads(Path(args[7]).read_text())
    assert attestation["decision"] == "publish_fixed" and attestation["finding_fingerprint"] == "f" * 40
    assert attestation["fix"]["diff_sha256"] == w["diff_sha"] and attestation["fix"]["exploit_blocked"] is True


def test_without_sync_nothing_reaches_satori_and_a_rejected_fix_is_never_staged(tmp_path):
    w = _backfill_world(tmp_path)
    staged = SB.backfill_case(w["case"], w["checkout"], tmp_path / "a", client=w["client"], sync=False,
                              reviewer=w["reviewer"], replayer=w["replayer"])
    assert staged["status"] == "approved" and not staged["imported"] and w["calls"] == []
    w["decisions"].update(value="publish_unfixed", over={"fix__status": "rejected", "fix__exploit_blocked": False})
    rejected = SB.backfill_case(w["case"], w["checkout"], tmp_path / "b", client=w["client"], sync=True,
                                reviewer=w["reviewer"], replayer=w["replayer"])
    assert rejected["status"] == "not-approved" and w["calls"] == []
    assert not (tmp_path / "b" / "case-000000000001" / "report.json").exists()


def test_a_case_that_no_longer_verifies_or_has_no_fix_is_reported_as_such(tmp_path):
    w = _backfill_world(tmp_path)
    gone = SB.backfill_case(w["case"], w["checkout"], tmp_path / "c", reviewer=w["reviewer"],
                            replayer=lambda *a, **k: (None, "the scan no longer reports the finding"))
    assert gone["status"] == "not-detected" and "no longer reports" in gone["reason"]

    def unfixed(*a, **k):
        session = w["Session"](dict(w["issue"], fix={"outcome": "no-safe-fix", "reason": "no operator applies"}))
        return session, ""

    assert SB.backfill_case(w["case"], w["checkout"], tmp_path / "d", reviewer=w["reviewer"],
                            replayer=unfixed)["status"] == "no-proven-fix"
    assert SB.backfill_case(w["case"], w["checkout"], tmp_path / "e", reviewer=None,
                            replayer=w["replayer"])["status"] == "unreviewed"


def test_the_backfill_runs_the_cases_without_a_proven_fix_and_never_imports_twice(tmp_path):
    w = _backfill_world(tmp_path)
    manifest = SB.build_manifest(satori(), cache=tmp_path / "cache")
    manifest["cases"][0]["expected_fix"] = False
    kw = dict(client=w["client"], sync=True, reviewer=w["reviewer"], replayer=w["replayer"],
              hydrator=lambda c, cache: w["checkout"])
    summary = SB.backfill(manifest, tmp_path / "backfill", tmp_path / "cache", **kw)
    assert summary["statuses"] == {"imported": 1} and len(w["calls"]) == 1
    SB.backfill(manifest, tmp_path / "backfill", tmp_path / "cache", **kw)
    assert len(w["calls"]) == 1                                   # imported once


def test_verified_issues_without_an_advisory_join_unless_only_advisories_are_asked(tmp_path):
    client = satori()
    client.listed = [("owner/py-app", issue("I" * 21)),                         # already an advisory's case
                     ("third/app", issue("M" * 21, rule="PY102", file="run.py")),
                     ("third/js", issue("N" * 21, rule="xss", file="a.js"))]
    plain = SB.build_manifest(client, cache=tmp_path / "cache", include_verified_issues=False)
    assert not any(call[0] == "issues" for call in client.calls) and len(plain["cases"]) == 2
    wide = SB.build_manifest(client, cache=tmp_path / "cache")
    sources = {c["repository"]: c["source"] for c in wide["cases"]}
    assert sources == {"owner/py-app": "satori-advisory", "other/py-app": "satori-advisory",
                       "third/app": "satori-verified-issue"}


def test_only_the_pinned_finding_is_verified():
    from types import SimpleNamespace as NS

    case = {"rule_id": "PY101", "file": "app/db.py", "line": 12, "code": "q"}
    descriptors = [NS(finding_id="x", rule_id="PY102", file_path="app/db.py", line_number=12, source=None, sink=NS()),
                   NS(finding_id="y", rule_id="PY101", file_path="app/db.py", line_number=40,
                      source=NS(expression="other"), sink=NS()),
                   NS(finding_id="z", rule_id="PY101", file_path="app/db.py", line_number=12,
                      source=NS(expression="request.args['q']"), sink=NS(function="search"))]
    assert SB.pinned(case, [object()] * 3, descriptors) == 2
    assert SB.pinned(dict(case, rule_id="PY999"), [object()] * 3, descriptors) is None


def test_a_fix_the_review_rejects_is_searched_again_with_the_objections_and_reviewed_again(tmp_path):
    w = _backfill_world(tmp_path)
    rounds = iter(["retry_fix", "publish_fixed"])
    base_reviewer = w["reviewer"]

    def reviewer(bundle):
        decision = next(rounds)
        w["decisions"].update(value=decision, over={"fix__status": "rejected", "fix__legitimate_behavior_preserved": False}
                              if decision == "retry_fix" else {})
        return base_reviewer(bundle)

    out = SB.backfill_case(w["case"], w["checkout"], tmp_path / "backfill", client=w["client"], sync=True,
                           reviewer=reviewer, replayer=w["replayer"], fix_ai=object())
    assert out["status"] == "imported" and out["retries"] == 1
    (session,) = w["sessions"]
    (feedback,) = session.feedback
    (review,) = feedback.values()
    assert review["decision"] == "retry_fix" and review["rejections"][0]["legitimate_behavior_preserved"] is False
    assert session.closed
    # the imported diff is the one the second review approved
    report = json.loads((tmp_path / "backfill" / "case-000000000001" / "report.json").read_text())
    assert "keeps the intended feature" in report["findings"][0]["fix"]["diff"]


def test_without_model_fixes_a_rejected_fix_is_not_searched_again(tmp_path):
    w = _backfill_world(tmp_path)
    w["decisions"].update(value="retry_fix", over={"fix__status": "rejected", "fix__legitimate_behavior_preserved": False})
    out = SB.backfill_case(w["case"], w["checkout"], tmp_path / "b", reviewer=w["reviewer"], replayer=w["replayer"])
    assert out["status"] == "not-approved" and out["retries"] == 0 and w["sessions"][0].feedback == []


def test_an_approved_model_fix_is_kept_for_exact_replay_and_a_rejected_replay_is_forgotten(tmp_path):
    from pyspector.fix import diffing
    from pyspector.fix.examples import FixExampleStore

    w = _backfill_world(tmp_path)
    original = (w["checkout"] / "app" / "db.py").read_text()
    fixed = original.replace("cursor.execute('select ' + q)", "cursor.execute('select ?', (q,))")
    w["issue"].update(family="sql-injection", sink_family="db-execute", flow_shape="concat",
                      fix={"outcome": "proven", "strategy": "llm", "file": "app/db.py",
                           "diff": diffing.unified_diff(original, fixed, "app/db.py")})
    store = FixExampleStore(tmp_path / "examples")
    given = []

    def replayer(c, co, **kw):
        given.append(kw.get("fix_examples"))
        return w["Session"](w["issue"]), ""

    out = SB.backfill_case(w["case"], w["checkout"], tmp_path / "b", reviewer=w["reviewer"], replayer=replayer,
                           fix_examples=store)
    assert out["status"] == "approved" and out["fix_example"] == "recorded" and given == [store]
    example, text = store.lookup("pys1-0000000000000001", "sql-injection", "app/db.py", original.encode())
    assert text == fixed and example.reviewed is True and example.lane == "llm"
    # the next backfill replays it first; a reviewer who rejects the replayed fix makes the store forget it
    w["issue"]["fix"] = dict(w["issue"]["fix"], strategy="replay")
    w["decisions"].update(value="retry_fix", over={"fix__status": "rejected", "fix__legitimate_behavior_preserved": False})
    out = SB.backfill_case(w["case"], w["checkout"], tmp_path / "c", reviewer=w["reviewer"], replayer=replayer,
                           fix_examples=store)
    assert out["status"] == "not-approved" and out["fix_example"] == "forgotten"
    assert store.lookup("pys1-0000000000000001", "sql-injection", "app/db.py", original.encode()) is None


def test_the_backfill_keeps_its_replay_store_in_its_private_output(tmp_path):
    from pyspector.fix.examples import FixExampleStore

    w = _backfill_world(tmp_path)
    manifest = SB.build_manifest(satori(), cache=tmp_path / "cache")
    manifest["cases"][0]["expected_fix"] = False
    given = []

    def replayer(c, co, **kw):
        given.append(kw.get("fix_examples"))
        return w["Session"](w["issue"]), ""

    SB.backfill(manifest, tmp_path / "backfill", tmp_path / "cache", reviewer=w["reviewer"], replayer=replayer,
                hydrator=lambda c, cache: w["checkout"])
    (store,) = given
    assert isinstance(store, FixExampleStore) and store.directory == tmp_path / "backfill" / "fix-examples"
