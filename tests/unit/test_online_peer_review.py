"""Opus peer review (``pyspector.online.peer_review``): staging, the verdict contract and its invariants, the
controller-owned fields, caching, the published form of a finding, the Claude invocation, and the online wiring
(no model is called)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from pyspector.llm.claude import ClaudeCLI
from pyspector.online import peer_review as PR
from pyspector.online.peer_review import (
    PeerReviewConfig, PeerReviewRun, ReviewCache, normalize_controller_fields, prepare_review_bundle,
    review_report, reviewed_finding, run_peer_review, validate_verdict, verdict_schema,
)

REV = "a" * 40
DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x\n+y\n"


@pytest.fixture()
def checkout(tmp_path):
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "app.py").write_text("import os\n\n\ndef run(cmd):\n    return os.system(cmd)\n")
    return root


def finding(checkout: Path, *, fix: bool = True, fingerprint: str = "fp-1") -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "rule_id": "PY101", "fingerprint": fingerprint, "file_path": str(checkout / "app.py"), "line_number": 5,
        "sink": {"call": "os.system", "location": {"file": "app.py", "line": 5}},
        "exploitation": {"outcome": "verified", "how": "command oracle observed the canary",
                         "evidence": {"sink": {"matched_planned_sink": True, "carries_canary": True}},
                         "controls": [{"name": "negative", "kind": "negative", "passed": True}]},
    }
    if fix:
        out["fix"] = {"outcome": "proven", "strategy": "shell-free", "diff": DIFF, "file": "app.py"}
    return out


def verdict(bundle, decision="publish_fixed", **over) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "schema_version": 1, "finding_fingerprint": bundle.fingerprint, "reviewed_commit": bundle.revision,
        "agents": [{"agent": "adversarial_reviewer", "conclusion": "real and fixed", "evidence_refs": ["sink"]}],
        "exploit": {"verdict": "real", "reproduced": True, "oracle_kind": "unique_per_run",
                    "cia": ["integrity"], "sink_observed": True, "positive_controls": ["canary written"],
                    "negative_controls": [], "evidence_refs": ["exploitation.evidence"]},
        "fix": {"status": "verified", "diff_sha256": None, "exploit_blocked": True,
                "legitimate_behavior_preserved": True, "tests": [], "bypasses_tested": ["$(id)", "`id`"]},
        "dissent": [], "operational_errors": [], "decision": decision,
    }
    for key, val in over.items():
        part, _, leaf = key.partition("__")
        if leaf:
            value[part][leaf] = val
        else:
            value[part] = val
    return value


def accepted(bundle, config=PeerReviewConfig(), **kw):
    return validate_verdict(normalize_controller_fields(verdict(bundle, **kw), bundle, config, 1.5), bundle, config)


# ---- staging ---------------------------------------------------------------------------------------------------

def test_staging_relativizes_checkout_paths_reads_bounded_source_and_binds_a_digest(checkout, tmp_path):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout),
                                   root=tmp_path / "b1")
    staged = bundle.evidence["finding"]
    assert staged["file_path"] == "app.py" and str(checkout) not in json.dumps(bundle.evidence)
    ctx = bundle.evidence["source_contexts"][0]
    assert ctx["path"] == "app.py" and ctx["complete"] and "os.system(cmd)" in ctx["content"]
    assert set(ctx["roles"]) == {"finding", "sink", "fix"}
    assert bundle.fix_diff_sha256 == PR.text_sha256(DIFF)
    assert (tmp_path / "b1" / "evidence.json").is_file() and "<BEGIN_UNTRUSTED_EVIDENCE_JSON>" in bundle.prompt
    assert REV in bundle.prompt and "Do not spawn" in bundle.prompt
    # the same finding from another checkout location stages identically (stable cache key)
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "app.py").write_text((checkout / "app.py").read_text())
    again = prepare_review_bundle(subject=other, repository="o/r", revision=REV, finding=finding(other))
    assert again.artifact_sha256 == bundle.artifact_sha256
    changed = prepare_review_bundle(subject=checkout, repository="o/r", revision="b" * 40, finding=finding(checkout))
    assert changed.artifact_sha256 != bundle.artifact_sha256


def test_source_outside_the_checkout_is_never_read(checkout, tmp_path):
    (tmp_path / "secret.py").write_text("TOKEN = 'x'\n")
    f = finding(checkout)
    f["source"] = {"location": {"file": "../secret.py", "line": 1}}
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=f)
    assert "TOKEN" not in json.dumps(bundle.evidence)
    assert {"path": "../secret.py", "reason": "outside the checkout"} in bundle.evidence["source_context_omissions"]


def test_a_large_file_is_staged_around_each_place_the_finding_and_its_fix_touch():
    """The sink at line 112 and the route at 6316 of a 6,000-line file made one excerpt of the whole file, over
    budget, so the reviewer got none of it and held the fix as unverifiable."""
    import tempfile

    root = Path(tempfile.mkdtemp())
    lines = ["x_%05d = %d  # filler line to make the file large enough" % (n, n) for n in range(1, 7001)]
    lines[111] = "    return requests.get(url)  # the sink"
    lines[3999] = "def _allowed(url):  # the code the fix changes"
    lines[6315] = '@app.post("/api/wizard/inference/test")'
    (root / "dev-api.py").write_text("\n".join(lines) + "\n")
    diff = ("--- a/dev-api.py\n+++ b/dev-api.py\n@@ -4000,2 +4000,3 @@\n def _allowed(url):  # the code the fix changes\n"
            "+    return False\n x_04001 = 4001\n")
    found = {"file_path": "dev-api.py", "line_number": 112,
             "sink": {"location": {"file": "dev-api.py", "line": 112}},
             "source": {"location": {"file": "dev-api.py", "line": 6316}},
             "fix": {"file": "dev-api.py", "diff": diff}}
    contexts, omissions = PR.source_contexts(root, found)
    assert omissions == []
    spans = [(c["first_line"], c["last_line"]) for c in contexts]
    assert spans == [(1, 232), (3880, 4121), (6196, 6436)]
    assert "the sink" in contexts[0]["content"] and "the code the fix changes" in contexts[1]["content"]
    assert contexts[2]["content"].startswith("x_06196") and "/api/wizard/inference/test" in contexts[2]["content"]
    assert [c["lines"] for c in contexts] == [[112], [4000, 4001], [6316]] and not any(c["complete"] for c in contexts)


def test_staging_refuses_incomplete_identity(checkout):
    with pytest.raises(ValueError, match="fingerprint"):
        prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding={"rule_id": "x"})
    with pytest.raises(ValueError, match="revision"):
        prepare_review_bundle(subject=checkout, repository="o/r", revision="", finding=finding(checkout))


# ---- the verdict contract --------------------------------------------------------------------------------------

def test_a_complete_publish_fixed_verdict_is_accepted_with_controller_owned_fields(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    v = accepted(bundle)
    assert v.decision == "publish_fixed" and v.publishable and v.diff_sha256 == bundle.fix_diff_sha256
    assert v.raw["artifact_sha256"] == bundle.artifact_sha256
    assert v.raw["reviewer"] == {"model": "claude-opus-5-5", "reasoning_effort": "medium", "duration_ms": 1500}
    schema = verdict_schema()
    assert schema["additionalProperties"] is False and "artifact_sha256" not in schema["properties"]


@pytest.mark.parametrize("decision,over,needle", [
    ("publish_fixed", {"exploit__oracle_kind": "generic"}, "lacks exploit/fix proof"),
    ("publish_fixed", {"exploit__oracle_kind": "differential"}, "lacks exploit/fix proof"),   # needs a negative
    ("publish_fixed", {"fix__legitimate_behavior_preserved": False}, "lacks exploit/fix proof"),
    ("publish_fixed", {"exploit__cia": []}, "lacks exploit/fix proof"),
    ("publish_unfixed", {}, "no staged fix"),
    ("retry_fix", {}, "rejected/inconclusive fix"),
    ("delete_false_positive", {"exploit__verdict": "false_positive", "exploit__reproduced": False,
                               "exploit__negative_controls": ["one"]}, "two independent negative controls"),
    ("delete_false_positive", {}, "concrete exploit refutation"),
    ("publish_fixed", {"finding_fingerprint": "other"}, "fingerprint"),
    ("publish_fixed", {"reviewed_commit": "b" * 40}, "revision"),
    ("publish_fixed", {"agents": []}, "sole reviewer"),
    ("publish_fixed", {"exploit__cia": ["integrity", "integrity"]}, "unique"),
    ("ship_it", {}, "unknown peer-review decision"),
])
def test_verdicts_that_break_an_invariant_are_rejected(checkout, decision, over, needle):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    with pytest.raises(ValueError, match=needle):
        accepted(bundle, decision=decision, **over)


def test_a_verified_fix_without_a_staged_diff_and_a_foreign_reviewer_are_rejected(checkout):
    unfixed = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV,
                                    finding=finding(checkout, fix=False))
    with pytest.raises(ValueError, match="diff hash"):
        accepted(unfixed)
    v = accepted(unfixed, decision="publish_unfixed", fix__status="absent", fix__exploit_blocked=False)
    assert v.decision == "publish_unfixed" and v.diff_sha256 is None
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
    with pytest.raises(ValueError, match="reviewer"):
        validate_verdict(raw, bundle, PeerReviewConfig(model="claude-sonnet-5-5"))
    raw["artifact_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="evidence hash"):
        validate_verdict(raw, bundle, PeerReviewConfig())


def test_a_false_positive_needs_a_refutation_with_two_negative_controls(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    v = accepted(bundle, decision="delete_false_positive", exploit__verdict="false_positive",
                 exploit__reproduced=False, exploit__negative_controls=["static asset", "same body without payload"],
                 fix__status="absent")
    assert v.decision == "delete_false_positive" and not v.publishable


def test_reviewed_finding_never_publishes_a_rejected_diff(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    fixed = reviewed_finding(finding(checkout), accepted(bundle))
    assert fixed["fix"]["diff"] == DIFF and fixed["peer_review"]["decision"] == "publish_fixed"
    rejected = accepted(bundle, decision="publish_unfixed", fix__status="rejected", fix__exploit_blocked=False)
    assert rejected.decision == "retry_fix"
    assert reviewed_finding(finding(checkout), rejected) is None
    assert reviewed_finding(finding(checkout), accepted(bundle, decision="retry_fix", fix__status="rejected")) is None


def test_publish_unfixed_with_a_rejected_staged_fix_is_normalized_to_retry(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    raw = verdict(bundle, decision="publish_unfixed", fix__status="rejected", fix__exploit_blocked=False)
    normalized = normalize_controller_fields(raw, bundle, PeerReviewConfig(), 1.0)

    assert normalized["decision"] == "retry_fix"
    assert validate_verdict(normalized, bundle, PeerReviewConfig()).decision == "retry_fix"


# ---- running ---------------------------------------------------------------------------------------------------

def envelope_runner(structured: Any, calls: List[List[str]], **extra):
    import subprocess

    def run(argv, prompt, env, cwd, timeout_s):
        calls.append(list(argv))
        body = {"type": "result", "subtype": "success", "is_error": False, "result": "",
                "structured_output": structured, "session_id": "s-1", "total_cost_usd": 0.42, **extra}
        return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")
    return run


def test_run_peer_review_uses_a_locked_down_schema_bound_opus_call(checkout, tmp_path):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout),
                                   root=tmp_path / "b")
    calls: List[List[str]] = []
    cli = ClaudeCLI(runner=envelope_runner(verdict(bundle), calls))
    run = run_peer_review(bundle, PeerReviewConfig(), cli)
    assert run.verdict is not None and run.verdict.decision == "publish_fixed" and run.cost_usd == 0.42
    argv = calls[0]
    for flag in ("--json-schema", "--restricted", "--no-session-persistence", "--strict-mcp-config"):
        assert flag in argv
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5" and argv[argv.index("--effort") + 1] == "medium"
    assert argv[argv.index("--tools") + 1] == "" and argv[argv.index("--permission-prompts") + 1] == "none"
    assert json.loads(argv[argv.index("--json-schema") + 1]) == verdict_schema()
    assert json.loads((tmp_path / "b" / "verdict.json").read_text())["decision"] == "publish_fixed"


def test_an_invalid_or_failed_review_is_an_error_never_a_verdict(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    bad = run_peer_review(bundle, PeerReviewConfig(), ClaudeCLI(runner=envelope_runner(
        verdict(bundle, exploit__oracle_kind="generic"), [])))
    assert bad.verdict is None and "invalid-verdict" in bad.error
    spawned = run_peer_review(bundle, PeerReviewConfig(), ClaudeCLI(runner=envelope_runner(
        verdict(bundle), [], subagent_stats={"spawned": 2})))
    assert spawned.verdict is None and "subagents" in spawned.error
    refused = run_peer_review(bundle, PeerReviewConfig(), ClaudeCLI())   # the suite refuses real model calls
    assert refused.verdict is None and refused.error.startswith("peer-review:")


def test_review_report_reviews_verified_findings_once_and_collects_publishable_ones(checkout, tmp_path):
    unverified = finding(checkout, fingerprint="fp-2")
    unverified["exploitation"] = {"outcome": "not-reproduced"}
    document = {"issues": [finding(checkout), unverified, finding(checkout, fix=False, fingerprint="fp-3")]}
    asked: List[str] = []

    def reviewer(bundle):
        asked.append(bundle.fingerprint)
        if bundle.fingerprint == "fp-3":
            return PeerReviewRun(bundle=bundle, error="peer-review: timed out")
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 2.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()), cost_usd=0.5)

    cache = ReviewCache(tmp_path / "reviews.json")
    summary = review_report(document, subject=checkout, repository="o/r", revision=REV, config=PeerReviewConfig(),
                            reviewer=reviewer, cache=cache, bundles_dir=tmp_path / "bundles")
    assert asked == ["fp-1", "fp-3"] and summary.counts() == {"publish_fixed": 1, "failed": 1}
    assert [f["fingerprint"] for f in summary.approved] == ["fp-1"] and summary.cost_usd == 0.5
    assert document["issues"][0]["peer_review"]["decision"] == "publish_fixed"
    assert "peer_review" not in document["issues"][1]
    assert document["issues"][2]["peer_review"]["error"] == "peer-review: timed out"
    # a second pass over the same evidence reuses the validated cached verdict; the failure is retried
    asked.clear()
    again = review_report({"issues": [finding(checkout), finding(checkout, fix=False, fingerprint="fp-3")]},
                          subject=checkout, repository="o/r", revision=REV, config=PeerReviewConfig(),
                          reviewer=reviewer, cache=cache)
    assert asked == ["fp-3"] and again.counts() == {"publish_fixed": 1, "failed": 1}
    # a cached verdict is not trusted under another policy (another reviewer model)
    asked.clear()
    review_report({"issues": [finding(checkout)]}, subject=checkout, repository="o/r", revision=REV,
                  config=PeerReviewConfig(model="claude-sonnet-5-5"), reviewer=lambda b: PeerReviewRun(bundle=b),
                  cache=cache)


def test_a_review_failing_for_a_transient_reason_is_deferred_and_its_finding_not_approved(checkout, tmp_path):
    document = {"issues": [finding(checkout), finding(checkout, fix=False, fingerprint="fp-3")]}

    def reviewer(bundle):
        if bundle.fingerprint == "fp-3":
            return PeerReviewRun(bundle=bundle, error="peer-review: the model call timed out after 600s",
                                 transient=True)
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 2.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    summary = review_report(document, subject=checkout, repository="o/r", revision=REV, config=PeerReviewConfig(),
                            reviewer=reviewer, bundles_dir=tmp_path / "bundles")
    assert summary.counts() == {"publish_fixed": 1, "deferred": 1}
    assert [f["fingerprint"] for f in summary.approved] == ["fp-1"]
    held = document["issues"][1]["peer_review"]
    assert held["retry"] == "deferred" and "timed out" in held["error"]
    [deferred] = summary.deferred
    assert deferred.bundle.fingerprint == "fp-3" and "peer_review" not in deferred.finding
    assert summary.reviewed == [prepare_review_bundle(subject=checkout, repository="o/r", revision=REV,
                                                      finding=finding(checkout)).artifact_sha256]


def test_only_the_model_failures_that_say_nothing_about_the_finding_are_transient(checkout):
    import subprocess

    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))

    def answering(rc, stdout, stderr=""):
        return ClaudeCLI(runner=lambda argv, prompt, env, cwd, timeout_s: subprocess.CompletedProcess(
            argv, rc, stdout, stderr))

    server = json.dumps({"type": "result", "is_error": True, "result": "API Error: 500 Internal server error",
                         "api_error_status": 500})
    assert run_peer_review(bundle, PeerReviewConfig(), answering(1, server)).transient
    assert run_peer_review(bundle, PeerReviewConfig(), answering(-9, "")).transient        # the CLI process died
    invalid = run_peer_review(bundle, PeerReviewConfig(), ClaudeCLI(runner=envelope_runner(
        verdict(bundle, exploit__oracle_kind="generic"), [])))
    assert invalid.verdict is None and not invalid.transient                              # a verdict, wrong
    refused = json.dumps({"type": "result", "is_error": True, "result": "Invalid API key", "api_error_status": 401})
    assert not run_peer_review(bundle, PeerReviewConfig(), answering(1, refused)).transient


def test_a_deferred_review_is_asked_again_from_the_evidence_staged_the_first_time(checkout, tmp_path):
    staged = finding(checkout)
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=staged,
                                   root=tmp_path / "b1")
    ledger = PR.DeferredReviews(tmp_path / "peer-review-retries.json", backoff_s=60.0)
    entry = ledger.defer(PR.DeferredReview(bundle=bundle, finding=staged, error="peer-review: timed out"),
                         report=tmp_path / "report.json", checkout=checkout)
    assert entry["attempts"] == 1 and not entry["gave_up"]
    limited = ledger.defer(PR.DeferredReview(bundle=bundle, finding=staged, error="usage limit", retry_at=9e9),
                           report=tmp_path / "report.json", checkout=checkout)
    assert limited["attempts"] == 1 and limited["next_attempt_at"] == 9e9    # a usage limit spends no attempt
    (checkout / "app.py").unlink()                     # the checkout is gone by the time the review is asked again
    asked: List[Any] = []

    def reviewer(again):
        asked.append(again)
        raw = normalize_controller_fields(verdict(again), again, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=again, verdict=validate_verdict(raw, again, PeerReviewConfig()))

    cache = ReviewCache(tmp_path / "reviews.json")
    payload = ledger.payload(bundle.artifact_sha256)
    run = PR.rerun_review(payload, bundle.artifact_sha256, reviewer=reviewer, config=PeerReviewConfig(), cache=cache)
    assert run.verdict.decision == "publish_fixed" and asked[0].artifact_sha256 == bundle.artifact_sha256
    assert asked[0].prompt == bundle.prompt
    again = PR.rerun_review(payload, bundle.artifact_sha256, reviewer=reviewer, config=PeerReviewConfig(), cache=cache)
    assert again.cached and len(asked) == 1
    payload["evidence"]["revision"] = "b" * 40
    with pytest.raises(ValueError):
        PR.rerun_review(payload, bundle.artifact_sha256, reviewer=reviewer, config=PeerReviewConfig())


def test_a_finding_whose_review_was_deferred_is_filed_once_a_later_attempt_approves_it(tmp_path_factory):
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from test_online_satori import FakeSatori
    from pyspector.online.pipeline import REVIEW_RETRIES, apply_deferred_review, process_repo, sync_approved
    from pyspector.online.satori import SatoriClient

    plain = tmp_path_factory.mktemp("deferred")
    calls: List[Any] = []

    def reviewer(bundle):
        calls.append(bundle)
        if len(calls) == 1:
            return PeerReviewRun(bundle=bundle, error="peer-review: the model call timed out after 600s",
                                 transient=True)
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    fake = FakeSatori()
    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer,
                   satori_client=SatoriClient(runner=fake, env={"PATH": "/bin"}))
    ctx.options.satori_sync = True                # the fake options allow local_only; the sync itself is faked
    result = process_repo(row(), ctx)
    repo_dir = ctx.run_dir.repo_dir("local/app-1")
    assert result.outcome == "done" and result.peer_review == {"deferred": 1} and result.satori == {}
    assert fake.calls == [] and json.loads((repo_dir / "approved.json").read_text())["findings"] == []
    ledger = PR.DeferredReviews(ctx.run_dir.root / REVIEW_RETRIES)
    [(key, entry)] = ledger.due(due_only=False)
    payload = ledger.payload(key)
    # what the controller does later in the pass (or at the next pass start)
    run = PR.rerun_review(payload, key, reviewer=reviewer, config=PeerReviewConfig())
    outcome, approved = apply_deferred_review(ctx.run_dir, entry, payload, run)
    ledger.finish(key)
    assert outcome == "approved" and [f["peer_review"]["decision"] for f in approved] == ["publish_fixed"]
    synced = sync_approved(ctx.options, ctx.run_dir, entry["repository"], entry["revision"],
                           Path(payload["checkout"]), None, json.loads((repo_dir / "report.json").read_text()),
                           approved, cancelled=lambda: False)
    assert synced.success and len(fake.reports) == 1
    staged = fake.staged["report"]["issues"][0]
    assert staged["peer_review"]["decision"] == "publish_fixed" and not staged["file_path"].startswith("/")
    report = json.loads((repo_dir / "report.json").read_text())
    review = report["issues"][0]["peer_review"]
    assert review["decision"] == "publish_fixed" and review["deferred"] is True
    assert json.loads((repo_dir / "approved.json").read_text())["findings"][0]["fingerprint"] == entry["fingerprint"]
    assert json.loads((repo_dir / "result.json").read_text())["peer_review"] == {"publish_fixed": 1}
    assert ledger.counts() == {"pending": 0, "failed": 0}
    # recorded once: the same verdict again finds the finding reviewed
    assert apply_deferred_review(ctx.run_dir, entry, payload, run) == ("obsolete", [])


# ---- online wiring ---------------------------------------------------------------------------------------------

def test_online_peer_review_defaults_and_conflicts(monkeypatch):
    from pyspector.online.pipeline import OnlineOptions, OnlineOptionsError

    assert OnlineOptions().peer_review_wanted() and not OnlineOptions(local_only=True).peer_review_wanted()
    assert not OnlineOptions(peer_review=False).peer_review_wanted()
    for kwargs in (dict(peer_review=True, local_only=True, repos_file="r.txt"),
                   dict(peer_review=False, peer_review_model="m")):
        with pytest.raises(OnlineOptionsError):
            OnlineOptions(**kwargs).validate()
    assert OnlineOptions(peer_review_model="m").peer_review_config().model == "m"
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert OnlineOptions().reviewer() is None
    seam = lambda bundle: None  # noqa: E731
    assert OnlineOptions(local_only=True, peer_reviewer=seam).reviewer() is seam
    assert "peer_reviewer" not in OnlineOptions(peer_reviewer=seam).to_config()


def test_process_repo_reviews_verified_findings_and_writes_the_approved_ones(tmp_path_factory):
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from pyspector.online.pipeline import process_repo

    plain = tmp_path_factory.mktemp("proc")
    seen: List[Any] = []

    def reviewer(bundle):
        seen.append(bundle)
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer)
    result = process_repo(row(), ctx)
    assert result.outcome == "done" and result.verified == 1
    assert result.peer_review == {"publish_fixed": 1} and "review_s" in result.timings
    repo_dir = ctx.run_dir.repo_dir("local/app-1")
    report = json.loads((repo_dir / "report.json").read_text())
    reviewed = [i for i in report["issues"] if "peer_review" in i]
    assert len(reviewed) == 1 and reviewed[0]["peer_review"]["decision"] == "publish_fixed"
    approved = json.loads((repo_dir / "approved.json").read_text())
    assert approved["revision"] == "a" * 40 and len(approved["findings"]) == 1
    assert seen[0].repository == "local/app-1" and seen[0].revision == "a" * 40
    assert (plain / "state" / "peer-reviews.json").is_file()
    # the checkout path never reaches the reviewer
    assert str(repo_dir / "checkout") not in json.dumps(seen[0].evidence)


def test_peer_review_retries_a_rejected_replacement_in_a_fresh_bundle_directory(
        tmp_path_factory, monkeypatch):
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from pyspector.online.pipeline import process_repo

    plain = tmp_path_factory.mktemp("review-retry")
    seen: List[Any] = []

    def reviewer(bundle):
        seen.append(bundle)
        if len(seen) == 1:
            raw = verdict(bundle, decision="retry_fix", fix__status="rejected", fix__exploit_blocked=False)
        else:
            raw = verdict(bundle)
        raw = normalize_controller_fields(raw, bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    def retry(_ctx, _checkout, _repo_dir, pipeline_result, _options, _feedback):
        fix = next(iter(pipeline_result.fixes.values()))
        fix.diff += "# peer-review replacement\n"
        return 1

    monkeypatch.setattr("pyspector.online.pipeline._retry_peer_rejected_fixes", retry)
    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer, fix_advisor=object())
    result = process_repo(row(), ctx)

    assert result.outcome == "done" and result.peer_review == {"publish_fixed": 1}
    assert len(seen) == 2 and seen[0].artifact_sha256 != seen[1].artifact_sha256
    repo_dir = ctx.run_dir.repo_dir("local/app-1")
    assert len(json.loads((repo_dir / "approved.json").read_text())["findings"]) == 1
    assert next((repo_dir / "peer-reviews").glob("*/evidence.json")).is_file()
    assert next((repo_dir / "peer-reviews" / "fix-retry-1").glob("*/evidence.json")).is_file()


def test_peer_review_can_reject_two_fixes_before_approving_the_third(
        tmp_path_factory, monkeypatch):
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from pyspector.online.pipeline import process_repo

    plain = tmp_path_factory.mktemp("review-two-retries")
    seen: List[Any] = []
    retry_feedback: List[int] = []

    def reviewer(bundle):
        seen.append(bundle)
        if len(seen) < 3:
            raw = verdict(bundle, decision="retry_fix", fix__status="rejected", fix__exploit_blocked=False)
            raw["agents"][0]["conclusion"] = "rejected fix %d" % len(seen)
        else:
            raw = verdict(bundle)
        raw = normalize_controller_fields(raw, bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    def retry(_ctx, _checkout, _repo_dir, pipeline_result, _options, feedback):
        retry_feedback.append(len(next(iter(feedback.values()))["rejections"]))
        fix = next(iter(pipeline_result.fixes.values()))
        fix.diff += "# peer-review replacement %d\n" % len(retry_feedback)
        return 1

    monkeypatch.setattr("pyspector.online.pipeline._retry_peer_rejected_fixes", retry)
    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer, fix_advisor=object())
    result = process_repo(row(), ctx)

    assert result.outcome == "done" and result.peer_review == {"publish_fixed": 1}
    assert len(seen) == 3 and retry_feedback == [1, 2]
    assert len({bundle.artifact_sha256 for bundle in seen}) == 3
    repo_dir = ctx.run_dir.repo_dir("local/app-1")
    assert next((repo_dir / "peer-reviews" / "fix-retry-1").glob("*/evidence.json")).is_file()
    assert next((repo_dir / "peer-reviews" / "fix-retry-2").glob("*/evidence.json")).is_file()


def test_peer_review_fix_retries_are_bounded(tmp_path_factory, monkeypatch):
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from pyspector.online.pipeline import process_repo

    plain = tmp_path_factory.mktemp("review-retries-bounded")
    reviews: List[Any] = []
    retries: List[object] = []

    def reviewer(bundle):
        reviews.append(bundle)
        raw = verdict(bundle, decision="retry_fix", fix__status="rejected", fix__exploit_blocked=False)
        raw = normalize_controller_fields(raw, bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    def retry(_ctx, _checkout, _repo_dir, pipeline_result, _options, _feedback):
        retries.append(object())
        next(iter(pipeline_result.fixes.values())).diff += "# another replacement\n"
        return 1

    monkeypatch.setattr("pyspector.online.pipeline._retry_peer_rejected_fixes", retry)
    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer, fix_advisor=object())
    result = process_repo(row(), ctx)

    assert len(reviews) == 4 and len(retries) == 3
    # no replacement was accepted: the confirmed exploit is published without a fix, never the rejected diff
    assert result.peer_review == {"publish_unfixed": 1}
    approved = json.loads((ctx.run_dir.repo_dir("local/app-1") / "approved.json").read_text())["findings"]
    assert len(approved) == 1
    review = approved[0]["peer_review"]
    assert (review["decision"], review["reviewer_decision"]) == ("publish_unfixed", "retry_fix")
    assert "after 3 retries" in review["controller_decision"]
    assert approved[0]["fix"]["outcome"] == "unproven" and "diff" not in approved[0]["fix"]
    from pyspector.online.satori import approved_findings
    assert len(approved_findings(approved)) == 1                         # what the Satori sync accepts


def test_rejected_fix_can_teach_the_reviewed_exploit_but_never_the_fix(tmp_path_factory):
    from pyspector.evolve import corpus as corpus_mod
    from pyspector.online.pipeline import EvolutionPlan, Evolver, process_repo
    from test_online_pipeline import make_ctx, row, verified_pipeline

    plain = tmp_path_factory.mktemp("review-evolve")
    corpus = plain / "corpus"
    corpus_mod.write_manifest(corpus)
    evolver = Evolver(corpus, plain / "state")

    def reviewer(bundle):
        raw = normalize_controller_fields(verdict(
            bundle, decision="retry_fix", fix__status="rejected", fix__exploit_blocked=False),
            bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer,
                   no_evolve=False, evolver=evolver)
    ctx.evolution = EvolutionPlan(True, "", corpus, corpus)
    result = process_repo(row(), ctx)

    assert result.peer_review == {"publish_unfixed": 1}                 # no fix lane to retry: published unfixed
    assert result.evolution["candidates"] == 1 and result.evolution["staged"] == 1
    recipes = corpus_mod.load_corpus(corpus).all()
    assert len(recipes) == 1 and recipes[0].kind == "exploit"


# ---- consistency: documented behavior, training projects, precedents ------------------------------------------

def test_the_prompt_states_the_consistency_rules(checkout):
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    for needle in ("`finding.poc.documented_usage`", "A fix that blocks the exploit but breaks that normal use is",
                   "intentionally vulnerable or training project by the same rules",
                   "`precedents` lists earlier reviews of this same finding"):
        assert needle in bundle.prompt, needle
    assert "precedents" not in bundle.evidence                         # none yet: nothing is invented


def test_precedents_are_kept_per_repository_and_stable_finding_id(tmp_path, checkout):
    store = PR.PrecedentStore(tmp_path / "precedents.json")
    assert store.get("o/r", "pys1-x") == []
    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    for decision in ("retry_fix", "publish_fixed", "publish_fixed", "publish_fixed"):
        rejected = {"fix__status": "rejected", "fix__legitimate_behavior_preserved": False} \
            if decision == "retry_fix" else {}
        raw = normalize_controller_fields(verdict(bundle, decision=decision, **rejected), bundle, PeerReviewConfig(),
                                          1.0)
        store.put("o/r", "pys1-x", PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig())))
    kept = store.get("o/r", "pys1-x")
    assert len(kept) == PR.PrecedentStore.LIMIT and kept[-1]["decision"] == "publish_fixed"
    assert kept[-1]["fix_diff_sha256"] == bundle.fix_diff_sha256 and kept[-1]["conclusion"] == "real and fixed"
    assert store.get("o/other", "pys1-x") == [] and store.get("o/r", "") == []


def test_precedent_agreement_prefers_the_same_fix():
    precedents = [{"decision": "retry_fix", "fix_diff_sha256": "aa"}, {"decision": "publish_fixed", "fix_diff_sha256": "bb"}]
    assert PR.precedent_agreement(precedents, "publish_fixed", "aa") == {
        "previous_decision": "retry_fix", "same_fix": True, "agrees": False, "previous_reviewed_at": None}
    assert PR.precedent_agreement(precedents, "publish_fixed", "cc")["same_fix"] is False
    assert PR.precedent_agreement([], "publish_fixed", "aa") is None


def test_a_later_pass_shows_the_reviewer_its_precedent_and_records_agreement(tmp_path, checkout):
    store = PR.PrecedentStore(tmp_path / "precedents.json")
    seen: List[Dict[str, Any]] = []

    def reviewer(bundle):
        seen.append(bundle.evidence)
        first_pass = len(seen) == 1
        over = {"fix__status": "rejected", "fix__legitimate_behavior_preserved": False} if first_pass else {}
        raw = normalize_controller_fields(verdict(bundle, decision="retry_fix" if first_pass else "publish_fixed",
                                                  **over), bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    def document():
        item = finding(checkout)
        item["finding_id"] = "pys1-stable"
        return {"issues": [item]}

    first = document()
    review_report(first, subject=checkout, repository="o/r", revision=REV, config=PeerReviewConfig(),
                  reviewer=reviewer, precedents=store)
    assert "precedents" not in seen[0] and "precedent" not in first["issues"][0]["peer_review"]
    second = document()
    review_report(second, subject=checkout, repository="o/r", revision=REV, config=PeerReviewConfig(),
                  reviewer=reviewer, precedents=store)
    assert seen[1]["precedents"][0]["decision"] == "retry_fix" and seen[1]["precedents"][0]["same_fix"] is True
    assert second["issues"][0]["peer_review"]["precedent"] == {
        "previous_decision": "retry_fix", "same_fix": True, "agrees": False,
        "previous_reviewed_at": seen[1]["precedents"][0]["reviewed_at"]}


def test_concurrent_workers_with_their_own_stores_do_not_lose_precedents(tmp_path, checkout):
    """Each online worker builds its own store over the same file: no write may drop another's entry."""
    import threading

    bundle = prepare_review_bundle(subject=checkout, repository="o/r", revision=REV, finding=finding(checkout))
    raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
    run = PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))
    path = tmp_path / "precedents.json"
    threads = [threading.Thread(target=lambda i=i: [PR.PrecedentStore(path).put("o/r%d" % i, "pys1-%d" % n, run)
                                                     for n in range(5)]) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    stored = json.loads(path.read_text())
    assert len(stored) == 40 and not list(tmp_path.glob("*.tmp"))


def test_a_repository_processed_again_is_reviewed_over_its_interrupted_attempts_bundles(checkout, tmp_path):
    # a hot swap stopped a repository after its first review; processed again, its review failed with
    # "cannot stage the evidence: [Errno 17] File exists: .../peer-reviews/4-283152fd6384b28b"
    import json
    import threading
    from types import SimpleNamespace

    from pyspector.online.pipeline import _peer_review
    from pyspector.online.report import RepoResult

    def reviewer(bundle):
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 2.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    repo_dir = tmp_path / "repo"
    stale = repo_dir / "peer-reviews" / "1-fp-1"
    stale.mkdir(parents=True)
    (stale / "prompt.md").write_text("the interrupted attempt's prompt\n")
    (repo_dir / "peer-reviews" / "fix-retry-1" / "1-fp-1").mkdir(parents=True)
    report = repo_dir / "report.json"
    report.write_text(json.dumps({"issues": [finding(checkout)]}))
    ctx = SimpleNamespace(options=SimpleNamespace(reviewer=lambda: reviewer, peer_review_config=PeerReviewConfig),
                          run_dir=SimpleNamespace(root=tmp_path), cancelled=threading.Event().is_set)
    result = RepoResult(repo="o/r", revision=REV, verified=1)
    reviewed = _peer_review(ctx, repo_dir, checkout, "o/r", result, report)
    assert result.peer_review == {"publish_fixed": 1} and reviewed is not None and len(reviewed[1]) == 1
    assert (stale / "evidence.json").is_file() and not (repo_dir / "peer-reviews" / "fix-retry-1").exists()
