"""The per-repository pipeline of ``pyspector online``: options, scanning, failure isolation, privacy of the
private run data and the evolution flow (guidance first, maturity computed).  Offline and sandbox-free: the clone,
scan and verify/fix steps are fakes; the evolution machinery (anonymise, stage, review, promote, publish to a
LOCAL bare remote) is the real code."""
import json
import os
import shutil
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import privacy
from pyspector.evolve.stats import OutcomeEvent
from pyspector.fix.models import FixResult
from pyspector.online import pipeline as P
from pyspector.online.github import CloneError
from pyspector.online.pipeline import (EvolutionPlan, Evolver, OnlineOptions, OnlineOptionsError, RepoContext,
                                       process_repo)
from pyspector.online.report import read_repo_result
from pyspector.online.resources import HostInfo, JobSlots
from pyspector.online.state import RunDir, snapshot_config
from pyspector.telemetry import EventLog
from pyspector.verify.models import RecipeAttribution, VerificationResult
from pyspector.verify.pipeline import PipelineResult, summarize
from test_evolve_anonymize import descriptor, proven_fix, run_evidence, verification
from test_evolve_gitpush import Env

REPO = Path(__file__).resolve().parent.parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "apps" / "flask" / "cmd_basic"
HOST = HostInfo(cpus=8, memory_gib=32)


@pytest.fixture()
def plain(tmp_path_factory):
    """A scratch directory whose path the scanner's default exclusions do not match (``test_*`` would)."""
    return tmp_path_factory.mktemp("proc")


# --------------------------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kwargs,needle", [
    (dict(publish=True, local_only=True, repos_file="r"), "--local-only"),
    (dict(publish=True, no_evolve=True), "--no-evolve"),
    (dict(publish=True, dry_run=True), "--dry-run"),
    (dict(include_candidates=True, no_evolve=True), "--no-evolve"),
    (dict(include_candidates=True, recipes=False), "--no-recipes"),
    (dict(preflight=True, estimate=True), "one at a time"),
    (dict(local_only=True), "--repos"),
    (dict(since="soon"), "invalid"),
    (dict(since="1h", until="2000-01-01"), "earlier"),
    (dict(utilization=0), "--utilization"),
    (dict(utilization=1.5), "--utilization"),
    (dict(concurrency=0), "--concurrency"),
    (dict(docker_memory="lots"), "--docker-memory"),
    (dict(runtime="podman"), "--runtime"),
    (dict(pids_limit=4), "--pids-limit"),
    (dict(repo_attempts=0), "--repo-attempts"),
    (dict(run_minutes=0), "--run-minutes"),
    (dict(drain_minutes=-1), "--run-drain-minutes"),
    (dict(max_size_kb=0), "--max-size-kb"),
    (dict(limit=-1), "--limit"),
    (dict(min_free_gb=-1), "--min-free-gb"),
    (dict(network_ceiling_mbps=0), "--network-ceiling-mbps"),
    (dict(analyze_contactable=True), "--analyze-contactable"),
    (dict(repos_file="r", analyze_contactable=True), "--analyze-contactable"),
    (dict(odoo_apps_file="apps.txt", analyze_contactable=True, analyze_uncontactable=True), "conflicts"),
])
def test_option_conflicts_and_bad_values_are_rejected(kwargs, needle):
    with pytest.raises(OnlineOptionsError) as err:
        OnlineOptions(**kwargs).validate()
    assert needle in str(err.value)


def test_valid_option_combinations():
    OnlineOptions().validate()
    OnlineOptions(local_only=True, repos_file="repos.txt", no_evolve=True).validate()
    OnlineOptions(local_only=True, repos_file="repos.txt", include_candidates=True).validate()   # local evolution is fine
    OnlineOptions(local_only=True, preflight=True).validate(for_run=False)                      # no repos needed to preflight
    OnlineOptions(local_only=True, estimate=True).validate(for_run=False)
    OnlineOptions(publish=True).validate()
    OnlineOptions(odoo_apps_file="apps.txt", analyze_contactable=True).validate()
    OnlineOptions(odoo_app_url="https://apps.odoo.com/loempia/download/example/20.0/example.zip",
                  odoo_archive="example.zip", analyze_contactable=True).validate()
    OnlineOptions(odoo_apps_file="apps.txt", analyze_uncontactable=True).validate()


def test_plan_limits_timeouts_and_repo_timeout():
    opts = OnlineOptions(concurrency=3, docker_memory="1g", docker_cpus=0.5, pids_limit=64, run_minutes=10,
                         drain_minutes=2, verify_timeout=100, fix_timeout=50, clone_timeout=20, build_timeout=30)
    plan = opts.plan(HOST)
    assert plan.concurrency == 3 and plan.limits.memory == "1g" and plan.limits.cpus == 0.5 and plan.limits.pids == 64
    assert plan.phase_timeouts["verify"] == 100 and plan.phase_timeouts["fix"] == 50 and plan.phase_timeouts["clone"] == 20
    assert plan.drain_minutes == 2 and plan.budget().total_s == 600.0 and plan.budget().drain_s == 120.0
    t = plan.phase_timeouts
    assert opts.repo_timeout(plan) == t["clone"] + t["scan"] + 30 + t["startup"] + 100 + 50 + 300
    assert OnlineOptions(fix=False, repo_timeout_s=None).repo_timeout(OnlineOptions(fix=False).plan(HOST)) < \
        OnlineOptions().repo_timeout(OnlineOptions().plan(HOST))
    assert OnlineOptions(repo_timeout_s=7).repo_timeout(plan) == 7.0
    auto = OnlineOptions().plan(HOST)
    assert auto.concurrency == auto.auto_concurrency >= 1
    with pytest.raises(OnlineOptionsError):
        OnlineOptions(run_minutes=-1).plan(HOST)


def test_config_snapshot_has_no_callables_and_is_json(tmp_path):
    opts = OnlineOptions(regression_check=lambda recipes, live: [], corpus_dir=str(tmp_path))
    config = snapshot_config(opts.to_config())
    assert "regression_check" not in config
    json.dumps(config)
    assert config["corpus_dir"] == str(tmp_path) and config["resume"] is True


def test_verify_options_follow_the_plan():
    opts = OnlineOptions(runtime="docker", max_attempts=2, build_timeout=77, docker_cpus=0.5, docker_memory="512m",
                         pids_limit=100, include_candidates=True)
    v = P.build_verify_options(opts, opts.plan(HOST), "/tmp/work-x")
    assert v.mode == "strict" and v.runtime == "docker" and v.max_attempts == 2 and v.use_candidate_recipes is True
    assert (v.limits.cpus, v.limits.memory_mb, v.limits.pids, v.limits.build_timeout_s) == (0.5, 512, 100, 77)
    assert v.work_root == "/tmp/work-x"
    plain_v = P.build_verify_options(OnlineOptions(), OnlineOptions().plan(HOST))
    assert plain_v.runtime == "auto" and plain_v.use_candidate_recipes is False


# --------------------------------------------------------------------------------------------
# evolution plan (where may a pass write?)
# --------------------------------------------------------------------------------------------

def test_no_evolve_never_writes_but_still_reads(tmp_path):
    corpus = tmp_path / "corpus"
    corpus_mod.write_manifest(corpus)
    plan = P.plan_evolution(OnlineOptions(no_evolve=True, corpus_dir=str(corpus)), env={})
    assert not plan.enabled and plan.write_dir is None and plan.read_dir == corpus.resolve()
    assert plan.reason == "--no-evolve"


def test_explicit_corpus_directory_is_the_only_write_target(tmp_path):
    corpus = tmp_path / "corpus"
    corpus_mod.write_manifest(corpus)
    plan = P.plan_evolution(OnlineOptions(corpus_dir=str(corpus)), env={})
    assert plan.enabled and plan.write_dir == corpus.resolve() and plan.read_dir == corpus.resolve()
    with pytest.raises(OnlineOptionsError):
        P.plan_evolution(OnlineOptions(corpus_dir=str(tmp_path / "missing")), env={})
    env_plan = P.plan_evolution(OnlineOptions(), env={corpus_mod.CORPUS_ENV: str(corpus)})
    assert env_plan.enabled and env_plan.write_dir == corpus.resolve()
    assert not P.plan_evolution(OnlineOptions(), env={corpus_mod.CORPUS_ENV: str(tmp_path / "nope")}).enabled


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write anywhere")
def test_read_only_corpus_disables_evolution(tmp_path):
    corpus = tmp_path / "corpus"
    corpus_mod.write_manifest(corpus)
    corpus.chmod(0o500)
    try:
        plan = P.plan_evolution(OnlineOptions(corpus_dir=str(corpus)), env={})
    finally:
        corpus.chmod(0o700)
    assert not plan.enabled and "not writable" in plan.reason and plan.write_dir is None


def test_packaged_corpus_is_written_only_in_a_source_checkout(tmp_path, monkeypatch):
    installed = tmp_path / "site-packages" / "pyspector" / "corpus"
    corpus_mod.write_manifest(installed)
    monkeypatch.setattr(corpus_mod, "packaged_corpus_dir", lambda: installed)
    plan = P.plan_evolution(OnlineOptions(), env={})
    assert not plan.enabled and "source checkout" in plan.reason and plan.write_dir is None
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    packaged = checkout / "src" / "pyspector" / "corpus"
    corpus_mod.write_manifest(packaged)
    monkeypatch.setattr(corpus_mod, "packaged_corpus_dir", lambda: packaged)
    plan = P.plan_evolution(OnlineOptions(), env={})
    assert plan.enabled and plan.write_dir == packaged.resolve() and plan.read_dir is None


# --------------------------------------------------------------------------------------------
# scanning = the `pyspector scan` code path
# --------------------------------------------------------------------------------------------

def test_scan_repository_matches_the_scan_command_path(plain):
    root = plain / "app"
    shutil.copytree(FIXTURE, root)
    from pyspector.cli import _scan_to_issues

    reference = _scan_to_issues(root, None, "LOW", False)
    got = P.scan_repository(root)
    key = lambda issues: sorted((i.rule_id, i.file_path, i.line_number) for i in issues)
    assert reference and key(got.issues) == key(reference)
    assert got.files == 1 and got.raw_issues >= len(got.issues) and got.baseline_ignored == 0
    high = P.scan_repository(root, severity="CRITICAL")
    assert all(str(i.severity).upper().endswith("CRITICAL") for i in high.issues)
    assert len(high.issues) <= len(got.issues)


def test_scan_repository_honours_the_repository_baseline(plain):
    root = plain / "app"
    shutil.copytree(FIXTURE, root)
    first = P.scan_repository(root)
    (root / ".pyspector_baseline.json").write_text(json.dumps(
        {"ignored_fingerprints": [i.get_fingerprint() for i in first.issues]}))
    second = P.scan_repository(root)
    assert second.issues == [] and second.baseline_ignored == len(first.issues) > 0
    (root / ".pyspector_baseline.json").write_text("{broken")
    assert len(P.scan_repository(root).issues) == len(first.issues)       # unreadable baseline: ignore nothing


def test_scan_path_hazards_name_the_components_the_scanner_would_exclude(plain):
    assert P.scan_path_hazards(plain / "state") == []
    hazards = P.scan_path_hazards(plain / "build" / "venv" / "test_x" / "state")
    assert {"build", "venv", "test_x"} <= set(hazards)


def test_repository_facts_are_structural(tmp_path):
    root = tmp_path / "r"
    (root / "src").mkdir(parents=True)
    (root / "requirements.txt").write_text("Flask\nSQLAlchemy>=2\n")
    (root / "src" / "app.py").write_text("def create_app():\n    bp = Blueprint('x', __name__)\n"
                                         "async def handler():\n    pass\n")
    facts = P.repository_facts(root)
    assert facts == {"orm": "sqlalchemy", "package_layout": "src", "app_factory": True, "blueprints": True,
                     "async": True}
    assert P.repository_facts(tmp_path / "empty-never-created") == {
        "orm": "none", "package_layout": "flat", "app_factory": False, "blueprints": False, "async": False}


# --------------------------------------------------------------------------------------------
# outcome events + pipeline summary
# --------------------------------------------------------------------------------------------

def test_outcome_events_skip_recipes_the_repository_derived():
    d = descriptor()
    v = verification(d, tag="e")
    v.recipes = [RecipeAttribution(id="a" * 16, kind="exploit", role="accelerated"),
                 RecipeAttribution(id="b" * 16, kind="exploit", role="rejected")]
    f = proven_fix(d)
    f.recipe = RecipeAttribution(id="c" * 16, kind="fix", role="enabled")
    events = P.outcome_events([d], {d.finding_id: v}, {d.finding_id: f}, repository="o/r", shape="shape-1",
                              run_id="r1", partition="train")
    by_id = {e.recipe_id: e for e in events}
    assert set(by_id) == {"a" * 16, "b" * 16, "c" * 16}
    assert by_id["a" * 16].oracle_verified and by_id["a" * 16].sink_reached and by_id["a" * 16].accelerated
    assert not by_id["b" * 16].attempted and not by_id["b" * 16].oracle_verified          # rejected: never a pass
    assert by_id["c" * 16].fix_proven and by_id["c" * 16].kind == "fix"
    assert all(e.repository == "o/r" and e.partition == "train" and e.finding_id == d.finding_id for e in events)
    skipped = P.outcome_events([d], {d.finding_id: v}, {d.finding_id: f}, repository="o/r", shape=None, run_id="r1",
                               skip_recipes={"a" * 16, "c" * 16})
    assert {e.recipe_id for e in skipped} == {"b" * 16}
    # an unverified result never claims success
    v.outcome = "not-reproduced"
    none = P.outcome_events([d], {d.finding_id: v}, {}, repository="o/r", shape=None, run_id="r1")
    assert not any(e.oracle_verified or e.sink_reached for e in none)


def test_peer_review_gates_success_events_and_rejected_fixes_are_negative_evidence():
    d = descriptor()
    v = verification(d, tag="review")
    v.recipes = [RecipeAttribution(id="a" * 16, kind="exploit", role="accelerated")]
    f = proven_fix(d)
    f.recipe = RecipeAttribution(id="b" * 16, kind="fix", role="enabled")
    retry = {d.finding_id: {
        "decision": "retry_fix",
        "fix": {"status": "rejected", "exploit_blocked": False, "legitimate_behavior_preserved": False},
    }}
    events = P.outcome_events([d], {d.finding_id: v}, {d.finding_id: f}, repository="o/r", shape="shape-1",
                              run_id="r1", peer_reviews=retry)
    exploit, fix = events
    assert exploit.oracle_verified and exploit.sink_reached
    assert not fix.fix_proven and fix.fix_materialized
    assert fix.false_match and fix.unsafe and fix.benign_preserved_failed

    false_positive = {d.finding_id: {"decision": "delete_false_positive"}}
    events = P.outcome_events([d], {d.finding_id: v}, {d.finding_id: f}, repository="o/r", shape="shape-1",
                              run_id="r1", peer_reviews=false_positive)
    assert all(event.reviewed_false_positive and not event.passed() for event in events)
    assert events[0].oracle_verified       # retained only so aggregation records the review-refuted success claim

    held = {d.finding_id: {"decision": "hold_inconclusive"}}
    events = P.outcome_events([d], {d.finding_id: v}, {d.finding_id: f}, repository="o/r", shape="shape-1",
                              run_id="r1", peer_reviews=held)
    assert not any(event.oracle_verified or event.sink_reached or event.fix_proven for event in events)


def test_summarize_pipeline_counts_histograms_and_timings():
    d1, d2, d3 = (descriptor(finding_id="pys1-%016x" % n) for n in (1, 2, 3))
    v1 = verification(d1, tag="1")
    v1.timing = {"exploit_s": 2.0}
    v2 = VerificationResult(finding_id=d2.finding_id, outcome="inconclusive", reason="start-failed: boom")
    v3 = verification(d3, tag="3")
    v3.timing = {"exploit_s": 3.0}
    v3.sink_observation = None                                     # claims verified without a sink: not proof
    fixes = {d1.finding_id: proven_fix(d1), d3.finding_id: FixResult(finding_id=d3.finding_id, outcome="unproven")}
    fixes[d1.finding_id].timing = {"total": 3.0}
    fixes[d3.finding_id].timing = {"total": 2.0}
    fixes[d1.finding_id].recipe = RecipeAttribution(id="c" * 16, kind="fix")
    pr = PipelineResult(descriptors=[d1, d2, d3], verification={d1.finding_id: v1, d2.finding_id: v2, d3.finding_id: v3},
                        fixes=fixes, meta={"timing": {"verify_s": 10.0, "fix_s": 5.0}, "runtimes_used": ["docker"],
                                           "infrastructure_errors": ["x" * 400]})
    r = P.RepoResult(repo="o/r")
    P.summarize_pipeline(r, pr, pre_s=1.0)
    assert (r.findings, r.causal, r.verified, r.fixes_proven, r.fixes_attempted) == (3, 3, 1, 1, 2)
    assert r.verification_outcomes == {"verified": 1, "inconclusive": 2}
    assert r.inconclusive_reasons == {"start-failed": 1, "proof-incomplete": 1}
    assert r.startup_failures == 1 and r.fix_outcomes == {"proven": 1, "unproven": 1}
    # a recipe won the verified exploit and the proven fix; the unproven claim of d3 counts for nothing
    assert r.recipe_wins == {"exploit": 1, "fix": 1}
    assert r.to_event_fields()["recipe_wins"] == {"exploit": 1, "fix": 1}
    # setup = verify_s - sum(exploit_s) = 5; d1 verified after pre(1) + setup(5) + exploit(2)
    assert r.time_to_proof_s == [8.0]
    assert r.time_to_fix_s == [14.0]                              # pre + verify + fix(d1)
    assert r.docker_s == 15.0 and r.timings["verify_s"] == 10.0
    assert r.recipes_consulted == {"exploit": 2, "fix": 1}
    assert len(r.infrastructure_errors[0]) <= 300
    pr.meta["runtimes_used"] = ["local"]
    local = P.RepoResult(repo="o/r")
    P.summarize_pipeline(local, pr, pre_s=0.0)
    assert local.docker_s == 0.0


# --------------------------------------------------------------------------------------------
# process_repo with fakes
# --------------------------------------------------------------------------------------------

def make_clone(source=FIXTURE, sha="a" * 40, record=None):
    def clone(url, dest, **kw):
        if record is not None:
            record.append({"url": url, "dest": Path(dest), "kw": kw, "pre_existing": Path(dest).exists()})
        shutil.copytree(source, dest, ignore=shutil.ignore_patterns("__pycache__"))
        return SimpleNamespace(path=Path(dest), sha=sha, size_kb=1, duration_s=0.0, pinned=False)
    return clone


def make_ctx(root, *, pipeline=None, clone=None, scan=None, evolver=None, no_evolve=True, **opts):
    options = OnlineOptions(state_dir=str(root / "state"), local_only=True, runtime="local", no_evolve=no_evolve,
                            repos_file="x", **opts)
    run_dir = RunDir(root / "state", run_id="run-1")
    plan = options.plan(HOST)
    kwargs = {}
    if scan is not None:
        kwargs["scan"] = scan
    return RepoContext(options=options, run_dir=run_dir, events=EventLog(), plan=plan, budget=plan.budget(),
                       run_id="run-1", evolution=EvolutionPlan(False, "--no-evolve"), evolver=evolver,
                       clone=clone or make_clone(), pipeline=pipeline, **kwargs)


def row(name="local/app-1", **kw):
    return SimpleNamespace(**{"full_name": name, "url": "/some/where", "revision": "", "size_kb": None,
                              "attempts": 1, **kw})


def verified_pipeline(infra=False, runtime="docker"):
    def pipeline(root, issues, popts, descriptors=None):
        verdicts, fixes = {}, {}
        for d in descriptors:
            if d.classification != "causal":
                verdicts[d.finding_id] = VerificationResult(finding_id=d.finding_id, outcome=d.classification)
            elif infra:
                verdicts[d.finding_id] = VerificationResult(finding_id=d.finding_id, outcome="inconclusive",
                                                            reason="docker-unavailable: no daemon")
            else:
                verdicts[d.finding_id] = verification(d, tag="u")
                verdicts[d.finding_id].timing = {"exploit_s": 1.0}
                fixes[d.finding_id] = proven_fix(d)
                fixes[d.finding_id].timing = {"total": 2.0}
        meta = {"mode": "strict", "runtime": runtime, "runtimes_used": [runtime], "timing": {"verify_s": 3.0, "fix_s": 2.0},
                "infrastructure_errors": ["verification runtime unavailable: no daemon"] if infra else [],
                "summary": summarize(descriptors, verdicts, fixes), "verified": True, "fix": True}
        return PipelineResult(descriptors=list(descriptors), verification=verdicts, fixes=fixes, meta=meta)
    return pipeline


def state_files(root):
    state = root / "state"
    return sorted(p.relative_to(state).as_posix() for p in state.rglob("*") if p.is_file())


def test_process_repo_success_writes_private_evidence_only_under_the_repo_directory(plain):
    ctx = make_ctx(plain, pipeline=verified_pipeline())
    result = process_repo(row(), ctx)
    assert result.outcome == "done" and result.verified == 1 and result.fixes_proven == 1
    assert result.findings == 2 and result.causal == 1          # one causal finding, one static-only
    assert result.revision == "a" * 40 and result.files == 1 and result.framework == "flask"
    assert result.shape and result.shape.startswith("shape-") and "app-1" not in result.shape
    assert result.docker_s == 5.0 and result.time_to_proof_s and result.time_to_proof_s[0] >= 3.0
    assert result.time_to_fix_s[0] >= 5.0 > result.time_to_proof_s[0] - 0.5 and result.timings["clone_s"] >= 0 and result.duration_s > 0
    repo_dir = ctx.run_dir.repo_dir("local/app-1")
    files = state_files(plain)
    assert files and all(f.startswith("runs/%s/" % repo_dir.name) for f in files), files
    assert {"report.json", "result.json", "events.jsonl", "outcomes.jsonl", "pipeline-events.jsonl"} <= \
        {Path(f).name for f in files}
    assert not (repo_dir / "checkout").exists() and not (repo_dir / "work").exists()       # cleaned up
    report = json.loads((repo_dir / "report.json").read_text())
    assert report["schema_version"] == 2 and report["issues"][0]["exploitation"]["outcome"] == "verified"
    assert report["issues"][0]["fix"]["outcome"] == "proven" and report["verify"]["summary"]["verified"] == 1
    stored = read_repo_result(repo_dir)
    assert stored is not None and stored.verified == 1 and stored.result_path == str(repo_dir / "report.json")
    assert result.evolution == {}                                   # no evolver: nothing learned


def test_exact_source_copies_are_scanned_and_verified_once_per_pass(plain):
    seen = {}
    lock = threading.Lock()
    first = make_ctx(plain, pipeline=verified_pipeline())
    second = make_ctx(plain, pipeline=verified_pipeline())
    for ctx in (first, second):
        ctx.source_trees = seen
        ctx.source_trees_lock = lock
    original = process_repo(row("local/original"), first)
    duplicate = process_repo(row("local/renamed-copy"), second)
    assert original.outcome == "done" and original.verified == 1
    assert duplicate.outcome == "skipped" and duplicate.verified == 0
    assert duplicate.reason == "exact source tree already processed as local/original"


def test_source_tree_fingerprint_uses_code_and_manifests_but_not_readmes(tmp_path):
    left, right = tmp_path / "left", tmp_path / "right"
    for root in (left, right):
        root.mkdir()
        (root / "app.py").write_text("print('same')\n")
        (root / "requirements.txt").write_text("flask==3.1\n")
    assert P.source_tree_fingerprint(left) == P.source_tree_fingerprint(right)
    (right / "README.md").write_text("renamed fork\n")
    assert P.source_tree_fingerprint(left) == P.source_tree_fingerprint(right)
    (right / "requirements.txt").write_text("flask==3.2\n")
    assert P.source_tree_fingerprint(left) != P.source_tree_fingerprint(right)


def test_process_repo_bounds_verification_without_blocking_completed_scans(plain):
    gate = JobSlots(1)
    first_inside = threading.Event()
    release_first = threading.Event()
    lock = threading.Lock()
    active = 0
    peak = 0
    base = verified_pipeline()

    def pipeline(root, issues, popts, descriptors=None):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
            first = not first_inside.is_set()
            first_inside.set()
        if first:
            assert release_first.wait(2)
        try:
            return base(root, issues, popts, descriptors=descriptors)
        finally:
            with lock:
                active -= 1

    contexts = [make_ctx(plain, pipeline=pipeline), make_ctx(plain, pipeline=pipeline)]
    for ctx in contexts:
        ctx.verification_slots = gate
    threads = [threading.Thread(target=process_repo, args=(row("local/app-%d" % i), contexts[i])) for i in range(2)]
    threads[0].start()
    assert first_inside.wait(2)
    threads[1].start()
    deadline = time.monotonic() + 5                       # the second repository scans first, then waits
    while contexts[1].phase != "waiting for verification" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert contexts[1].phase == "waiting for verification" and gate.in_use == 1 and peak == 1
    release_first.set()
    for thread in threads:
        thread.join(3)
        assert not thread.is_alive()
    assert peak == 1 and gate.in_use == 0


def test_process_repo_cancellation_releases_or_never_takes_the_verification_slot(plain):
    called = []
    gate = JobSlots(1)
    assert gate.acquire()
    waiting = make_ctx(plain, pipeline=lambda *_a, **_kw: called.append(True))
    waiting.verification_slots = gate
    thread = threading.Thread(target=process_repo, args=(row("local/waiting"), waiting))
    thread.start()
    deadline = time.monotonic() + 2
    while waiting.phase != "waiting for verification" and time.monotonic() < deadline:
        time.sleep(0.01)
    waiting.cancel.set()
    thread.join(2)
    assert not thread.is_alive() and not called and gate.in_use == 1
    gate.release()

    class CancelOnAcquire:
        def __init__(self):
            self.released = False

        def acquire(self, *_a, **_kw):
            acquired.cancel.set()
            return True

        def release(self):
            self.released = True

    acquired = make_ctx(plain, pipeline=lambda *_a, **_kw: called.append(True))
    cancel_on_acquire = CancelOnAcquire()
    acquired.verification_slots = cancel_on_acquire
    result = process_repo(row("local/acquired"), acquired)
    assert result.outcome == "stopped" and not called and cancel_on_acquire.released


class HeldFloor:
    """The run's free-disk floor as a job sees it, lowered and lifted by the test."""

    def __init__(self, held):
        self.held = held
        self.waits = 0

    def below(self):
        return self.held

    def note_wait(self):
        self.waits += 1


def _wait_for_phase(ctx, phase, seconds=5.0):
    deadline = time.monotonic() + seconds
    while ctx.phase != phase and time.monotonic() < deadline:
        time.sleep(0.01)
    return ctx.phase == phase


def test_process_repo_waits_for_the_disk_floor_before_its_clone(plain, monkeypatch):
    monkeypatch.setattr(P, "DISK_WAIT_POLL_S", 0.01)
    cloned = []
    ctx = make_ctx(plain, pipeline=verified_pipeline(), clone=make_clone(record=cloned))
    ctx.disk_floor = HeldFloor(True)
    results = []
    thread = threading.Thread(target=lambda: results.append(process_repo(row(), ctx)))
    thread.start()
    assert _wait_for_phase(ctx, "waiting for disk")
    time.sleep(0.1)
    assert not cloned                                            # no clone starts under the floor
    ctx.disk_floor.held = False
    thread.join(10)
    assert not thread.is_alive() and cloned and results[0].outcome == "done" and ctx.disk_floor.waits == 1


def test_process_repo_waits_for_the_disk_floor_before_its_verification_without_taking_a_slot(plain, monkeypatch):
    monkeypatch.setattr(P, "DISK_WAIT_POLL_S", 0.01)
    floor = HeldFloor(False)
    base_clone = make_clone()

    def clone(url, dest, **kw):                                  # the disk fills while the repository is cloned
        out = base_clone(url, dest, **kw)
        floor.held = True
        return out

    verified = []
    base = verified_pipeline()

    def pipeline(root, issues, popts, descriptors=None):
        verified.append(True)
        return base(root, issues, popts, descriptors=descriptors)

    gate = JobSlots(1)
    ctx = make_ctx(plain, pipeline=pipeline, clone=clone)
    ctx.disk_floor, ctx.verification_slots = floor, gate
    results = []
    thread = threading.Thread(target=lambda: results.append(process_repo(row(), ctx)))
    thread.start()
    assert _wait_for_phase(ctx, "waiting for disk")
    time.sleep(0.1)
    assert not verified and gate.in_use == 0                     # no build or verification, no slot held
    floor.held = False
    thread.join(10)
    assert not thread.is_alive() and verified and results[0].outcome == "done" and gate.in_use == 0

    floor.held = True                                            # cancelled while held: stopped, requeued, no slot
    held = make_ctx(plain, pipeline=pipeline, clone=make_clone())
    held.disk_floor, held.verification_slots = floor, gate
    thread = threading.Thread(target=lambda: results.append(process_repo(row("local/held"), held)))
    thread.start()
    assert _wait_for_phase(held, "waiting for disk")
    held.cancel.set()
    thread.join(5)
    assert not thread.is_alive() and results[-1].outcome == "stopped" and gate.in_use == 0 and len(verified) == 1


def test_process_repo_passes_the_pinned_revision_and_local_flag_to_clone(plain):
    seen = []
    ctx = make_ctx(plain, pipeline=verified_pipeline(), clone=make_clone(record=seen), max_size_kb=500)
    process_repo(row(revision="abc123", size_kb=42), ctx)
    call = seen[0]
    assert call["url"] == "/some/where" and call["kw"]["revision"] == "abc123" and call["kw"]["size_kb"] == 42
    assert call["kw"]["allow_local"] is True and call["kw"]["max_size_kb"] == 500
    assert 1.0 <= call["kw"]["timeout"] <= 120
    remote = make_ctx(plain / "x" if False else plain, pipeline=verified_pipeline(), clone=make_clone(record=seen))
    remote.options.local_only = False
    process_repo(row("o/remote2"), remote)
    assert seen[-1]["kw"]["allow_local"] is False


def test_a_stale_checkout_from_a_crashed_attempt_is_removed_first(plain):
    seen = []
    ctx = make_ctx(plain, pipeline=verified_pipeline(), clone=make_clone(record=seen))
    stale = ctx.run_dir.repo_dir("local/app-1", create=True) / "checkout"
    stale.mkdir()
    (stale / "left-over.txt").write_text("x")
    assert process_repo(row(), ctx).outcome == "done" and seen[0]["pre_existing"] is False


@pytest.mark.parametrize("kind,outcome,retryable", [
    ("too_large", "skipped", False), ("timeout", "failed", True), ("git_failed", "failed", True),
    ("git_missing", "failed", True), ("invalid_url", "failed", False), ("invalid_revision", "failed", False),
    ("revision_mismatch", "failed", False), ("not_found", "skipped", False), ("name_too_long", "skipped", False),
    ("empty", "skipped", False), ("network", "failed", True),
])
def test_clone_failures_are_classified(plain, kind, outcome, retryable):
    def boom(url, dest, **kw):
        raise CloneError(kind, "something happened")
    ctx = make_ctx(plain, clone=boom)
    result = process_repo(row(), ctx)
    assert (result.outcome, result.retryable) == (outcome, retryable)
    assert kind in result.reason and result.findings == 0
    assert read_repo_result(ctx.run_dir.repo_dir("local/app-1")).outcome == outcome   # recorded even on failure


def test_the_clone_asks_github_for_the_size_of_a_github_repository(plain):
    seen = []

    def clone(url, dest, **kw):
        lookup = kw.get("size_lookup")
        seen.append(lookup() if lookup is not None else None)
        raise CloneError("too_large", "repository is 203944 KiB, limit is 30000 KiB")
    asked = []
    ctx = make_ctx(plain, clone=clone)
    ctx.github = SimpleNamespace(repo_size_kb=lambda name: asked.append(name) or 203944)
    result = process_repo(row("owner/app", url="https://github.com/owner/app", size_kb=0), ctx)
    assert seen == [203944] and asked == ["owner/app"]
    assert (result.outcome, result.retryable) == ("skipped", False) and "too_large" in result.reason
    ctx = make_ctx(plain, clone=clone)                       # no GitHub client: nothing to ask
    process_repo(row(), ctx)
    assert seen == [203944, None]


def test_scan_pipeline_and_descriptor_failures_are_isolated(plain, monkeypatch):
    def bad_scan(root, **kw):
        raise RuntimeError("rust core exploded")
    r = process_repo(row(), make_ctx(plain, scan=bad_scan))
    assert r.outcome == "failed" and not r.retryable and "RuntimeError" in r.reason

    def bad_pipeline(*a, **kw):
        raise ValueError("engine crashed")
    r = process_repo(row(), make_ctx(plain, pipeline=bad_pipeline))
    assert r.outcome == "failed" and r.retryable and "ValueError" in r.reason

    import pyspector.findings.enrich as enrich

    def no_descriptors(issues, root):
        raise KeyError("semantic payload missing")
    monkeypatch.setattr(enrich, "descriptors_from_issues", no_descriptors)
    r = process_repo(row(), make_ctx(plain))
    assert r.outcome == "failed" and not r.retryable and "descriptors unavailable" in r.reason


def test_cancellation_stops_before_and_between_phases(plain):
    ctx = make_ctx(plain, pipeline=verified_pipeline())
    ctx.cancel.set()
    assert process_repo(row(), ctx).outcome == "stopped"

    def cancelling(root, issues, popts, descriptors=None):
        ctx2.cancel.set()
        return verified_pipeline()(root, issues, popts, descriptors=descriptors)
    ctx2 = make_ctx(plain, pipeline=cancelling)
    r = process_repo(row(), ctx2)
    assert r.outcome == "stopped" and r.retryable and not (ctx2.run_dir.repo_dir("local/app-1") / "checkout").exists()


def test_infrastructure_trouble_without_a_verdict_is_a_retryable_failure(plain):
    r = process_repo(row(), make_ctx(plain, pipeline=verified_pipeline(infra=True)))
    assert r.outcome == "failed" and r.retryable and "infrastructure" in r.reason
    assert r.inconclusive == 1 and r.verified == 0 and r.inconclusive_reasons == {"docker-unavailable": 1}
    assert r.startup_failures == 1


def test_hostile_repository_names_cannot_escape_the_runs_directory(plain):
    ctx = make_ctx(plain, pipeline=verified_pipeline())
    process_repo(row("../../evil"), ctx)
    state = plain / "state"
    assert all(p.resolve().is_relative_to(state.resolve()) if hasattr(Path, "is_relative_to") else
               str(p.resolve()).startswith(str(state.resolve())) for p in state.rglob("*"))
    assert not (plain / "evil").exists()
    assert all(f.startswith("runs/") for f in state_files(plain))


def test_pipeline_options_carry_budgets_limits_and_recipe_switches(plain):
    seen = {}

    def spy(root, issues, popts, descriptors=None):
        seen["popts"] = popts
        return verified_pipeline()(root, issues, popts, descriptors=descriptors)
    ctx = make_ctx(plain, pipeline=spy, verify_timeout=77, fix_timeout=55, fix=True, recipes=False, docker_memory="512m")
    process_repo(row(), ctx)
    popts = seen["popts"]
    assert popts.verify and popts.fix and popts.use_recipes is False and popts.recipes is None
    assert popts.verify_budget_s == 77 and popts.fix_budget_s == 55 and popts.tests_timeout_s == 55
    assert popts.verify_options.limits.memory_mb == 512 and popts.verify_options.mode == "strict"
    assert popts.events is not None
    seen.clear()
    ctx = make_ctx(plain, pipeline=spy, fix=False)
    process_repo(row("local/app-2"), ctx)
    assert seen["popts"].fix is False


# --------------------------------------------------------------------------------------------
# evolution
# --------------------------------------------------------------------------------------------

@pytest.fixture()
def corpus(tmp_path):
    root = tmp_path / "corpus"
    corpus_mod.write_manifest(root)
    return root


def recipe_files(corpus_dir):
    return sorted(Path(corpus_dir).rglob("*.json"))


def test_one_observation_is_staged_and_promoted_as_inert_guidance_only(plain, corpus):
    state = plain / "state"
    evolver = Evolver(corpus, state)
    ctx = make_ctx(plain, pipeline=verified_pipeline(), no_evolve=False, evolver=evolver)
    ctx.evolution = EvolutionPlan(True, "", corpus, corpus)
    result = process_repo(row(), ctx)
    evo = result.evolution
    assert result.outcome == "done" and evo["candidates"] == 2 and evo["staged"] == 2
    assert evo["tier"] == "guidance" and evo["review"] == "needs-work" and evo["blocking"] == ["fixtures-missing"]
    assert {p["maturity"] for p in evo["promoted"]} == {"guidance"} and len(evo["promoted"]) == 2
    loaded = corpus_mod.load_corpus(corpus)
    assert loaded.validate() == {}
    assert {r.effective_maturity for r in loaded.all()} == {"guidance"} and len(loaded.all()) == 2
    # nothing executable: the engines' selection ignores guidance
    assert loaded.select("exploit") == [] and loaded.select("fix") == []
    # the staging directory is private state, outside the corpus
    staged = sorted((state / "staging").iterdir())
    assert len(staged) == 1 and (staged[0] / "private" / "provenance.json").exists()
    assert (staged[0] / "attestation.json").exists() and (staged[0] / "review.json").exists()
    # repository-level isolation: the repository is recorded as the source of both recipes
    assert evolver.derived_recipes_of("local/app-1") == {p["id"] for p in evo["promoted"]}
    assert evolver.derived_recipes_of("local/other") == set()
    assert (state / "evolve" / "regressions.json").exists()
    # privacy: no private string in any recipe, and the lint is clean with the private terms
    blob = "".join(p.read_text() for p in recipe_files(corpus))
    for secret in ("app-1", "local/app-1", "/ping", "canary-u", "/some/where", "cmd_basic", str(plain), "a" * 40):
        assert secret not in blob, secret
    for recipe in (json.loads(p.read_text()) for p in recipe_files(corpus) if p.name != "manifest.json"):
        assert privacy.lint_recipe(recipe, private_terms=["app-1", "canary-u", "/ping"]) == []
    # nothing outside the corpus and the state directory was written
    assert not any(p for p in plain.iterdir() if p.name not in ("state", "corpus"))


def test_no_verified_finding_means_nothing_is_staged(plain, corpus):
    evolver = Evolver(corpus, plain / "state")
    ctx = make_ctx(plain, pipeline=verified_pipeline(infra=True), no_evolve=False, evolver=evolver)
    assert process_repo(row(), ctx).evolution == {}                  # failed repo: no learning at all
    assert not (plain / "state" / "staging").exists() and recipe_files(corpus) == [corpus / "manifest.json"]
    assert evolver.learn("o/r", [], "r") == {"candidates": 0, "staged": 0, "promoted": [], "skipped": [], "review": "",
                                              "blocking": [], "tier": "none", "refused": []}


def test_second_independent_shape_earns_candidate_and_the_holdout_stable(tmp_path, corpus):
    evolver = Evolver(corpus, tmp_path / "state")
    one = evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "run-a")
    assert one["tier"] == "guidance" and {p["maturity"] for p in one["promoted"]} == {"guidance"}
    two = evolver.learn("o/b", [run_evidence(tag="2", repo="o/b", shape="shape-2")], "run-b")
    assert two["tier"] == "full" and two["review"] == "approve"
    assert {p["maturity"] for p in two["promoted"]} == {"candidate"}
    live = corpus_mod.load_corpus(corpus)
    assert {r.effective_maturity for r in live.all()} == {"candidate"}
    three = evolver.learn("o/c", [run_evidence(tag="3", repo="o/c", shape="shape-3", partition="holdout")], "run-c")
    assert {p["maturity"] for p in three["promoted"]} == {"stable"}
    stable = corpus_mod.load_corpus(corpus)
    assert {r.effective_maturity for r in stable.all()} == {"stable"} and stable.validate() == {}
    summary = evolver.summary()
    assert summary["enabled"] and summary["promoted"] == 6 and summary["candidates"] == 6
    assert set(summary["recipes"]) == {r.id for r in stable.all()}


def test_one_repository_repeated_never_counts_as_two_shapes(tmp_path, corpus):
    evolver = Evolver(corpus, tmp_path / "state")
    for n in range(3):
        out = evolver.learn("o/a", [run_evidence(tag="r%d" % n, repo="o/a", shape="shape-1")], "run-%d" % n)
    assert out["tier"] == "guidance" and {p["maturity"] for p in out["promoted"]} == {"guidance"}


def test_regression_hook_is_consulted_only_when_stable_is_in_reach(tmp_path, corpus):
    calls = []

    def hook(recipes, live):
        calls.append(len(recipes))
        return []
    evolver = Evolver(corpus, tmp_path / "state", regression_check=hook)
    evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "a")
    evolver.learn("o/b", [run_evidence(tag="2", repo="o/b", shape="shape-2")], "b")
    assert calls == []
    evolver.learn("o/c", [run_evidence(tag="3", repo="o/c", shape="shape-3", partition="holdout")], "c")
    assert calls == [2]


def test_consumption_events_of_a_derived_recipe_never_measure_it(tmp_path, corpus):
    evolver = Evolver(corpus, tmp_path / "state")
    out = evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "a")
    rid = out["promoted"][0]["id"]
    mine = OutcomeEvent(recipe_id=rid, kind="exploit", matched=True, attempted=True, repository="o/a")
    theirs = OutcomeEvent(recipe_id=rid, kind="exploit", matched=True, attempted=True, repository="o/z")
    before = len(evolver.store.events)
    assert evolver.record_events([mine], "o/a") == 0
    assert evolver.record_events([theirs, mine], "o/z") == 2           # derived-from is per repository
    assert len(evolver.store.events) == before + 2


def test_evolver_state_survives_a_restart(tmp_path, corpus):
    state = tmp_path / "state"
    first = Evolver(corpus, state)
    out = first.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "a")
    second = Evolver(corpus, state)
    assert second.manifest.seed == first.manifest.seed
    assert second.derived_recipes_of("o/a") == first.derived_recipes_of("o/a") != set()
    assert len(second.store.events) == len(first.store.events) > 0
    assert second.partition_of("o/a") == first.partition_of("o/a") in ("train", "holdout")
    assert out["promoted"]


def test_staging_directories_are_unique_and_outside_the_corpus(tmp_path, corpus):
    evolver = Evolver(corpus, tmp_path / "state")
    evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "run-x")
    evolver.learn("o/b", [run_evidence(tag="2", repo="o/b", shape="shape-2")], "run-x")
    dirs = sorted(p.name for p in (tmp_path / "state" / "staging").iterdir())
    assert dirs == ["run-x-0001", "run-x-0002"]
    assert not any("staging" in p.relative_to(corpus).as_posix() for p in corpus.rglob("*"))


def test_learning_failures_are_contained(tmp_path, corpus, monkeypatch):
    evolver = Evolver(corpus, tmp_path / "state")

    def boom(*a, **kw):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(P.promote_mod, "stage_candidates", boom)
    out = evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "a")
    assert out["error"] == "RuntimeError" and out["promoted"] == [] and evolver.summary()["errors"] == 1
    assert recipe_files(corpus) == [corpus / "manifest.json"]


# --------------------------------------------------------------------------------------------
# fixes the AI fix lane wrote: inert guidance in the corpus, the exact change in the private replay store
# --------------------------------------------------------------------------------------------

QUOTE_HOST = ('os.system("ping -c 1 " + host)', 'os.system("ping -c 1 " + shlex.quote(host))')


def model_fixed_pipeline():
    """The verified finding was fixed by the AI fix lane, which quoted the request value for the shell."""
    from pyspector.fix import diffing
    from pyspector.fix.models import PROOF_SANDWICH_STEPS, ProofStep

    def pipeline(root, issues, popts, descriptors=None):
        verdicts, fixes = {}, {}
        for d in descriptors:
            if d.classification != "causal":
                verdicts[d.finding_id] = VerificationResult(finding_id=d.finding_id, outcome=d.classification)
                continue
            verdicts[d.finding_id] = verification(d, tag="u")
            original = (Path(root) / d.file_path).read_text()
            fixed = original.replace(*QUOTE_HOST).replace("import os\n", "import os\nimport shlex\n")
            fixes[d.finding_id] = FixResult(
                finding_id=d.finding_id, outcome="proven", operator="llm", file=d.file_path, files=[d.file_path],
                diff=diffing.unified_diff(original, fixed, d.file_path),
                steps=[ProofStep(name=n, passed=True) for n in PROOF_SANDWICH_STEPS])
        meta = {"mode": "strict", "runtime": "docker", "runtimes_used": ["docker"], "infrastructure_errors": [],
                "timing": {"verify_s": 1.0, "fix_s": 1.0}, "summary": summarize(descriptors, verdicts, fixes),
                "verified": True, "fix": True}
        return PipelineResult(descriptors=list(descriptors), verification=verdicts, fixes=fixes, meta=meta)
    return pipeline


def test_a_proven_model_fix_is_learned_as_inert_guidance_and_kept_for_exact_replay(plain, corpus):
    state = plain / "state"
    evolver = Evolver(corpus, state)
    ctx = make_ctx(plain, pipeline=model_fixed_pipeline(), no_evolve=False, evolver=evolver)
    ctx.evolution = EvolutionPlan(True, "", corpus, corpus)
    result = process_repo(row(), ctx)
    assert result.outcome == "done" and result.fixes_proven == 1
    assert [p["maturity"] for p in result.evolution["promoted"] if p["kind"] == "fix"] == ["guidance"]
    loaded = corpus_mod.load_corpus(corpus)
    assert loaded.validate() == {}
    (recipe,) = [item.recipe for item in loaded.all("fix")]
    assert recipe["transformation"] == "shell-quoted-argument" and "operator" not in recipe
    assert loaded.select("fix", include_candidates=True, include_guidance=False) == []     # never executable
    blob = json.dumps(recipe)
    for secret in ("app-1", "ping", "host", "shlex", "cmd_basic", "/some/where"):
        assert secret not in blob, secret
    # the exact change stays private: one example in the state's evolve directory, nothing in the corpus
    (example,) = sorted((state / "evolve" / P.FIX_EXAMPLES_DIR).rglob("*.json"))
    data = json.loads(example.read_text())
    assert example.parent.name == "command-injection" and data["reviewed"] is False and data["lane"] == "llm"
    assert QUOTE_HOST[1] in data["diff"] and data["file"] == "app.py"
    assert not any(P.FIX_EXAMPLES_DIR in p.as_posix() for p in recipe_files(corpus))


def test_without_evolution_a_proven_model_fix_is_not_kept(plain):
    ctx = make_ctx(plain, pipeline=model_fixed_pipeline())                      # --no-evolve
    assert process_repo(row(), ctx).fixes_proven == 1
    assert not (plain / "state" / "evolve" / P.FIX_EXAMPLES_DIR).exists()


def test_the_replay_store_keeps_only_the_exact_diff_a_review_approved(tmp_path):
    from pyspector.fix import diffing
    from pyspector.fix.examples import FixExampleStore
    from pyspector.fix.models import PROOF_SANDWICH_STEPS, ProofStep
    from pyspector.online.peer_review import text_sha256

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    before = 'import os\n\n\ndef ping(host):\n    return %s\n' % QUOTE_HOST[0]
    after = before.replace(*QUOTE_HOST).replace("import os\n", "import os\nimport shlex\n")
    (checkout / "app.py").write_text(before)
    d = descriptor()
    fix = FixResult(finding_id=d.finding_id, outcome="proven", operator="llm", file="app.py", files=["app.py"],
                    diff=diffing.unified_diff(before, after, "app.py"),
                    steps=[ProofStep(name=n, passed=True) for n in PROOF_SANDWICH_STEPS])
    store = FixExampleStore(tmp_path / "state" / "evolve" / P.FIX_EXAMPLES_DIR)
    options = SimpleNamespace(fix_examples=store)
    log = EventLog()
    approved = {"decision": "publish_fixed", "fix": {"status": "verified", "diff_sha256": text_sha256(fix.diff)}}

    def lookup():
        return store.lookup(d.finding_id, d.family, "app.py", before.encode())

    for review in ({"decision": "retry_fix", "fix": {"status": "rejected", "diff_sha256": None}},
                   dict(approved, fix={"status": "verified", "diff_sha256": "0" * 64}), None):
        P._record_fix_examples(checkout, [d], SimpleNamespace(fixes={d.finding_id: fix}), options,
                               {d.finding_id: review} if review else {}, log)
        assert lookup() is None and not store.directory.exists()
    P._record_fix_examples(checkout, [d], SimpleNamespace(fixes={d.finding_id: fix}), options,
                           {d.finding_id: approved}, log)
    example, text = lookup()
    assert text == after and example.reviewed is True
    # a replayed fix the review does not approve is forgotten; one it approves is kept
    replayed = FixResult(**dict(fix.__dict__, operator="replay"))
    P._record_fix_examples(checkout, [d], SimpleNamespace(fixes={d.finding_id: replayed}), options,
                           {d.finding_id: approved}, log)
    assert lookup() is not None
    P._record_fix_examples(checkout, [d], SimpleNamespace(fixes={d.finding_id: replayed}), options,
                           {d.finding_id: {"decision": "retry_fix"}}, log)
    assert lookup() is None
    # without a peer review a proven model fix is kept as unreviewed
    P._record_fix_examples(checkout, [d], SimpleNamespace(fixes={d.finding_id: fix}), options, None, log)
    assert lookup()[0].reviewed is False
    assert [e["event"] for e in log.events if e["event"].startswith("fix.examples")] == ["fix.examples"] * 3


# --------------------------------------------------------------------------------------------
# publishing (LOCAL bare remote only)
# --------------------------------------------------------------------------------------------

def evidence_pair():
    return [run_evidence(tag="1", repo="o/a", shape="shape-1"), run_evidence(tag="2", repo="o/b", shape="shape-2")]


def test_publish_pushes_only_the_promoted_recipes_to_satori(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch)
    evolver = Evolver(env.corpus, tmp_path / "state")
    out = evolver.learn("o/a", evidence_pair(), "run-1")
    assert {p["maturity"] for p in out["promoted"]} == {"candidate"}
    env.gate()                                                         # the A/B gate promoted this corpus
    before = env.tip()
    main_before = env.git(env.origin, "rev-parse", "refs/heads/main")
    plans = []
    result = evolver.publish(allow_local_remote=True, expected_remote_sha=before, on_plan=plans.append)
    assert result["pushed"] and result["attempted"] and result["commit_sha"] == env.tip() != before
    assert plans and plans[0]["dry_run"] is True and plans[0]["branch"] == "satori"     # plan shown first
    changed = env.git(env.origin, "diff-tree", "--no-commit-id", "--name-only", "-r", result["commit_sha"]).split()
    assert changed and all(p.startswith("src/pyspector/corpus/") for p in changed)
    assert set(result["recipes"]) == {p["id"] for p in out["promoted"]}
    assert env.git(env.origin, "log", "-1", "--format=%an", "refs/heads/satori") == "satoridev01"
    assert env.git(env.origin, "rev-parse", "refs/heads/main") == main_before          # main is never touched
    assert env.status() == ""                                          # the work tree is clean after the push


def test_publish_guidance_only_pass_uses_the_guidance_tier(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch)
    evolver = Evolver(env.corpus, tmp_path / "state")
    evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1")], "run-1")
    env.gate()
    result = evolver.publish(allow_local_remote=True, expected_remote_sha=env.tip())
    assert result["pushed"] and result["tier"] == "guidance"


def test_publish_guards_refuse_and_never_raise(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch)
    evolver = Evolver(env.corpus, tmp_path / "state")
    assert evolver.publish(allow_local_remote=True) == {"attempted": False, "pushed": False, "code": "nothing-promoted"}
    evolver.learn("o/a", evidence_pair(), "run-1")
    env.gate()
    tip = env.tip()
    # a real (non-test) remote policy: the local bare remote is not satoridev01/PySpector
    refused = evolver.publish(allow_local_remote=False, expected_remote_sha=tip)
    assert not refused["pushed"] and refused["code"] == "remote-url" and env.tip() == tip
    # wrong lease
    stale = evolver.publish(allow_local_remote=True, expected_remote_sha="0" * 40)
    assert not stale["pushed"] and stale["code"] == "lease-mismatch" and env.tip() == tip
    # not on satori
    env.git(env.work, "checkout", "-q", "main")
    wrong = evolver.publish(allow_local_remote=True, expected_remote_sha=tip)
    assert not wrong["pushed"] and wrong["code"] == "wrong-branch" and env.tip() == tip


def test_publish_outside_a_checkout_is_refused(tmp_path, corpus):
    evolver = Evolver(corpus, tmp_path / "state")
    evolver.learn("o/a", evidence_pair(), "run-1")
    out = evolver.publish(allow_local_remote=True)
    assert out["code"] == "corpus-not-in-checkout" and not out["pushed"]


def test_local_remote_url_is_never_accepted_by_default():
    from pyspector.evolve import gitpush
    assert not gitpush.remote_url_allowed("/tmp/anything.git")
    assert not gitpush.remote_url_allowed("https://github.com/someone/else")




# the deliberately vulnerable projects below, and the ordinary ones, are shaped as the online run met them

def test_a_project_named_after_the_vulnerability_it_shows_is_deliberately_vulnerable(tmp_path):
    from pyspector.online.pipeline import intentionally_vulnerable

    for name in ("acme/Shop-SQL-Injection", "example/sql-injection-lab"):
        assert intentionally_vulnerable(tmp_path, name), name
    for name in ("example/weather-service", "acme/invoice-api"):
        assert intentionally_vulnerable(tmp_path, name) is None, name


@pytest.mark.parametrize("readme", [
    "> \u26a0\ufe0f Vulnerable a prop\u00f3sito. Solo para practicar SAST; no lo expongas a internet.",
    "> Las rutas `/vuln` son explotables a prop\u00f3sito. Correlas solo en local (el compose expone en `127.0.0.1`).",
    "**Local-only demonstration.** The Flask application binds to `127.0.0.1:5000` and intentionally contains insecure "
    "code.",
    "A five-minute, Linux-based classroom demonstration of **SQL injection authentication bypass**",
    "De Python-code bevat bewust een SQL-injection-risico; `requirements.txt` bevat bewust een kwetsbare dependency.",
    "| CWE ID | Vulnerability Class | CVSS Severity | Testbed Endpoint | Empirical Corpus Hit Rate |",
    "# Banco de Pruebas de Seguridad (v2.0)",
    "intentionally vuln web Application Security in django.",
    "The intended flag is `FLAG{EXAMPLE}`. Change `CTF_FLAG` in `.env` before the event.",
])
def test_a_readme_saying_it_is_vulnerable_on_purpose_is_recognized(tmp_path, readme):
    from pyspector.online.pipeline import intentionally_vulnerable

    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    assert intentionally_vulnerable(tmp_path, "someone/project")


def test_a_tools_readme_is_not_deliberately_vulnerable(tmp_path):
    from pyspector.online.pipeline import intentionally_vulnerable

    (tmp_path / "README.md").write_text(
        "This tool reviews a Python, JavaScript or TypeScript codebase and explains what it\ncontains, "
        "what is wrong with it, and what to fix first, with evidence for every finding.", encoding="utf-8")
    assert intentionally_vulnerable(tmp_path, "example/code-review-tool") is None


def test_a_readme_about_an_unauthenticated_companion_does_not_mark_the_addon_deliberate(tmp_path):
    from pyspector.online.pipeline import deliberate_code, intentionally_vulnerable

    addon = tmp_path / "addon"
    controller = addon / "controllers" / "server.py"
    controller.parent.mkdir(parents=True)
    controller.write_text("def handle():\n    pass\n", encoding="utf-8")
    (addon / "README.md").write_text(
        "The separate bridge adds no authentication of its own.\n", encoding="utf-8")

    assert intentionally_vulnerable(addon, "marketplace/addon") is None
    assert deliberate_code(SimpleNamespace(file_path="addon/controllers/server.py", entry=None), tmp_path) is None


@pytest.mark.parametrize("path,route,deliberate", [
    ("benchmarks/repos/vuln_py/app/main.py", "/cmd/popen", True),           # the tool's own vulnerable benchmark
    ("comments-service/app/routes_vuln.py", "/vuln/ping", True),
    ("backend/app/api/explain.py", "/api/v1/file-content", False),
    ("src/invoices/ingestion.py", "/translate", False),
])
def test_a_finding_in_a_projects_own_vulnerable_code_is_deliberate(path, route, deliberate):
    from types import SimpleNamespace

    from pyspector.online.pipeline import deliberate_code

    descriptor = SimpleNamespace(file_path=path, entry=SimpleNamespace(route=SimpleNamespace(path=route)))
    assert bool(deliberate_code(descriptor)) is deliberate


@pytest.mark.parametrize("path,source,deliberate", [
    ("app.py", '# VULNERABILITY: Hardcoded application secret\napp.secret_key = "super-secret-demo-key-12345"\n', True),
    ("dockerized_labs/xss_lab/app.py", "        # Vulnerable: Reflects unescaped user input\n", True),
    ("dockerized_labs/insecure_design_lab/app.py", "                ):  # Vulnerability: Fixed number makes it "
     "predictable\n", True),
    ("api/main.py", "        if request.output_path:\n            # Custom destination — caller controls path\n"
     "            output_path = request.output_path\n", False),
    # a CTF repository's frontdesk box, a course repository's lab target
    ("challenges/frontdesk/app.py", "    # INTENTIONALLY VULNERABLE: classic XXE.\n"
     "    parser = etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)\n", True),
    ("lab6/target/app.py", "# ВРАЗЛИВІСТЬ 11 (CWE-502): десеріалізація недовіреного вмісту cookie.\n", True),
])
def test_a_finding_in_a_file_that_labels_its_vulnerabilities_is_deliberate(tmp_path, path, source, deliberate):
    from pyspector.online.pipeline import deliberate_code

    target = tmp_path / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    assert bool(deliberate_code(SimpleNamespace(file_path=path, entry=None), tmp_path)) is deliberate


def test_a_repository_whose_causal_findings_sit_in_a_file_labelling_them_is_recorded_not_verified(plain):
    source = plain / "labelled"
    shutil.copytree(FIXTURE, source, ignore=shutil.ignore_patterns("__pycache__"))
    app = source / "app.py"
    app.write_text("# VULNERABILITY: Hardcoded application secret\n" + app.read_text(encoding="utf-8"),
                   encoding="utf-8")
    verified = []

    def pipeline(*args, **kwargs):
        verified.append(args)
        return verified_pipeline()(*args, **kwargs)

    result = process_repo(row(), make_ctx(plain, pipeline=pipeline, clone=make_clone(source)))
    assert result.outcome == "done" and not verified
    assert result.reason == "every causal finding is in deliberately vulnerable code (1): not verified"


def test_the_apps_own_declaration_below_the_root_marks_its_findings_deliberate(tmp_path):
    """A course repository: the root README only indexes the labs; the lab's own README says "Навчальний вразливий
    застосунок ... містить 13 навмисних вразливостей".  A CTF repository: the box's module docstring says
    "INTENTIONALLY VULNERABLE: insecure deserialization (Python pickle) in /api/process"."""
    from pyspector.online.pipeline import deliberate_code

    (tmp_path / "README.md").write_text("# Labs\n\n- lab1\n- lab6\n", encoding="utf-8")
    lab = tmp_path / "lab6" / "exercise" / "target"
    lab.mkdir(parents=True)
    (lab / "README.md").write_text("Навчальний вразливий застосунок для CI/CD: містить 13 навмисних вразливостей.\n",
                                   encoding="utf-8")
    (lab / "app.py").write_text("import pickle\n", encoding="utf-8")
    (tmp_path / "lab1").mkdir()
    (tmp_path / "lab1" / "app.py").write_text("import os\n", encoding="utf-8")
    marked = deliberate_code(SimpleNamespace(file_path="lab6/exercise/target/app.py", entry=None), tmp_path)
    assert marked and "lab6/exercise/target/README.md" in marked
    assert deliberate_code(SimpleNamespace(file_path="lab1/app.py", entry=None), tmp_path) is None
    box = tmp_path / "challenges" / "backoffice"
    box.mkdir(parents=True)
    (box / "app.py").write_text('"""Backoffice.\n\nINTENTIONALLY VULNERABLE: insecure deserialization (Python pickle) '
                                'in /api/process\n"""\nimport pickle\n', encoding="utf-8")
    assert "its module challenges/backoffice/app.py says so" in deliberate_code(
        SimpleNamespace(file_path="challenges/backoffice/app.py", entry=None), tmp_path)
    # an ordinary service module of the same checkout stays causal
    (tmp_path / "orchestrator").mkdir()
    (tmp_path / "orchestrator" / "app.py").write_text('"""Helpers for the vulnerability report."""\n', encoding="utf-8")
    assert deliberate_code(SimpleNamespace(file_path="orchestrator/app.py", entry=None), tmp_path) is None


def test_a_finding_path_outside_the_checkout_is_never_read(tmp_path):
    from pyspector.online.pipeline import deliberate_code

    (tmp_path / "outside.py").write_text("# VULNERABILITY: Hardcoded application secret\n", encoding="utf-8")
    (tmp_path / "checkout").mkdir()
    assert deliberate_code(SimpleNamespace(file_path="../outside.py", entry=None), tmp_path / "checkout") is None
