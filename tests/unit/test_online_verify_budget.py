"""``pyspector online`` and the evidence-driven time budgets: the repository's verification phase gets its extended
budget (``--verify-extended-timeout``) once a finding reached its sink, a finding with no sink signal stops at
``--verify-candidate-hard-timeout``, the controller's deadline of the job grows with the extension, and what the
budgets decided is counted per repository, in its ``repo.end`` event and on the dashboard."""
import time

import pytest

from pyspector.online import pipeline as P
from pyspector.online.pipeline import OnlineOptions, OnlineOptionsError, process_repo
from pyspector.online.report import RepoResult
from pyspector.online.tui import DashboardState
from pyspector.telemetry import EventLog
from pyspector.verify.models import VerificationResult
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import PipelineOptions, PipelineResult, run_pipeline
from test_online_cli import invoke, stub  # noqa: F401 - the stub fixture
from test_online_controller import Job, controller, done, events_of, make_repos, options as controller_options
from test_online_pipeline import HOST, make_ctx, plain, row, verified_pipeline  # noqa: F401 - the plain fixture
from test_pipeline_fakes import NO_RUNTIME_CHECK
from test_report_v2_support import make_descriptor, verified_result


def phase_engine(seen, delay, signal):
    """One batch per finding, ``delay`` seconds each; with ``signal`` the first finding reaches its sink."""
    class Engine:
        def verify(self, descriptors):
            if signal and descriptors[0].finding_id == "pys1-%016x" % 1:
                seen["options"].sink_signal(descriptors[0].finding_id)
            time.sleep(delay)
            return {d.finding_id: verified_result(d.finding_id) for d in descriptors}

    def factory(root, vopts, book, events):
        seen["options"] = vopts
        return Engine()
    return factory


@pytest.mark.parametrize("signal", [False, True])
def test_a_sink_signal_gives_the_verification_phase_its_extended_budget(tmp_path, signal):
    ds = [make_descriptor("pys1-%016x" % i) for i in range(1, 4)]
    seen, heard, log = {}, [], EventLog()
    result = run_pipeline(tmp_path, [], PipelineOptions(
        engine_factory=phase_engine(seen, 0.25, signal), runtime_check=NO_RUNTIME_CHECK, events=log,
        verify_options=VerifyOptions(runtime="local", allow_unsafe_local=True, sink_signal=heard.append),
        verify_budget_s=0.4, verify_extended_budget_s=30.0, verify_batch_size=1), descriptors=ds)
    extended = [e for e in log.events if e["event"] == "pipeline.verify.budget_extended"]
    if signal:
        assert all(result.verification[d.finding_id].outcome == "verified" for d in ds)
        assert [(e["finding"], e["budget_s"], e["extended_s"]) for e in extended] == [(ds[0].finding_id, 0.4, 30.0)]
        assert result.meta["verify_budget"] == {"budget_s": 0.4, "extended_s": 30.0, "extended": True}
        assert heard == [ds[0].finding_id]                     # the caller's listener still hears it
    else:
        last = result.verification[ds[2].finding_id]
        assert last.outcome == "skipped" and "verification phase budget (0.4s)" in last.reason
        assert extended == [] and result.meta["verify_budget"]["extended"] is False


def test_the_repository_budgets_follow_the_options_and_the_extended_one_is_never_shorter():
    assert OnlineOptions().verify_budgets(OnlineOptions().plan(HOST)) == (900, 1800)
    opts = OnlineOptions(verify_timeout=100, verify_extended_timeout=250, verify_candidate_hard_timeout=60)
    plan = opts.plan(HOST)
    assert plan.phase_timeouts["verify_extended"] == 250 and opts.verify_budgets(plan) == (100, 250)
    assert P.build_verify_options(opts, plan).candidate_hard_timeout_s == 60.0
    assert P.build_verify_options(OnlineOptions(), plan).candidate_hard_timeout_s == 180.0
    longer = OnlineOptions(verify_timeout=2000)
    assert longer.verify_budgets(longer.plan(HOST)) == (2000, 2000)     # nothing to extend
    with pytest.raises(OnlineOptionsError, match="--verify-extended-timeout must be at least --verify-timeout"):
        OnlineOptions(verify_timeout=100, verify_extended_timeout=50).validate()
    for name in ("verify_extended_timeout", "verify_candidate_hard_timeout"):
        with pytest.raises(OnlineOptionsError, match="--%s" % name.replace("_", "-")):
            OnlineOptions(**{name: 0}).validate()


def test_the_flags_reach_the_options_and_a_shorter_extension_is_a_usage_error(stub, repos):  # noqa: F811
    result = invoke("--repos", repos, "--verify-candidate-hard-timeout", 60, "--verify-extended-timeout", 1200)
    assert result.exit_code == 0, result.output
    o = stub.created[0].options
    assert (o.verify_candidate_hard_timeout, o.verify_extended_timeout) == (60, 1200)
    assert invoke("--repos", repos).exit_code == 0
    assert (stub.created[1].options.verify_candidate_hard_timeout, stub.created[1].options.verify_extended_timeout) \
        == (None, None)
    refused = invoke("--repos", repos, "--verify-timeout", 1000, "--verify-extended-timeout", 900)
    assert refused.exit_code == 2 and "--verify-extended-timeout" in refused.output
    text = " ".join(invoke("--help").output.split())
    assert "--verify-candidate-hard-timeout" in text and "--verify-extended-timeout" in text
    assert "within about a minute" in text


@pytest.fixture()
def repos(plain):  # noqa: F811
    path = plain / "repos.txt"
    path.write_text("owner/repo\n")
    return path


def test_the_pipeline_gets_the_extended_budget_and_a_sink_signal_marks_the_job(plain):  # noqa: F811
    seen = {}

    def spy(root, issues, popts, descriptors=None):
        seen["popts"] = popts
        return verified_pipeline()(root, issues, popts, descriptors=descriptors)

    ctx = make_ctx(plain, pipeline=spy, verify_timeout=77, verify_extended_timeout=99,
                   verify_candidate_hard_timeout=33)
    process_repo(row(), ctx)
    popts = seen["popts"]
    assert (popts.verify_budget_s, popts.verify_extended_budget_s) == (77, 99)
    assert popts.verify_options.candidate_hard_timeout_s == 33.0
    assert not ctx.verify_extended.is_set()
    popts.verify_options.sink_signal("pys1-0123456789abcdef")
    assert ctx.verify_extended.is_set()


def test_the_job_deadline_grows_with_the_extended_budget_only_after_a_sink_signal(plain):  # noqa: F811
    repos = make_repos(plain, 2)

    def fn(row_, ctx):
        if row_.full_name.startswith("local/r0-"):
            ctx.verify_extended.set()            # a finding reached its sink: 2 s more than the 0.4 s job budget
            time.sleep(1.0)
            return done(row_)
        ctx.cancel.wait(10)                      # no signal: the job's own 0.4 s
        return RepoResult(repo=row_.full_name, outcome="stopped")

    opts = controller_options(plain, repos, repo_timeout_s=0.4, repo_attempts=1, verify_timeout=1,
                              verify_extended_timeout=3)
    controller(opts, Job(fn)).run()
    ends = {e["repo"].split("-")[0]: e for e in events_of(plain) if e["event"] == "repo.end"}
    assert ends["local/r0"]["outcome"] == "done"
    assert ends["local/r1"]["outcome"] == "timeout" and "repository timeout after 0s" in ends["local/r1"]["reason"]


def budget_pipeline_result() -> PipelineResult:
    d = [make_descriptor("pys1-%016x" % i) for i in range(1, 5)]
    proven = verified_result(d[0].finding_id)
    proven.timing = {"exploit_s": 250.0, "signal_s": 100.0, "extended_s": 340.0}
    no_signal = VerificationResult(finding_id=d[1].finding_id, outcome="skipped", reason="...",
                                   timing={"exploit_s": 150.0, "cut_s": 150.0})
    after_signal = VerificationResult(finding_id=d[2].finding_id, outcome="skipped", reason="...",
                                      timing={"exploit_s": 350.0, "signal_s": 100.0, "extended_s": 340.0,
                                              "cut_s": 350.0})
    ran = VerificationResult(finding_id=d[3].finding_id, outcome="not-reproduced", timing={"exploit_s": 20.0})
    return PipelineResult(descriptors=d, fixes={}, verification={v.finding_id: v for v in (proven, no_signal,
                                                                                           after_signal, ran)},
                          meta={"timing": {}, "verify_budget": {"budget_s": 900, "extended_s": 1800, "extended": True}})


def test_what_the_budgets_decided_is_counted_per_repository_and_on_the_dashboard():
    r = RepoResult(repo="o/r")
    P.summarize_pipeline(r, budget_pipeline_result(), pre_s=0.0)
    counts = {"cut-after-signal": 1, "cut-no-signal": 1, "extended": 2, "extended-verified": 1,
              "repository-extended": 1}
    assert r.budget_decisions == counts and r.verification_outcomes["skipped"] == 2
    assert RepoResult.from_dict(r.to_dict()).budget_decisions == counts
    assert r.to_event_fields()["budget_decisions"] == counts
    assert RepoResult.from_dict({"repo": "o/old"}).budget_decisions == {}          # older result files
    s = DashboardState()
    assert s.budget_line() == ""
    s.apply({"event": "repo.end", "ts": 1.0, "repo": "o/r", "lane": "ai", "outcome": "done", **r.to_event_fields()})
    s.apply({"event": "repo.end", "ts": 2.0, "repo": "o/s", "lane": "deterministic", "outcome": "done",
             "budget_decisions": {"cut-no-signal": 2}})
    line = "time budgets: findings extended by a sink signal 2 (1 verified), stopped with no sink signal 3, " \
           "stopped after one 1; repositories on the extended budget 1"
    assert s.budget_line() == line and line in s.improvement_lines()
    s.apply({"event": "run.start", "ts": 3.0, "run": "r2"})                # a resumed pass starts from zero
    assert s.budget_line() == ""
