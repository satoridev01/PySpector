"""Evidence-driven exploit time budgets (``verify.budget``): a finding's clock starts when its app is ready to serve it,
its first sink signal extends its budget once (two budgets after the signal), a finding whose attempts never reach the
sink stops at its limit (AI lanes included), and a finding a budget stopped before all its plans ran is ``skipped``
with the budget named, never ``not-reproduced``.  Fake clock, fake plans and a fake sandbox: no app ever runs."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Dict, List

import pytest

from pyspector.telemetry import EventLog
from pyspector.verify import engine as engine_module
from pyspector.verify.ai_exploit import AIAdvice, AIPlanHint
from pyspector.verify.budget import DEFAULT_CANDIDATE_HARD_TIMEOUT_S, SIGNAL_BUDGETS, ExploitClock
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families.base import EvalContext, EvalOutcome, FamilyVerifier, PlanContext
from pyspector.verify.models import (AttemptRecord, ExploitPlan, OracleSpec, ProbeObservation, RequestSpec,
                                     SinkTarget, VerificationResult)
from pyspector.verify.options import VerifyOptions, VerifyOptionsError
from pyspector.verify.sandbox.base import PreparedApp
from test_report_v2_support import verified_result
from test_verify_engine_command import (SERVER_SOURCE, FakeAdapter, _FakeRunningApp, line_of, make_descriptor,
                                        make_engine, make_route, write_project)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock(monkeypatch):
    """The engine's exploit clocks read this fake clock (monotonic seconds)."""
    fake = FakeClock()
    monkeypatch.setattr(engine_module, "ExploitClock", lambda hard_s=None: ExploitClock(hard_s, clock=fake))
    return fake


class PlannedVerifier(FamilyVerifier):
    """Plans ``count`` requests each time it is asked (native plans first, then each AI lane's), named
    ``v<ask>-<index>``."""

    id = "command"
    families = ("command-injection",)

    def __init__(self, count: int) -> None:
        self.count = count
        self.asked = 0

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        self.asked += 1
        fid = ctx.descriptor.finding_id
        return [ExploitPlan(plan_id="", finding_id=fid, family="command-injection", verifier=self.id, framework="fake",
                            sink=SinkTarget(sink_id=fid, file="server.py", line=1, call="os.system"),
                            request=RequestSpec(method="GET", path="/run",
                                                query={"host": ["v%d-%d" % (self.asked, i)]}),
                            oracle=OracleSpec(kind="canary-file", params={"tokens": ["canary%d%d" % (self.asked, i)]}))
                for i in range(self.count)]

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:  # pragma: no cover - _run_plan is scripted
        raise AssertionError("not reached")


def scripted(eng: VerificationEngine, clock: FakeClock, seconds: float, signals=(), wins=()) -> None:
    """Each plan takes ``seconds`` of the fake clock; a plan named in ``signals`` reaches the planned sink without
    the effect, one named in ``wins`` reaches it with the effect."""
    def run_plan(verifier, plan, running, factory, raw=False, app=None):
        clock.now += seconds
        value = plan.request.query["host"][0]
        reached = value in signals or value in wins
        attempt = AttemptRecord(strategy="native", status=200, sink_observed=reached, carries_canary=value in wins,
                                request=value, effect_observed=value in wins)
        observation = (ProbeObservation(sink_id=plan.sink.sink_id, file="server.py", line=1, call="os.system",
                                        matched_planned_sink=True, carries_canary=True) if value in wins else None)
        return attempt, observation, SimpleNamespace(effect_observed=value in wins), []
    eng._run_plan = run_plan


def verify_one(eng: VerificationEngine, verifier: FamilyVerifier, tmp_path, log: EventLog) -> VerificationResult:
    probe = tmp_path / "probe"
    probe.mkdir(exist_ok=True)
    (probe / "plan.json").write_text('{"canaries": []}', encoding="utf-8")
    descriptor = make_descriptor("/run", 1, "pys1-" + "a" * 16)
    app = SimpleNamespace(framework="fake", launch=SimpleNamespace(port=8000))
    return eng._verify_one(descriptor, verifier, app, make_route("/run"), FakeAdapter({}), _FakeRunningApp(),
                           SimpleNamespace(probe_dir=probe), None, log)


def events(log: EventLog, name: str) -> List[Dict]:
    return [e for e in log.events if e["event"] == name]


# --------------------------------------------------------------------------------------------
# the clock
# --------------------------------------------------------------------------------------------

def test_the_first_sink_signal_restarts_the_running_budget_once_with_two_budgets():
    fake = FakeClock()
    clock = ExploitClock(90.0, clock=fake)
    clock.begin("exploit", 60.0, from_start=True)
    fake.now += 59
    assert clock.refusal() is None
    fake.now += 1
    assert clock.observe(AttemptRecord(strategy="s", status=200)) is False      # an answered request earns nothing
    assert clock.observe(AttemptRecord(strategy="s", sink_observed=True)) is True
    assert clock.extend() == 60.0 + SIGNAL_BUDGETS * 60.0                       # from the signal, not the start
    assert clock.observe(AttemptRecord(strategy="s", sink_observed=True, carries_canary=True)) is False
    assert clock.extend() is None                                               # only the first signal extends
    fake.now += 100                                                             # past the 90 s no-signal limit
    assert clock.refusal() is None and not clock.unsignaled_spent()
    fake.now += 21
    assert clock.refusal() == ("signal", 120.0)
    assert clock.cut("signal", 120.0) and not clock.cut("signal", 120.0)
    assert clock.timing() == {"signal_s": 60.0, "extended_s": 180.0, "cut_s": 181.0}


def test_without_a_sink_signal_the_limit_refuses_every_run():
    fake = FakeClock()
    clock = ExploitClock(DEFAULT_CANDIDATE_HARD_TIMEOUT_S, clock=fake)
    fake.now += 150
    clock.begin("ai-alternative", 120.0)                       # a lane's budget counts from when its plans are ready
    fake.now += 30
    assert clock.refusal() is None
    fake.now += 1
    assert clock.unsignaled_spent() and clock.refusal() == ("no-signal", 180.0)


def test_only_a_negative_verdict_becomes_skipped_and_the_reason_names_the_budget():
    fake = FakeClock()
    clock = ExploitClock(180.0, clock=fake)
    untouched = VerificationResult(finding_id="f", outcome="not-reproduced", reason="tried 4 plan(s)")
    clock.qualify(untouched)                                  # every plan ran: the verdict stands
    assert untouched.outcome == "not-reproduced" and untouched.timing == {}
    fake.now += 130
    clock.cut("exploit", 120.0)
    fake.now += 60
    clock.cut("ai-alternative", 120.0)
    for outcome in ("not-reproduced", "skipped"):
        result = VerificationResult(finding_id="f", outcome=outcome, timing={"exploit_s": 190.0})
        clock.qualify(result)
        assert result.outcome == "skipped" and result.timing == {"exploit_s": 190.0, "cut_s": 130.0}
        assert result.reason == ("the plans stopped at the 120s exploit time budget with no sink signal; the AI "
                                 "alternative lane stopped at its 120s time budget; the remaining plans were not tried")
    for outcome in ("verified", "inconclusive"):
        kept = VerificationResult(finding_id="f", outcome=outcome, reason="kept")
        clock.qualify(kept)
        assert kept.outcome == outcome and kept.reason == "kept"


# --------------------------------------------------------------------------------------------
# the engine
# --------------------------------------------------------------------------------------------

def test_building_and_starting_the_app_never_count_against_a_findings_time(tmp_path, monkeypatch, clock):
    root = write_project(tmp_path)
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "1" * 16)
    verifier = PlannedVerifier(3)
    monkeypatch.setattr(engine_module, "verifier_for", lambda d: verifier)

    class SlowStart(PreparedApp):
        runtime = "docker"

        def start(self):
            clock.now += 1000.0                  # the image build and the start, far past every budget
            return _FakeRunningApp()

        def cleanup(self):
            pass

    sandbox = SimpleNamespace(kind="local", prepare=lambda *a, **k: SlowStart())
    monkeypatch.setattr(engine_module, "select_sandbox", lambda *a, **k: sandbox)
    eng = make_engine(root, {"/run": make_route("/run")}, allow_incomplete=True)
    scripted(eng, clock, 5.0)
    result = eng.verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "not-reproduced" and [a.request for a in result.attempts] == ["v1-0", "v1-1", "v1-2"]
    assert result.timing["exploit_s"] == 15.0 and "cut_s" not in result.timing


def test_a_finding_out_of_time_is_skipped_with_its_budget_named_not_reported_not_reproduced(tmp_path, clock):
    log = EventLog()
    eng = VerificationEngine(tmp_path, VerifyOptions(exploit_timeout_s=120, max_attempts=4))
    scripted(eng, clock, 50.0)
    result = verify_one(eng, PlannedVerifier(4), tmp_path, log)
    assert [a.request for a in result.attempts] == ["v1-0", "v1-1", "v1-2"]       # the fourth was due at 150 s
    assert result.outcome == "skipped"
    assert result.reason == ("the plans stopped at the 120s exploit time budget with no sink signal; "
                             "the remaining plans were not tried")
    assert result.timing["cut_s"] == 150.0 and "signal_s" not in result.timing
    assert result.to_report_fields()["exploitation"]["outcome"] == "skipped"
    [cut] = events(log, "verify.budget.cut")
    assert (cut["budget"], cut["budget_s"], cut["untried"], cut["signal"]) == ("exploit", 120.0, 1, False)
    # with time for every plan, the same attempts are a real negative result
    enough = VerificationEngine(tmp_path, VerifyOptions(exploit_timeout_s=200, max_attempts=4))
    scripted(enough, clock, 50.0)
    full = verify_one(enough, PlannedVerifier(4), tmp_path, EventLog())
    assert full.outcome == "not-reproduced" and len(full.attempts) == 4 and "cut_s" not in full.timing


def test_the_first_sink_signal_extends_a_findings_budget_once(tmp_path, clock):
    log, heard = EventLog(), []
    eng = VerificationEngine(tmp_path, VerifyOptions(exploit_timeout_s=120, max_attempts=10, sink_signal=heard.append))
    scripted(eng, clock, 50.0, signals={"v1-1", "v1-2", "v1-3"})          # the second attempt reaches the sink first
    result = verify_one(eng, PlannedVerifier(10), tmp_path, log)
    # the signal at 100 s gives the plans 2 x 120 s from it (340 s): seven plans ran, three without it
    assert len(result.attempts) == 7 and result.outcome == "skipped"
    assert result.reason == ("the plans stopped 240s after the first sink signal without reproducing it; "
                             "the remaining plans were not tried")
    assert result.timing["signal_s"] == 100.0 and result.timing["extended_s"] == 340.0
    assert result.timing["cut_s"] == 350.0
    [extended] = events(log, "verify.budget.extended")
    assert (extended["signal_s"], extended["deadline_s"], extended["budget_s"]) == (100.0, 340.0, 120.0)
    assert heard == [result.finding_id]                           # the phase budget hears of the first signal only
    [cut] = events(log, "verify.budget.cut")
    assert (cut["budget"], cut["budget_s"], cut["untried"], cut["signal"]) == ("signal", 240.0, 3, True)


def test_a_finding_verified_in_its_extension_keeps_its_verdict(tmp_path, monkeypatch, clock):
    eng = VerificationEngine(tmp_path, VerifyOptions(exploit_timeout_s=120, max_attempts=6))
    scripted(eng, clock, 50.0, signals={"v1-1"}, wins={"v1-4"})
    monkeypatch.setattr(eng, "_candidate_result", lambda descriptor, *a, **k: verified_result(descriptor.finding_id))
    monkeypatch.setattr(eng, "_present", lambda *a, **k: None)
    result = verify_one(eng, PlannedVerifier(6), tmp_path, EventLog())
    assert result.outcome == "verified" and result.is_verified()
    assert result.timing == {"exploit_s": 250.0, "signal_s": 100.0, "extended_s": 340.0}   # proven past 120 s


class Advisor:
    def __init__(self, lanes=("alternative", "rescue")) -> None:
        self.lanes = lanes
        self.asked: List[str] = []

    def lane_enabled(self, lane):
        return lane in self.lanes

    def advise(self, request):
        self.asked.append(request.lane)
        return AIAdvice(hints=[AIPlanHint(lane=request.lane)])


def test_without_a_sink_signal_no_ai_lane_is_asked_past_the_findings_limit(tmp_path, clock):
    advisor, log = Advisor(), EventLog()
    eng = VerificationEngine(tmp_path, VerifyOptions(max_attempts=2, exploit_ai=advisor))
    scripted(eng, clock, 100.0)                                 # the native plans run to 200 s, past the 180 s limit
    result = verify_one(eng, PlannedVerifier(2), tmp_path, log)
    assert advisor.asked == [] and len(result.attempts) == 2 and result.outcome == "skipped"
    assert result.reason == ("the plans stopped at the 180s limit of a finding with no sink signal; "
                             "the remaining plans were not tried")
    [cut] = events(log, "verify.budget.cut")
    assert (cut["budget"], cut["budget_s"], cut["signal"]) == ("no-signal", 180.0, False)


def test_a_sink_signal_lifts_the_limit_and_an_ai_lane_keeps_its_own_budget(tmp_path, clock):
    advisor = Advisor(lanes=("alternative",))
    eng = VerificationEngine(tmp_path, VerifyOptions(max_attempts=3, exploit_ai=advisor))
    scripted(eng, clock, 100.0, signals={"v1-1"})
    result = verify_one(eng, PlannedVerifier(3), tmp_path, EventLog())
    # native: 0-100, 100-200 (sink reached: extended to 440 s), 200-300; the lane is asked at 300 s, past the 180 s
    # limit, and its plans get its own 120 s, unextended: two of three ran
    assert advisor.asked == ["alternative"]
    assert [a.request for a in result.attempts] == ["v1-0", "v1-1", "v1-2", "v2-0", "v2-1"]
    assert result.outcome == "skipped"
    assert result.reason == ("the AI alternative lane stopped at its 120s time budget; "
                             "the remaining plans were not tried")


# --------------------------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------------------------

def test_the_no_signal_limit_is_an_option_with_an_environment_default():
    assert VerifyOptions().candidate_hard_timeout_s == DEFAULT_CANDIDATE_HARD_TIMEOUT_S == 180.0
    assert VerifyOptions.from_cli(verify_candidate_hard_timeout=75, env={}).candidate_hard_timeout_s == 75.0
    env = {"PYSPECTOR_VERIFY_CANDIDATE_HARD_TIMEOUT": "90"}
    assert VerifyOptions.from_env(env=env).candidate_hard_timeout_s == 90.0
    assert VerifyOptions.from_cli(verify_candidate_hard_timeout=60, env=env).candidate_hard_timeout_s == 60.0
    assert VerifyOptions(candidate_hard_timeout_s=75).to_dict()["candidate_hard_timeout_s"] == 75.0
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(candidate_hard_timeout_s=0)
    with pytest.raises(VerifyOptionsError):
        VerifyOptions(sink_signal="not callable")


# --------------------------------------------------------------------------------------------
# a follow-up of the alternative lane
# --------------------------------------------------------------------------------------------

class AnsweredAdvisor:
    """One suggestion per question; keeps every request it was asked."""

    def __init__(self) -> None:
        self.requests: List = []

    def lane_enabled(self, lane):
        return lane == "alternative"

    def advise(self, request):
        self.requests.append(request)
        return AIAdvice(hints=[AIPlanHint(lane=request.lane, why="round %d" % len(self.requests))])


def answered(eng: VerificationEngine, clock: FakeClock, seconds: float, answer: str) -> None:
    """Each plan takes ``seconds``; the app answers each with ``answer`` and no plan reaches the sink."""
    def run_plan(verifier, plan, running, factory, raw=False, app=None):
        clock.now += seconds
        attempt = AttemptRecord(strategy="ai" if plan.shape.get("ai_lane") else "native", status=200,
                                request=plan.request.query["host"][0], answer=answer)
        return attempt, None, SimpleNamespace(effect_observed=False), []
    eng._run_plan = run_plan


SESSION_NOT_FOUND = '{"jsonrpc": "2.0", "id": 1, "result": {"status": "error", "message": "Session not found"}}'


def test_the_alternative_lane_is_asked_once_more_with_what_the_app_answered_to_its_shapes(tmp_path, clock):
    """The form of an online run: the lane's shapes named a session the attacker did not own, and the app answered
    each "Session not found" (HTTP 200, JSON-RPC) at once.  The lane is asked once more, shown its own suggestions
    and which attempt sent which, and the follow-up's shapes are tried; the verdict stays not-reproduced."""
    advisor = AnsweredAdvisor()
    eng = VerificationEngine(tmp_path, VerifyOptions(max_attempts=1, exploit_ai=advisor))
    answered(eng, clock, 10.0, SESSION_NOT_FOUND)
    result = verify_one(eng, PlannedVerifier(1), tmp_path, EventLog())
    first, second = advisor.requests
    assert not first.follow_up and second.follow_up and [h.why for h in second.previous] == ["round 1"]
    assert [(a.request, a.suggestion, a.answer) for a in second.attempts] == [
        ("v1-0", None, SESSION_NOT_FOUND), ("v2-0", 0, SESSION_NOT_FOUND)]
    assert [a.request for a in result.attempts] == ["v1-0", "v2-0", "v3-0"] and result.attempts[-1].suggestion == 1
    assert [lane.get("round") for lane in result.ai["lanes"]] == [None, 2]
    assert result.outcome == "not-reproduced"


def test_no_follow_up_is_asked_near_the_limit_of_a_finding_with_no_sink_signal(tmp_path, clock):
    """Past the lane's round, 50 s are left before the 180 s no-signal limit: too little for a follow-up (60 s), and
    asking none records no budget cut, so the verdict stays not-reproduced."""
    advisor = AnsweredAdvisor()
    eng = VerificationEngine(tmp_path, VerifyOptions(max_attempts=1, exploit_ai=advisor))
    answered(eng, clock, 65.0, SESSION_NOT_FOUND)
    result = verify_one(eng, PlannedVerifier(1), tmp_path, EventLog())
    assert len(advisor.requests) == 1 and result.outcome == "not-reproduced"
