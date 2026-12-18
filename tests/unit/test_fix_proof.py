"""The proof sandwich with a FAKE exploit runner (vulnerable vs patched decided by file content)."""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.models import FixResult, PROOF_SANDWICH_STEPS, ProofStep
from pyspector.fix.proof import ExploitRunner, ReplayOutcome, controls_error, prove_fix
from pyspector.fix.tests_runner import HostExecutor, TestOutcome, TestsRunner
from pyspector.telemetry import EventLog
from pyspector.verify.models import (
    ALL_VARIANTS,
    ControlResult,
    ControlSpec,
    ExploitPlan,
    OracleSpec,
    RequestSpec,
    SinkTarget,
    VariantResult,
    VerificationResult,
)
from pyspector.verify.sandbox.base import VerificationCancelled
from test_fix_support import FIXTURES, line_of, make_descriptor

STEPS = list(PROOF_SANDWICH_STEPS)


@pytest.fixture()
def project(tmp_path):
    root = tmp_path / "proj"
    shutil.copytree(FIXTURES / "cmdi_project", root)
    return root


def digests(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def make_plan(finding_id: str = "pys1-0123456789abcdef") -> ExploitPlan:
    return ExploitPlan(
        plan_id="plan-1", finding_id=finding_id, family="command-injection", verifier="command", framework="flask",
        sink=SinkTarget(sink_id="s1", file="app.py", line=9, call="os.system"),
        request=RequestSpec(method="GET", path="/ping", query={"host": ["x; echo CANARY"]}),
        controls=[ControlSpec("benign-host", "negative", RequestSpec(path="/ping", query={"host": ["localhost"]})),
                  ControlSpec("normal-use", "legitimate", RequestSpec(path="/ping", query={"host": ["127.0.0.1"]}))],
        oracle=OracleSpec(kind="canary-file", params={"path": "/tmp/canary"}),
    )


class FakeRunner:
    """Exploit works while ``app.py`` still contains the f-string os.system call."""

    def __init__(self, **kw: Any) -> None:
        self.calls: List[Path] = []
        self.plans: List[ExploitPlan] = []
        self.error_on: Optional[int] = kw.get("error_on")
        self.raise_on: Optional[int] = kw.get("raise_on")
        self.effect_on: Dict[int, bool] = kw.get("effect_on", {})
        self.break_legit_when_patched: bool = kw.get("break_legit", False)
        self.negative_effect_when_patched: bool = kw.get("negative_effect", False)
        self.drop_controls: bool = kw.get("drop_controls", False)
        self.legit_status: int = kw.get("legit_status", 200)

    def vulnerable(self, tree: Path) -> bool:
        return "os.system(f" in (tree / "app.py").read_text()

    def run(self, tree: Path, plan: ExploitPlan, descriptor: Any) -> ReplayOutcome:
        n = len(self.calls) + 1
        self.calls.append(tree)
        self.plans.append(plan)
        if self.raise_on == n:
            raise RuntimeError("runner crashed")
        if self.error_on == n:
            return ReplayOutcome(effect_observed=False, error="docker build failed")
        vuln = self.vulnerable(tree)
        effect = self.effect_on.get(n, vuln)
        controls: List[ControlResult] = []
        if not self.drop_controls:
            for spec in plan.controls:
                ok = True
                status: Optional[int] = self.legit_status if spec.kind == "legitimate" else None
                eff = False
                if not vuln and self.break_legit_when_patched and spec.kind == "legitimate":
                    ok, status = False, 500
                if not vuln and self.negative_effect_when_patched and spec.kind == "negative":
                    eff, ok = True, True
                controls.append(ControlResult(name=spec.name, kind=spec.kind, passed=ok, effect_observed=eff,
                                              status=status, detail="" if ok else "HTTP 500"))
        return ReplayOutcome(effect_observed=effect, sink_observed=vuln, controls=controls)


class FakeTests:
    def __init__(self, outcome: Optional[TestOutcome] = None, baseline: Optional[TestOutcome] = None,
                 boom: bool = False) -> None:
        self.outcome = outcome or TestOutcome(ran=True, passed=True, command="pytest", summary="3 passed",
                                              framework="pytest")
        self.baseline = baseline
        self.boom = boom
        self.calls: List[Any] = []

    def run(self, tree: Path, modified_files: Any) -> TestOutcome:
        self.calls.append((Path(tree), list(modified_files)))
        if self.boom:
            raise RuntimeError("tests exploded")
        if len(self.calls) > 1 and self.baseline is not None:
            return self.baseline
        return self.outcome


def setup(project: Path):
    src = (project / "app.py").read_text()
    descriptor = make_descriptor("app.py", line_of(src, "os.system("), "os.system")
    verification = VerificationResult(finding_id=descriptor.finding_id, outcome="verified", plan=make_plan(descriptor.finding_id))
    proposal = FixEngine().propose(project, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    return descriptor, verification, proposal


def prove(project, tmp_path, runner=None, tests=None, **kw):
    descriptor, verification, proposal = setup(project)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    before = digests(project)
    result = prove_fix(project, descriptor, verification, proposal, runner or FakeRunner(), tests or FakeTests(),
                       work_dir=work, **kw)
    assert digests(project) == before, "the user's tree must never change"
    assert list(work.iterdir()) == [], "every temp tree must be removed"
    return result, proposal


# -- success ---------------------------------------------------------------------------------

def test_proven_runs_six_steps_in_order(project, tmp_path):
    runner, tests = FakeRunner(), FakeTests()
    events = EventLog()
    result, proposal = prove(project, tmp_path, runner, tests, events=events)
    assert result.outcome == "proven" and result.reason == ""
    assert [s.name for s in result.steps] == STEPS and all(s.passed for s in result.steps)
    assert result.proof_errors() == [] and result.is_proven()
    assert result.operator == proposal.operator and result.diff == proposal.diff and result.files == ["app.py"]
    assert result.benign_status == 200
    assert result.timing["total"] >= 0 and all(name in result.timing for name in STEPS)
    assert len(runner.calls) == 4                      # vulnerable copy, patched copy, restored copy, fix applied again
    assert result.steps[-1].data["reapplied"] is True and "applied again it is blocked again" in result.steps[-1].detail
    assert not any(t.exists() for t in runner.calls)   # every temp tree is gone
    fields = result.to_report_fields()["fix"]
    assert fields["outcome"] == "proven" and fields["validation"]["steps"][0]["name"] == "reproduce-original"
    names = [e["event"] for e in events.events]
    assert names.count("fix.proof.step.start") == 6 and names[-1] == "fix.proof.end"
    assert events.events[-1]["outcome"] == "proven"


def test_each_run_sees_the_right_tree(project, tmp_path):
    seen: List[str] = []

    class Spy(FakeRunner):
        def run(self, tree, plan, descriptor):
            seen.append("vulnerable" if self.vulnerable(tree) else "patched")
            return super().run(tree, plan, descriptor)

    result, _ = prove(project, tmp_path, Spy())
    assert result.outcome == "proven"
    # reproduce, blocked, restored-and-reproduced, applied again and blocked again
    assert seen == ["vulnerable", "patched", "vulnerable", "patched"]


def test_the_proofs_copies_leave_out_what_the_application_leaves_out_but_the_fixed_file(project, tmp_path):
    """As an Odoo tree's translation catalogs (900 of its 1,227 MB): the proof's copies stay within their limit."""
    (project / "catalogs").mkdir()
    (project / "catalogs" / "fr.po").write_text('msgid ""\n')
    seen: List[Path] = []

    class Excluding(FakeRunner):
        def copy_exclude(self, tree, descriptor):
            return ["catalogs", "app.py"]          # app.py holds the fix: it stays in the copies

        def run(self, tree, plan, descriptor):
            seen.append(tree)
            assert not (tree / "catalogs").exists() and (tree / "app.py").is_file()
            return super().run(tree, plan, descriptor)

    result, _ = prove(project, tmp_path, Excluding())
    assert result.outcome == "proven" and len(seen) == 4
    assert (project / "catalogs" / "fr.po").is_file()        # the project itself is untouched


def test_tests_run_on_the_patched_tree_with_the_modified_files(project, tmp_path):
    tests = FakeTests()
    result, _ = prove(project, tmp_path, tests=tests)
    assert result.outcome == "proven"
    assert len(tests.calls) == 1 and tests.calls[0][1] == ["app.py"]
    assert result.steps[2].data["command"] == "pytest" and result.steps[2].data["no_tests"] is False


def test_no_tests_is_recorded_and_does_not_block(project, tmp_path):
    tests = FakeTests(TestOutcome(ran=True, passed=None, no_tests=True, command="compileall -q app.py",
                                  summary="no tests found", framework="compileall"))
    result, _ = prove(project, tmp_path, tests=tests)
    assert result.outcome == "proven"
    step = result.steps[2]
    assert step.passed and step.data["no_tests"] is True and "no tests" in step.detail


def test_extra_benign_controls_are_appended_to_the_plan(project, tmp_path):
    runner = FakeRunner()
    extra = [ControlSpec("health", "legitimate", RequestSpec(path="/health"))]
    result, _ = prove(project, tmp_path, runner, controls=extra)
    assert result.outcome == "proven"
    assert [c.name for c in runner.plans[0].controls] == ["benign-host", "normal-use", "health"]


def test_benign_status_comes_from_the_legitimate_control_after_the_fix(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(legit_status=302))
    assert result.benign_status == 302


def test_fix_cannot_turn_a_successful_legitimate_control_into_a_refusal(project, tmp_path):
    class StatusChangingRunner(FakeRunner):
        def run(self, tree, plan, descriptor):
            outcome = super().run(tree, plan, descriptor)
            if len(self.calls) == 2:
                legitimate = next(c for c in outcome.controls if c.kind == "legitimate")
                legitimate.status = 422
                legitimate.passed = False
                legitimate.detail = "unexpected status 422"
            return outcome

    result, _ = prove(project, tmp_path, StatusChangingRunner())

    assert result.outcome == "regressed"
    assert "changed HTTP status after the fix (200 to 422)" in result.reason
    assert result.steps[-1].name == "controls-preserved" and not result.steps[-1].passed


# -- failures --------------------------------------------------------------------------------

def test_exploit_not_blocked_is_unproven(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(effect_on={2: True}))
    assert result.outcome == "unproven" and "still produces the effect" in result.reason
    assert [s.name for s in result.steps] == STEPS[:4] and not result.steps[3].passed
    assert result.proof_errors()
    assert result.to_report_fields()["fix"]["outcome"] == "unproven"


def test_reproduce_original_cannot_start(project, tmp_path):
    runner = FakeRunner(error_on=1)
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "unproven" and "cannot reproduce the original exploit: docker build failed" in result.reason
    assert [s.name for s in result.steps] == ["reproduce-original"] and not result.steps[0].passed
    assert len(runner.calls) == 1                       # nothing else was attempted
    assert any("missing proof step 'apply-codemod'" in e for e in result.proof_errors())


def test_reproduce_original_effect_not_observed(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(effect_on={1: False}))
    assert result.outcome == "unproven" and "did not reproduce on the vulnerable tree" in result.reason
    assert len(result.steps) == 1


def test_reproduce_original_with_misbehaving_controls(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(drop_controls=True))
    assert result.outcome == "unproven" and "was not evaluated" in result.reason


def test_runner_exception_is_a_failed_step_not_a_crash(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(raise_on=2))
    assert result.outcome == "unproven"
    assert "RuntimeError: runner crashed" in result.reason and result.steps[-1].name == "exploit-blocked"


def test_cancellation_escapes_the_proof_and_cleans_both_trees(project, tmp_path):
    descriptor, verification, proposal = setup(project)
    before = digests(project)
    work = tmp_path / "cancel-work"
    work.mkdir()

    class CancelledRunner(FakeRunner):
        def run(self, tree, plan, descriptor):
            raise VerificationCancelled("deadline")

    with pytest.raises(VerificationCancelled, match="deadline"):
        prove_fix(project, descriptor, verification, proposal, CancelledRunner(), FakeTests(), work_dir=work)
    assert digests(project) == before
    assert list(work.iterdir()) == []


def test_control_broken_after_fix_is_regressed(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(break_legit=True))
    assert result.outcome == "regressed" and "controls broke after the fix" in result.reason
    assert [s.name for s in result.steps] == STEPS[:5] and not result.steps[4].passed
    assert result.steps[3].passed                       # the exploit WAS blocked
    assert result.benign_status is None


def test_negative_control_producing_the_effect_after_fix_is_regressed(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(negative_effect=True))
    assert result.outcome == "regressed" and "negative control" in result.reason


def test_failing_tests_regress(project, tmp_path):
    failing = TestOutcome(ran=True, passed=False, command="pytest", summary="1 failed", framework="pytest")
    baseline = TestOutcome(ran=True, passed=True, command="pytest", summary="3 passed", framework="pytest")
    tests = FakeTests(failing, baseline)
    result, _ = prove(project, tmp_path, tests=tests)
    assert result.outcome == "regressed" and "tests fail after the fix: 1 failed" in result.reason
    assert [s.name for s in result.steps] == STEPS[:3] and not result.steps[2].passed
    assert len(tests.calls) == 2                        # the baseline run attributes the failure to the fix


@pytest.mark.parametrize("failed,excused", [
    (["tests/test_payloads.py::test_reads_outside_files_dir"], True),          # the app's own exploit test
    (["tests/test_api.py::test_traversal_returns_secret"], True),
    (["tests/test_api.py::test_traversal_is_blocked"], False),                 # a protection the fix must keep
    (["tests/test_payloads.py::test_reads", "tests/test_api.py::test_list_files"], False),   # a normal test too
    (["test_plugins.py::test_the_project_also_loads_sqlite_on_purpose"], False),  # normal use of sqlite3
    ([], False),
])
def test_only_tests_that_assert_the_vulnerability_may_fail_after_the_fix(project, tmp_path, failed, excused):
    after = TestOutcome(ran=True, passed=False, command="pytest", summary="%d failed" % len(failed),
                        framework="pytest", failed=failed)
    before = TestOutcome(ran=True, passed=True, command="pytest", summary="9 passed", framework="pytest")
    result, _ = prove(project, tmp_path, tests=FakeTests(after, before))
    if excused:
        assert result.outcome == "proven" and "assert the vulnerability itself" in result.steps[2].detail
        assert result.steps[2].data["vulnerability_tests"] == failed
    else:
        assert result.outcome == "regressed"


def test_pytest_failures_are_named(tmp_path):
    from pyspector.fix.tests_runner import _FAILED_RE

    output = ("....F.\n=== short test summary info ===\nFAILED tests/test_payloads.py::test_reads - AssertionError\n"
              "ERROR tests/test_db.py::test_conn - OperationalError\n1 failed, 5 passed, 1 error in 0.3s\n")
    assert _FAILED_RE.findall(output) == ["tests/test_payloads.py::test_reads", "tests/test_db.py::test_conn"]


def test_tests_already_failing_before_the_fix_are_not_blamed_on_it(project, tmp_path):
    failing = TestOutcome(ran=True, passed=False, command="pytest", summary="2 failed", framework="pytest")
    result, _ = prove(project, tmp_path, tests=FakeTests(failing, failing))
    # an already-broken suite says nothing about the patch: recorded, the proof rests on steps 4-6
    assert result.outcome == "proven" and "already fail before the fix" in result.steps[2].detail
    assert result.steps[2].data["baseline_failing"] is True


def test_test_timeout_is_inconclusive_not_regressed(project, tmp_path):
    slow = TestOutcome(ran=True, passed=False, timed_out=True, command="pytest", summary="timed out")
    result, _ = prove(project, tmp_path, tests=FakeTests(slow))
    assert result.outcome == "unproven" and "timed out" in result.reason


def test_modified_file_that_does_not_compile_is_unproven(project, tmp_path):
    broken = TestOutcome(ran=True, passed=False, compile_ok=False, command="compile", summary="syntax error: app.py:3")
    result, _ = prove(project, tmp_path, tests=FakeTests(broken))
    assert result.outcome == "unproven" and "does not compile" in result.reason


def test_test_runner_crash_is_unproven(project, tmp_path):
    result, _ = prove(project, tmp_path, tests=FakeTests(boom=True))
    assert result.outcome == "unproven" and "test runner crashed" in result.reason


def test_restore_step_fails_when_the_exploit_does_not_reproduce_again(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(effect_on={3: False}))
    assert result.outcome == "unproven" and "did not reproduce again" in result.reason
    assert [s.name for s in result.steps] == STEPS and not result.steps[-1].passed
    assert result.proof_errors() == ["proof step 'restore-and-reproduce' failed"]
    assert result.outcome != "proven" and not result.is_proven()


def test_restore_step_fails_when_restore_itself_breaks(project, tmp_path, monkeypatch):
    descriptor, verification, proposal = setup(project)

    def broken_restore(tree):
        raise OSError("disk full")

    monkeypatch.setattr(proposal, "restore", broken_restore)
    work = tmp_path / "work"
    work.mkdir()
    result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=work)
    assert result.outcome == "unproven" and "cannot restore the vulnerable files" in result.reason
    assert list(work.iterdir()) == []


def test_restore_step_fails_when_restored_bytes_differ(project, tmp_path, monkeypatch):
    descriptor, verification, proposal = setup(project)

    def corrupting_restore(tree):
        (Path(tree) / "app.py").write_text("# corrupted\n")

    monkeypatch.setattr(proposal, "restore", corrupting_restore)
    result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=tmp_path)
    assert result.outcome == "unproven" and "restored tree does not match" in result.reason


# -- the fix applied again after the restore -------------------------------------------------------

def test_the_exploit_must_be_blocked_again_once_the_fix_is_applied_again(project, tmp_path):
    """Something other than the change (state an earlier replay left behind) may have stopped the exploit: applied
    again after the restore, the fix must stop it again."""
    result, _ = prove(project, tmp_path, FakeRunner(effect_on={4: True}))
    assert result.outcome == "unproven" and "reproduces once the fix is applied again" in result.reason
    assert [s.name for s in result.steps] == STEPS and not result.steps[-1].passed
    assert result.steps[-1].data == {"reapplied": True}
    assert result.proof_errors() == ["proof step 'restore-and-reproduce' failed"]


def test_a_replay_that_fails_with_the_fix_applied_again_is_unproven(project, tmp_path):
    result, _ = prove(project, tmp_path, FakeRunner(error_on=4))
    assert result.outcome == "unproven"
    assert "cannot replay the exploit with the fix applied again: docker build failed" in result.reason


def test_a_fix_that_cannot_be_applied_again_is_unproven(project, tmp_path, monkeypatch):
    descriptor, verification, proposal = setup(project)
    applied: List[Path] = []
    original = proposal.apply_to

    def apply_once(tree):
        applied.append(Path(tree))
        if len(applied) > 1:
            raise OSError("read-only file system")
        original(tree)

    monkeypatch.setattr(proposal, "apply_to", apply_once)
    work = tmp_path / "work"
    work.mkdir()
    result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=work)
    assert result.outcome == "unproven"
    assert "cannot apply the fix again after the restore: OSError: read-only file system" in result.reason
    assert list(work.iterdir()) == []


def test_a_budget_that_ends_before_the_fix_is_applied_again_never_proves_it(project, tmp_path):
    descriptor, verification, proposal = setup(project)

    class OutOfBudget(FakeRunner):
        def run(self, tree, plan, descriptor):
            if len(self.calls) == 3:                    # the restored tree was replayed; the budget is gone
                raise VerificationCancelled("fix proof budget exhausted")
            return super().run(tree, plan, descriptor)

    with pytest.raises(VerificationCancelled):
        prove_fix(project, descriptor, verification, proposal, OutOfBudget(), FakeTests(), work_dir=tmp_path)


# -- bypass variants ----------------------------------------------------------------------------------

class VariantRunner(FakeRunner):
    """Replays scripted bypass variants with the plan.  ``vulnerable``/``patched`` map a variant id to what the oracle
    saw on that tree: ``True`` the effect, ``False`` none, a string an error; an id missing from the map was not
    replayed there (the family did not derive it)."""

    replays_variants = True

    def __init__(self, vulnerable: Optional[Dict[str, Any]] = None, patched: Optional[Dict[str, Any]] = None,
                 **kw: Any) -> None:
        super().__init__(**kw)
        self.on = {True: dict(vulnerable or {}), False: dict(patched or {})}
        self.asked: List[Optional[List[str]]] = []

    def run(self, tree, plan, descriptor, variants=None):
        self.asked.append(list(variants) if variants is not None else None)
        out = super().run(tree, plan, descriptor)
        script = self.on[self.vulnerable(tree)]
        names = list(script) if variants and "*" in variants else [n for n in (variants or []) if n in script]
        out.variants = [VariantResult(name, "the value is written as %s" % name, "judge the final value",
                                      effect_observed=script[name] is True, bound_effect=script[name] is True,
                                      sink_observed=script[name] is True,
                                      error=script[name] if isinstance(script[name], str) else None)
                        for name in names]
        return out


def test_a_variant_that_reproduces_must_be_blocked_too(project, tmp_path):
    runner = VariantRunner(vulnerable={"absolute-path": True, "nested-dot-dot": False},
                           patched={"absolute-path": False})
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "proven", result.reason
    # every variant on the vulnerable tree, the one that reproduced on the patched tree, none after the restore
    assert runner.asked == [list(ALL_VARIANTS), ["absolute-path"], None, None]
    first, blocked = result.steps[0], result.steps[3]
    assert "1 other spelling(s) of the attack reproduce too (absolute-path)" in first.detail
    assert first.data["variants"] == [
        {"variant": "absolute-path", "spelling": "the value is written as absolute-path", "effect_observed": True},
        {"variant": "nested-dot-dot", "spelling": "the value is written as nested-dot-dot", "effect_observed": False}]
    assert "neither does any other spelling that reproduced (absolute-path)" in blocked.detail
    assert blocked.data["variants"] == [
        {"variant": "absolute-path", "spelling": "the value is written as absolute-path", "effect_observed": False}]
    assert result.to_report_fields()["fix"]["validation"]["steps"][3]["data"]["variants"][0]["variant"] == "absolute-path"


def test_a_variant_that_still_works_after_the_fix_leaves_it_unproven_and_says_which(project, tmp_path):
    runner = VariantRunner(vulnerable={"absolute-path": True, "percent-encoded": True},
                           patched={"absolute-path": False, "percent-encoded": True})
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "unproven" and not result.is_proven()
    assert [s.name for s in result.steps] == STEPS[:4] and not result.steps[3].passed
    assert result.reason == ("exploit-blocked: the fix stops the reproduced request, but the attack still works when "
                             "the value is written as percent-encoded: judge the final value")
    data = result.steps[3].data
    assert data["variant"] == "percent-encoded"
    # the reproduced request was blocked: nothing points the pipeline at a sibling sink
    assert "sink_observed" not in data
    assert "still produces the effect" not in result.reason


def test_a_variant_the_original_tree_does_not_serve_is_not_required(project, tmp_path):
    runner = VariantRunner(vulnerable={"backslash": False}, patched={"backslash": True})
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "proven", result.reason
    assert runner.asked[1] is None                       # nothing to replay on the patched tree
    assert result.steps[0].detail == "effect reproduced; controls behave"


@pytest.mark.parametrize("patched,why", [({}, "the variant was not replayed"),
                                         ({"dot-segment": "no response"}, "no response")])
def test_a_variant_that_cannot_be_checked_on_the_patched_tree_leaves_the_fix_unproven(project, tmp_path, patched, why):
    runner = VariantRunner(vulnerable={"dot-segment": True}, patched=patched)
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "unproven" and not result.steps[3].passed
    assert ("whether it also stops the attack when the value is written as dot-segment could not be checked on the "
            "patched tree (%s), so it is not proven" % why) in result.reason


def test_a_variant_unchecked_on_the_original_tree_must_be_blocked_on_the_patched_one(project, tmp_path):
    runner = VariantRunner(vulnerable={"userinfo": "timed out"}, patched={"userinfo": False})
    result, _ = prove(project, tmp_path, runner)
    assert result.outcome == "proven", result.reason
    assert runner.asked[1] == ["userinfo"]
    assert result.steps[0].data["variants"] == [{"variant": "userinfo", "spelling": "the value is written as userinfo",
                                                 "effect_observed": False, "error": "timed out"}]
    still = VariantRunner(vulnerable={"userinfo": "timed out"}, patched={"userinfo": True})
    assert "but the attack still works when" in prove(project, tmp_path, still)[0].reason


def test_a_runner_that_cannot_replay_variants_is_never_asked_for_them(project, tmp_path):
    """``FakeRunner.run`` takes no ``variants``: passing it would crash every replay."""
    result, _ = prove(project, tmp_path, FakeRunner())
    assert result.outcome == "proven" and result.steps[0].data["variants"] == []


def test_a_budget_that_ends_during_the_variant_checks_never_proves_the_fix(project, tmp_path):
    descriptor, verification, proposal = setup(project)

    class SlowVariants(VariantRunner):
        def run(self, tree, plan, descriptor, variants=None):
            if variants and not self.vulnerable(tree):
                raise VerificationCancelled("fix proof budget exhausted")
            return super().run(tree, plan, descriptor, variants)

    runner = SlowVariants(vulnerable={"absolute-path": True}, patched={"absolute-path": False})
    with pytest.raises(VerificationCancelled):
        prove_fix(project, descriptor, verification, proposal, runner, FakeTests(), work_dir=tmp_path)


def test_codemod_that_cannot_apply_is_unproven(project, tmp_path):
    descriptor, verification, proposal = setup(project)
    (project / "app.py").write_text("# the file changed after the proposal was made\n")
    result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=tmp_path)
    assert result.outcome == "unproven"
    # the vulnerable copy no longer reproduces anything: stops at step 1 (never applies a stale patch)
    assert result.steps[0].name == "reproduce-original" and not result.steps[0].passed


def test_stale_proposal_is_refused_at_apply_step(project, tmp_path):
    descriptor, verification, proposal = setup(project)
    proposal.originals["app.py"] = b"not the original bytes"
    result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=tmp_path)
    assert result.outcome == "unproven" and "cannot apply the codemod" in result.reason
    assert [s.name for s in result.steps] == STEPS[:2]


def test_no_verified_plan_means_no_proof(project, tmp_path):
    descriptor, _, proposal = setup(project)
    for verification in (None, VerificationResult(finding_id=descriptor.finding_id, outcome="not-reproduced")):
        result = prove_fix(project, descriptor, verification, proposal, FakeRunner(), FakeTests(), work_dir=tmp_path)
        assert result.outcome == "unproven" and "no verified exploit plan" in result.reason and result.steps == []


def test_copy_failure_is_reported_and_cleaned(project, tmp_path):
    descriptor, verification, proposal = setup(project)
    result = prove_fix(tmp_path / "does-not-exist", descriptor, verification, proposal, FakeRunner(), FakeTests(),
                       work_dir=tmp_path)
    assert result.outcome == "unproven" and "infrastructure failure" in result.reason


# -- FixResult.proof_errors: ordering and completeness -----------------------------------------

def test_proof_errors_enforce_order_and_completeness():
    def result(names, **kw):
        return FixResult(finding_id="f", outcome="proven", operator="op", diff="--- a\n+++ b\n",
                         steps=[ProofStep(n, kw.get("passed", True)) for n in names])

    assert result(STEPS).proof_errors() == []
    assert result(STEPS[:-1]).proof_errors() == ["missing proof step 'restore-and-reproduce'"]
    swapped = STEPS[:]
    swapped[1], swapped[2] = swapped[2], swapped[1]
    assert "proof steps are out of order" in result(swapped).proof_errors()
    assert len(result(STEPS, passed=False).proof_errors()) == 6
    no_diff = FixResult(finding_id="f", operator="op", steps=[ProofStep(n, True) for n in STEPS])
    assert no_diff.proof_errors() == ["no diff recorded"]
    assert "no operator recorded" in FixResult(finding_id="f", diff="x", steps=[ProofStep(n, True) for n in STEPS]).proof_errors()
    # a result that claims 'proven' with an incomplete sandwich is downgraded in the report
    assert result(STEPS[:3]).to_report_fields()["fix"]["outcome"] == "unproven"


def test_controls_error_helper():
    plan = make_plan()
    ok = ReplayOutcome(False, controls=[ControlResult("benign-host", "negative", True),
                                        ControlResult("normal-use", "legitimate", True, status=200)])
    assert controls_error(ok, plan) is None
    assert "was not evaluated" in controls_error(ReplayOutcome(False, controls=ok.controls[:1]), plan)
    only_legit = ReplayOutcome(False, controls=[ControlResult("normal-use", "legitimate", True)])
    assert controls_error(only_legit, ExploitPlan(**{**plan.__dict__, "controls": []})) == "no negative control was evaluated"
    bad = ReplayOutcome(False, controls=[ControlResult("benign-host", "negative", True, effect_observed=True),
                                         ControlResult("normal-use", "legitimate", True)])
    assert "produced the effect" in controls_error(bad, plan)
    failing = ReplayOutcome(False, controls=[ControlResult("benign-host", "negative", True),
                                             ControlResult("normal-use", "legitimate", False, detail="HTTP 500")])
    assert "HTTP 500" in controls_error(failing, plan)


def test_fake_runner_satisfies_the_protocol():
    assert isinstance(FakeRunner(), ExploitRunner)


# -- with the real tests runner ----------------------------------------------------------------

def real_project(tmp_path: Path, test_body: str) -> Path:
    root = tmp_path / "real"
    shutil.copytree(FIXTURES / "cmdi_project", root)
    (root / "tests").mkdir()
    (root / "tests" / "test_app.py").write_text(test_body)
    return root


def test_proven_with_the_real_tests_runner(tmp_path):
    root = real_project(tmp_path, "import sys\nsys.path.insert(0, '.')\nimport app\n\n\n"
                                  "def test_lookup():\n    assert app.lookup('bob') == 'record-for bob'\n")
    runner = TestsRunner(HostExecutor(allow_host=True), timeout_s=120)
    result, _ = prove(root, tmp_path, FakeRunner(), runner)
    assert result.outcome == "proven", result.reason
    assert result.steps[2].data["framework"] == "pytest"


def test_tests_that_depend_on_the_vulnerable_call_regress_with_the_real_runner(tmp_path):
    body = ("import sys\nsys.path.insert(0, '.')\nimport app\n\n\ndef test_ping_goes_through_os_system(monkeypatch):\n"
            "    seen = []\n    monkeypatch.setattr('os.system', lambda cmd: seen.append(cmd) or 0)\n"
            "    assert app.ping('h') == 0 and seen == ['echo pinging h']\n")
    root = real_project(tmp_path, body)
    runner = TestsRunner(HostExecutor(allow_host=True), timeout_s=120)
    result, _ = prove(root, tmp_path, FakeRunner(), runner)
    assert result.outcome == "regressed" and "tests fail after the fix" in result.reason


def test_broken_suite_before_the_fix_is_recorded_not_blocking_with_the_real_runner(tmp_path):
    root = real_project(tmp_path, "def test_always_fails():\n    assert False\n")
    runner = TestsRunner(HostExecutor(allow_host=True), timeout_s=120)
    result, _ = prove(root, tmp_path, FakeRunner(), runner)
    assert result.outcome == "proven" and "already fail" in result.steps[2].detail


def test_an_informational_control_is_recorded_but_not_held_against_the_fix():
    """The SSRF legitimate control requests the sandbox's internal oracle (the only destination reachable offline):
    a correct destination policy refuses it, so its failure after the fix is not a regression."""
    plan = make_plan()
    plan.controls[1].preserve = False
    refused = ReplayOutcome(False, controls=[ControlResult("benign-host", "negative", True),
                                             ControlResult("normal-use", "legitimate", False, status=500,
                                                           detail="destination refused")])
    assert controls_error(refused, plan) is None
    plan.controls[1].preserve = True
    assert "destination refused" in controls_error(refused, plan)


def test_the_ssrf_verifier_marks_its_legitimate_control_informational():
    from pyspector.verify.models import ControlSpec

    spec = ControlSpec("legitimate", "legitimate", RequestSpec(path="/fetch"), preserve=False)
    assert ControlSpec.from_dict(spec.to_dict()).preserve is False
    assert ControlSpec.from_dict({"name": "x", "kind": "legitimate"}).preserve is True


def test_answers_saying_the_program_is_missing_name_it():
    from pyspector.verify.engine import missing_program

    # the command-injection lab's answer before (shell) and after (no shell) the fix, as Flask renders it
    assert missing_program("<pre>/bin/sh: 1: dig: not found\n</pre>") == "dig"
    assert missing_program("<pre>[Errno 2] No such file or directory: &#39;dig&#39;</pre>") == "dig"
    assert missing_program("<pre>;; connection timed out; no servers could be reached</pre>") is None


class MissingProgramRunner(FakeRunner):
    """The legitimate control's answer changes only because the program the endpoint runs is not installed: each
    version reports that in its own words (the shell's and Python's), and asks the system for ``call``."""

    def __init__(self, patched_call, **kw):
        super().__init__(**kw)
        self.patched_call = patched_call

    def run(self, tree, plan, descriptor):
        out = super().run(tree, plan, descriptor)
        vuln = self.vulnerable(tree)
        for c in out.controls:
            if c.kind == "legitimate":
                c.fingerprint = "200|text/html|%s" % ("shell-not-found" if vuln else "errno-2")
                c.exec_call = ["dig", "example.com"] if vuln else list(self.patched_call)
                c.missing_program = "dig"
        return out


def test_the_same_call_to_a_program_the_environment_lacks_preserves_the_legitimate_behaviour(project, tmp_path):
    result, _ = prove(project, tmp_path, MissingProgramRunner(["dig", "example.com"]))
    assert result.outcome == "proven"
    controls = [s for s in result.steps if s.name == "controls-preserved"][0]
    assert "same dig example.com" in controls.detail and "'dig' is not installed" in controls.detail


def test_another_call_to_the_missing_program_is_still_a_regression(project, tmp_path):
    result, _ = prove(project, tmp_path, MissingProgramRunner(["dig", "+short", "example.com"]))
    assert result.outcome == "regressed" and "answers differently" in result.reason
