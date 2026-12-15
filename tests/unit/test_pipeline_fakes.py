"""``run_pipeline`` with fake engines: classification gating, sandbox avoidance, budgets, fixing (real fix engine +
proof sandwich over a fake replay), NoSafeFix, infrastructure failures, events."""
from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.fix.engine import FixEngine
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.proof import prove_fix
from pyspector.fix.tests_runner import TestOutcome
from pyspector.telemetry import EventLog
from pyspector.verify import engine as engine_module
from pyspector.verify.engine import ReplayOutcome
from pyspector.verify.models import ALL_VARIANTS, ControlResult, VariantResult, VerificationResult
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import (
    _BaselineTestsCache,
    EngineExploitRunner,
    PipelineOptions,
    build_event_log,
    explain_start_error,
    load_recipe_book,
    run_pipeline,
    scan_root_of,
)
from pyspector.verify.sandbox.base import StartError, VerificationCancelled
from test_fix_support import FIXTURES, make_descriptor as fix_descriptor
from test_report_v2_support import make_descriptor, make_plan, verified_result

NO_RUNTIME_CHECK = lambda options: None  # noqa: E731 - the fakes never need a sandbox


def digests(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


class FakeEngine:
    """Records what it is asked to verify/replay; behaviour is scripted per finding."""

    def __init__(self, results: Optional[Dict[str, VerificationResult]] = None, *, delay: float = 0.0,
                 raises: Optional[BaseException] = None, vulnerable_marker: str = "os.system(f") -> None:
        self.results = results or {}
        self.delay = delay
        self.raises = raises
        self.verify_calls: List[List[str]] = []
        self.replays: List[Path] = []
        self.marker = vulnerable_marker

    def verify(self, descriptors):
        self.verify_calls.append([d.finding_id for d in descriptors])
        if self.delay:
            time.sleep(self.delay)
        if self.raises is not None:
            raise self.raises
        return {d.finding_id: self.results[d.finding_id] for d in descriptors if d.finding_id in self.results}

    def replay(self, tree, plan, descriptor):
        self.replays.append(Path(tree))
        vulnerable = self.marker in (Path(tree) / "app.py").read_text()
        controls = [ControlResult(name=c.name, kind=c.kind, passed=True, effect_observed=False, status=200)
                    for c in plan.controls]
        result = VerificationResult(finding_id=descriptor.finding_id, outcome="verified" if vulnerable else "not-reproduced")
        return ReplayOutcome(descriptor.finding_id, plan.plan_id, result.outcome, vulnerable, result,
                             oracle_effect=vulnerable, sink_observed=vulnerable, controls=controls)


class FakeTests:
    def run(self, tree, modified_files):
        return TestOutcome(ran=True, passed=True, command="pytest", summary="3 passed", framework="pytest")


def test_completed_baseline_tests_are_reused_within_one_finding(tmp_path):
    class CountingTests:
        def __init__(self):
            self.calls = []

        def run(self, tree, modified_files):
            self.calls.append((Path(tree), list(modified_files)))
            return TestOutcome(ran=True, passed=False, command="pytest", summary="1 failed", framework="pytest")

    raw = CountingTests()
    cached = _BaselineTestsCache(raw)
    patched = cached.run(tmp_path / "patched", ["app.py"])
    first = cached.run(tmp_path / "vulnerable-1", [])
    second = cached.run(tmp_path / "vulnerable-2", [])

    assert patched.passed is False and first is second
    assert [files for _tree, files in raw.calls] == [["app.py"], []]


def options(engine: FakeEngine, **kw: Any) -> PipelineOptions:
    kw.setdefault("runtime_check", NO_RUNTIME_CHECK)
    kw.setdefault("events", EventLog())
    kw.setdefault("test_runner", FakeTests())
    kw.setdefault("verify_options", VerifyOptions(runtime="local", allow_unsafe_local=True))
    return PipelineOptions(engine_factory=lambda root, vopts, book, events: engine, **kw)


@pytest.fixture()
def scan_dir(tmp_path):
    root = tmp_path / "scan"
    root.mkdir()
    return root


# ---- classification gating -----------------------------------------------------------------------------

def test_only_causal_findings_reach_the_engine(scan_dir):
    causal = make_descriptor("pys1-" + "1" * 16)
    static = make_descriptor("pys1-" + "2" * 16, classification="static-only")
    unsupported = make_descriptor("pys1-" + "3" * 16, classification="unsupported-framework", framework="tornado")
    engine = FakeEngine({causal.finding_id: verified_result(causal.finding_id)})
    result = run_pipeline(scan_dir, [], options(engine), descriptors=[causal, static, unsupported])
    assert engine.verify_calls == [[causal.finding_id]]
    assert result.verification[causal.finding_id].outcome == "verified"
    assert result.verification[static.finding_id].outcome == "static-only"
    assert result.verification[static.finding_id].reason == "documented reason for static-only"
    assert result.verification[unsupported.finding_id].outcome == "unsupported-framework"
    assert result.fixes == {} and result.ok
    assert result.meta["summary"]["outcomes"] == {"static-only": 1, "unsupported-framework": 1, "verified": 1}


def test_verify_false_only_builds_descriptors(scan_dir):
    engine = FakeEngine()
    descriptors = [make_descriptor()]
    result = run_pipeline(scan_dir, [], PipelineOptions(verify=False, engine_factory=lambda *a: engine,
                                                         events=EventLog()), descriptors=descriptors)
    assert engine.verify_calls == [] and result.verification == {} and result.fixes == {}
    assert result.descriptors == descriptors and result.meta["verified"] is False


def test_fix_requires_verify():
    with pytest.raises(ValueError):
        PipelineOptions(verify=False, fix=True)
    with pytest.raises(ValueError):
        PipelineOptions(verify_batch_size=0)
    with pytest.raises(ValueError):
        PipelineOptions(fix_budget_s=-1)


def test_static_only_findings_never_touch_a_sandbox_or_the_runtime_check(scan_dir, monkeypatch):
    """With the real engine: nothing is selected/started for non-causal findings."""
    import pyspector.verify.sandbox as sandbox_module

    def forbidden(*args, **kwargs):
        raise AssertionError("a sandbox must not be selected for static-only findings")

    monkeypatch.setattr(sandbox_module, "select_sandbox", forbidden)
    monkeypatch.setattr(engine_module, "select_sandbox", forbidden)
    static = make_descriptor("pys1-" + "4" * 16, classification="static-only")
    unsupported = make_descriptor("pys1-" + "5" * 16, classification="unsupported-framework")
    result = run_pipeline(scan_dir, [], PipelineOptions(fix=True, events=EventLog(),
                                                         verify_options=VerifyOptions(runtime="docker")),
                          descriptors=[static, unsupported])
    assert result.ok and result.fixes == {}
    assert {r.outcome for r in result.verification.values()} == {"static-only", "unsupported-framework"}


# ---- runtime / infrastructure ------------------------------------------------------------------------------

def test_unavailable_runtime_fails_causal_findings_with_an_explanation(scan_dir):
    causal = make_descriptor("pys1-" + "1" * 16)
    static = make_descriptor("pys1-" + "2" * 16, classification="static-only")
    engine = FakeEngine()

    def check(options_):
        raise StartError("not-disposable", "no")

    result = run_pipeline(scan_dir, [], options(engine, runtime_check=check), descriptors=[causal, static])
    assert engine.verify_calls == []                      # the engine is never started
    assert not result.ok and "PYSPECTOR_DISPOSABLE=1" in result.infrastructure_errors[0]
    got = result.verification[causal.finding_id]
    assert got.outcome == "inconclusive" and got.reason.startswith("not-disposable: ")
    assert result.verification[static.finding_id].outcome == "static-only"


def test_docker_unavailable_message_mentions_both_ways_out():
    text = explain_start_error("docker-unavailable", "no daemon")
    assert "no daemon" in text and "--runtime local" in text and "PYSPECTOR_DISPOSABLE=1" in text
    assert "PYSPECTOR_DISPOSABLE=1" in explain_start_error("not-disposable") and \
           "--runtime docker" in explain_start_error("not-disposable")
    assert explain_start_error("build-failed", "x") == "build-failed: x"


def test_engine_startup_error_is_contained(scan_dir):
    causal = make_descriptor()
    engine = FakeEngine(raises=StartError("docker-unavailable", "daemon went away"))
    result = run_pipeline(scan_dir, [], options(engine), descriptors=[causal])
    assert result.verification[causal.finding_id].outcome == "inconclusive"
    assert "daemon went away" in result.infrastructure_errors[0] and not result.ok


def test_engine_crash_is_contained(scan_dir):
    causal = make_descriptor()
    engine = FakeEngine(raises=RuntimeError("engine bug"))
    result = run_pipeline(scan_dir, [], options(engine), descriptors=[causal])
    assert result.verification[causal.finding_id].outcome == "inconclusive"
    assert "engine bug" in result.verification[causal.finding_id].reason
    assert "RuntimeError" in result.infrastructure_errors[0]


def test_engine_results_naming_an_unusable_runtime_count_as_infrastructure_failure(scan_dir):
    causal = make_descriptor()
    bad = VerificationResult(finding_id=causal.finding_id, outcome="inconclusive",
                             reason="docker-unavailable: no Docker daemon reachable")
    result = run_pipeline(scan_dir, [], options(FakeEngine({causal.finding_id: bad})), descriptors=[causal])
    assert not result.ok and "Docker" in result.infrastructure_errors[0]


def test_inconclusive_for_ordinary_reasons_is_not_an_infrastructure_failure(scan_dir):
    causal = make_descriptor()
    res = VerificationResult(finding_id=causal.finding_id, outcome="inconclusive", reason="start-timeout: slow app")
    result = run_pipeline(scan_dir, [], options(FakeEngine({causal.finding_id: res})), descriptors=[causal])
    assert result.ok and result.verification[causal.finding_id].outcome == "inconclusive"


def test_a_missing_engine_result_becomes_inconclusive(scan_dir):
    causal = make_descriptor()
    result = run_pipeline(scan_dir, [], options(FakeEngine({})), descriptors=[causal])
    assert result.verification[causal.finding_id].outcome == "inconclusive"


def test_verify_budget_skips_the_remaining_batches(scan_dir):
    ds = [make_descriptor("pys1-%016x" % i) for i in range(1, 4)]
    engine = FakeEngine({d.finding_id: verified_result(d.finding_id) for d in ds}, delay=0.15)
    result = run_pipeline(scan_dir, [], options(engine, verify_budget_s=0.05, verify_batch_size=1), descriptors=ds)
    assert engine.verify_calls == [[ds[0].finding_id]]
    assert result.verification[ds[0].finding_id].outcome == "verified"
    for d in ds[1:]:
        assert result.verification[d.finding_id].outcome == "skipped"
        assert "budget" in result.verification[d.finding_id].reason


def test_verify_budget_cancels_an_in_flight_engine(scan_dir):
    descriptor = make_descriptor()
    seen: Dict[str, VerifyOptions] = {}

    class PollingEngine:
        def verify(self, descriptors):
            while not seen["options"].cancelled():
                time.sleep(0.005)
            raise VerificationCancelled("deadline")

    def factory(root, vopts, book, events):
        seen["options"] = vopts
        return PollingEngine()

    log = EventLog()
    result = run_pipeline(
        scan_dir,
        [],
        PipelineOptions(
            engine_factory=factory,
            runtime_check=NO_RUNTIME_CHECK,
            verify_options=VerifyOptions(runtime="local", allow_unsafe_local=True),
            verify_budget_s=0.05,
            events=log,
        ),
        descriptors=[descriptor],
    )
    assert result.verification[descriptor.finding_id].outcome == "skipped"
    assert any(event["event"] == "pipeline.verify.budget_exhausted" for event in log.events)


def test_batched_verification_has_every_batch_instrument_all_the_findings(scan_dir):
    ds = [make_descriptor("pys1-%016x" % i) for i in range(1, 4)]

    class PoolEngine(FakeEngine):
        pools: List[List[str]] = []

        def instrument_pool(self, descriptors):
            self.pools.append([d.finding_id for d in descriptors])

    engine = PoolEngine({d.finding_id: verified_result(d.finding_id) for d in ds})
    run_pipeline(scan_dir, [], options(engine, verify_budget_s=60, verify_batch_size=1), descriptors=ds)
    assert engine.pools == [[d.finding_id for d in ds]] and len(engine.verify_calls) == 3
    # one batch holds them all: nothing to share
    single = PoolEngine({d.finding_id: verified_result(d.finding_id) for d in ds})
    single.pools = []
    run_pipeline(scan_dir, [], options(single, verify_budget_s=60, verify_batch_size=10), descriptors=ds)
    assert single.pools == []


def test_batches_without_budget_make_one_engine_call(scan_dir):
    ds = [make_descriptor("pys1-%016x" % i) for i in range(1, 4)]
    engine = FakeEngine({d.finding_id: verified_result(d.finding_id) for d in ds})
    run_pipeline(scan_dir, [], options(engine, verify_batch_size=1), descriptors=ds)
    assert len(engine.verify_calls) == 1 and len(engine.verify_calls[0]) == 3


# ---- fixing (real fix engine + proof sandwich over a fake replay) --------------------------------------------------------

@pytest.fixture()
def cmdi_project(tmp_path):
    root = tmp_path / "cmdi"
    shutil.copytree(FIXTURES / "cmdi_project", root)
    return root


def cmdi_finding(root: Path, finding_id: str = "pys1-0123456789abcdef"):
    line = next(i for i, text in enumerate((root / "app.py").read_text().splitlines(), 1) if "os.system(" in text)
    descriptor = fix_descriptor("app.py", line, "os.system", finding_id=finding_id)
    verification = VerificationResult.from_dict(verified_result(finding_id).to_dict())
    verification.plan = make_plan(finding_id, file="app.py", line=line)
    return descriptor, verification


def test_verified_finding_gets_a_proven_fix_and_the_tree_is_untouched(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    engine = FakeEngine({descriptor.finding_id: verification})
    before = digests(cmdi_project)
    result = run_pipeline(cmdi_project, [], options(engine, fix=True), descriptors=[descriptor])
    fix = result.fixes[descriptor.finding_id]
    assert fix.outcome == "proven" and fix.proof_errors() == []
    assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in fix.steps)
    assert fix.operator == "shell-free-argument-execution" and "subprocess" in fix.diff
    assert digests(cmdi_project) == before                          # fixes are diffs only
    assert len(engine.replays) == 4 and not any(p.exists() for p in engine.replays)   # the 4th: fix applied again
    assert result.meta["summary"]["fixes"] == {"proven": 1} and result.meta["summary"]["fixes_proven"] == 1


def test_completed_final_replay_is_not_discarded_when_its_deadline_just_expired(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    proposal = FixEngine().propose(cmdi_project, descriptor, verification)
    assert proposal is not None
    expired = {"value": False}

    class DeadlineEngine(FakeEngine):
        def replay(self, tree, plan, finding):
            outcome = super().replay(tree, plan, finding)
            if len(self.replays) == 4:                  # the last replay: the fix applied again
                expired["value"] = True
            return outcome

    engine = DeadlineEngine({descriptor.finding_id: verification})
    cancelled = lambda: expired["value"]  # noqa: E731 - mutable test deadline
    result = prove_fix(
        cmdi_project,
        descriptor,
        verification,
        proposal,
        EngineExploitRunner(engine, cancelled=cancelled),
        FakeTests(),
        cancelled=cancelled,
    )

    assert result.outcome == "proven"
    assert [step.name for step in result.steps] == list(PROOF_SANDWICH_STEPS)
    assert all(step.passed for step in result.steps)


def test_sibling_ssrf_sinks_are_fixed_as_one_strictly_proven_bundle(cmdi_project):
    source = (cmdi_project / "app.py").read_text()
    first_id, second_id = "pys1-" + "1" * 16, "pys1-" + "2" * 16
    first_desc = fix_descriptor("app.py", source.count("\n", 0, source.index("os.system(")) + 1,
                                "os.system", family="ssrf", finding_id=first_id)
    second_desc = fix_descriptor("app.py", source.count("\n", 0, source.index("check_output(")) + 1,
                                 "subprocess.check_output", family="ssrf", finding_id=second_id)
    first_fix_desc = fix_descriptor("app.py", first_desc.line_number, "os.system", finding_id=first_id)
    second_fix_desc = fix_descriptor("app.py", second_desc.line_number, "subprocess.check_output",
                                     finding_id=second_id)
    proposals = {
        first_id: FixEngine().propose(cmdi_project, first_fix_desc),
        second_id: FixEngine().propose(cmdi_project, second_fix_desc),
    }

    class Proposals:
        def propose(self, root, descriptor, verification, book):
            return proposals[descriptor.finding_id]

    first_verification = VerificationResult.from_dict(verified_result(first_id).to_dict())
    second_verification = VerificationResult.from_dict(verified_result(second_id).to_dict())

    class SiblingSinkEngine(FakeEngine):
        markers = {first_id: "os.system(f", second_id: 'check_output("echo record-for "'}

        def replay(self, tree, plan, descriptor):
            text = (Path(tree) / "app.py").read_text()
            sink = self.markers[descriptor.finding_id] in text
            raw_effect = any(marker in text for marker in self.markers.values())
            controls = [ControlResult(name=c.name, kind=c.kind, passed=True, effect_observed=False, status=200)
                        for c in plan.controls]
            result = VerificationResult(finding_id=descriptor.finding_id,
                                        outcome="verified" if sink else "not-reproduced")
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, result.outcome, sink, result,
                                 oracle_effect=raw_effect, sink_observed=sink, controls=controls)

    engine = SiblingSinkEngine({first_id: first_verification, second_id: second_verification})
    before = digests(cmdi_project)
    result = run_pipeline(
        cmdi_project,
        [],
        options(engine, fix=True, fix_engine=Proposals()),
        descriptors=[first_desc, second_desc],
    )
    assert all(result.fixes[fid].is_proven() for fid in (first_id, second_id)), {
        fid: result.fixes[fid].to_dict() for fid in (first_id, second_id)
    }
    assert all(result.fixes[fid].operator == "combined-safe-fixes" for fid in (first_id, second_id))
    assert all("os.system(" in result.fixes[fid].diff for fid in (first_id, second_id))
    assert all("shell=True" in result.fixes[fid].diff for fid in (first_id, second_id))
    assert digests(cmdi_project) == before


def _same_source_bundle(cmdi_project, second_source_line: int):
    """A verified SSRF finding and a sibling sink in its file that was not reproduced; the sibling's source is the
    verified finding's (line 3) or another one."""
    from pyspector.findings.model import Location, SourceInfo

    source = (cmdi_project / "app.py").read_text()
    first_id, second_id = "pys1-" + "1" * 16, "pys1-" + "2" * 16
    first_line = source.count("\n", 0, source.index("os.system(")) + 1
    second_line = source.count("\n", 0, source.index("check_output(")) + 1
    first_desc = fix_descriptor("app.py", first_line, "os.system", family="ssrf", finding_id=first_id)
    second_desc = fix_descriptor("app.py", second_line, "subprocess.check_output", family="ssrf",
                                 finding_id=second_id)
    first_desc.source = SourceInfo(expression="request.json()", kind="http-json", name="url",
                                   location=Location(file="app.py", line=3, col=10))
    second_desc.source = SourceInfo(expression="request.json()", kind="http-json", name="url",
                                    location=Location(file="app.py", line=second_source_line, col=10))
    proposals = {
        first_id: FixEngine().propose(cmdi_project, fix_descriptor("app.py", first_line, "os.system",
                                                                   finding_id=first_id)),
        second_id: FixEngine().propose(cmdi_project, fix_descriptor("app.py", second_line,
                                                                    "subprocess.check_output", finding_id=second_id)),
    }

    class Proposals:
        def propose(self, root, descriptor, verification, book):
            return proposals[descriptor.finding_id]

    class OneSinkEngine(FakeEngine):
        # the replayed request reaches only the first sink (the plan never took the sibling's branch)
        def replay(self, tree, plan, descriptor):
            sink = "os.system(f" in (Path(tree) / "app.py").read_text()
            controls = [ControlResult(name=c.name, kind=c.kind, passed=True, effect_observed=False, status=200)
                        for c in plan.controls]
            result = VerificationResult(finding_id=descriptor.finding_id,
                                        outcome="verified" if sink else "not-reproduced")
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, result.outcome, sink, result,
                                 oracle_effect=sink, sink_observed=sink, controls=controls)

    engine = OneSinkEngine({
        first_id: VerificationResult.from_dict(verified_result(first_id).to_dict()),
        second_id: VerificationResult(finding_id=second_id, outcome="not-reproduced", reason="no plan reached it"),
    })
    result = run_pipeline(cmdi_project, [], options(engine, fix=True, fix_engine=Proposals()),
                          descriptors=[first_desc, second_desc])
    return result, first_id, second_id


def test_a_sibling_sink_fed_by_the_same_request_value_is_fixed_in_the_same_bundle(cmdi_project):
    """One submitted URL reached one of four fetches chosen by the text of the URL, and only the generic fetch was
    reproduced: a fix of that one alone left the URL a way around it."""
    before = digests(cmdi_project)
    result, first_id, second_id = _same_source_bundle(cmdi_project, second_source_line=3)
    fix = result.fixes[first_id]
    assert fix.is_proven(), fix.to_dict()
    assert fix.operator == "combined-safe-fixes"
    assert "os.system(" in fix.diff and "shell=True" in fix.diff          # both sinks are in the one fix
    assert second_id not in result.fixes                                  # only verified findings get a fix result
    assert digests(cmdi_project) == before


def test_a_sink_fed_by_another_request_value_stays_out_of_the_fix(cmdi_project):
    result, first_id, _second_id = _same_source_bundle(cmdi_project, second_source_line=9)
    fix = result.fixes[first_id]
    assert fix.is_proven() and fix.operator != "combined-safe-fixes"
    assert "shell=True" not in fix.diff


def test_only_verified_findings_are_fixed(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    other = make_descriptor("pys1-" + "9" * 16)
    not_reproduced = VerificationResult(finding_id=other.finding_id, outcome="not-reproduced", reason="no")
    engine = FakeEngine({descriptor.finding_id: verification, other.finding_id: not_reproduced})
    result = run_pipeline(cmdi_project, [], options(engine, fix=True), descriptors=[descriptor, other])
    assert set(result.fixes) == {descriptor.finding_id}


def test_a_verified_label_without_complete_proof_is_never_fixed(cmdi_project):
    descriptor, _ = cmdi_finding(cmdi_project)
    forged = verified_result(descriptor.finding_id, complete=False)
    result = run_pipeline(cmdi_project, [], options(FakeEngine({descriptor.finding_id: forged}), fix=True),
                          descriptors=[descriptor])
    assert result.fixes == {}


def test_no_fix_without_the_fix_option(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    result = run_pipeline(cmdi_project, [], options(FakeEngine({descriptor.finding_id: verification})),
                          descriptors=[descriptor])
    assert result.fixes == {}


def test_no_applicable_operator_yields_no_safe_fix(tmp_path):
    root = tmp_path / "unfixable"
    shutil.copytree(FIXTURES / "unfixable_project", root)
    descriptor = fix_descriptor("app.py", 6, "os.system", finding_id="pys1-" + "a" * 16)
    verification = verified_result(descriptor.finding_id)
    engine = FakeEngine({descriptor.finding_id: verification})
    result = run_pipeline(root, [], options(engine, fix=True), descriptors=[descriptor])
    fix = result.fixes[descriptor.finding_id]
    assert fix.outcome == "no-safe-fix" and fix.reason and fix.diff == "" and fix.steps == []
    assert engine.replays == []                                     # nothing to prove: no replay was run
    assert result.meta["summary"]["fixes"] == {"no-safe-fix": 1}


def test_failing_project_tests_make_the_fix_regressed(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)

    class FailingTests:
        def run(self, tree, modified_files):
            return TestOutcome(ran=True, passed=False, command="pytest", summary="1 failed", framework="pytest")

    class Baseline(FailingTests):
        calls = 0

        def run(self, tree, modified_files):
            Baseline.calls += 1
            if Baseline.calls == 1:
                return super().run(tree, modified_files)
            return TestOutcome(ran=True, passed=True, command="pytest", summary="ok", framework="pytest")

    result = run_pipeline(cmdi_project, [], options(FakeEngine({descriptor.finding_id: verification}), fix=True,
                                                     test_runner=Baseline()), descriptors=[descriptor])
    fix = result.fixes[descriptor.finding_id]
    assert fix.outcome == "regressed" and fix.steps[-1].name == "build-and-tests" and not fix.steps[-1].passed


def test_fix_engine_crash_is_contained(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)

    class Broken:
        def propose(self, *args, **kwargs):
            raise RuntimeError("operator bug")

    result = run_pipeline(cmdi_project, [], options(FakeEngine({descriptor.finding_id: verification}), fix=True,
                                                     fix_engine=Broken()), descriptors=[descriptor])
    fix = result.fixes[descriptor.finding_id]
    assert fix.outcome == "unproven" and "operator bug" in fix.reason
    assert "operator bug" in result.infrastructure_errors[0]


def test_fix_replay_cancellation_escapes_the_pipeline(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    engine = FakeEngine({descriptor.finding_id: verification})

    def cancel(*args, **kwargs):
        raise VerificationCancelled("deadline")

    engine.replay = cancel
    with pytest.raises(VerificationCancelled, match="deadline"):
        run_pipeline(cmdi_project, [], options(engine, fix=True), descriptors=[descriptor])


def test_fix_budget_exhaustion_marks_remaining_findings_not_attempted(cmdi_project):
    d1, v1 = cmdi_finding(cmdi_project, "pys1-" + "1" * 16)
    d2, v2 = cmdi_finding(cmdi_project, "pys1-" + "2" * 16)

    class Slow(FixEngine):
        def propose(self, *args, **kwargs):
            time.sleep(0.2)
            return super().propose(*args, **kwargs)

    engine = FakeEngine({d1.finding_id: v1, d2.finding_id: v2})
    result = run_pipeline(cmdi_project, [], options(engine, fix=True, fix_engine=Slow(), fix_budget_s=0.05),
                          descriptors=[d1, d2])
    assert result.fixes[d1.finding_id].outcome in ("proven", "unproven", "regressed")
    assert result.fixes[d2.finding_id].outcome == "not-attempted" and "budget" in result.fixes[d2.finding_id].reason


@pytest.mark.parametrize(("attempts", "orchestrated_attempts", "active"), [(1, 0, 0), (0, 1, 1)])
def test_fix_ai_budget_is_shared_between_verified_findings(
        cmdi_project, monkeypatch, attempts, orchestrated_attempts, active):
    from pyspector.fix.ai_fix import FixAIOptions, FixAIOutcome
    from pyspector.fix.operators.base import NoSafeFix

    d1, v1 = cmdi_finding(cmdi_project, "pys1-" + "1" * 16)
    d2, v2 = cmdi_finding(cmdi_project, "pys1-" + "2" * 16)
    budgets = []

    class Refuses:
        def propose(self, *args, **kwargs):
            return NoSafeFix("needs a different repair", "test")

    def search(root, descriptor, verification, advisor, prove, rejected, options, review_feedback=None,
               absolute_deadline=None, examples=()):       # the signature the pipeline calls
        budgets.append((options.budget_s, options.orchestrated_budget_s))
        return FixAIOutcome(result=None, rejected=list(rejected), info={"attempts": 0})

    monkeypatch.setattr("pyspector.fix.ai_fix.search", search)
    engine = FakeEngine({d1.finding_id: v1, d2.finding_id: v2})
    result = run_pipeline(
        cmdi_project, [],
        options(engine, fix=True, fix_engine=Refuses(), fix_ai=object(), fix_budget_s=100.0,
                fix_ai_options=FixAIOptions(attempts=attempts, orchestrated_attempts=orchestrated_attempts)),
        descriptors=[d1, d2],
    )

    assert len(budgets) == 2
    assert 0 < sum(budgets[0]) < sum(budgets[1]) <= 100.0
    assert budgets[0][1 - active] == budgets[1][1 - active] == 0
    assert budgets[0][active] == pytest.approx(50.0, abs=0.1)
    assert budgets[1][active] == pytest.approx(100.0, abs=0.1)
    assert {fix.outcome for fix in result.fixes.values()} == {"no-safe-fix"}


def test_per_finding_deadline_cancels_a_slow_proof_and_attempts_the_next_finding(cmdi_project):
    from pyspector.verify.sandbox.base import VerificationCancelled

    d1, v1 = cmdi_finding(cmdi_project, "pys1-" + "1" * 16)
    d2, v2 = cmdi_finding(cmdi_project, "pys1-" + "2" * 16)

    class CancellableEngine(FakeEngine):
        def __init__(self):
            super().__init__({d1.finding_id: v1, d2.finding_id: v2})
            self.options = VerifyOptions(runtime="local", allow_unsafe_local=True)

        def replay(self, tree, plan, descriptor):
            if descriptor.finding_id == d1.finding_id:
                while self.options.cancelled is None or not self.options.cancelled():
                    time.sleep(0.005)
                raise VerificationCancelled("per-finding deadline")
            return super().replay(tree, plan, descriptor)

    engine = CancellableEngine()
    log = EventLog()
    result = run_pipeline(cmdi_project, [], options(engine, fix=True, fix_budget_s=0.8, events=log),
                          descriptors=[d1, d2])

    assert result.fixes[d1.finding_id].outcome == "unproven"
    assert "per-finding fix budget" in result.fixes[d1.finding_id].reason
    assert result.fixes[d2.finding_id].outcome == "proven"
    assert engine.options.cancelled is None
    assert [e["finding_id"] for e in log.events if e["event"] == "fix.proof.cancelled"] == [d1.finding_id]


# ---- events -----------------------------------------------------------------------------------------------------

def test_events_record_phases_and_outcomes(cmdi_project):
    descriptor, verification = cmdi_finding(cmdi_project)
    log = EventLog()
    run_pipeline(cmdi_project, [],
                 options(FakeEngine({descriptor.finding_id: verification}), fix=True, events=log, fix_budget_s=10),
                 descriptors=[descriptor])
    names = [e["event"] for e in log.events]
    assert names[0] == "pipeline.start" and names[-1] == "pipeline.end"
    for expected in ("pipeline.descriptors.start", "pipeline.classified", "pipeline.fix.start", "pipeline.fix.end",
                     "fix.proof.end"):
        assert expected in names
    start = [e for e in log.events if e["event"] == "pipeline.fix.start"][0]
    end = [e for e in log.events if e["event"] == "pipeline.fix.end"][0]
    for event in (start, end):
        assert event["remaining_findings"] == 1 and 0 < event["budget_s"] <= 10
        assert 0 < event["global_remaining_s"] <= 10
    assert end["outcome"] == "proven" and end["finding_id"] == descriptor.finding_id
    assert [e for e in log.events if e["event"] == "pipeline.end"][0]["summary"]["fixes_proven"] == 1


def test_event_log_targets(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PYSPECTOR_VERIFY_PROGRESS", raising=False)
    quiet = build_event_log()
    quiet.emit("x")
    assert capsys.readouterr().err == ""
    monkeypatch.setenv("PYSPECTOR_VERIFY_PROGRESS", "1")
    loud = build_event_log()
    loud.emit("progress.test", n=1)
    assert json.loads(capsys.readouterr().err.strip())["event"] == "progress.test"
    target = tmp_path / "sub" / "events.jsonl"
    to_file = build_event_log(str(target), progress=False)
    to_file.emit("file.test")
    to_file.close()
    assert json.loads(target.read_text().strip())["event"] == "file.test"
    monkeypatch.setenv("PYSPECTOR_VERIFY_PROGRESS", "0")
    build_event_log().emit("nothing")
    assert capsys.readouterr().err == ""


def test_meta_describes_the_run(scan_dir):
    causal = make_descriptor()
    result = run_pipeline(scan_dir, [], options(FakeEngine({causal.finding_id: verified_result(causal.finding_id)})),
                          descriptors=[causal])
    meta = result.meta
    assert meta["mode"] == "strict" and meta["requested_runtime"] == "local" and meta["runtime"] == "local"
    assert meta["runtimes_used"] == ["local"] and meta["verified"] is True and meta["fix"] is False
    assert set(meta["timing"]) >= {"descriptors_s", "verify_s", "total_s"} and meta["infrastructure_errors"] == []
    assert meta["recipes"]["enabled"] is True or meta["recipes"]["enabled"] is False


# ---- helpers ---------------------------------------------------------------------------------------------------------

def test_scan_root_of_directory_and_file(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert scan_root_of(tmp_path) == tmp_path.resolve()
    assert scan_root_of(tmp_path / "a.py") == tmp_path.resolve()


def test_load_recipe_book_variants(tmp_path):
    assert load_recipe_book(False) is None
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    book = load_recipe_book(True, str(corpus))
    assert book is not None and book.include_candidates is False          # stable recipes only
    assert load_recipe_book(True) is not None


class _Engine:
    def __init__(self, outcome):
        self.outcome = outcome

    def replay(self, tree, plan, descriptor):
        return self.outcome


def test_engine_exploit_runner_judges_by_the_oracle_effect_not_the_sink():
    descriptor = make_descriptor()
    plan = make_plan(descriptor.finding_id)
    controls = [ControlResult(name="negative", kind="negative", passed=True, status=200)]
    result = VerificationResult(finding_id=descriptor.finding_id, outcome="not-reproduced")
    # the effect still happens, but NOT through the instrumented sink: a moved sink is not a fix
    moved = ReplayOutcome(descriptor.finding_id, "p", "not-reproduced", False, result, oracle_effect=True,
                          sink_observed=False, controls=controls)
    got = EngineExploitRunner(_Engine(moved)).run(Path("."), plan, descriptor)
    assert got.effect_observed is True and got.sink_observed is False and got.controls == controls and got.error is None
    blocked = ReplayOutcome(descriptor.finding_id, "p", "not-reproduced", False, result, controls=controls)
    assert EngineExploitRunner(_Engine(blocked)).run(Path("."), plan, descriptor).effect_observed is False


def test_engine_exploit_runner_reports_infrastructure_errors():
    descriptor = make_descriptor()
    result = VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive", reason="app did not start")
    failed = ReplayOutcome(descriptor.finding_id, "p", "inconclusive", False, result, error="start-timeout")
    got = EngineExploitRunner(_Engine(failed)).run(Path("."), make_plan(descriptor.finding_id), descriptor)
    assert got.error == "start-timeout: app did not start" and got.effect_observed is False


def test_engine_exploit_runner_falls_back_to_result_controls_for_old_outcomes():
    descriptor = make_descriptor()
    controls = [ControlResult(name="negative", kind="negative", passed=True)]
    result = VerificationResult(finding_id=descriptor.finding_id, outcome="verified", controls=controls)

    class Old:
        finding_id, plan_id, outcome, effect_observed, error = descriptor.finding_id, "p", "verified", True, None

        def __init__(self):
            self.result = result

    got = EngineExploitRunner(_Engine(Old())).run(Path("."), make_plan(descriptor.finding_id), descriptor)
    assert got.effect_observed is True and got.controls == controls


def test_engine_exploit_runner_asks_for_variants_only_an_engine_that_replays_them():
    descriptor = make_descriptor()
    plan = make_plan(descriptor.finding_id)
    result = VerificationResult(finding_id=descriptor.finding_id, outcome="not-reproduced")
    variant = VariantResult("absolute-path", "the path is written absolutely", "confine it", effect_observed=True)

    class VariantEngine(_Engine):
        replays_variants = True

        def __init__(self, outcome):
            super().__init__(outcome)
            self.asked: List[Any] = []

        def replay(self, tree, plan, descriptor, variants=None):
            self.asked.append(variants)
            return self.outcome

    engine = VariantEngine(ReplayOutcome(descriptor.finding_id, "p", "not-reproduced", False, result,
                                         variants=[variant]))
    runner = EngineExploitRunner(engine)
    assert runner.replays_variants is True
    got = runner.run(Path("."), plan, descriptor, variants=list(ALL_VARIANTS))
    assert engine.asked == [list(ALL_VARIANTS)] and got.variants == [variant]
    runner.run(Path("."), plan, descriptor)
    assert engine.asked[-1] is None                           # nothing asked: the plain replay
    plain = EngineExploitRunner(_Engine(engine.outcome))      # its replay takes no ``variants``
    assert plain.replays_variants is False
    assert plain.run(Path("."), plan, descriptor, variants=["absolute-path"]).variants == [variant]


def test_a_variant_check_cut_by_the_per_finding_deadline_leaves_the_fix_unproven(cmdi_project):
    """The variant replays on the patched tree run past the finding's deadline: the proof is cancelled, the fix is
    reported unproven with the budget reason - never proven without them."""
    from pyspector.verify.sandbox.base import VerificationCancelled

    descriptor, verification = cmdi_finding(cmdi_project)

    class SlowVariantEngine(FakeEngine):
        replays_variants = True

        def __init__(self):
            super().__init__({descriptor.finding_id: verification})
            self.options = VerifyOptions(runtime="local", allow_unsafe_local=True)

        def replay(self, tree, plan, finding, variants=None):
            outcome = super().replay(tree, plan, finding)
            vulnerable = outcome.oracle_effect
            if variants and vulnerable:
                outcome.variants = [VariantResult("absolute-path", "the path is written absolutely", "confine it",
                                                  effect_observed=True, bound_effect=True)]
            elif variants:
                while self.options.cancelled is None or not self.options.cancelled():
                    time.sleep(0.005)
                raise VerificationCancelled("per-finding deadline")
            return outcome

    engine = SlowVariantEngine()
    result = run_pipeline(cmdi_project, [], options(engine, fix=True, fix_budget_s=0.6), descriptors=[descriptor])
    fix = result.fixes[descriptor.finding_id]
    assert fix.outcome == "unproven" and "per-finding fix budget" in fix.reason and not fix.is_proven()


def test_high_impact_findings_are_verified_first_when_the_budget_is_short(scan_dir):
    from pyspector.verify.pipeline import impact_rank

    mkdir = make_descriptor("pys1-" + "1" * 16, family="file-operation")
    mkdir.sink.call = "os.makedirs"
    write = make_descriptor("pys1-" + "2" * 16, family="file-operation")
    write.sink.call = "open"
    sql = make_descriptor("pys1-" + "3" * 16, family="sql-injection")
    cmd = make_descriptor("pys1-" + "4" * 16, family="command-injection")
    ssrf = make_descriptor("pys1-" + "5" * 16, family="ssrf")
    redirect = make_descriptor("pys1-" + "6" * 16, family="open-redirect")
    assert [impact_rank(d) for d in (cmd, ssrf, write, redirect, sql, mkdir)] == [0, 1, 1, 2, 3, 4]
    ordered = (mkdir, sql, redirect, write, ssrf, cmd)
    engine = FakeEngine({d.finding_id: verified_result(d.finding_id) for d in ordered})
    run_pipeline(scan_dir, [], options(engine, verify_budget_s=60, verify_batch_size=1),
                 descriptors=list(ordered))
    assert engine.verify_calls == [[cmd.finding_id], [write.finding_id], [ssrf.finding_id],
                                   [redirect.finding_id], [sql.finding_id], [mkdir.finding_id]]
