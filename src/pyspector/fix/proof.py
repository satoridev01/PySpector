"""The proof sandwich: a fix is ``proven`` only after all six steps pass, in order, on tree copies.

    1. ``reproduce-original``      the exploit plan reproduces the effect (and the controls behave) on a
                                   copy of the vulnerable tree; the plan's bypass variants (the same attack
                                   with its value written the other ways its family knows, see
                                   ``FamilyVerifier.bypass_variants``) are replayed there too
    2. ``apply-codemod``           the proposal is applied to a second copy
    3. ``build-and-tests``         the project's own build/tests pass (a project without tests is
                                   recorded as ``no_tests`` and never blocks; failing tests block)
    4. ``exploit-blocked``         the same plan no longer produces the effect on the patched copy, and
                                   neither does any variant that reproduced on the vulnerable copy
    5. ``controls-preserved``      the negative and legitimate controls still behave (``benign_status``)
    6. ``restore-and-reproduce``   the vulnerable files are restored on the patched copy (bytes verified)
                                   and the exploit reproduces again; the fix is then applied again and the
                                   exploit is blocked again - proving the change, not luck or state, blocked it

Bypass variants
    A fix commonly blocks only the spelling that reproduced (rejects ``..`` while an absolute path reads the
    same file; rejects ``//`` while ``https://`` still leaves the app; rejects one host name while the private
    address it stands for still answers).  A variant whose effect the vulnerable copy shows (or that could not
    be checked there) must be blocked on the patched copy; one that still works there fails step 4 with the way
    it is written and what a complete fix does (the reason the AI fix lane and the peer review read), and one
    that cannot be checked there (no answer, not replayed) leaves the fix unproven - never silently passed.
    Variants are replayed in the sandbox of the same replay, so they add requests, not sandbox starts; the
    proof's ``cancelled`` budget covers them like every other replay.  The step names stay the six of
    :data:`~pyspector.fix.models.PROOF_SANDWICH_STEPS` (the v2 report schema, the recipe gates and the
    attestations key on them): the variant checks and the re-application are recorded in the ``detail`` and
    ``data`` of steps 1, 4 and 6.

Invariants
    * The user's tree is never touched (and verified untouched in step 6); every temp tree is removed in
      ``finally``; an exception from a runner/test-runner is a failed step, never a crash.
    * Steps run strictly in order and stop at the first failure; the remaining steps are *absent* (not
      recorded as passed) so :meth:`FixResult.proof_errors` reports them missing.
    * ``outcome == 'proven'`` is set only when ``proof_errors()`` is empty.  Failure semantics:
      ``regressed`` when the fix blocked the exploit-or-tests but broke the project (failing tests that
      passed on the original tree, a broken legitimate/negative control); ``unproven`` for everything
      else (cannot reproduce, runner error, timeouts, exploit still works, restore mismatch).
    * The runner/test-runner are protocols: the engine's replay and the sandboxed test executor satisfy
      them; tests use fakes.

Python 3.9 compatible.
"""
from __future__ import annotations

import dataclasses
import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple, Union, runtime_checkable

from pyspector.findings.model import FindingDescriptor
from pyspector.fix.engine import FixProposal
from pyspector.fix.models import FixResult, ProofStep
from pyspector.fix.tests_runner import TestOutcome, TestRunnerProtocol
from pyspector.fix.treecopy import TreeCopy, file_digests
from pyspector.telemetry import EventLog
from pyspector.verify.models import ALL_VARIANTS, ControlResult, ControlSpec, ExploitPlan, VariantResult
from pyspector.verify.models import VerificationResult, _uninformative_legitimate


@dataclass
class ReplayOutcome:
    """What one replay of an :class:`ExploitPlan` on one tree observed."""

    effect_observed: bool
    sink_observed: bool = False
    controls: List[ControlResult] = field(default_factory=list)
    error: Optional[str] = None            # infrastructure failure (cannot build/start/run)
    #: The effect bound to the planned sink (``None`` = the runner does not distinguish; use ``effect_observed``).
    #: ``effect_observed`` is the oracle's raw verdict, which is what a *patched* tree is judged by.
    bound_effect: Optional[bool] = None
    #: The bypass variants replayed with the plan, when the runner was asked for them.
    variants: List[VariantResult] = field(default_factory=list)


@runtime_checkable
class ExploitRunner(Protocol):
    """Replays a plan on a tree.  A runner whose ``replays_variants`` is true also takes ``variants=`` (the variant
    ids to replay with the plan in the same sandbox, ``ALL_VARIANTS`` for every one) and reports them in
    ``ReplayOutcome.variants``; any other runner is called without it and no variant is checked."""

    def run(self, tree: Path, plan: ExploitPlan, descriptor: FindingDescriptor) -> ReplayOutcome: ...


#: Test names that exercise an attack, and names that assert a protection (never excused).
#: Names of a project's tests that exercise an attack, as runs met them (``test_payloads.py``,
#: ``test_traversal_returns_secret``); a test that only loads ``sqlite3`` is normal use.
_ASSERTS_ATTACK = re.compile(r"payload|traversal", re.I)
_ASSERTS_PROTECTION = re.compile(r"prevent|protect|block|safe|reject|deny|denied|sanitiz|escape|valid|forbid|refus|"
                                 r"secure|guard|mitigat|fixed|patch|not_vulnerable|is_not", re.I)


def _same_call_to_a_missing_program(before: Any, after: Any) -> bool:
    """Both answers say the program is not installed, and the request asked the system for the same program and
    arguments both times."""
    call = getattr(after, "exec_call", None)
    program = getattr(after, "missing_program", None)
    return bool(call and program and getattr(before, "exec_call", None) == call
                and getattr(before, "missing_program", None) == program and os.path.basename(call[0]) == program)


def controls_error(outcome: ReplayOutcome, plan: ExploitPlan) -> Optional[str]:
    """Why the controls of ``outcome`` are not acceptable (``None`` when they are)."""
    by_name = {c.name: c for c in outcome.controls}
    for spec in plan.controls:
        if spec.name not in by_name:
            return "control %r was not evaluated" % spec.name
    if not any(c.kind == "negative" for c in outcome.controls):
        return "no negative control was evaluated"
    informational = {s.name for s in plan.controls if not getattr(s, "preserve", True)}
    for c in outcome.controls:
        if c.kind == "negative" and c.effect_observed:
            return "negative control %r produced the effect" % c.name
        if c.name in informational:
            continue                    # a correct fix may change its answer (``ControlSpec.preserve``)
        if not c.passed and not _uninformative_legitimate(c):
            # a legitimate sample the app refuses as invalid input is uninformative; step 5 still requires the fix
            # to leave its answer unchanged (fingerprint), so a fix cannot hide behind it
            return "%s control %r did not behave normally%s" % (c.kind, c.name, (": " + c.detail) if c.detail else "")
    return None


class _Failed(Exception):
    def __init__(self, outcome: str, detail: str, data: Optional[Dict[str, object]] = None) -> None:
        super().__init__(detail)
        self.outcome = outcome
        self.detail = detail
        self.data = data or {}


def _safe_run(runner: ExploitRunner, tree: Path, plan: ExploitPlan, descriptor: FindingDescriptor,
              variants: Sequence[str] = ()) -> ReplayOutcome:
    try:
        if variants and getattr(runner, "replays_variants", False) is True:
            return runner.run(tree, plan, descriptor, variants=list(variants))  # type: ignore[call-arg]
        return runner.run(tree, plan, descriptor)
    except Exception as exc:  # a runner crash is an infrastructure failure, not a verdict
        return ReplayOutcome(effect_observed=False, error="%s: %s" % (type(exc).__name__, exc))


def _variant_record(variant: VariantResult) -> Dict[str, object]:
    """How a replayed variant is recorded in a step's ``data``: its id, how its value is written and what the oracle
    saw - never the value (the sandbox's hosts and tokens stay out of the report)."""
    record: Dict[str, object] = {"variant": variant.variant_id, "spelling": variant.label,
                                 "effect_observed": variant.effect_observed}
    if variant.error:
        record["error"] = variant.error
    return record


def _spellings(variants: Sequence[VariantResult]) -> str:
    return ", ".join(v.variant_id for v in variants)


def _copy_exclude(runner: Any, root: Path, descriptor: FindingDescriptor, files: Sequence[str]) -> List[str]:
    """The paths the runner's application leaves out of its sandbox copies (an Odoo tree's translation catalogs), for
    the proof's own copies of ``root``; a path holding a file the fix changes stays in.  ``[]`` for a runner without
    ``copy_exclude``."""
    find = getattr(runner, "copy_exclude", None)
    if not callable(find):
        return []
    try:
        paths = [str(p).replace("\\", "/").strip("/") for p in (find(root, descriptor) or [])]
    except Exception:
        return []
    changed = [str(f).replace("\\", "/").lstrip("/") for f in files or ()]
    return [p for p in paths if p and not any(f == p or f.startswith(p + "/") for f in changed)]


def prove_fix(
    project_root: Union[str, Path],
    descriptor: FindingDescriptor,
    verification: Optional[VerificationResult],
    proposal: FixProposal,
    runner: ExploitRunner,
    tests: TestRunnerProtocol,
    events: Optional[EventLog] = None,
    controls: Optional[Sequence[ControlSpec]] = None,
    work_dir: Optional[Union[str, Path]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> FixResult:
    """Run the six-step sandwich; the result is ``proven`` only when :meth:`FixResult.proof_errors` is empty.

    ``controls`` are extra benign (legitimate/negative) controls appended to the verified plan.
    """
    result = proposal.fix_result("unproven", "")
    started = time.monotonic()
    plan = verification.plan if verification is not None else None
    if plan is None:
        result.reason = "no verified exploit plan to prove the fix against"
        return result
    if controls:
        plan = dataclasses.replace(plan, controls=list(plan.controls) + list(controls))
    root = Path(project_root)

    def check_cancelled() -> None:
        if cancelled is not None and cancelled():
            from pyspector.verify.sandbox.base import VerificationCancelled

            raise VerificationCancelled("fix proof budget exhausted")

    def emit(event: str, **fields: Any) -> None:
        if events is not None:
            events.emit(event, finding_id=descriptor.finding_id, operator=proposal.operator, **fields)

    def record(name: str, fn: Callable[[], Tuple[str, Dict[str, object]]]) -> None:
        check_cancelled()
        t0 = time.monotonic()
        emit("fix.proof.step.start", step=name)
        try:
            detail, data = fn()
        except _Failed as exc:
            dur = time.monotonic() - t0
            result.steps.append(ProofStep(name=name, passed=False, detail=exc.detail, data=dict(exc.data), duration_s=round(dur, 6)))
            result.timing[name] = round(dur, 6)
            result.outcome = exc.outcome
            result.reason = "%s: %s" % (name, exc.detail)
            emit("fix.proof.step.end", step=name, passed=False, detail=exc.detail)
            raise
        dur = time.monotonic() - t0
        result.steps.append(ProofStep(name=name, passed=True, detail=detail, data=data, duration_s=round(dur, 6)))
        result.timing[name] = round(dur, 6)
        emit("fix.proof.step.end", step=name, passed=True, detail=detail)

    state: Dict[str, object] = {}
    exclude = _copy_exclude(runner, root, descriptor, proposal.files)
    try:
        with TreeCopy(root, parent=work_dir, exclude=exclude) as vulnerable, \
                TreeCopy(root, parent=work_dir, exclude=exclude) as patched:
            files = list(proposal.files)

            def step1() -> Tuple[str, Dict[str, object]]:
                out = _safe_run(runner, vulnerable.path, plan, descriptor, ALL_VARIANTS)
                if out.error:
                    raise _Failed("unproven", "cannot reproduce the original exploit: %s" % out.error)
                if not out.effect_observed or out.bound_effect is False:
                    raise _Failed("unproven", "the original exploit did not reproduce on the vulnerable tree")
                err = controls_error(out, plan)
                if err:
                    raise _Failed("unproven", "controls misbehave on the vulnerable tree: %s" % err)
                state["fingerprints"] = {c.name: c.fingerprint for c in out.controls
                                         if c.kind == "legitimate" and getattr(c, "fingerprint", None)}
                state["statuses"] = {c.name: c.status for c in out.controls
                                     if c.kind == "legitimate" and isinstance(c.status, int)}
                state["controls"] = {c.name: c for c in out.controls if c.kind == "legitimate"}
                # a variant the vulnerable tree serves, or one it could not be checked on, must be blocked by the fix
                required = [v for v in out.variants if v.effect_observed or v.error]
                state["variants"] = required
                detail = "effect reproduced; controls behave"
                reproduced = [v for v in out.variants if v.effect_observed]
                if reproduced:
                    detail += "; %d other spelling(s) of the attack reproduce too (%s)" % (len(reproduced),
                                                                                      _spellings(reproduced))
                return detail, {"sink_observed": out.sink_observed, "controls": len(out.controls),
                                "variants": [_variant_record(v) for v in out.variants]}

            def step2() -> Tuple[str, Dict[str, object]]:
                try:
                    proposal.apply_to(patched.path)
                except Exception as exc:
                    raise _Failed("unproven", "cannot apply the codemod: %s: %s" % (type(exc).__name__, exc))
                return "applied to %d file(s)" % len(files), {"files": files}

            def step3() -> Tuple[str, Dict[str, object]]:
                try:
                    outcome: TestOutcome = tests.run(patched.path, files)
                except Exception as exc:
                    raise _Failed("unproven", "the test runner crashed: %s: %s" % (type(exc).__name__, exc))
                data: Dict[str, object] = {
                    "command": outcome.command, "summary": outcome.summary, "no_tests": outcome.no_tests,
                    "passed": outcome.passed, "framework": getattr(outcome, "framework", ""),
                }
                data["tests_detected"] = bool(getattr(outcome, "tests_detected", False))
                if getattr(outcome, "inconclusive", False):
                    raise _Failed("unproven", "the project's tests exist but could not be run (%s): the fix is "
                                  "not proven" % outcome.summary, data)
                if outcome.timed_out:
                    raise _Failed("unproven", "build/tests timed out (inconclusive)", data)
                if not outcome.compile_ok:
                    raise _Failed("unproven", "a modified file does not compile: %s" % outcome.summary, data)
                if outcome.passed is False:
                    try:
                        baseline = tests.run(vulnerable.path, [])
                    except Exception:
                        baseline = None
                    asserting = [t for t in getattr(outcome, "failed", []) or []
                                 if _ASSERTS_ATTACK.search(t) and not _ASSERTS_PROTECTION.search(t)]
                    if baseline is not None and baseline.passed is True and asserting and \
                            len(asserting) == len(outcome.failed):
                        # the only tests the fix breaks pass on the vulnerable tree because they exercise the attack
                        # (an intentionally vulnerable app's payload tests): blocking it is the point of the fix
                        data["vulnerability_tests"] = asserting
                        return ("the only tests that fail after the fix assert the vulnerability itself (%s; "
                                "recorded): %s" % (", ".join(asserting[:3]), outcome.summary)), data
                    if baseline is not None and (baseline.passed is False or baseline.timed_out):
                        # the suite fails (or cannot even be installed) on the untouched tree as well, so it says
                        # nothing about the patch: recorded, and the proof rests on the modified files compiling and
                        # on steps 4-6 (exploit blocked, controls unchanged, exploit back after restoring)
                        data["baseline_failing"] = True
                        return ("the project's tests already fail before the fix (recorded, no regression "
                                "evidence either way): %s" % outcome.summary), data
                    raise _Failed("regressed", "the project's tests fail after the fix: %s" % outcome.summary, data)
                if outcome.no_tests:
                    return "no tests found (recorded); modified files build", data
                return "tests passed: %s" % outcome.summary, data

            def step4() -> Tuple[str, Dict[str, object]]:
                required = list(state.get("variants") or [])
                out = _safe_run(runner, patched.path, plan, descriptor, [v.variant_id for v in required])
                state["after"] = out
                if out.error:
                    raise _Failed("unproven", "cannot replay the exploit on the patched tree: %s" % out.error)
                if out.effect_observed:
                    raise _Failed("unproven", "the exploit still produces the effect after the fix",
                                  {"sink_observed": out.sink_observed})
                replayed = {v.variant_id: v for v in out.variants}
                records = [_variant_record(v) for v in out.variants]
                for wanted in required:
                    got = replayed.get(wanted.variant_id)
                    data: Dict[str, object] = {"variant": wanted.variant_id, "variants": records}
                    if got is not None and got.effect_observed:
                        # the reproduced request is blocked, so the sink is not where the fix fell short: no top-level
                        # ``sink_observed``, which would send an SSRF fix to the sibling-sink bundle
                        raise _Failed("unproven", "the fix stops the reproduced request, but the attack still works "
                                      "when %s: %s" % (wanted.label, wanted.advice), data)
                    if got is None or got.error:
                        raise _Failed("unproven", "the fix stops the reproduced request, but whether it also stops "
                                      "the attack when %s could not be checked on the patched tree (%s), so it is "
                                      "not proven" % (wanted.label, got.error if got is not None
                                                      else "the variant was not replayed"), data)
                detail = "the exploit no longer produces the effect"
                if required:
                    detail += "; neither does any other spelling that reproduced (%s)" % _spellings(required)
                return detail, {"sink_observed": out.sink_observed, "variants": records}

            def step5() -> Tuple[str, Dict[str, object]]:
                out = state["after"]
                assert isinstance(out, ReplayOutcome)
                err = controls_error(out, plan)
                if err:
                    raise _Failed("regressed", "controls broke after the fix: %s" % err,
                                  {"controls": [c.to_dict() for c in out.controls]})
                before = state.get("fingerprints") or {}
                statuses = state.get("statuses") or {}
                originals = state.get("controls") or {}
                informational = {s.name for s in plan.controls if not getattr(s, "preserve", True)}
                notes: List[str] = []
                for c in out.controls:
                    if c.name in informational:
                        continue
                    was = before.get(c.name) if c.kind == "legitimate" else None
                    now = getattr(c, "fingerprint", None)
                    if was and now and was != now and _same_call_to_a_missing_program(originals.get(c.name), c):
                        # the program is not installed here, so each version reports that in its own words; the
                        # request asks the system for the same program and arguments, which is the app's behaviour
                        notes.append("the legitimate control %r asks the system to run the same %s before and after "
                                     "the fix (%r is not installed in this environment)"
                                     % (c.name, " ".join(c.exec_call or []), c.missing_program))
                        continue
                    if was and now and was != now:
                        raise _Failed("regressed", "the legitimate control %r answers differently after the fix "
                                      "(status/content type/body changed)" % c.name,
                                      {"controls": [x.to_dict() for x in out.controls]})
                    old_status = statuses.get(c.name) if c.kind == "legitimate" else None
                    if isinstance(old_status, int) and isinstance(c.status, int) and old_status != c.status:
                        raise _Failed("regressed", "the legitimate control %r changed HTTP status after the fix "
                                      "(%d to %d)" % (c.name, old_status, c.status),
                                      {"controls": [x.to_dict() for x in out.controls]})
                legit = [c for c in out.controls if c.kind == "legitimate" and c.status is not None]
                if legit:
                    result.benign_status = legit[0].status
                return "; ".join(["negative and legitimate controls behave"] + notes), {"controls": len(out.controls)}

            def step6() -> Tuple[str, Dict[str, object]]:
                try:
                    proposal.restore(patched.path)
                except Exception as exc:
                    raise _Failed("unproven", "cannot restore the vulnerable files: %s: %s" % (type(exc).__name__, exc))
                restored = file_digests(patched.path, proposal.originals)
                if restored != proposal.original_digests():
                    raise _Failed("unproven", "the restored tree does not match the original files")
                if file_digests(root, proposal.originals) != proposal.original_digests():
                    raise _Failed("unproven", "the project tree changed during the proof")
                out = _safe_run(runner, patched.path, plan, descriptor)
                if out.error:
                    raise _Failed("unproven", "cannot replay the exploit on the restored tree: %s" % out.error)
                if not out.effect_observed or out.bound_effect is False:
                    raise _Failed("unproven", "the exploit did not reproduce again on the restored vulnerable tree")
                # causality, not chronology (JSSpector re-applies too): state the earlier replays left behind could
                # have stopped the exploit, so the fix applied again must stop it again
                try:
                    proposal.apply_to(patched.path)
                except Exception as exc:
                    raise _Failed("unproven", "cannot apply the fix again after the restore: %s: %s"
                                  % (type(exc).__name__, exc))
                expected = {rel: hashlib.sha256(data).hexdigest() for rel, data in proposal.new_contents.items()}
                if file_digests(patched.path, proposal.new_contents) != expected:
                    raise _Failed("unproven", "the tree with the fix applied again does not match the fix")
                again = _safe_run(runner, patched.path, plan, descriptor)
                if again.error:
                    raise _Failed("unproven", "cannot replay the exploit with the fix applied again: %s" % again.error)
                if again.effect_observed:
                    raise _Failed("unproven", "the exploit reproduces once the fix is applied again: what blocked it "
                                  "before was not the change", {"reapplied": True})
                return ("restored; the exploit reproduces again; with the fix applied again it is blocked again",
                        {"sink_observed": out.sink_observed, "reapplied": True})

            try:
                record("reproduce-original", step1)
                record("apply-codemod", step2)
                record("build-and-tests", step3)
                record("exploit-blocked", step4)
                record("controls-preserved", step5)
                record("restore-and-reproduce", step6)
            except _Failed:
                return _finish(result, started, emit)
    except Exception as exc:  # copy/cleanup failures are infrastructure problems
        result.outcome = "unproven"
        result.reason = "proof infrastructure failure: %s: %s" % (type(exc).__name__, exc)
        return _finish(result, started, emit)
    result.outcome = "proven"
    result.reason = ""
    errors = result.proof_errors()
    if errors:
        result.outcome = "unproven"
        result.reason = "; ".join(errors)
    return _finish(result, started, emit)


def _finish(result: FixResult, started: float, emit: Callable[..., Any]) -> FixResult:
    result.timing["total"] = round(time.monotonic() - started, 6)
    if result.outcome == "proven" and result.proof_errors():
        result.outcome = "unproven"
    emit("fix.proof.end", outcome=result.outcome, reason=result.reason)
    return result
