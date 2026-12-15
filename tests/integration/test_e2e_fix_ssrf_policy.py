"""End-to-end proof for ``ssrf-destination-policy``: Flask fixture -> ``VerificationEngine`` (real adapter + real
``LocalSandbox``, instrumented app, per-run oracle) -> ``FixEngine`` proposes the operator -> ``prove_fix`` (the
six-step sandwich) with the engine's replay as the ``ExploitRunner``.

* ``fix_ssrf_preview``   (requests, no allowlist anywhere)      -> public-address policy -> ``proven``
* ``fix_ssrf_allowlist`` (urllib, ``ALLOWED_HOSTS`` constant)   -> host-allowlist policy  -> ``proven``
* ``fix_ssrf_strict``    (an error escapes the handler)         -> the legitimate control breaks -> ``regressed``
* ``fix_ssrf_private``   (the function's own default is local)  -> the operator refuses -> ``no-safe-fix``

Loopback only (the oracle listens on 127.0.0.1); no external network.  The fix is also checked structurally:
the diff applies to a tree, the helper is injected, the app no longer calls the oracle, and the original
exploit still works on the untouched tree.
"""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("flask")
pytest.importorskip("requests")

from pyspector.findings.model import (
    ArgumentInfo,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    RouteContext,
    SinkInfo,
    SourceInfo,
)
from pyspector.fix.engine import FixCandidate, FixEngine, FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.operators.base import NoSafeFix
from pyspector.fix.proof import ReplayOutcome as ProofOutcome, prove_fix
from pyspector.fix.tests_runner import HostExecutor, TestsRunner
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import EngineExploitRunner
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
OPERATOR = "ssrf-destination-policy"


# --------------------------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------------------------

def copy_fixture(tmp_path_factory, name: str) -> Path:
    root = tmp_path_factory.mktemp("e2e_" + name) / "proj"
    shutil.copytree(FIXTURES / name, root, ignore=shutil.ignore_patterns("__pycache__"))
    return root


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text(encoding="utf-8").split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError("marker %r not found in %s" % (marker, rel))


def ast_descriptor(root: Path, marker: str, call: str, *, route: str, param: str, rel: str = "app.py"
                   ) -> FindingDescriptor:
    """A descriptor built from the AST: the call named ``call`` on the line containing ``marker``; the source
    is the query parameter ``param`` and flows directly into the call's first argument."""
    text = (root / rel).read_text(encoding="utf-8")
    line = line_of(root, rel, marker)
    last = call.rsplit(".", 1)[-1]
    node = None
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call) and n.lineno == line:
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            if name == last and (node is None or n.col_offset < node.col_offset):
                node = n
    assert node is not None, "call %r not found on line %d" % (call, line)
    arg = node.args[0]
    loc = Location(file=rel, line=line, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset)
    arg_loc = Location(file=rel, line=arg.lineno, col=arg.col_offset, end_line=arg.end_lineno,
                       end_col=arg.end_col_offset)
    return FindingDescriptor(
        finding_id="pys1-%016x" % (abs(hash((rel, line, call, param))) % (1 << 64)), fingerprint="f" * 40,
        rule_id="SSRF_001", family="ssrf", sink_family="http-client", classification="causal",
        sink=SinkInfo(call=call, location=loc,
                      argument=ArgumentInfo(index=0, expression=param, location=arg_loc)),
        verifier="ssrf", file_path=rel, line_number=line, code=text.split("\n")[line - 1].strip(),
        flow_shape="direct", request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % param, kind="http-query", name=param),
        required_inputs=[InputSpec(name=param, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"])),
    )


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=1.5,
                            max_attempts=8,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    return VerificationEngine(root, options)


class ReplayRunner:
    """``fix.proof.ExploitRunner`` backed by ``VerificationEngine.replay`` (the oracle *effect* is judged, not
    sink binding, so a fix that removes the sink cannot look blocked by accident)."""

    def __init__(self, engine: VerificationEngine) -> None:
        self.engine = engine

    def run(self, tree: Path, plan: Any, descriptor: FindingDescriptor) -> ProofOutcome:
        outcome = self.engine.replay(tree, plan, descriptor)
        if outcome.error:
            return ProofOutcome(effect_observed=False, error="%s: %s" % (outcome.error, outcome.result.reason))
        controls = list(outcome.controls or outcome.result.controls)
        return ProofOutcome(effect_observed=bool(outcome.oracle_effect), sink_observed=bool(outcome.sink_observed),
                            controls=controls)


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def verify_and_fix(root: Path, descriptor: FindingDescriptor, work: Path):
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    assert verification.is_verified() and not verification.proof_errors()
    proposal = FixEngine().propose(root, descriptor, verification)
    return engine, verification, proposal


def prove(root: Path, descriptor: FindingDescriptor, engine, verification, proposal: FixProposal, work: Path):
    """The proof through the production runner, which also replays the exploit's other spellings."""
    work.mkdir(parents=True, exist_ok=True)
    tests = TestsRunner(HostExecutor(allow_host=True), python=sys.executable, timeout_s=120)
    return prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(engine), tests, work_dir=work)


def blocked_variants(result) -> list:
    """The other spellings of the exploit the original tree followed; each was replayed after the fix and blocked."""
    reproduced = [v["variant"] for v in result.steps[0].data["variants"] if v["effect_observed"]]
    blocked = result.steps[3].data["variants"]
    assert [v["variant"] for v in blocked] == reproduced and not any(v["effect_observed"] for v in blocked)
    return reproduced


def assert_proven(result) -> list:
    """Proven, against the reproduced request and each other spelling the original followed; returns those."""
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS)
    assert all(s.passed for s in result.steps) and not result.proof_errors()
    assert result.benign_status is not None and 200 <= result.benign_status < 400
    assert result.operator == OPERATOR and result.diff
    assert result.steps[-1].data["reapplied"] is True
    return blocked_variants(result)


def apply_to_copy(root: Path, proposal: FixProposal, dest: Path) -> Path:
    shutil.copytree(root, dest, ignore=shutil.ignore_patterns("__pycache__"))
    proposal.apply_to(dest)
    return dest


# --------------------------------------------------------------------------------------------
# public-address policy (requests)
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def preview(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_ssrf_preview")
    descriptor = ast_descriptor(root, "requests.get(", "requests.get", route="/preview", param="url")
    work = tmp_path_factory.mktemp("work_preview")
    engine, verification, proposal = verify_and_fix(root, descriptor, work)
    return root, descriptor, engine, verification, proposal, work


def test_preview_is_verified_with_the_oracle_callback(preview):
    _root, _d, _engine, verification, _proposal, _work = preview
    assert verification.oracle is not None and verification.oracle.kind == "http-callback"
    assert verification.sink_observation.matched_planned_sink and verification.sink_observation.carries_canary


def test_preview_fix_proposes_the_public_address_policy(preview):
    _root, _d, _engine, _verification, proposal, _work = preview
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    # a requests call goes through one session that checks every hop and pins it to the checked address
    assert "_public_http().get(url, timeout=3)" in proposal.diff and "def _public_http(" in proposal.diff
    assert "public addresses only" in " ".join(proposal.notes)
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_preview_fix_is_proven_by_the_sandwich(preview, tmp_path):
    root, descriptor, engine, verification, proposal, work = preview
    before = (root / "app.py").read_bytes()
    result = prove(root, descriptor, engine, verification, proposal, work)
    # requests also follows the loopback oracle written with user information and as one decimal or hexadecimal
    # number; the public-address policy refuses each spelling
    assert {"userinfo", "decimal-ip", "hex-ip"} <= set(assert_proven(result))
    assert (root / "app.py").read_bytes() == before          # the user's tree is untouched
    assert list(work.iterdir()) == []                        # every temp tree is removed


def test_preview_fixed_tree_blocks_the_exploit_in_a_real_sandbox(preview, tmp_path):
    root, descriptor, engine, verification, proposal, _work = preview
    plan = verification.plan
    fixed = apply_to_copy(root, proposal, tmp_path / "fixed")
    after = ReplayRunner(engine).run(fixed, plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert any(c.kind == "legitimate" and c.passed for c in after.controls)
    before = ReplayRunner(engine).run(root, plan, descriptor)
    assert before.error is None and before.effect_observed is True


class Recipes:
    """A recipe provider that selects this operator with typed parameters (recipes never carry code)."""

    def __init__(self, params: dict) -> None:
        self.params = params

    def fix_candidates(self, descriptor: FindingDescriptor):
        return [FixCandidate(operator=OPERATOR, params=self.params, recipe_id="recipe-ssrf-test", maturity="stable")]


def test_recipe_selected_allowlist_is_proven_too(preview):
    root, descriptor, engine, verification, _native, work = preview
    proposal = FixEngine().propose(root, descriptor, verification, Recipes({"allowed_hosts": ["example.com"]}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.recipe is not None and proposal.recipe.id == "recipe-ssrf-test"
    assert proposal.params["allowed_hosts"] == ["example.com"] and 'allowed_hosts=("example.com",)' in proposal.diff
    assert_proven(prove(root, descriptor, engine, verification, proposal, work))


def test_a_policy_that_still_allows_the_oracle_host_is_NOT_proven(preview, monkeypatch):
    """False-proof negative: allowlisting the loopback host the oracle listens on leaves the exploit working, so
    the sandwich must stop at ``exploit-blocked`` (``unproven``), never report ``proven``.

    The semantic recipe-parameter policy now refuses a bare loopback host (see test_review_fix), so it is disabled
    here: this test is about the soundness of the PROOF, whatever policy a (hypothetical) recipe selects."""
    from pyspector.fix import param_policy

    root, descriptor, engine, verification, _native, work = preview
    bare = FixEngine().propose(root, descriptor, verification, Recipes({"allowed_hosts": ["127.0.0.1"]}))
    assert isinstance(bare, FixProposal) and bare.recipe is None       # refused as a recipe parameter
    monkeypatch.setattr(param_policy, "host_problem", lambda *a, **k: None)
    proposal = FixEngine().propose(root, descriptor, verification, Recipes({"allowed_hosts": ["127.0.0.1"]}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.recipe is not None
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert result.outcome == "unproven", "%s: %s" % (result.outcome, result.reason)
    assert "still produces the effect" in result.reason
    assert [s.name for s in result.steps][-1] == "exploit-blocked" and not result.steps[-1].passed
    assert result.proof_errors()


# --------------------------------------------------------------------------------------------
# allowlist policy (urllib, visible ALLOWED_HOSTS)
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def allowlist(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_ssrf_allowlist")
    descriptor = ast_descriptor(root, "urllib.request.urlopen(", "urllib.request.urlopen", route="/fetch",
                                param="url")
    work = tmp_path_factory.mktemp("work_allowlist")
    engine, verification, proposal = verify_and_fix(root, descriptor, work)
    return root, descriptor, engine, verification, proposal, work


def test_allowlist_fix_uses_the_visible_constant(allowlist):
    _root, _d, _engine, _verification, proposal, _work = allowlist
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR
    assert "_safe_urlopen(url, timeout=3, allowed_hosts=ALLOWED_HOSTS)" in proposal.diff
    assert "module constant ALLOWED_HOSTS" in " ".join(proposal.notes)


def test_allowlist_fix_is_proven_by_the_sandwich(allowlist):
    root, descriptor, engine, verification, proposal, work = allowlist
    # urlopen follows the decimal and hexadecimal spellings of the loopback oracle; the allowlist refuses both
    assert {"decimal-ip", "hex-ip"} <= set(assert_proven(prove(root, descriptor, engine, verification, proposal,
                                                                work)))


# --------------------------------------------------------------------------------------------
# the sandbox's internal destination is not held against the fix
# --------------------------------------------------------------------------------------------

def test_a_fix_is_not_held_to_the_sandboxs_internal_destination(tmp_path_factory):
    # offline the only destination the app reaches is the internal oracle, which the legitimate control fetches; a
    # correct destination policy refuses it (here as an unhandled error), so that control is recorded, not required
    root = copy_fixture(tmp_path_factory, "fix_ssrf_strict")
    descriptor = ast_descriptor(root, "requests.get(", "requests.get", route="/preview", param="url")
    work = tmp_path_factory.mktemp("work_strict")
    engine, verification, proposal = verify_and_fix(root, descriptor, work)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    internal = [c for c in verification.plan.controls if c.kind == "legitimate" and not c.preserve]
    assert len(internal) == 1 and internal[0].name == "legitimate"
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS) and not result.proof_errors()
    assert result.benign_status == 500                       # recorded: the refused URL escapes as a server error


# --------------------------------------------------------------------------------------------
# contract requires private targets -> refused
# --------------------------------------------------------------------------------------------

def test_function_that_polls_a_local_endpoint_is_refused(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_ssrf_private")
    descriptor = ast_descriptor(root, "requests.get(", "requests.get", route="/poll", param="url")
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    refusal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(refusal, NoSafeFix)
    assert "private destination" in refusal.reason and "localhost" in refusal.reason
    result = FixEngine.no_safe_fix_result(descriptor, refusal)
    assert result.outcome == "no-safe-fix" and result.operator == OPERATOR
