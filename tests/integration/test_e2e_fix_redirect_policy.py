"""End-to-end proof for ``redirect-destination-policy``: Flask fixture -> ``VerificationEngine`` (real adapter + real
``LocalSandbox``, per-run oracle inspecting the ``Location`` header) -> ``FixEngine`` proposes the operator ->
``prove_fix`` (the six-step sandwich, the project's own pytest suite included) with the engine's replay as the
``ExploitRunner``.

* ``fix_redirect_next``      whole target from ``next`` (+ project tests)   -> same-site policy        -> ``proven``
* ``fix_redirect_allowlist`` ``"https://" + host`` + ``ALLOWED_REDIRECT_HOSTS`` -> host allowlist       -> ``proven``
* ``fix_redirect_authority`` ``"https://" + host``, no allowlist anywhere  -> contract not inferable   -> ``no-safe-fix``
* ``fix_redirect_partner``   absolute partner redirects are legitimate (project checks) -> ``regressed``

Loopback only; no external network.
"""
from __future__ import annotations

import ast
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("flask")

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
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.operators.base import NoSafeFix
from pyspector.fix.proof import ReplayOutcome as ProofOutcome, prove_fix
from pyspector.fix.tests_runner import HostExecutor, TestsRunner
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import EngineExploitRunner
from pyspector.verify.sandbox.limits import ResourceLimits

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
OPERATOR = "redirect-destination-policy"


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


def ast_descriptor(root: Path, marker: str, *, route: str, param: str, flow: str, expression: str,
                   rel: str = "app.py") -> FindingDescriptor:
    """A descriptor built from the AST: the ``redirect`` call on the line containing ``marker``; the source is
    the query parameter ``param``; ``expression`` is the source text of the dangerous argument."""
    text = (root / rel).read_text(encoding="utf-8")
    line = line_of(root, rel, marker)
    node = None
    for n in ast.walk(ast.parse(text)):
        if isinstance(n, ast.Call) and n.lineno == line and isinstance(n.func, ast.Name) and n.func.id == "redirect":
            node = n
    assert node is not None, "redirect call not found on line %d" % line
    arg = node.args[0]
    loc = Location(file=rel, line=line, col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset)
    arg_loc = Location(file=rel, line=arg.lineno, col=arg.col_offset, end_line=arg.end_lineno,
                       end_col=arg.end_col_offset)
    return FindingDescriptor(
        finding_id="pys1-%016x" % (abs(hash((rel, line, param))) % (1 << 64)), fingerprint="f" * 40,
        rule_id="OPEN_REDIRECT001", family="open-redirect", sink_family="redirect", classification="causal",
        sink=SinkInfo(call="redirect", location=loc,
                      argument=ArgumentInfo(index=0, expression=expression, location=arg_loc)),
        verifier="redirect", file_path=rel, line_number=line, code=text.split("\n")[line - 1].strip(),
        flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % param, kind="http-query", name=param),
        required_inputs=[InputSpec(name=param, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"])),
    )


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=1.0,
                            max_attempts=8,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    return VerificationEngine(root, options)


class ReplayRunner:
    """``fix.proof.ExploitRunner`` backed by ``VerificationEngine.replay`` (judged by the oracle effect)."""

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


def write_project_tests(root: Path, body: str) -> None:
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_app.py").write_text(
        "import os\nimport sys\n\nsys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
        "from app import app\n\n\n" + body, encoding="utf-8")


def verify_and_propose(root: Path, descriptor: FindingDescriptor):
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    assert verification.is_verified() and not verification.proof_errors()
    assert verification.oracle is not None and verification.oracle.kind == "redirect-location"
    return engine, verification, FixEngine().propose(root, descriptor, verification)


def prove(root: Path, descriptor: FindingDescriptor, engine, verification, proposal: FixProposal, work: Path):
    """The proof through the production runner, which also replays the exploit's other spellings."""
    work.mkdir(parents=True, exist_ok=True)
    tests = TestsRunner(HostExecutor(allow_host=True), python=sys.executable, timeout_s=120)
    return prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(engine), tests, work_dir=work)


def blocked_variants(result) -> list:
    """The other spellings of the exploit the original tree served; each was replayed after the fix and blocked."""
    reproduced = [v["variant"] for v in result.steps[0].data["variants"] if v["effect_observed"]]
    blocked = result.steps[3].data["variants"]
    assert [v["variant"] for v in blocked] == reproduced and not any(v["effect_observed"] for v in blocked)
    return reproduced


def assert_proven(result) -> list:
    """Proven, against the reproduced request and each other spelling the original served; returns those."""
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS)
    assert all(s.passed for s in result.steps) and not result.proof_errors()
    assert result.benign_status is not None and 300 <= result.benign_status < 400
    assert result.operator == OPERATOR and result.diff
    assert result.steps[-1].data["reapplied"] is True
    return blocked_variants(result)


NEXT_TESTS = '''def test_default_goes_home():
    response = app.test_client().get("/go")
    assert response.status_code == 302 and response.headers["Location"] == "/"


def test_relative_target_is_followed():
    response = app.test_client().get("/go?next=/home")
    assert response.headers["Location"] == "/home"
'''


# --------------------------------------------------------------------------------------------
# same-site policy: the whole target is the request value
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def nxt(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_redirect_next")
    write_project_tests(root, NEXT_TESTS)
    descriptor = ast_descriptor(root, "return redirect(", route="/go", param="next", flow="direct",
                                expression="target")
    engine, verification, proposal = verify_and_propose(root, descriptor)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_next")


def test_next_fix_proposes_the_same_site_policy(nxt):
    _root, _d, _engine, _verification, proposal, _work = nxt
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert "return redirect(_safe_redirect_target(target, own_host=request.host))" in proposal.diff
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_next_fix_is_proven_with_the_projects_own_tests(nxt):
    root, descriptor, engine, verification, proposal, work = nxt
    before = (root / "app.py").read_bytes()
    result = prove(root, descriptor, engine, verification, proposal, work)
    # the handler sends the target as given: a scheme-relative, an https and a user-information target leave the app
    # as well, and the same-site policy refuses each of them
    assert {"protocol-relative", "absolute-https", "userinfo"} <= set(assert_proven(result))
    tests_step = result.steps[2]
    assert tests_step.data.get("framework") == "pytest" and tests_step.data.get("passed") is True
    assert (root / "app.py").read_bytes() == before
    assert list(work.iterdir()) == []


def test_next_fixed_tree_blocks_the_exploit_in_a_real_sandbox(nxt, tmp_path):
    root, descriptor, engine, verification, proposal, _work = nxt
    fixed = tmp_path / "fixed"
    shutil.copytree(root, fixed, ignore=shutil.ignore_patterns("__pycache__"))
    proposal.apply_to(fixed)
    after = ReplayRunner(engine).run(fixed, verification.plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert any(c.kind == "legitimate" and c.passed for c in after.controls)
    again = ReplayRunner(engine).run(root, verification.plan, descriptor)
    assert again.error is None and again.effect_observed is True


# --------------------------------------------------------------------------------------------
# allowlist policy: scheme + attacker host, ALLOWED_REDIRECT_HOSTS visible
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def allowlist(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_redirect_allowlist")
    descriptor = ast_descriptor(root, "return redirect(", route="/go", param="host", flow="concat",
                                expression='"https://" + host')
    engine, verification, proposal = verify_and_propose(root, descriptor)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_allowlist")


def test_allowlist_fix_uses_the_visible_constant(allowlist):
    _root, _d, _engine, _verification, proposal, _work = allowlist
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert ('return redirect(_safe_redirect_target("https://" + host, allowed_hosts=ALLOWED_REDIRECT_HOSTS, '
            'own_host=request.host))') in proposal.diff
    assert "module constant ALLOWED_REDIRECT_HOSTS" in " ".join(proposal.notes)


def test_allowlist_fix_is_proven_by_the_sandwich(allowlist):
    root, descriptor, engine, verification, proposal, work = allowlist
    # the attacker writes only the host: its user-information spelling is replayed and refused too
    assert assert_proven(prove(root, descriptor, engine, verification, proposal, work)) == ["userinfo"]


# --------------------------------------------------------------------------------------------
# contract not inferable -> refused
# --------------------------------------------------------------------------------------------

def test_attacker_host_without_any_allowlist_is_refused(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_redirect_authority")
    descriptor = ast_descriptor(root, "return redirect(", route="/go", param="host", flow="concat",
                                expression='"https://" + host')
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    refusal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(refusal, NoSafeFix) and "contract cannot be inferred" in refusal.reason
    result = FixEngine.no_safe_fix_result(descriptor, refusal)
    assert result.outcome == "no-safe-fix" and result.operator == OPERATOR


# --------------------------------------------------------------------------------------------
# legitimate behaviour broken -> regressed
# --------------------------------------------------------------------------------------------

def test_fix_that_breaks_the_projects_own_tests_is_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_redirect_partner")
    write_project_tests(root, 'def test_partner_redirect_is_followed():\n'
                              '    response = app.test_client().get("/go?next=https://partner.example/home")\n'
                              '    assert response.headers["Location"] == "https://partner.example/home"\n')
    descriptor = ast_descriptor(root, "return redirect(", route="/go", param="next", flow="direct",
                                expression="target")
    engine, verification, proposal = verify_and_propose(root, descriptor)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    work = tmp_path_factory.mktemp("work_partner")
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "tests fail after the fix" in result.reason
    names = [s.name for s in result.steps]
    assert names[-1] == "build-and-tests" and not result.steps[-1].passed
    assert result.proof_errors()
