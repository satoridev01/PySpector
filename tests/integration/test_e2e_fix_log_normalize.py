"""End-to-end proof of the ``normalize-log-crlf`` operator through the real pipeline pieces:

``VerificationEngine`` (instrumented Flask app in the local sandbox, forged-record ``log-stream`` oracle, controls)
-> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich, the engine's ``replay`` as the ``ExploitRunner``) ->
``FixResult`` ``proven``.

Covered: a %-argument, a concatenated message and an f-string on a named logger, in
the ``escape`` mode (default), the ``strip`` mode and the ``repr`` mode; ``regressed``: a logging filter that needs
the structured (non-string) argument.  Loopback only; the tree under test is never modified.
"""
from __future__ import annotations

import ast
import hashlib
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
    TraceStep,
)
from pyspector.fix.engine import FixCandidate, FixEngine, FixProposal  # noqa: E402
from pyspector.fix.models import PROOF_SANDWICH_STEPS  # noqa: E402
from pyspector.fix.operators.base import NoSafeFix  # noqa: E402
from pyspector.fix.proof import prove_fix  # noqa: E402
from pyspector.fix.tests_runner import TestsRunner  # noqa: E402
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.pipeline import EngineExploitRunner  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
OPERATOR = "normalize-log-crlf"
LOG = dict(rule_id="LOG741", family="log-injection", sink_family="logging", verifier="log")


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def copy_fixture(tmp_path_factory, name: str) -> Path:
    dest = tmp_path_factory.mktemp("e2e_" + name) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def ast_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str, arg_index: Optional[int],
                   methods=("GET",), encoding: str = "query", flow: str = "direct", fid: str = "1",
                   rel: str = "app.py", trace_names=()) -> FindingDescriptor:
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    arg_node = best.args[arg_index] if arg_index is not None else best.func
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=ArgumentInfo(index=arg_index, expression=ast.get_source_segment(src, arg_node) or "")),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(),
        flow_shape=flow, request_encoding=encoding,
        source=SourceInfo(expression="request.args.get('%s')" % source_name,
                          kind="http-form" if encoding == "form" else "http-query", name=source_name),
        required_inputs=[InputSpec(name=source_name, location=encoding, role="tainted", required=True)],
        trace=[TraceStep(kind="assign", location=Location(file=rel, line=best.lineno), expression=n)
               for n in trace_names],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=list(methods), handler="h")),
        **LOG)


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, python=sys.executable,
                            oracle_wait_s=0.7, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    return VerificationEngine(root, options)


def digests(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
            and ".pyspector_cache" not in p.parts}


class Recipes:
    def __init__(self, params: Dict[str, Any]) -> None:
        self.params = params

    def fix_candidates(self, descriptor: FindingDescriptor) -> List[FixCandidate]:
        return [FixCandidate(operator=OPERATOR, params=self.params, recipe_id="rcp-test", maturity="stable")]


def verify_one(root: Path, descriptor: FindingDescriptor):
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    assert verification.oracle.kind == "log-stream"
    return engine, verification


def prove(root: Path, descriptor, engine, verification, proposal, work: Path):
    before = digests(root)
    work.mkdir(parents=True, exist_ok=True)
    result = prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(engine), TestsRunner(),
                       work_dir=work)
    assert digests(root) == before, "the proof must never modify the project tree"
    assert list(work.iterdir()) == [], "every temporary tree must be removed"
    return result


def assert_proven(result, proposal) -> None:
    assert result.outcome == "proven", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in result.steps)
    assert result.is_proven() and result.proof_errors() == []
    assert result.operator == OPERATOR and result.diff == proposal.diff
    assert result.benign_status is not None and 200 <= result.benign_status < 400


def added_lines(proposal) -> str:
    return "\n".join(l for l in proposal.diff.splitlines() if l.startswith("+"))


CASES = [
    # marker, call, route, source, arg_index, methods, encoding, flow, expected fragment of the fixed line
    ("SINK-PERCENT", "logging.info", "/login", "user", 1, ("POST",), "form", "direct",
     'logging.info("login attempt for user %s", _log_safe(user))'),
    ("SINK-CONCAT", "logging.warning", "/search", "q", 0, ("GET",), "query", "concat",
     'logging.warning("search query: " + _log_safe(q))'),
    ("SINK-FSTRING", "audit.error", "/note", "actor", 0, ("GET",), "query", "f-string",
     'audit.error(f"note written by {_log_safe(actor)}")'),
]


@pytest.mark.parametrize("marker,call,route,source,arg_index,methods,encoding,flow,expected", CASES,
                         ids=["percent-arg", "concat", "fstring"])
def test_forged_record_is_verified_normalised_and_proven(tmp_path_factory, marker, call, route, source, arg_index,
                                                         methods, encoding, flow, expected):
    root = copy_fixture(tmp_path_factory, "fix_log_basic")
    descriptor = ast_descriptor(root, marker, call=call, route=route, source_name=source, arg_index=arg_index,
                                methods=methods, encoding=encoding, flow=flow)
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    added = added_lines(proposal)
    assert expected in added and "def _log_safe(value):" in added and "pyspector" not in added
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


@pytest.mark.parametrize("mode,fragment", [
    ("strip", 'logging.warning("search query: " + _log_strip(q))'),
])
def test_other_modes_are_proven(tmp_path_factory, mode, fragment):
    root = copy_fixture(tmp_path_factory, "fix_log_basic")
    descriptor = ast_descriptor(root, "SINK-CONCAT", call="logging.warning", route="/search", source_name="q",
                                arg_index=0, flow="concat")
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification, Recipes({"mode": mode}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert fragment in added_lines(proposal)
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


def test_repr_mode_formats_percent_arguments_with_r(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_log_basic")
    descriptor = ast_descriptor(root, "SINK-PERCENT", call="logging.info", route="/login", source_name="user",
                                arg_index=1, methods=("POST",), encoding="form")
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification, Recipes({"mode": "repr"}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert 'logging.info("login attempt for user %r", user)' in added_lines(proposal)
    assert "def _log_" not in proposal.diff                # repr mode needs no injected helper
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


# --------------------------------------------------------------------------------------------
# regressed: the filter needs the structured argument
# --------------------------------------------------------------------------------------------

def test_filter_that_needs_the_structured_argument_is_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_log_filter")
    descriptor = ast_descriptor(root, "SINK-PRINCIPAL", call="audit.info", route="/login", source_name="user",
                                arg_index=1, methods=("POST",), encoding="form",
                                trace_names=("principal",))
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert 'audit.info("login attempt for %s", _log_safe(principal))' in added_lines(proposal)
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "controls-preserved" and not result.steps[-1].passed
    assert result.proof_errors()


def test_structured_keyword_fields_are_refused(tmp_path_factory):
    root = tmp_path_factory.mktemp("kw") / "proj"
    root.mkdir()
    (root / "app.py").write_text(
        "import logging\n\nlog = logging.getLogger('x')\n\n\ndef handler(user):\n"
        "    log.info('login', user=user)\n", encoding="utf-8")
    d = ast_descriptor(root, "log.info", call="log.info", route="/x", source_name="user", arg_index=0)
    refusal = FixEngine().propose(root, d, None)
    assert isinstance(refusal, NoSafeFix) and "structured keyword field" in refusal.reason


# --------------------------------------------------------------------------------------------
# the REAL scanner's descriptor (no sandbox): the finding it reports is fixable
# --------------------------------------------------------------------------------------------

def test_real_scanner_finding_is_fixed(tmp_path):
    import json
    import warnings

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings.enrich import descriptors_from_issues

    root = tmp_path / "scan" / "fix_log_basic"
    shutil.copytree(FIXTURES / "fix_log_basic", root)
    code = (root / "app.py").read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []},
                           [{"file_path": "app.py", "content": code, "ast_json": ast_json}]))
    if not any(getattr(i, "semantic_json", None) for i in issues):
        pytest.skip("the Rust core does not populate Issue.semantic_json")
    found = [d for d in descriptors_from_issues(issues, str(root)) if d.family == "log-injection"]
    assert found and found[0].verifier == "log"
    proposal = FixEngine().propose(root, found[0], None)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR
    assert 'logging.info("login attempt for user %s", _log_safe(user))' in added_lines(proposal)
