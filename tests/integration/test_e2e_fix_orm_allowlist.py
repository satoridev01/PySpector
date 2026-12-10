"""End-to-end proof of the ``orm-field-allowlist`` operator through the real pipeline pieces:

``VerificationEngine`` (instrumented Flask app with a Django-style manager over sqlite3, row-order / boolean /
computed differentials, controls) -> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich, the engine's
``replay`` as the ``ExploitRunner``, the project's own tests) -> ``FixResult`` ``proven``.

Covered: ``order_by`` and ``values_list`` with an allowlist DERIVED FROM THE MODEL, ``raw()`` and
``extra(where=[...])`` parameterised; refused: a manager received as a parameter (unknowable model) and a WHOLE
request-controlled WHERE fragment; ``regressed``: a recipe allowlist that forgets the legitimate sort key.
Loopback only; the tree under test is never modified.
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
OPERATOR = "orm-field-allowlist"
ORM = dict(rule_id="ORM002", family="orm-injection", sink_family="django-queryset", verifier="orm")


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def copy_fixture(tmp_path_factory, name: str) -> Path:
    dest = tmp_path_factory.mktemp("e2e_" + name) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def _loc(rel: str, node: ast.AST) -> Location:
    return Location(file=rel, line=node.lineno, col=node.col_offset, end_line=node.end_lineno,
                    end_col=node.end_col_offset)


def ast_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str, keyword: Optional[str] = None,
                   flow: str = "direct", fid: str = "1", rel: str = "app.py") -> FindingDescriptor:
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    if keyword:
        arg_node = next(k.value for k in best.keywords if k.arg == keyword)
        argument = ArgumentInfo(keyword=keyword, expression=ast.get_source_segment(src, arg_node) or "",
                                location=_loc(rel, arg_node))
    else:
        arg_node = best.args[0]
        argument = ArgumentInfo(index=0, expression=ast.get_source_segment(src, arg_node) or "",
                                location=_loc(rel, arg_node))
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=_loc(rel, best), argument=argument),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(),
        flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-query", name=source_name),
        required_inputs=[InputSpec(name=source_name, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"], handler="h")),
        **ORM)


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, python=sys.executable,
                            oracle_wait_s=0.7, max_attempts=6,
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


def verify_all(root: Path, descriptors: List[FindingDescriptor]):
    engine = make_engine(root)
    results = engine.verify(descriptors)
    for d in descriptors:
        assert results[d.finding_id].outcome == "verified", "%s: %s" % (
            d.sink.call, results[d.finding_id].reason)
    return engine, results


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


# --------------------------------------------------------------------------------------------
# order_by / values_list: allowlist derived from the model
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def order_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_orm_order")
    d_order = ast_descriptor(root, "SINK-ORDER", call="Entry.objects.order_by", route="/entries",
                             source_name="sort", fid="1")
    d_values = ast_descriptor(root, "SINK-VALUES", call="Entry.objects.values_list", route="/entries/column",
                              source_name="field", fid="2")
    d_param = ast_descriptor(root, "SINK-PARAM", call="manager.order_by", route="/other", source_name="sort",
                             flow="wrapper-call", fid="3")
    engine, results = verify_all(root, [d_order, d_values])
    return root, engine, results, {"order": d_order, "values": d_values, "param": d_param}


def test_order_by_allowlist_is_derived_from_the_model_and_proven(order_app, tmp_path_factory):
    root, engine, results, d = order_app
    verification = results[d["order"].finding_id]
    proposal = FixEngine().propose(root, d["order"], verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    added = "\n".join(l for l in proposal.diff.splitlines() if l.startswith("+"))
    assert 'Entry.objects.order_by(_allowed_field(sort, ("id", "rowid", "title"), True))' in added
    assert "def _allowed_field(" in added and "model Entry" in " ".join(proposal.notes)
    assert_proven(prove(root, d["order"], engine, verification, proposal, tmp_path_factory.mktemp("w")), proposal)


def test_values_list_allowlist_is_derived_from_the_model_and_proven(order_app, tmp_path_factory):
    root, engine, results, d = order_app
    verification = results[d["values"].finding_id]
    proposal = FixEngine().propose(root, d["values"], verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    added = "\n".join(l for l in proposal.diff.splitlines() if l.startswith("+"))
    assert 'Entry.objects.values_list(_allowed_field(field, ("id", "rowid", "title")))' in added
    assert_proven(prove(root, d["values"], engine, verification, proposal, tmp_path_factory.mktemp("w")), proposal)


def test_recipe_allowlist_that_forgets_the_legitimate_key_is_regressed(order_app, tmp_path_factory):
    root, engine, results, d = order_app
    verification = results[d["order"].finding_id]
    proposal = FixEngine().propose(root, d["order"], verification, Recipes({"allowed": ["title"]}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert '("title")' not in proposal.diff and '("title",)' in proposal.diff
    result = prove(root, d["order"], engine, verification, proposal, tmp_path_factory.mktemp("w"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "controls-preserved" and not result.steps[-1].passed


def test_manager_received_as_a_parameter_is_refused(order_app):
    root, _engine, _results, d = order_app
    refusal = FixEngine().propose(root, d["param"], None)
    assert isinstance(refusal, NoSafeFix) and "function parameter" in refusal.reason
    assert FixEngine.no_safe_fix_result(d["param"], refusal).outcome == "no-safe-fix"
    # ... but an explicit allowlist from a recipe makes it fixable
    assert isinstance(FixEngine().propose(root, d["param"], None, Recipes({"allowed": ["id", "title"]})), FixProposal)


# --------------------------------------------------------------------------------------------
# raw() / extra(where=...): parameterised
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def raw_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_orm_raw")
    d_raw = ast_descriptor(root, "SINK-RAW", call="Entry.objects.raw", route="/entries/search",
                           source_name="title", flow="percent", fid="4")
    d_built = ast_descriptor(root, "SINK-EXTRA-BUILT", call="Entry.objects.extra", route="/entries/by-title",
                             source_name="title", keyword="where", flow="percent", fid="5")
    d_whole = ast_descriptor(root, "SINK-EXTRA-WHOLE", call="Entry.objects.extra", route="/entries/filter",
                             source_name="where", keyword="where", fid="6")
    engine, results = verify_all(root, [d_raw, d_built, d_whole])
    return root, engine, results, {"raw": d_raw, "built": d_built, "whole": d_whole}


@pytest.mark.parametrize("which,expected", [
    ("raw", 'Entry.objects.raw("SELECT id, title FROM entries WHERE title = %s", [str(title)])'),
    ("built", 'Entry.objects.extra(where=["title = %s"], params=[str(title)])'),
])
def test_raw_and_extra_where_are_parameterised_and_proven(raw_app, which, expected, tmp_path_factory):
    root, engine, results, d = raw_app
    verification = results[d[which].finding_id]
    proposal = FixEngine().propose(root, d[which], verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert expected in "\n".join(l for l in proposal.diff.splitlines() if l.startswith("+"))
    assert_proven(prove(root, d[which], engine, verification, proposal, tmp_path_factory.mktemp("w")), proposal)


def test_whole_request_controlled_where_fragment_is_refused(raw_app):
    root, _engine, results, d = raw_app
    refusal = FixEngine().propose(root, d["whole"], results[d["whole"].finding_id])
    assert isinstance(refusal, NoSafeFix) and "whole WHERE fragment" in refusal.reason
    assert FixEngine.no_safe_fix_result(d["whole"], refusal).outcome == "no-safe-fix"


# --------------------------------------------------------------------------------------------
# the REAL scanner's descriptors (no sandbox): the findings it reports are fixable
# --------------------------------------------------------------------------------------------

def _scan(root: Path):
    import json
    import warnings

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings.enrich import descriptors_from_issues

    code = (root / "app.py").read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []},
                           [{"file_path": "app.py", "content": code, "ast_json": ast_json}]))
    if not any(getattr(i, "semantic_json", None) for i in issues):
        pytest.skip("the Rust core does not populate Issue.semantic_json")
    return [d for d in descriptors_from_issues(issues, str(root)) if d.family == "orm-injection"]


def test_real_scanner_findings_are_fixed(tmp_path):
    root = tmp_path / "scan" / "fix_orm_order"
    shutil.copytree(FIXTURES / "fix_orm_order", root)
    found = _scan(root)
    assert [d.sink.call for d in found] == ["Entry.objects.order_by", "Entry.objects.values_list"]
    proposals = [FixEngine().propose(root, d, None) for d in found]
    assert all(isinstance(p, FixProposal) and p.operator == OPERATOR for p in proposals), proposals
    assert '_allowed_field(sort, ("id", "rowid", "title"), True)' in proposals[0].diff
    assert '_allowed_field(field, ("id", "rowid", "title"))' in proposals[1].diff

    root = tmp_path / "scan" / "fix_orm_raw"
    shutil.copytree(FIXTURES / "fix_orm_raw", root)
    found = _scan(root)
    assert [d.sink.call for d in found] == ["Entry.objects.raw"]
    proposal = FixEngine().propose(root, found[0], None)
    assert isinstance(proposal, FixProposal) and 'raw("SELECT id, title FROM entries WHERE title = %s", [str(title)])' \
        in proposal.diff
