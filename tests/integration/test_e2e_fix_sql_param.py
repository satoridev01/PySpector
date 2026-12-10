"""End-to-end proof of the ``parameterized-sql-query`` operator through the real pipeline pieces:

``VerificationEngine`` (instrumented Flask app in the local sandbox, sqlite file, boolean/order differential,
controls) -> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich with the engine's ``replay`` as the
``ExploitRunner`` and the project's own tests through ``TestsRunner``) -> ``FixResult`` ``proven``.

Also: an interpolated ORDER BY key is refused without an allowlist (``no-safe-fix``), proven with a recipe
allowlist that covers the legitimate sort keys, and ``regressed`` when the allowlist forgets the legitimate key;
a fix that breaks the project's own tests is ``regressed``.  Loopback only; the tree under test is never modified.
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
OPERATOR = "parameterized-sql-query"
SQL = dict(rule_id="PY101", family="sql-injection", sink_family="db-execute", verifier="sql")


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def copy_fixture(tmp_path_factory, name: str) -> Path:
    dest = tmp_path_factory.mktemp("e2e_" + name) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def ast_descriptor(root: Path, marker: str, *, call: str, route: str, source_name: str, flow: str = "concat",
                   fid: str = "1", rel: str = "app.py") -> FindingDescriptor:
    src = (root / rel).read_text(encoding="utf-8")
    line = next(i for i, text in enumerate(src.split("\n"), 1) if marker in text)
    best = None
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno \
                and ast.unparse(node.func).replace(" ", "") == call.replace(" ", ""):
            if best is None or node.lineno >= best.lineno:
                best = node
    assert best is not None, "call %s not found at line %d" % (call, line)
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=ArgumentInfo(index=0, expression=ast.get_source_segment(src, best.args[0]) or "")),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(),
        flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-query", name=source_name),
        required_inputs=[InputSpec(name=source_name, location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["GET"], handler="h")),
        **SQL)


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
    """A one-recipe provider: operator id + typed parameters, nothing else."""

    def __init__(self, params: Dict[str, Any]) -> None:
        self.params = params

    def fix_candidates(self, descriptor: FindingDescriptor) -> List[FixCandidate]:
        return [FixCandidate(operator=OPERATOR, params=self.params, recipe_id="rcp-test", maturity="stable")]


def verify_one(root: Path, descriptor: FindingDescriptor):
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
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


# --------------------------------------------------------------------------------------------
# value slots: verified -> fixed -> proven
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("marker,call,route,name,flow,expected", [
    ("SINK-CONCAT", "cur.execute", "/users", "name", "concat",
     'cur.execute("SELECT id, name FROM users WHERE name = ?", (name,))'),
    ("SINK-FSTRING", "conn.execute", "/by-email", "email", "f-string",
     'conn.execute("SELECT id, name FROM users WHERE email = ? ORDER BY id", (str(email),))'),
])
def test_value_slot_is_verified_fixed_and_proven(tmp_path_factory, marker, call, route, name, flow, expected):
    root = copy_fixture(tmp_path_factory, "fix_sql_users")
    descriptor = ast_descriptor(root, marker, call=call, route=route, source_name=name, flow=flow)
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert expected in "\n".join(l for l in proposal.diff.splitlines() if l.startswith("+"))
    assert "? placeholders" in " ".join(proposal.notes)
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work"))
    assert_proven(result, proposal)
    assert result.benign_status == 200


def test_fixed_app_answers_benign_requests_identically_and_blocks_the_payload(tmp_path_factory):
    """Apply the proven diff to a private copy and talk to the real Flask app through its test client."""
    root = copy_fixture(tmp_path_factory, "fix_sql_users")
    descriptor = ast_descriptor(root, "SINK-CONCAT", call="cur.execute", route="/users", source_name="name")
    _engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    copy = tmp_path_factory.mktemp("patched") / "app"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache", "*.db"))
    proposal.apply_to(copy)

    import importlib.util
    spec = importlib.util.spec_from_file_location("fix_sql_users_patched", str(copy / "app.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules["fix_sql_users_patched"] = module
    try:
        spec.loader.exec_module(module)                                  # type: ignore[union-attr]
        client = module.app.test_client()
        assert [r["name"] for r in client.get("/users?name=alice").get_json()] == ["alice"]
        assert client.get("/users?name=nobody").get_json() == []
        for payload in ("x' OR '1'='1", "alice' --", "' UNION SELECT 1, 'pwned' --"):
            assert client.get("/users", query_string={"name": payload}).get_json() == [], payload
    finally:
        sys.modules.pop("fix_sql_users_patched", None)


# --------------------------------------------------------------------------------------------
# identifiers: refused / allowlisted / regressed
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def order_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_sql_order")
    descriptor = ast_descriptor(root, "SINK-ORDER", call="get_db().execute", route="/items", source_name="sort",
                                flow="f-string")
    engine, verification = verify_one(root, descriptor)
    return root, descriptor, engine, verification


def test_interpolated_order_by_without_allowlist_is_refused(order_app):
    root, descriptor, _engine, _verification = order_app
    refusal = FixEngine().propose(root, descriptor, None)
    assert isinstance(refusal, NoSafeFix) and "ORDER BY" in refusal.reason and "identifier_allowlist" in refusal.reason
    result = FixEngine.no_safe_fix_result(descriptor, refusal)
    assert result.outcome == "no-safe-fix" and result.operator == OPERATOR


def test_order_by_with_a_recipe_allowlist_is_proven(order_app, tmp_path_factory):
    root, descriptor, engine, verification = order_app
    recipes = Recipes({"identifier_allowlist": ["id", "rowid", "title"]})
    proposal = FixEngine().propose(root, descriptor, verification, recipes)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.recipe is not None and proposal.recipe.id == "rcp-test"
    assert '_allowed_identifier(sort, ("id", "rowid", "title"))' in proposal.diff
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


def test_allowlist_that_forgets_the_legitimate_key_is_regressed(order_app, tmp_path_factory):
    root, descriptor, engine, verification = order_app
    proposal = FixEngine().propose(root, descriptor, verification, Recipes({"identifier_allowlist": ["title"]}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "controls-preserved" and not result.steps[-1].passed
    assert "controls broke after the fix" in result.reason and result.proof_errors()


def test_fix_that_breaks_the_projects_own_tests_is_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_sql_users")
    (root / "test_wildcards.py").write_text(
        "from app import app\n\n\n"
        "def test_users_by_name_pattern_is_supported():\n"
        "    # legacy contract: the name parameter may carry a SQL fragment\n"
        "    names = [r['name'] for r in app.test_client().get(\"/users?name=alice' OR name='bob\").get_json()]\n"
        "    assert names == ['alice', 'bob']\n", encoding="utf-8")
    descriptor = ast_descriptor(root, "SINK-CONCAT", call="cur.execute", route="/users", source_name="name")
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "build-and-tests" and not result.steps[-1].passed


# --------------------------------------------------------------------------------------------
# the REAL scanner's descriptors (no sandbox): the findings it reports are fixable
# --------------------------------------------------------------------------------------------

def test_real_scanner_findings_are_fixed(tmp_path):
    import json
    import warnings

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings.enrich import descriptors_from_issues

    root = tmp_path / "scan" / "fix_sql_users"
    shutil.copytree(FIXTURES / "fix_sql_users", root)
    code = (root / "app.py").read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []},
                           [{"file_path": "app.py", "content": code, "ast_json": ast_json}]))
    if not any(getattr(i, "semantic_json", None) for i in issues):
        pytest.skip("the Rust core does not populate Issue.semantic_json")
    found = [d for d in descriptors_from_issues(issues, str(root)) if d.family == "sql-injection"]
    assert [d.sink.call for d in found] == ["cur.execute", "conn.execute"]
    for d in found:
        proposal = FixEngine().propose(root, d, None)
        assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
        assert proposal.operator == OPERATOR and "?" in proposal.diff
    # a real descriptor for the ORDER BY key: refused (identifier), fixed with a recipe allowlist
    root2 = tmp_path / "scan" / "fix_sql_order"
    shutil.copytree(FIXTURES / "fix_sql_order", root2)
    code2 = (root2 / "app.py").read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ast_json2 = json.dumps(ast.parse(code2), cls=AstEncoder)
    issues2 = list(run_scan(str(root2), get_default_rules(), {"exclude": []},
                            [{"file_path": "app.py", "content": code2, "ast_json": ast_json2}]))
    order = [d for d in descriptors_from_issues(issues2, str(root2)) if d.family == "sql-injection"]
    assert len(order) == 1
    assert isinstance(FixEngine().propose(root2, order[0], None), NoSafeFix)
    proposal = FixEngine().propose(root2, order[0], None, Recipes({"identifier_allowlist": ["id", "title"]}))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
