"""End-to-end proof of the ``framework-password-hashing`` operator through the real pipeline pieces:

``VerificationEngine`` (instrumented Flask app in the local sandbox, ``stored-value`` oracle over the app's sqlite
file / its own dump route, controls) -> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich, the engine's
``replay`` as the ``ExploitRunner``) -> ``FixResult`` ``proven``.

Covered: ``Model.objects.create(password=...)``, a literal ``INSERT`` with a bound password, ``obj.password = x;
obj.save()``; refused: a module that also compares the plaintext on login; ``regressed``: a legacy short credential
column (the hash does not fit).  Loopback only; the tree under test is never modified.
"""
from __future__ import annotations

import ast
import hashlib
import shutil
import sqlite3
import sys
from pathlib import Path
from typing import Dict, Optional

import pytest

pytest.importorskip("flask")

from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)
from pyspector.fix.engine import FixEngine, FixProposal  # noqa: E402
from pyspector.fix.models import PROOF_SANDWICH_STEPS  # noqa: E402
from pyspector.fix.operators.base import NoSafeFix  # noqa: E402
from pyspector.fix.proof import prove_fix  # noqa: E402
from pyspector.fix.tests_runner import TestsRunner  # noqa: E402
from pyspector.verify.engine import VerificationEngine  # noqa: E402
from pyspector.verify.options import VerifyOptions  # noqa: E402
from pyspector.verify.pipeline import EngineExploitRunner  # noqa: E402
from pyspector.verify.sandbox.limits import ResourceLimits  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"
OPERATOR = "framework-password-hashing"
PW = dict(rule_id="PLAIN_PWD001", family="plaintext-password", sink_family="orm-create", verifier="password",
          request_encoding="form")


@pytest.fixture(autouse=True)
def _disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def copy_fixture(tmp_path_factory, name: str) -> Path:
    dest = tmp_path_factory.mktemp("e2e_" + name) / name
    shutil.copytree(FIXTURES / name, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def ast_descriptor(root: Path, marker: str, *, call: str, route: str, keyword: Optional[str] = "password",
                   arg_index: Optional[int] = None, fid: str = "1", rel: str = "app.py") -> FindingDescriptor:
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
        arg = ArgumentInfo(keyword=keyword, expression=ast.get_source_segment(src, arg_node) or "")
    elif arg_index is not None:
        arg_node = best.args[arg_index]
        arg = ArgumentInfo(index=arg_index, expression=ast.get_source_segment(src, arg_node) or "")
    else:
        arg = ArgumentInfo(expression=ast.get_source_segment(src, best.func.value) or "", receiver=True)
    return FindingDescriptor(
        finding_id="pys1-" + fid.rjust(16, "0"), fingerprint="f" * 40, classification="causal",
        sink=SinkInfo(call=call, location=Location(file=rel, line=best.lineno, col=best.col_offset,
                                                   end_line=best.end_lineno, end_col=best.end_col_offset),
                      argument=arg),
        file_path=rel, line_number=best.lineno, code=src.split("\n")[best.lineno - 1].strip(), flow_shape="direct",
        source=SourceInfo(expression="request.form['password']", kind="http-form", name="password"),
        required_inputs=[InputSpec(name="password", location="form", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route, methods=["POST"], handler="h")),
        **PW)


def make_engine(root: Path) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, python=sys.executable,
                            oracle_wait_s=0.7, max_attempts=4,
                            limits=ResourceLimits(build_timeout_s=60, start_timeout_s=30, request_timeout_s=10))
    return VerificationEngine(root, options)


def digests(root: Path) -> Dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts
            and ".pyspector_cache" not in p.parts}


def verify_one(root: Path, descriptor: FindingDescriptor):
    engine = make_engine(root)
    verification = engine.verify([descriptor])[descriptor.finding_id]
    assert verification.outcome == "verified", "%s: %s" % (verification.outcome, verification.reason)
    assert verification.oracle.kind == "stored-value"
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


# --------------------------------------------------------------------------------------------
# verified -> fixed -> proven
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("marker,call,route,keyword,arg_index,expected", [
    ("SINK-CREATE", "User.objects.create", "/register", "password", None,
     'User.objects.create(username=username, password=generate_password_hash(request.form["password"]))'),
    ("SINK-SQL", "conn.execute", "/register-sql", None, 1,
     'conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, generate_password_hash(password)))'),
])
def test_plaintext_store_is_verified_hashed_and_proven(tmp_path_factory, marker, call, route, keyword, arg_index,
                                                       expected):
    root = copy_fixture(tmp_path_factory, "fix_password_register")
    descriptor = ast_descriptor(root, marker, call=call, route=route, keyword=keyword, arg_index=arg_index)
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    added = added_lines(proposal)
    assert expected in added and "+from werkzeug.security import generate_password_hash" in added
    assert "check_password_hash" in " ".join(proposal.notes)
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


def test_fixed_app_stores_a_checkable_hash(tmp_path_factory):
    """Apply the proven diff to a private copy; the sqlite file then holds a hash that werkzeug verifies."""
    from werkzeug.security import check_password_hash

    root = copy_fixture(tmp_path_factory, "fix_password_register")
    descriptor = ast_descriptor(root, "SINK-CREATE", call="User.objects.create", route="/register")
    _engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    copy = tmp_path_factory.mktemp("patched") / "app"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache", "*.db"))
    proposal.apply_to(copy)

    import importlib.util
    spec = importlib.util.spec_from_file_location("fix_password_patched", str(copy / "app.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules["fix_password_patched"] = module
    try:
        spec.loader.exec_module(module)                                  # type: ignore[union-attr]
        client = module.app.test_client()
        assert client.post("/register", data={"username": "zoe", "password": "s3cret-Ünï"}).status_code == 201
        stored = sqlite3.connect(str(copy / "accounts.db")).execute(
            "SELECT password FROM users WHERE username = 'zoe'").fetchone()[0]
        assert stored != "s3cret-Ünï" and check_password_hash(stored, "s3cret-Ünï")
        assert not check_password_hash(stored, "wrong")
    finally:
        sys.modules.pop("fix_password_patched", None)


def test_field_assignment_then_save_is_hashed_and_proven(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_password_assign")
    descriptor = ast_descriptor(root, "SINK-SAVE", call="account.save", route="/signup", keyword=None)
    engine, verification = verify_one(root, descriptor)
    assert "/admin/users" in verification.oracle.data["hits"][0]
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    added = added_lines(proposal)
    assert 'account.password = generate_password_hash(request.form["password"])' in added
    assert "account.save()" not in added                      # the save() call itself is never edited
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)


def test_scrypt_fallback_is_proven_and_self_contained(tmp_path_factory):
    """Forcing the stdlib scheme (a recipe parameter): no werkzeug import, a Werkzeug-compatible hash."""
    from werkzeug.security import check_password_hash

    root = copy_fixture(tmp_path_factory, "fix_password_register")
    descriptor = ast_descriptor(root, "SINK-CREATE", call="User.objects.create", route="/register")
    engine, verification = verify_one(root, descriptor)

    class Recipes:
        def fix_candidates(self, d):
            from pyspector.fix.engine import FixCandidate
            return [FixCandidate(operator=OPERATOR, params={"scheme": "scrypt"}, recipe_id="rcp-scrypt",
                                 maturity="stable")]

    proposal = FixEngine().propose(root, descriptor, verification, Recipes())
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    added = added_lines(proposal)
    assert "password=_hash_password_securely(request.form[\"password\"])" in added and "werkzeug" not in added
    assert "pyspector" not in added
    assert_proven(prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work")), proposal)
    namespace: Dict[str, object] = {}
    exec(compile(proposal.new_contents["app.py"].decode("utf-8").split("app = Flask")[0]
                 .replace("from flask import Flask, jsonify, request", ""), "app.py", "exec"), namespace)
    stored = namespace["_hash_password_securely"]("hunter2")                  # type: ignore[operator]
    assert check_password_hash(stored, "hunter2") and not check_password_hash(stored, "hunter3")
    assert namespace["_check_password_hash"](stored, "hunter2") is True   # type: ignore[operator]
    assert namespace["_check_password_hash"](stored, "nope") is False     # type: ignore[operator]


# --------------------------------------------------------------------------------------------
# refused / regressed
# --------------------------------------------------------------------------------------------

def test_plaintext_login_comparison_makes_the_fix_refuse(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_password_login")
    descriptor = ast_descriptor(root, "SINK-CREATE", call="User.objects.create", route="/register")
    _engine, verification = verify_one(root, descriptor)
    refusal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(refusal, NoSafeFix) and "plaintext password comparison" in refusal.reason
    assert "check_password_hash" in refusal.reason
    result = FixEngine.no_safe_fix_result(descriptor, refusal)
    assert result.outcome == "no-safe-fix" and result.operator == OPERATOR


def test_hash_that_does_not_fit_the_legacy_column_is_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_password_checklen")
    descriptor = ast_descriptor(root, "SINK-CREATE", call="User.objects.create", route="/register")
    engine, verification = verify_one(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert [s.name for s in result.steps][-1] == "controls-preserved" and not result.steps[-1].passed
    assert result.proof_errors()
