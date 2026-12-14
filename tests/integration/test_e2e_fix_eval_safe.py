"""End-to-end proof for ``safe-parse-instead-of-eval``: Flask fixture -> REAL scanner descriptor ->
``VerificationEngine`` (real Flask adapter + real ``LocalSandbox``, code verifier with the fresh-operand arithmetic
oracle) -> ``FixEngine`` proposes the operator -> ``prove_fix`` (six-step sandwich, the project's own pytest suite
included) with the engine's replay as the ``ExploitRunner``.

* ``fix_eval_literal`` ``eval(request.args.get("n", "2"))``          -> ``_safe_literal_eval``  -> ``proven``
* ``fix_eval_int``     ``int(eval(request.args["n"]))``              -> ``int(...)``            -> ``proven``
* ``fix_eval_calc``    calculator (fallback ``"1+1"``)               -> ``_safe_arithmetic``    -> ``proven``
* ``fix_eval_expr``    looks like literal parsing, project checks use expressions -> tests break -> ``regressed``

Loopback only; no external network.  Helpers are shared with ``test_e2e_fix_template.py``.
"""
from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pyspector.fix.engine import FixEngine, FixProposal
from test_e2e_fix_template import (  # noqa: F401  (shared harness; the autouse fixture must exist in this module)
    ReplayRunner,
    _disposable,
    assert_proven,
    copy_fixture,
    descriptor_for,
    fixed_copy,
    prove,
    verify,
    write_project_tests,
)

OPERATOR = "safe-parse-instead-of-eval"

LITERAL_TESTS = '''def test_default_value():
    assert app.test_client().get("/value").get_data(as_text=True) == "value: 2"


def test_literal_values_are_accepted():
    client = app.test_client()
    assert client.get("/value?n=7").get_data(as_text=True) == "value: 7"
    assert client.get("/value?n=[1, 2]").get_data(as_text=True) == "value: [1, 2]"
'''

INT_TESTS = '''def test_double():
    assert app.test_client().get("/double?n=21").get_data(as_text=True) == "double: 42"
'''

CALC_TESTS = '''def test_default_sum():
    assert app.test_client().get("/calc").get_data(as_text=True) == "result: 2"


def test_arithmetic():
    assert app.test_client().get("/calc?expr=6*7").get_data(as_text=True) == "result: 42"
'''

EXPR_TESTS = '''def test_expressions_are_a_feature():
    assert app.test_client().get("/value?n=1%2B2").get_data(as_text=True) == "value: 3"


def test_default_value():
    assert app.test_client().get("/value").get_data(as_text=True) == "value: 2"
'''


# --------------------------------------------------------------------------------------------
# literal parsing: proven
# --------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def literal(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_eval_literal")
    write_project_tests(root, LITERAL_TESTS)
    descriptor = descriptor_for(root, "code")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    return root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_literal")


def test_literal_is_verified_with_arithmetic_oracle(literal):
    _root, descriptor, _engine, verification, _proposal, _work = literal
    assert descriptor.rule_id == "PY001" and verification.plan.verifier == "code"
    assert verification.plan.shape["family"] == "arithmetic"


def test_literal_fix_proposes_the_strict_literal_parser(literal):
    _root, _d, _engine, _verification, proposal, _work = literal
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OPERATOR and proposal.files == ["app.py"]
    assert '+    n = _safe_literal_eval(request.args.get("n", "2"))' in proposal.diff
    assert "+def _safe_literal_eval(value):" in proposal.diff
    assert "import pyspector" not in proposal.diff and "from pyspector" not in proposal.diff


def test_literal_fix_is_proven_by_the_full_sandwich(literal):
    root, descriptor, engine, verification, proposal, work = literal
    before = (root / "app.py").read_bytes()
    result = prove(root, descriptor, engine, verification, proposal, work)
    assert_proven(result, OPERATOR)
    assert (root / "app.py").read_bytes() == before
    assert list(work.iterdir()) == []


def test_literal_fixed_tree_blocks_the_exploit_and_serves_literals(literal, tmp_path):
    root, descriptor, engine, verification, proposal, _work = literal
    fixed = fixed_copy(root, proposal, tmp_path / "fixed")
    after = ReplayRunner(engine).run(fixed, verification.plan, descriptor)
    assert after.error is None and after.effect_observed is False
    assert all(c.passed for c in after.controls)
    assert next(c for c in after.controls if c.kind == "legitimate").status == 200


# --------------------------------------------------------------------------------------------
# int(eval(...)): the wrapper is the contract
# --------------------------------------------------------------------------------------------

def test_int_wrapper_is_unwrapped_and_proven(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_eval_int")
    write_project_tests(root, INT_TESTS)
    descriptor = descriptor_for(root, "code")
    engine, verification = verify(root, descriptor, "canary-file")       # the result is not echoed: marker-file oracle
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert '+    n = int(request.args["n"])' in proposal.diff and "_safe_literal_eval" not in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_int"))
    assert_proven(result, OPERATOR)


# --------------------------------------------------------------------------------------------
# calculator: no data parser preserves it; its documented use is arithmetic, which the arithmetic-only evaluator keeps
# --------------------------------------------------------------------------------------------

def test_calculator_is_fixed_with_the_arithmetic_evaluator_its_documented_use_needs(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_eval_calc")
    write_project_tests(root, CALC_TESTS)
    descriptor = descriptor_for(root, "code")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert "_safe_arithmetic" in proposal.diff
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_calc"))
    assert_proven(result, OPERATOR)


# --------------------------------------------------------------------------------------------
# a legitimate behaviour the operator cannot see: the proof catches it
# --------------------------------------------------------------------------------------------

def test_project_tests_that_use_expressions_make_the_fix_regressed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_eval_expr")
    write_project_tests(root, EXPR_TESTS)
    descriptor = descriptor_for(root, "code")
    engine, verification = verify(root, descriptor)
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal) and proposal.operator == OPERATOR       # nothing in the code says otherwise
    result = prove(root, descriptor, engine, verification, proposal, tmp_path_factory.mktemp("work_expr"))
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert result.steps[-1].name == "build-and-tests" and not result.steps[-1].passed
    assert result.proof_errors() and result.to_report_fields()["fix"]["outcome"] == "regressed"
