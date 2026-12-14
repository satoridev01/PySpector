"""The ``nosql`` family verifier: the operator object it puts in the JSON field, the projects it plans for, and its
oracle (the probe saw the token under ``$ne`` at the collection call, never for the plain-string control)."""
from __future__ import annotations

from pathlib import Path

from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.nosql import VERIFIER, uses_mongo, with_operator
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult


def test_the_field_carrying_the_token_becomes_an_operator_object():
    request = RequestSpec(method="POST", path="/login", json={"username": "pysTOKEN", "password": "x"},
                          encoding="json")
    out = with_operator(request, "pysTOKEN")
    assert out.json == {"username": {"$ne": "pysTOKEN"}, "password": "x"}
    assert request.json["username"] == "pysTOKEN"                       # the carrier is left untouched
    nested = with_operator(RequestSpec(json={"user": {"name": "pysTOKEN"}}, encoding="json"), "pysTOKEN")
    assert nested.json == {"user": {"name": {"$ne": "pysTOKEN"}}}


def test_a_value_embedded_in_a_larger_string_or_outside_json_cannot_become_one():
    assert with_operator(RequestSpec(json={"q": "name:pysTOKEN"}, encoding="json"), "pysTOKEN") is None
    assert with_operator(RequestSpec(query={"q": ["pysTOKEN"]}), "pysTOKEN") is None


def test_only_projects_using_a_mongodb_driver_are_planned(tmp_path: Path):
    assert not uses_mongo(tmp_path)
    (tmp_path / "app.py").write_text("text = 'abc'\nprint(text.find('b'))\n")
    assert not uses_mongo(tmp_path)
    (tmp_path / "requirements.txt").write_text("flask>=2.0\npymongo>=4.0\n")
    assert uses_mongo(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    (other / "db.py").write_text("from motor.motor_asyncio import AsyncIOMotorClient\n")
    assert uses_mongo(other)


def evaluate(events, control: bool = False):
    plan = ExploitPlan(plan_id="p", finding_id="f", family="nosql-injection", verifier="nosql", framework="flask",
                       sink=SinkTarget(sink_id="sink1", file="app.py", line=9, call="users.find_one"),
                       request=RequestSpec(), oracle=OracleSpec(kind="query-operator", params={
                           "tokens": ["pysEXPLOIT", "pysCONTROL"],
                           "controls": {"negative": {"tokens": ["pysCONTROL"]}}}))
    spec = ControlSpec(name="negative", kind="negative", request=RequestSpec()) if control else None
    return VERIFIER.evaluate(EvalContext(plan=plan, responses=[HttpResult(status=401)], run=None, control=spec,
                                         events=events))


def sink(token, operators, sink_id="sink1"):
    return {"kind": "sink", "sink_id": sink_id, "canaries": [token], "operator_canaries": operators}


def test_the_token_under_an_operator_at_the_collection_call_is_the_effect():
    assert evaluate([sink("pysEXPLOIT", ["pysEXPLOIT"])]).effect_observed


def test_the_plain_string_control_and_other_calls_are_not():
    assert not evaluate([sink("pysCONTROL", [])], control=True).effect_observed
    assert not evaluate([sink("pysEXPLOIT", ["pysEXPLOIT"])], control=True).effect_observed   # not its token
    assert not evaluate([sink("pysEXPLOIT", ["pysEXPLOIT"], sink_id="other")]).effect_observed
    assert not evaluate([sink("pysEXPLOIT", [])]).effect_observed
