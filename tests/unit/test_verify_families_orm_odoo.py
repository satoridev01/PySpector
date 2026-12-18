"""The Odoo flavour of the orm verifier: plans built on the prepared database (a fresh numeric canary, the
administrator's write, the attacker's count through the hop and its two controls) and the oracle's decisions on the
JSON-RPC answers (no sandbox, no Odoo needed)."""
from __future__ import annotations

import json
from typing import Any, Dict, Optional

import pytest

from pyspector.cvss_rating import rate
from pyspector.findings.model import (ArgumentInfo, EntryContext, FindingDescriptor, Location, OdooContext, SinkInfo,
                                      SourceInfo)
from pyspector.satori_format import jsspector_findings
from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.adapters.odoo import ADAPTER
from pyspector.verify.families.base import EvalContext, PlanContext, get_verifier
from pyspector.verify.models import ControlSpec, ProbeObservation, VerificationResult
from pyspector.verify.oracle.canary import CanaryFactory, NumericCanary
from pyspector.verify.sandbox.base import HttpResult

VERIFIER = get_verifier("orm")
SEED = {
    "comodel": "x_rental.lease.terms", "record": 1,
    "protected": [{"name": "monthly_rent", "type": "float"}, {"name": "deposit", "type": "integer"}],
    "hop": {"model": "res.users", "field": "x_lease_ids", "record": 2},
    "attacker": {"login": "pyspector-ab12", "password": "secret", "uid": 11},
    "prepared": [{"method": "POST", "path": "/web/dataset/call_kw/res.users/create"}],
}


def descriptor(field: Optional[str] = "current_terms_id") -> FindingDescriptor:
    file = "addons/x_rental/models/lease.py"
    return FindingDescriptor(
        finding_id="pys1-0dd00dd00dd00dd0", fingerprint="f", rule_id="ORM_SUDO001", family="orm-injection",
        sink_family="odoo-sudo-search", classification="causal", verifier="orm", file_path=file, line_number=40,
        sink=SinkInfo(call="_search", location=Location(file=file, line=40, col=28), argument=ArgumentInfo(index=0)),
        source=SourceInfo(expression="domain", kind="odoo-rpc", name="domain"),
        entry=EntryContext(framework="odoo", odoo=OdooContext(model="x_rental.lease", field=field)))


def route(seed: Optional[Dict[str, Any]] = None) -> RouteSpec:
    extras: Dict[str, Any] = {"odoo_model": "x_rental.lease", "odoo_field": "current_terms_id",
                              "odoo_addon": "x_rental", "served": True}
    if seed is not None:
        extras["odoo_seed"] = seed
    else:
        extras["odoo_unseeded"] = "no model reaches x_rental.lease through an x2many field"
    return RouteSpec(path="/web/dataset/call_kw", methods=["POST"], handler="_search", handler_qualname="Lease._search",
                     extras=extras)


def context(seed: Optional[Dict[str, Any]] = SEED, limit: int = 4) -> PlanContext:
    from pyspector.verify.adapters.base import AppModel
    from pyspector.verify.sandbox.base import LaunchSpec

    app = AppModel(framework="odoo", project_root="/tree", app_dir=".", routes=[],
                   launch=LaunchSpec(command=["sh", "-c", "true"]))
    return PlanContext(descriptor=descriptor(), app=app, route=route(seed), adapter=ADAPTER,
                       canary_factory=CanaryFactory(seed=7), canary_dir="/c", oracle_url="http://oracle:9000",
                       limit=limit)


def test_a_numeric_canary_is_fresh_and_its_thresholds_are_its_tokens():
    factory = CanaryFactory(seed=3)
    first, second = factory.numeric(), factory.numeric()
    assert first != second and 100_000_000 < first.value < 999_999_999
    assert (first.above, first.below) == (first.value - 1, first.value + 1)
    assert factory.issued == first.tokens + second.tokens == [str(first.above), str(first.below),
                                                             str(second.above), str(second.below)]
    assert all(len(t) == 9 for t in factory.issued)
    assert NumericCanary(5).tokens == ["4", "6"]
    with pytest.raises(ValueError):
        factory.numeric(digits=12)


def test_a_plan_per_protected_field_counts_through_the_hop_around_a_fresh_canary():
    ctx = context()
    plans = VERIFIER.build_plans(ctx)
    assert len(plans) == 2
    plan = plans[0]
    params = plan.oracle.params
    assert plan.oracle.kind == "protected-field-differential" and plan.verifier == "orm"
    assert params["above"] < params["canary"] < params["below"] and params["tokens"] == [str(params["above"])]
    assert params["controls"] == {"negative": {"tokens": [str(params["below"])]},
                                  "direct": {"tokens": [str(params["above"])]}}
    assert params["prepared"] == SEED["prepared"] and params["protected"] == "monthly_rent"
    # the administrator stores the canary on the comodel record, then the attacker signs in
    admin, write, attacker = plan.setup
    assert admin.path == "/web/session/authenticate" and admin.json["params"]["login"] == "admin"
    assert write.path == "/web/dataset/call_kw/x_rental.lease.terms/write"
    assert write.json["params"]["args"] == [[1], {"monthly_rent": params["canary"]}]
    assert attacker.json["params"] == {"db": "pyspector", "login": "pyspector-ab12", "password": "secret"}
    # the exploit: the hop's records whose x2many holds a lease whose terms match the threshold below the canary
    assert plan.request.path == "/web/dataset/call_kw/res.users/search_count"
    assert plan.request.json["params"]["args"] == [[["x_lease_ids", "any", [["current_terms_id", "any", [
        ["monthly_rent", ">", params["above"]]]]]]]]
    negative, direct = plan.controls
    assert (negative.name, negative.kind, direct.name, direct.kind) == ("negative", "negative", "direct", "negative")
    assert negative.request.json["params"]["args"][0][0][2][0][2][0][2] == params["below"]
    assert direct.request.path == "/web/dataset/call_kw/x_rental.lease.terms/search_count"
    assert direct.request.json["params"]["args"] == [[["monthly_rent", ">", params["above"]]]]
    assert plan.shape["odoo_hop"] == "res.users.x_lease_ids" and plan.shape["odoo_model"] == "x_rental.lease"
    # each plan has its own canary
    assert plans[1].oracle.params["canary"] != params["canary"] and plans[1].oracle.params["protected"] == "deposit"
    assert set(ctx.canary_factory.issued) >= {str(params["above"]), str(params["below"])}
    assert len(VERIFIER.build_plans(context(limit=1))) == 1


def test_no_plan_without_a_prepared_database_and_the_reason_is_kept():
    ctx = context(seed=None)
    assert VERIFIER.build_plans(ctx) == []
    assert ctx.notes == ["odoo: no model reaches x_rental.lease through an x2many field"]


def test_a_finding_whose_callback_compares_no_field_is_refused_statically():
    assert VERIFIER.static_refusal(descriptor(field=None), "/tree") == (
        "the search override's callback compares no many2one field to search through")
    assert VERIFIER.static_refusal(descriptor(), "/tree") is None


def rpc(body: Any) -> HttpResult:
    return HttpResult(status=200, headers={"content-type": "application/json"},
                      body=json.dumps(dict({"jsonrpc": "2.0", "id": 1}, **body)).encode())


ACCESS_ERROR = {"error": {"code": 200, "message": "Odoo Server Error", "data": {
    "name": "odoo.exceptions.AccessError", "message": "You do not have enough rights to access the field"}}}


def evaluate(answer: HttpResult, control: Optional[str] = None, bound: bool = True):
    plan = VERIFIER.build_plans(context())[0]
    observation = ProbeObservation(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search",
                                   matched_planned_sink=bound, carries_canary=bound)
    spec = next((c for c in plan.controls if c.name == control), None) if control else None
    return plan, VERIFIER.evaluate(EvalContext(plan=plan, responses=[answer], run=None, observation=observation,
                                               control=spec))


def test_a_positive_count_bound_to_the_superuser_search_is_the_effect():
    plan, outcome = evaluate(rpc({"result": 1}))
    assert outcome.effect_observed and outcome.evidence.kind == "protected-field-differential"
    assert outcome.evidence.data["count"] == 1 and outcome.evidence.data["threshold"] == plan.oracle.params["above"]
    assert "res.users.search_count through x_lease_ids -> current_terms_id" in outcome.evidence.detail


def test_a_count_the_planned_search_did_not_carry_the_threshold_of_is_no_effect():
    _plan, outcome = evaluate(rpc({"result": 3}), bound=False)
    assert not outcome.effect_observed and "did not carry this run's threshold" in outcome.evidence.detail


@pytest.mark.parametrize("answer", [rpc({"result": 0}), rpc(ACCESS_ERROR), HttpResult(status=0, error="refused")])
def test_no_count_or_zero_is_no_effect(answer):
    assert not evaluate(answer)[1].effect_observed


def test_the_negative_control_passes_only_on_a_zero_count():
    assert not evaluate(rpc({"result": 0}), "negative")[1].effect_observed
    assert evaluate(rpc({"result": 2}), "negative")[1].effect_observed
    # no count at all shows no differential either
    assert evaluate(rpc(ACCESS_ERROR), "negative")[1].effect_observed


def test_the_direct_control_passes_only_when_the_attackers_own_search_is_refused():
    _plan, refused = evaluate(rpc(ACCESS_ERROR), "direct")
    assert not refused.effect_observed and "is denied (AccessError)" in refused.evidence.detail
    assert evaluate(rpc({"result": 0}), "direct")[1].effect_observed
    other = {"error": {"data": {"name": "odoo.exceptions.UserError", "message": "invalid"}}}
    assert evaluate(rpc(other), "direct")[1].effect_observed


def test_the_payload_reads_as_the_count_it_is():
    plan = VERIFIER.build_plans(context())[0]
    text = VERIFIER.explain(plan)
    assert text.startswith("an internal user with only the base user group counts the `res.users` records")
    assert "`monthly_rent > %d`" % plan.oracle.params["above"] in text


def test_a_verified_search_reports_its_odoo_entry_rating_and_title():
    plan = VERIFIER.build_plans(context())[0]
    from pyspector.verify.models import AttemptRecord, ControlResult, OracleEvidence, Reproduction

    result = VerificationResult(
        finding_id="pys1-0dd00dd00dd00dd0", outcome="verified", verifier="orm", framework="odoo", plan=plan,
        attempts=[AttemptRecord(strategy="native:json", status=200, effect_observed=True, sink_observed=True,
                                authenticated=True)],
        controls=[ControlResult(name="negative", kind="negative", passed=True),
                  ControlResult(name="direct", kind="negative", passed=True)],
        sink_observation=ProbeObservation(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search",
                                          matched_planned_sink=True, carries_canary=True),
        oracle=OracleEvidence(kind="protected-field-differential", observed=True, data={"count": 1}),
        reproduction=Reproduction(requests=[plan.request], curl=["curl ..."]))
    fields = result.to_report_fields("http://app:8069")
    assert fields["exploitation"]["odoo"] == {"model": "x_rental.lease", "field": "current_terms_id",
                                              "comodel": "x_rental.lease.terms", "protected_field": "monthly_rent",
                                              "hop": "res.users.x_lease_ids", "record": 1}
    assert "1 record(s) for monthly_rent > %d" % plan.oracle.params["above"] in fields["poc"]["evidence"]
    issue = {"rule_id": "ORM_SUDO001", "family": "orm-injection", "sink_family": "odoo-sudo-search",
             "file_path": "addons/x_rental/models/lease.py", "line_number": 40, "severity": "High",
             "description": "A search domain the caller chose is evaluated as superuser.",
             "entry": {"framework": "odoo", "odoo": {"model": "x_rental.lease", "field": "current_terms_id",
                                                     "method": "_search"}}}
    issue.update(fields)
    rating = rate(issue)
    assert rating is not None and rating.vector == "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    (published,) = jsspector_findings({"issues": [issue]})
    assert published["title"] == ("Search domain evaluated as superuser (Odoo ORM access bypass) in `_search` of "
                                  "Odoo model `x_rental.lease`")
