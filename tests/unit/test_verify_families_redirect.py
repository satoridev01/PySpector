"""Unit tests for the open-redirect family verifier: URL-context analysis, payload-shape rendering
and ``evaluate`` (``Location``-header based, no request to the rendered destination)."""
from __future__ import annotations

from typing import Any, List, Optional
from urllib.parse import urljoin, urlsplit

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, TraceStep
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.redirect import (
    RedirectShapeSpec,
    RedirectVerifier,
    analyze_url_context,
    points_at,
    redirect_payload_specs,
    render_redirect_value,
)
from pyspector.verify.models import ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.sandbox.base import HttpResult


def descriptor(expression="target", code="redirect(target)", source_name="target", flow_shape="direct",
              line=5) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id="OPEN_REDIRECT001",
        family="open-redirect", sink_family="redirect", classification="causal",
        sink=SinkInfo(call="flask.redirect", location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=0, expression=expression)),
        verifier="redirect", file_path="app.py", line_number=line, code=code, flow_shape=flow_shape,
        request_encoding="query",
        trace=[TraceStep(kind="param", location=Location(file="app.py", line=1), expression=source_name)],
    )


# --------------------------------------------------------------------------------------------
# analyze_url_context
# --------------------------------------------------------------------------------------------

def test_direct_flow_is_whole_control():
    d = descriptor(flow_shape="direct")
    assert analyze_url_context(d).position == "whole"


def test_scheme_only_prefix_is_authority_control():
    d = descriptor(flow_shape="concat", expression="'https://' + host", source_name="host")
    assert analyze_url_context(d).position == "authority"


def test_scheme_and_literal_host_is_fixed():
    d = descriptor(flow_shape="concat", expression="'https://app.example.com/' + path", source_name="path")
    assert analyze_url_context(d).position == "fixed"


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

def test_protocol_relative_only_offered_for_whole_control():
    whole_ids = [s.shape_id for s in redirect_payload_specs("whole")]
    authority_ids = [s.shape_id for s in redirect_payload_specs("authority")]
    assert "protocol-relative" in whole_ids
    assert "protocol-relative" not in authority_ids


def test_render_absolute_and_protocol_relative_and_userinfo():
    abs_val = render_redirect_value(RedirectShapeSpec("absolute", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    rel_val = render_redirect_value(RedirectShapeSpec("protocol-relative", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    user_val = render_redirect_value(RedirectShapeSpec("userinfo", "x"), "whole", "http", "127.0.0.1:9", "/r/t")
    assert abs_val == "http://127.0.0.1:9/r/t"
    assert rel_val == "//127.0.0.1:9/r/t"
    assert user_val == "http://trusted.internal@127.0.0.1:9/r/t"


def test_authority_rendering_omits_scheme():
    val = render_redirect_value(RedirectShapeSpec("absolute", "x"), "authority", "https", "127.0.0.1:9", "/r/t")
    assert val == "127.0.0.1:9/r/t"


# --------------------------------------------------------------------------------------------
# points_at
# --------------------------------------------------------------------------------------------

def test_points_at_absolute_match():
    assert points_at("http://127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_protocol_relative_match():
    assert points_at("//127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_userinfo_match():
    assert points_at("http://trusted@127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True


def test_points_at_relative_path_is_false():
    assert points_at("/dashboard", "127.0.0.1:9000") is False


def test_points_at_different_host_is_false():
    assert points_at("http://other.example/x", "127.0.0.1:9000") is False


def test_points_at_empty_location_is_false():
    assert points_at("", "127.0.0.1:9000") is False


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

def make_plan(netloc="127.0.0.1:9000") -> ExploitPlan:
    return ExploitPlan(
        plan_id="p1", finding_id="f1", family="open-redirect", verifier="redirect", framework="flask",
        sink=SinkTarget(sink_id="f1", file="app.py", line=5, call="flask.redirect"),
        request=RequestSpec(method="GET", path="/go", query={"next": ["x"]}),
        oracle=OracleSpec(kind="redirect-location", params={"target_netloc": netloc}),
    )


class FakeRunningApp:
    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        return HttpResult(status=200)


def test_evaluate_redirect_to_oracle_is_observed():
    plan = make_plan()
    resp = HttpResult(status=302, headers={"location": "http://127.0.0.1:9000/r/tok"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is True


def test_evaluate_redirect_to_relative_path_is_not_observed():
    plan = make_plan()
    resp = HttpResult(status=302, headers={"location": "/dashboard"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_non_redirect_status_is_not_observed():
    plan = make_plan()
    resp = HttpResult(status=200, headers={"location": "http://127.0.0.1:9000/r/tok"})
    ctx = EvalContext(plan=plan, responses=[resp], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_no_response_is_not_observed():
    plan = make_plan()
    ctx = EvalContext(plan=plan, responses=[], run=FakeRunningApp())
    outcome = RedirectVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


# --------------------------------------------------------------------------------------------
# bypass variants (the fix proof)
# --------------------------------------------------------------------------------------------

def test_points_at_reads_a_backslash_before_the_host_as_a_browser_does():
    """JSSpector's redirect oracle: ``\\`` among the slashes that start the target counts as ``/``."""
    assert points_at("/\\127.0.0.1:9000/r/tok", "127.0.0.1:9000") is True
    assert points_at("\\\\127.0.0.1:9000/", "127.0.0.1:9000") is True
    assert points_at("/login?next=//127.0.0.1:9000", "127.0.0.1:9000") is False
    assert points_at("/\\other.example/127.0.0.1:9000", "127.0.0.1:9000") is False


class PlanAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/go", query={"next": [value]}, encoding=variant)


class PlanRoute:
    path = "/go"
    methods = ["GET"]
    body_kind = "none"
    params: List[Any] = []


class PlanApp:
    framework = "fake"


class OracleRun(FakeRunningApp):
    oracle_url = "http://oracle:9000"


def verified_plans(**kw: Any) -> List[ExploitPlan]:
    ctx = PlanContext(descriptor=descriptor(**kw), app=PlanApp(), route=PlanRoute(), adapter=PlanAdapter(),
                      canary_factory=CanaryFactory(seed=5), canary_dir="/canary", oracle_url="http://oracle:9000")
    return RedirectVerifier().build_plans(ctx)


def test_a_verified_redirect_is_replayed_in_every_other_spelling_that_leaves_the_app():
    plan = verified_plans()[0]
    token = plan.oracle.params["tokens"][0]
    assert plan.shape["payload"] == "absolute" and plan.request.query["next"] == ["http://oracle:9000/r/" + token]
    variants = RedirectVerifier().bypass_variants(plan, OracleRun())
    assert {v.variant_id: v.plan.request.query["next"][0] for v in variants} == {
        "protocol-relative": "//oracle:9000/r/" + token,
        "backslash": "/\\oracle:9000/r/" + token,
        "absolute-https": "https://oracle:9000/r/" + token,
        "dot-segment": "/.//oracle:9000/r/" + token,
        "userinfo": "http://trusted.internal@oracle:9000/r/" + token,
    }
    assert plan.request.query["next"] == ["http://oracle:9000/r/" + token]          # the verified plan is unchanged
    for variant in variants:
        assert variant.plan.oracle.params == plan.oracle.params and variant.plan.controls == plan.controls
        assert variant.plan.shape["payload"] == variant.variant_id and variant.plan.shape["position"] == "whole"
        assert variant.label and variant.advice and "oracle" not in variant.label and token not in variant.label
        # echoed in ``Location``, the same oracle sees each one leave the app (``/.//`` once a URL parser normalized
        # it, which is when it does)
        location = variant.plan.request.query["next"][0]
        if variant.variant_id == "dot-segment":
            assert not points_at(location, "oracle:9000")
            location = urlsplit(urljoin("http://app:8000/", location)).path
        assert points_at(location, "oracle:9000"), variant.variant_id


def test_a_verified_scheme_relative_redirect_is_replayed_as_an_absolute_url_too():
    plan = [p for p in verified_plans() if p.shape["payload"] == "protocol-relative"][0]
    ids = [v.variant_id for v in RedirectVerifier().bypass_variants(plan, OracleRun())]
    assert ids == ["backslash", "absolute-https", "absolute-http", "dot-segment", "userinfo"]


def test_an_authority_redirect_is_replayed_with_and_without_user_information():
    plain, userinfo = verified_plans(flow_shape="concat", expression="'https://' + host", source_name="host")[:2]
    token = plain.oracle.params["tokens"][0]
    assert [(v.variant_id, v.plan.request.query["next"][0])
            for v in RedirectVerifier().bypass_variants(plain, OracleRun())] == [
        ("userinfo", "trusted.internal@oracle:9000/r/" + token)]
    token = userinfo.oracle.params["tokens"][0]
    assert [(v.variant_id, v.plan.request.query["next"][0])
            for v in RedirectVerifier().bypass_variants(userinfo, OracleRun())] == [
        ("plain-host", "oracle:9000/r/" + token)]


def test_no_variant_when_the_request_does_not_carry_the_target_as_the_family_wrote_it():
    plan = verified_plans()[0]
    plan.request.query["next"] = ["aHR0cDovL29yYWNsZTo5MDAw"]                     # a recipe encoded the value
    assert RedirectVerifier().bypass_variants(plan, OracleRun()) == []
