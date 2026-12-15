"""The ``cors`` family verifier: the origins it sends (JSSpector's spellings, each carrying the plan's token), its
controls (no ``Origin``, the application's own origin) and its oracle (the response grants exactly the request's
foreign origin together with ``Access-Control-Allow-Credentials: true``)."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Optional

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, InputSpec, Location, SinkInfo, SourceInfo
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.cors import (
    FOREIGN_DOMAIN,
    OWN_ORIGIN,
    VERIFIER,
    grants_with_credentials,
    with_origin,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, LaunchSpec


# --------------------------------------------------------------------------------------------
# the oracle's header check
# --------------------------------------------------------------------------------------------

def test_a_grant_is_exactly_the_origin_together_with_credentials():
    origin = "http://pysabc.pys-foreign.invalid"
    assert grants_with_credentials({"access-control-allow-origin": origin,
                                    "access-control-allow-credentials": "true"}, origin)
    assert grants_with_credentials({"Access-Control-Allow-Origin": " HTTP://PYSABC.pys-foreign.invalid ",
                                    "Access-Control-Allow-Credentials": "True"}, origin)


def test_a_wildcard_another_origin_no_credentials_or_two_grants_are_none():
    origin = "http://pysabc.pys-foreign.invalid"
    assert not grants_with_credentials({"access-control-allow-origin": "*",
                                        "access-control-allow-credentials": "true"}, origin)
    assert not grants_with_credentials({"access-control-allow-origin": "https://app.example.com",
                                        "access-control-allow-credentials": "true"}, origin)
    assert not grants_with_credentials({"access-control-allow-origin": origin}, origin)
    assert not grants_with_credentials({"access-control-allow-origin": origin,
                                        "access-control-allow-credentials": "false"}, origin)
    # HttpResult joins repeated headers: a browser refuses two values
    assert not grants_with_credentials({"access-control-allow-origin": "*, " + origin,
                                        "access-control-allow-credentials": "true"}, origin)
    assert not grants_with_credentials({}, origin)


# --------------------------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------------------------

class HeaderAdapter:
    """Builds the request the way ``assemble_request`` does for the header variant: the value in the header the
    code reads, the route's other inputs benign."""

    def __init__(self, header: str = "Origin"):
        self.header = header

    def variants(self, app, route, descriptor):
        return ["header"]

    def build_request(self, app, route, descriptor, value, variant):
        if variant == "header":
            return RequestSpec(method="GET", path=route.path, headers={self.header: value}, encoding="header")
        return RequestSpec(method="POST", path=route.path, json={"x": value}, encoding="json")


def descriptor(source: str = 'request.headers.get("Origin")', name: str = "Origin") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="c" * 40, rule_id="CORS001", family="cross-origin-access",
        sink_family="cors-grant", classification="causal", verifier="cors",
        sink=SinkInfo(call='response.headers["Access-Control-Allow-Origin"]',
                      location=Location(file="app.py", line=11, col=8), argument=ArgumentInfo(expression="origin")),
        source=SourceInfo(expression=source, kind="http-header", name=name),
        required_inputs=[InputSpec(name=name, location="header", role="tainted")],
        file_path="app.py", line_number=11, request_encoding="header", flow_shape="direct")


def plans_for(adapter=None, recipe: Optional[RequestRecipe] = None, d: Optional[FindingDescriptor] = None):
    route = RouteSpec(path="/api/me", methods=["GET"], handler="me", handler_qualname="me")
    app = AppModel(framework="flask", project_root="/p", app_dir="/p", routes=[route],
                   launch=LaunchSpec(command=["python", "app.py"]))
    ctx = PlanContext(descriptor=d or descriptor(), app=app, route=route, adapter=adapter or HeaderAdapter(),
                      canary_factory=CanaryFactory(seed=11), canary_dir="/canary", oracle_url="http://oracle:9000",
                      recipe=recipe or RequestRecipe(), limit=8)
    return VERIFIER.build_plans(ctx), ctx


def test_the_plans_send_jsspectors_spellings_each_carrying_its_own_token():
    plans, _ctx = plans_for()
    assert [p.shape["payload"] for p in plans] == ["foreign-origin", "trusted-prefix", "https-origin"]
    for plan, prefix in zip(plans, ("http://", "http://localhost.", "https://")):
        token = plan.oracle.params["tokens"][0]
        origin = plan.oracle.params["origin"]
        assert origin == "%s%s.%s" % (prefix, token, FOREIGN_DOMAIN)
        assert plan.request.headers == {"Origin": origin}
        assert plan.oracle.kind == "credentialed-cors"
    assert len({p.oracle.params["tokens"][0] for p in plans}) == 3


def test_the_controls_are_the_request_without_an_origin_and_from_the_apps_own_origin():
    plans, _ctx = plans_for()
    negative, legitimate = plans[0].controls
    assert (negative.kind, legitimate.kind) == ("negative", "legitimate")
    assert "Origin" not in negative.request.headers and negative.request.path == "/api/me"
    assert legitimate.request.headers == {"Origin": OWN_ORIGIN}
    assert plans[0].oracle.params["controls"]["negative"]["origin"] == plans[0].oracle.params["origin"]


def test_the_origin_header_carries_the_payload_whatever_the_code_reads_it_as():
    d = descriptor(source='request.environ.get("HTTP_ORIGIN")', name="HTTP_ORIGIN")
    plans, _ctx = plans_for(adapter=HeaderAdapter("HTTP_ORIGIN"), d=d)
    assert plans[0].request.headers == {"Origin": plans[0].oracle.params["origin"]}
    assert with_origin(RequestSpec(headers={"Origin": "x", "HTTP_ORIGIN": "pyspector-origin"}), None).headers == {}


def test_a_request_that_carries_no_header_is_not_planned():
    plans, ctx = plans_for(recipe=RequestRecipe(variant="json"))
    assert plans == [] and any("no header" in note for note in ctx.notes)


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

ORIGIN = "http://pysexploit.pys-foreign.invalid"


def evaluate(headers, control: Optional[str] = None, status: int = 200):
    params = {"tokens": ["pysexploit"], "origin": ORIGIN, "controls": {"negative": {"origin": ORIGIN}}}
    plan = ExploitPlan(plan_id="p", finding_id="f", family="cross-origin-access", verifier="cors", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=11,
                                       call='response.headers["Access-Control-Allow-Origin"]'),
                       request=RequestSpec(headers={"Origin": ORIGIN}),
                       oracle=OracleSpec(kind="credentialed-cors", params=params))
    spec = ControlSpec(name=control, kind=control, request=RequestSpec()) if control else None
    response = HttpResult(status=status, headers={k.lower(): v for k, v in headers.items()})
    return VERIFIER.evaluate(EvalContext(plan=plan, responses=[response], run=SimpleNamespace(), control=spec))


def test_the_foreign_origin_granted_with_credentials_is_the_effect():
    out = evaluate({"Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Credentials": "true"})
    assert out.effect_observed and out.evidence.observed and out.evidence.kind == "credentialed-cors"
    assert "Access-Control-Allow-Credentials: true" in out.evidence.detail
    assert out.evidence.data["allow_origin"] == ORIGIN


def test_a_grant_without_credentials_or_a_wildcard_is_not():
    assert not evaluate({"Access-Control-Allow-Origin": ORIGIN}).effect_observed
    assert "without Access-Control-Allow-Credentials" in evaluate({"Access-Control-Allow-Origin": ORIGIN}).evidence.detail
    assert not evaluate({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}).effect_observed
    assert not evaluate({}).effect_observed


def test_the_negative_control_fails_only_when_the_request_without_an_origin_is_granted_it():
    assert not evaluate({}, control="negative").effect_observed
    assert evaluate({"Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Credentials": "true"},
                    control="negative").effect_observed
    assert not evaluate({"Access-Control-Allow-Origin": ORIGIN, "Access-Control-Allow-Credentials": "true"},
                        control="legitimate").effect_observed


def test_a_replay_sends_and_looks_for_the_rebound_origin():
    from pyspector.verify.planning import rebind_plan

    plans, _ctx = plans_for()
    old = plans[0].oracle.params["tokens"][0]
    replayed = rebind_plan(plans[0], [(old, "pysreplayed")])
    origin = "http://pysreplayed.%s" % FOREIGN_DOMAIN
    assert replayed.request.headers == {"Origin": origin} and replayed.oracle.params["origin"] == origin
    granted = {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}
    out = VERIFIER.evaluate(EvalContext(plan=replayed, responses=[HttpResult(status=200, headers=granted)],
                                        run=SimpleNamespace()))
    assert out.effect_observed


def test_the_payload_reads_as_a_request_from_that_origin():
    plans, _ctx = plans_for()
    text = VERIFIER.explain(plans[1])
    assert plans[1].oracle.params["origin"] in text and "only starts like a trusted one" in text
