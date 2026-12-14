"""The ``jwt`` family verifier: which decode calls it plans (signature verification off), the claims it forges,
where it delivers them (a bearer prefix only in a header), and its oracle (the decode call returned claims carrying
the plan's token and the app accepted the request, never for the control)."""
from __future__ import annotations

import textwrap

from pyspector.verify.families import _jwt
from pyspector.verify.families import jwt as jwt_family
from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.jwt import VERIFIER, decode_call
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult

SOURCE = textwrap.dedent('''
    import jwt
    from jose import jwt as jose_jwt


    def current_user(request):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        payload = jwt.decode(token, options={"verify_signature": False})
        if payload.get("role") != "admin":
            return payload["sub"]


    def verified(request, key):
        return jwt.decode(request.headers["Authorization"], key, algorithms=["HS256"])


    def jose_claims(token):
        claims = jose_jwt.get_unverified_claims(token)
        return claims["email"]
''')


def line(fragment: str) -> int:
    return next(i for i, text in enumerate(SOURCE.splitlines(), 1) if fragment in text)


def test_a_decode_with_signature_verification_off_is_found_with_its_payload():
    call, payload, function = decode_call(SOURCE, line("verify_signature"))
    assert payload == "payload" and function.name == "current_user"
    scope = "\n".join(SOURCE.splitlines()[function.lineno - 1:function.end_lineno])
    assert _jwt.claims_read(scope, [payload]) == ["role", "sub"]


def test_python_jose_unverified_claims_are_found():
    _call, payload, function = decode_call(SOURCE, line("get_unverified_claims"))
    assert payload == "claims" and function.name == "jose_claims"


def test_a_verifying_decode_is_not_planned():
    assert decode_call(SOURCE, line('algorithms=["HS256"]')) is None


def evaluate(events, control: bool = False, status: int = 200):
    plan = ExploitPlan(plan_id="p", finding_id="f", family="jwt-forgery", verifier="jwt", framework="flask",
                       sink=SinkTarget(sink_id="sink1", file="app.py", line=7, call="jwt.decode"),
                       request=RequestSpec(), oracle=OracleSpec(kind="forged-claims", params={
                           "tokens": ["pysEXPLOIT", "pysCONTROL"],
                           "controls": {"negative": {"tokens": ["pysCONTROL"]}}}))
    spec = ControlSpec(name="negative", kind="negative", request=RequestSpec()) if control else None
    return VERIFIER.evaluate(EvalContext(plan=plan, responses=[HttpResult(status=status)], run=None, control=spec,
                                         events=events))


def result(token, sink_id="sink1"):
    return {"kind": "sink-result", "sink_id": sink_id, "canaries": [token], "carries_canary": True}


def test_claims_carrying_the_token_returned_by_the_decode_call_are_the_effect():
    assert evaluate([{"kind": "sink", "sink_id": "sink1", "canaries": ["pysEXPLOIT"]}, result("pysEXPLOIT")]
                    ).effect_observed


def test_a_decode_that_returned_nothing_or_another_token_is_not():
    assert not evaluate([{"kind": "sink", "sink_id": "sink1", "canaries": ["pysEXPLOIT"]}]).effect_observed
    assert not evaluate([result("pysEXPLOIT", sink_id="other")]).effect_observed
    assert not evaluate([result("pysEXPLOIT")], control=True, status=401).effect_observed   # the control's token


def test_claims_decoded_for_a_request_the_app_refused_are_no_forgery():
    # the claims read unverified only to pick the key the token is then verified with: the app refuses it
    outcome = evaluate([result("pysEXPLOIT")], status=401)
    assert not outcome.effect_observed and "refused" in outcome.evidence.detail
    assert not evaluate([result("pysEXPLOIT")], status=500).effect_observed
    assert evaluate([result("pysEXPLOIT")], status=201).effect_observed


def test_a_negative_control_the_app_accepts_like_the_forged_token_shows_the_effect():
    # an app answering any credential with an anonymous session: the forged claims granted nothing
    outcome = evaluate([], control=True, status=200)
    assert outcome.effect_observed and "accepted too" in outcome.evidence.detail
    assert not evaluate([], control=True, status=401).effect_observed
    assert not evaluate([], control=True, status=500).effect_observed
    assert evaluate([result("pysCONTROL")], control=True, status=401).effect_observed


def test_an_email_claim_is_an_address_carrying_the_token():
    claims = _jwt.forged_claims(["email", "given_name"], "pysTOKEN", now=0)
    assert claims["email"] == "pysTOKEN@example.com" and claims["given_name"] == claims["sub"] == "pysTOKEN"


def test_a_bearer_prefix_is_a_quoted_literal_the_module_strips():
    assert jwt_family.bearer_prefix('token = header.replace("Bearer ", "")') == "Bearer "
    assert jwt_family.bearer_prefix("BEARER_PREFIX = 'Bearer '") == "Bearer "
    assert jwt_family.bearer_prefix("from .security import AccessTokenBearer, RefreshTokenBearer") == ""


class TokenAdapter:
    """Delivers the value in an ``Authorization`` header or in a JSON body's ``id_token`` field."""

    def __init__(self, variant):
        self.variant = variant

    def variants(self, app, route, descr):
        return [self.variant]

    def build_request(self, app, route, descr, value, variant):
        if variant == "header":
            return RequestSpec(method="GET", path=route.path, headers={"Authorization": value}, encoding="header")
        return RequestSpec(method="POST", path=route.path, json={"id_token": value}, encoding="json")


def plans_for(tmp_path, source, variant):
    from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo
    from pyspector.verify.adapters.base import AppModel, RouteSpec
    from pyspector.verify.families.base import PlanContext
    from pyspector.verify.oracle.canary import CanaryFactory
    from pyspector.verify.recipes_runtime import RequestRecipe
    from pyspector.verify.sandbox.base import LaunchSpec

    (tmp_path / "app.py").write_text(source)
    at = next(i for i, text in enumerate(source.splitlines(), 1) if "verify_signature" in text)
    d = FindingDescriptor(finding_id="pys1-" + "e" * 16, fingerprint="e" * 40, rule_id="JWT001", family="jwt-forgery",
                          sink_family="jwt-decode", classification="causal",
                          sink=SinkInfo(call="jwt.decode", location=Location(file="app.py", line=at),
                                        argument=ArgumentInfo(index=0)),
                          verifier="jwt", file_path="app.py", line_number=at, code="", flow_shape="direct")
    route = RouteSpec(path="/login", methods=["POST"], handler="h", handler_qualname="h")
    app = AppModel(framework="fastapi", project_root=str(tmp_path), app_dir=str(tmp_path), routes=[route],
                   launch=LaunchSpec(command=["python", "app.py"]))
    ctx = PlanContext(descriptor=d, app=app, route=route, adapter=TokenAdapter(variant),
                      canary_factory=CanaryFactory(seed=3), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=4, project_root=tmp_path)
    return VERIFIER.build_plans(ctx)


def test_a_body_field_carries_the_token_alone_and_a_header_with_the_prefix_the_module_strips(tmp_path):
    (plan,) = plans_for(tmp_path, SOURCE, "json")
    assert plan.request.json["id_token"].startswith("eyJ")
    assert all(c.request.json["id_token"].count("Bearer") == 0 for c in plan.controls)
    (plan,) = plans_for(tmp_path, SOURCE, "header")
    assert plan.request.headers["Authorization"].startswith("Bearer eyJ")
    assert all(c.request.headers["Authorization"].startswith("Bearer ") for c in plan.controls)


def test_a_header_carries_the_token_alone_when_the_module_strips_no_prefix(tmp_path):
    source = textwrap.dedent('''
        import jwt
        from .security import AccessTokenBearer


        def google_login(payload):
            token = payload.id_token or payload.credential
            claims = jwt.decode(token, options={"verify_signature": False})
            return claims.get("email")
    ''')
    (plan,) = plans_for(tmp_path, source, "header")
    assert plan.request.headers["Authorization"].startswith("eyJ")
    assert "email" in plan.oracle.params["claims"]


def test_the_sink_target_asks_for_the_return_value():
    from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo
    d = FindingDescriptor(finding_id="pys1-" + "d" * 16, fingerprint="f" * 40, rule_id="JWT001", family="jwt-forgery",
                          sink_family="jwt-decode", classification="causal",
                          sink=SinkInfo(call="jwt.decode", location=Location(file="app.py", line=7),
                                        argument=ArgumentInfo(index=0)),
                          verifier="jwt", file_path="app.py", line_number=7, code="", flow_shape="direct")
    (target,) = VERIFIER.sink_targets(d)
    assert target.observe_result and target.sink_id == "pys1-" + "d" * 16


def test_the_signature_segment_is_canonical_base64url_for_any_token():
    import base64
    import binascii
    from pyspector.verify.families.jwt import _signature_segment
    for token in ("pys9d7648b22d0ea223", "pysa", "pysab", "pysabc", "pysabcd"):
        segment = _signature_segment(token)
        assert segment.startswith(token) and len(segment) % 4 == 0
        raw = base64.urlsafe_b64decode(segment)
        assert base64.urlsafe_b64encode(raw).decode() == segment            # canonical: nothing left unused
        try:
            base64.b64decode(segment.replace("-", "+").replace("_", "/"), validate=True)
        except binascii.Error as exc:  # pragma: no cover - the assertion below reports it
            raise AssertionError(exc)
