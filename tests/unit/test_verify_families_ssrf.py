"""Unit tests for the SSRF family verifier: URL-context analysis, payload-shape rendering
(harmlessness) and ``evaluate``/``precheck`` against a fake ``RunningApp``."""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, TraceStep
from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.ssrf import (
    SsrfVerifier,
    UrlShapeSpec,
    analyze_url_context,
    render_url_value,
    ssrf_payload_specs,
)
from pyspector.verify.models import ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult


def descriptor(call="urllib.request.urlopen", expression="url", code="urlopen(url)", source_name="url",
              flow_shape="direct", argument_index=0, line=5) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="SSRF_001",
        family="ssrf", sink_family="http-client", classification="causal",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=argument_index, expression=expression)),
        verifier="ssrf", file_path="app.py", line_number=line, code=code, flow_shape=flow_shape,
        request_encoding="query",
        trace=[TraceStep(kind="param", location=Location(file="app.py", line=1), expression=source_name)],
    )


# --------------------------------------------------------------------------------------------
# analyze_url_context
# --------------------------------------------------------------------------------------------

def test_direct_flow_is_whole_control():
    d = descriptor(flow_shape="direct", expression="url")
    ctx = analyze_url_context(d)
    assert ctx.position == "whole"


def test_scheme_only_prefix_is_authority_control():
    d = descriptor(flow_shape="concat", expression="'http://' + host", source_name="host")
    ctx = analyze_url_context(d)
    assert ctx.position == "authority"


def test_scheme_and_literal_host_is_fixed():
    d = descriptor(flow_shape="concat", expression="'http://api.example.com/' + path", source_name="path")
    ctx = analyze_url_context(d)
    assert ctx.position == "fixed"


def test_fstring_authority_is_detected():
    d = descriptor(flow_shape="f-string", expression="f'http://{host}/x'", source_name="host")
    ctx = analyze_url_context(d)
    assert ctx.position == "authority"


def test_unparseable_expression_falls_back_to_whole():
    d = descriptor(flow_shape="unknown", expression="???not-parseable(((", source_name="host")
    ctx = analyze_url_context(d)
    assert ctx.position == "whole"


def test_empty_expression_falls_back_to_whole():
    d = descriptor(flow_shape="unknown", expression="", source_name="host")
    ctx = analyze_url_context(d)
    assert ctx.position == "whole"


# --------------------------------------------------------------------------------------------
# payload shapes: rendering + harmlessness
# --------------------------------------------------------------------------------------------

def test_specs_include_ip_encodings_only_for_dotted_ipv4():
    ids = [s.shape_id for s in ssrf_payload_specs("127.0.0.1")]
    assert "decimal-ip" in ids and "hex-ip" in ids
    ids2 = [s.shape_id for s in ssrf_payload_specs("oracle.internal")]
    assert "decimal-ip" not in ids2 and "hex-ip" not in ids2


@pytest.mark.parametrize("shape_id", ["plain", "userinfo", "decimal-ip", "hex-ip"])
def test_whole_rendering_points_only_at_oracle(shape_id):
    spec = UrlShapeSpec(shape_id, shape_id)
    value = render_url_value(spec, "whole", "http", "127.0.0.1", 9999, "/cb/mytoken")
    assert value.startswith("http://")
    assert "/cb/mytoken" in value
    # never names any destination other than the oracle's own port, in any encoding
    for forbidden in ("example.com", "evil", " ", "\t"):
        assert forbidden not in value


def test_authority_rendering_omits_scheme():
    spec = UrlShapeSpec("plain", "plain")
    value = render_url_value(spec, "authority", "http", "127.0.0.1", 9999, "/cb/tok")
    assert not value.startswith("http")
    assert value == "127.0.0.1:9999/cb/tok"


def test_decimal_and_hex_forms_encode_the_same_ip():
    decimal = render_url_value(UrlShapeSpec("decimal-ip", "d"), "whole", "http", "127.0.0.1", 80, "/cb/t")
    hexf = render_url_value(UrlShapeSpec("hex-ip", "h"), "whole", "http", "127.0.0.1", 80, "/cb/t")
    assert decimal == "http://2130706433:80/cb/t"
    assert hexf == "http://0x7f000001:80/cb/t"


def test_userinfo_shape_keeps_real_host_after_at_sign():
    value = render_url_value(UrlShapeSpec("userinfo", "u"), "whole", "http", "127.0.0.1", 80, "/cb/t")
    assert value == "http://trusted.internal@127.0.0.1:80/cb/t"


# --------------------------------------------------------------------------------------------
# evaluate / precheck against a fake RunningApp
# --------------------------------------------------------------------------------------------

class FakeRunningApp:
    def __init__(self, hits: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> None:
        self._hits = hits or {}

    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:1"

    @property
    def oracle_url(self) -> str:
        return "http://127.0.0.1:2"

    @property
    def canary_dir(self) -> str:
        return "/canary"

    def request(self, spec):
        return HttpResult(status=200)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return False

    def read_file(self, path):
        return None

    def oracle_hits(self, token=None):
        if token is None:
            return [h for hits in self._hits.values() for h in hits]
        return list(self._hits.get(token, []))

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def make_plan(token="ssrftoken000") -> ExploitPlan:
    return ExploitPlan(
        plan_id="p1", finding_id="f1", family="ssrf", verifier="ssrf", framework="flask",
        sink=SinkTarget(sink_id="f1", file="app.py", line=5, call="urllib.request.urlopen"),
        request=RequestSpec(method="GET", path="/fetch", query={"url": ["x"]}),
        oracle=OracleSpec(kind="http-callback", params={"tokens": [token], "oracle_url": "http://127.0.0.1:2"}),
    )


def test_evaluate_observes_a_recent_hit_with_the_token():
    plan = make_plan()
    run = FakeRunningApp({"ssrftoken000": [{"ts": 1000.0, "token": "ssrftoken000"}]})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run, request_ts=999.0)
    outcome = SsrfVerifier().evaluate(ctx)
    assert outcome.effect_observed is True
    assert outcome.evidence.observed is True


def test_evaluate_ignores_a_hit_before_the_request_was_sent():
    plan = make_plan()
    run = FakeRunningApp({"ssrftoken000": [{"ts": 10.0, "token": "ssrftoken000"}]})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run, request_ts=999.0)
    outcome = SsrfVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_no_hit_is_not_observed():
    plan = make_plan()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run, request_ts=999.0)
    outcome = SsrfVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_precheck_refuses_stale_hit():
    plan = make_plan()
    run = FakeRunningApp({"ssrftoken000": [{"ts": 1.0}]})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    reason = SsrfVerifier().precheck(ctx)
    assert reason is not None and "already recorded" in reason


def test_precheck_passes_when_no_prior_hit():
    plan = make_plan()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    assert SsrfVerifier().precheck(ctx) is None


def test_the_legitimate_control_is_informational_for_the_fix_proof(tmp_path):
    """Offline, the oracle is the only destination the app reaches and it is internal: a correct destination policy
    refuses it, so the fix proof records the control without requiring it to be preserved."""
    from pyspector.findings.model import (
        ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
    from pyspector.verify.adapters.flask import ADAPTER
    from pyspector.verify.families.base import PlanContext
    from pyspector.verify.families.ssrf import VERIFIER
    from pyspector.verify.oracle.canary import CanaryFactory
    from pyspector.verify.planning import sink_target_for
    from pyspector.verify.recipes_runtime import RequestRecipe

    (tmp_path / "app.py").write_text(
        "import requests\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        "@app.route('/fetch')\ndef fetch():\n    return requests.get(request.args.get('url')).text\n")
    line = 9
    d = FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="f" * 40, rule_id="SSRF_001", family="ssrf", sink_family="http",
        classification="causal", verifier="ssrf",
        sink=SinkInfo(call="requests.get", location=Location(file="app.py", line=line, col=11),
                      argument=ArgumentInfo(index=0, expression="request.args.get('url')")),
        file_path="app.py", line_number=line, code="requests.get(request.args.get('url'))", flow_shape="direct",
        request_encoding="query", source=SourceInfo(expression="request.args.get('url')", kind="http-query", name="url"),
        required_inputs=[InputSpec(name="url", location="query", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path="/fetch", methods=["GET"])))
    app = ADAPTER.discover(tmp_path, ADAPTER.detect_all(tmp_path)[0])
    ctx = PlanContext(descriptor=d, app=app, route=ADAPTER.resolve_route(app, d), adapter=ADAPTER,
                      canary_factory=CanaryFactory(seed=3), canary_dir="/canary", oracle_url="http://oracle:9000",
                      sink=sink_target_for(d), recipe=RequestRecipe(), limit=4, project_root=tmp_path)
    plans = VERIFIER.build_plans(ctx)
    assert plans
    for plan in plans:
        kinds = {c.kind: c for c in plan.controls}
        assert kinds["legitimate"].preserve is False and kinds["negative"].preserve is True


# --------------------------------------------------------------------------------------------
# bypass variants (the fix proof)
# --------------------------------------------------------------------------------------------

class PlanAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/fetch", query={"url": [value]}, encoding=variant)


class PlanRoute:
    path = "/fetch"
    methods = ["GET"]
    body_kind = "none"
    params: List[Any] = []


class PlanApp:
    framework = "fake"


class DockerLikeRun(FakeRunningApp):
    """The Docker sandbox: the oracle answers ``oracle`` and a public-looking rebinding name on the run's network."""

    rebinding_host = "rebind.callback.satori.ci"

    @property
    def oracle_url(self) -> str:
        return "http://oracle:9000"

    def oracle_address(self):
        return "172.30.0.2"


class LocalLikeRun(FakeRunningApp):
    """The local sandbox: the oracle listens on loopback; no network of its own, no DNS to rebind."""

    @property
    def oracle_url(self) -> str:
        return "http://127.0.0.1:41000"


def verified_plans(oracle_url: str, **kw: Any) -> List[ExploitPlan]:
    from pyspector.verify.families.base import PlanContext
    from pyspector.verify.oracle.canary import CanaryFactory

    ctx = PlanContext(descriptor=descriptor(**kw), app=PlanApp(), route=PlanRoute(), adapter=PlanAdapter(),
                      canary_factory=CanaryFactory(seed=11), canary_dir="/canary", oracle_url=oracle_url)
    return SsrfVerifier().build_plans(ctx)


def test_a_verified_ssrf_is_replayed_with_the_oracles_private_address_and_a_rebinding_name():
    plan = verified_plans("http://oracle:9000")[0]
    token = plan.oracle.params["tokens"][0]
    assert plan.shape["payload"] == "plain" and plan.request.query["url"] == ["http://oracle:9000/cb/" + token]
    variants = SsrfVerifier().bypass_variants(plan, DockerLikeRun())
    assert {v.variant_id: v.plan.request.query["url"][0] for v in variants} == {
        "userinfo": "http://trusted.internal@oracle:9000/cb/" + token,
        "private-ip-literal": "http://172.30.0.2:9000/cb/" + token,
        "private-ip-decimal": "http://2887647234:9000/cb/" + token,
        "private-ip-hex": "http://0xac1e0002:9000/cb/" + token,
        "rebinding-hostname": "http://rebind.callback.satori.ci:9000/cb/" + token,
    }
    assert plan.request.query["url"] == ["http://oracle:9000/cb/" + token]          # the verified plan is unchanged
    for variant in variants:
        # the same callback oracle judges it: the same token path, and a host that is the oracle's in every case
        assert variant.plan.oracle == plan.oracle and variant.plan.controls == plan.controls
        url = urlsplit(variant.plan.request.query["url"][0])
        assert url.path == "/cb/" + token and url.port == 9000
        assert url.hostname in ("oracle", "172.30.0.2", "2887647234", "0xac1e0002", "rebind.callback.satori.ci")
        assert variant.label and variant.advice and "172.30" not in variant.label and token not in variant.label


def test_on_the_local_runtime_the_loopback_oracle_is_written_in_the_familys_own_encodings():
    plan = verified_plans("http://127.0.0.1:41000")[0]
    token = plan.oracle.params["tokens"][0]
    assert {v.variant_id: v.plan.request.query["url"][0]
            for v in SsrfVerifier().bypass_variants(plan, LocalLikeRun())} == {
        "userinfo": "http://trusted.internal@127.0.0.1:41000/cb/" + token,
        "decimal-ip": "http://2130706433:41000/cb/" + token,
        "hex-ip": "http://0x7f000001:41000/cb/" + token,
    }


def test_an_authority_ssrf_keeps_the_apps_own_scheme_in_every_variant():
    plan = verified_plans("http://oracle:9000", flow_shape="concat", expression="'http://' + host",
                          source_name="host")[0]
    token = plan.oracle.params["tokens"][0]
    assert plan.shape["position"] == "authority" and plan.request.query["url"] == ["oracle:9000/cb/" + token]
    values = [v.plan.request.query["url"][0] for v in SsrfVerifier().bypass_variants(plan, DockerLikeRun())]
    assert values == ["trusted.internal@oracle:9000/cb/" + token, "172.30.0.2:9000/cb/" + token,
                      "2887647234:9000/cb/" + token, "0xac1e0002:9000/cb/" + token,
                      "rebind.callback.satori.ci:9000/cb/" + token]


def test_no_variant_when_the_request_does_not_carry_the_url_as_the_family_wrote_it():
    plan = verified_plans("http://oracle:9000")[0]
    plan.request.query["url"] = ["aHR0cDovL29yYWNsZTo5MDAw"]                      # a recipe encoded the value
    assert SsrfVerifier().bypass_variants(plan, DockerLikeRun()) == []
    assert SsrfVerifier().bypass_variants(make_plan(), LocalLikeRun()) == []        # its request names no oracle URL
