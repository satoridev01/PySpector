"""Tests for ``pyspector.verify.planning``, ``pyspector.verify.recipes_runtime`` and
``pyspector.verify.families.base`` (registry, contexts, helpers)."""
from __future__ import annotations

from pathlib import Path

import pytest

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    canary_plan_params,
    legitimate_control,
    negative_control,
    new_plan,
    shell_quote,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import (
    StrategyBudget,
    StrategyHint,
    assign_plan_ids,
    make_plan_id,
    merge_plans,
    normalise_text,
    order_variants,
    plan_fingerprint,
    rebind_plan,
    sink_target_for,
    strategy_name,
    usable_hints,
)
from pyspector.verify.recipes_runtime import (
    ALLOWED_OPERATORS,
    ListRecipeBook,
    OperatorContext,
    OperatorRefused,
    RequestRecipe,
    UnknownOperatorError,
    apply_hint,
    benign_input_value,
    discover_auth_endpoints,
    materialize_request,
    static_guard_values,
    validate_operators,
)


def make_descriptor(**overrides) -> FindingDescriptor:
    from pyspector.findings.model import ArgumentInfo, Location, SinkInfo

    base = dict(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="SHELL100",
        family="command-injection", sink_family="os-system", classification="causal",
        sink=SinkInfo(call="os.system", location=Location(file="app.py", line=10),
                      argument=ArgumentInfo(index=0, expression="cmd")),
        verifier="command", file_path="app.py", line_number=10, code="os.system(cmd)",
        flow_shape="direct", request_encoding="query",
    )
    base.update(overrides)
    return FindingDescriptor(**base)


# --------------------------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------------------------

def test_sink_target_for_uses_sink_location_and_finding_id():
    d = make_descriptor()
    t = sink_target_for(d)
    assert t.sink_id == d.finding_id
    assert t.file == "app.py"
    assert t.line == 10
    assert t.call == "os.system"
    assert t.argument_index == 0


def test_strategy_budget_consume_and_exhaustion():
    b = StrategyBudget(2)
    assert b.remaining == 2
    assert not b.exhausted
    assert b.consume()
    assert b.remaining == 1
    assert b.consume()
    assert b.exhausted
    assert not b.consume()           # nothing left


def test_strategy_budget_rejects_bad_max_attempts():
    with pytest.raises(ValueError):
        StrategyBudget(0)
    with pytest.raises(ValueError):
        StrategyBudget(-1)


def test_usable_hints_filters_by_maturity_and_dedupes():
    stable = StrategyHint(recipe_id="r1", operators=["use-native-route"], maturity="stable")
    dup = StrategyHint(recipe_id="r1b", operators=["use-native-route"], maturity="stable")
    guidance = StrategyHint(recipe_id="r2", maturity="guidance")
    candidate = StrategyHint(recipe_id="r3", maturity="candidate")
    quarantined = StrategyHint(recipe_id="r4", maturity="quarantined")
    usable, rejected = usable_hints([stable, dup, guidance, candidate, quarantined])
    assert [h.recipe_id for h in usable] == ["r1"]
    reasons = {h.recipe_id: r for h, r in rejected}
    assert "duplicate hint" in reasons["r1b"]
    assert "not usable" in reasons["r2"]
    assert "trusted evolution" in reasons["r3"]
    assert "not usable" in reasons["r4"]

    usable2, _ = usable_hints([stable, candidate], allow_candidate=True)
    assert {h.recipe_id for h in usable2} == {"r1", "r3"}


def test_order_variants_prefers_hints_then_keeps_native_fallback():
    native = ["query", "form", "json"]
    hints = [StrategyHint(recipe_id="r1", variants=["json", "header"])]
    ordered = order_variants(native, hints)
    assert ordered[0] == "json"
    assert set(ordered) >= {"query", "form", "json"}
    assert ordered[-1] in ("form", "query")   # native order preserved for the rest


def test_plan_fingerprint_stable_across_fresh_canaries_but_sensitive_to_shape():
    def plan(token, variant="query"):
        req = RequestSpec(method="GET", path="/run", query={"cmd": [token]}, encoding=variant)
        return ExploitPlan(plan_id="", finding_id="f1", family="command-injection", verifier="command",
                           framework="fake", sink=SinkTarget(sink_id="f1", file="app.py", line=10, call="os.system"),
                           request=req, oracle=OracleSpec(kind="canary-file", params={"tokens": [token]}))

    p1 = plan("pysaaaaaaaa")
    p2 = plan("pysbbbbbbbb")               # different canary token, same shape
    assert plan_fingerprint(p1) == plan_fingerprint(p2)

    p3 = plan("pysaaaaaaaa", variant="form")
    assert plan_fingerprint(p1) != plan_fingerprint(p3)


def test_make_plan_id_deterministic_and_assign_plan_ids():
    assert make_plan_id("f1", "abc") == make_plan_id("f1", "abc")
    assert make_plan_id("f1", "abc") != make_plan_id("f2", "abc")

    req = RequestSpec(method="GET", path="/x")
    plans = [ExploitPlan(plan_id="", finding_id="f1", family="command-injection", verifier="command",
                        framework="fake", sink=SinkTarget(sink_id="f1", file="a.py", line=1, call="os.system"),
                        request=req, oracle=OracleSpec(kind="canary-file"))]
    out = assign_plan_ids(plans)
    assert out[0].plan_id.startswith("plan-")


def test_merge_plans_dedupes_and_keeps_native_fallback_when_budget_tight():
    def plan(tag, token="t"):
        req = RequestSpec(method="GET", path="/run", query={"cmd": [token]})
        p = ExploitPlan(plan_id="", finding_id="f1", family="command-injection", verifier="command",
                       framework="fake", sink=SinkTarget(sink_id="f1", file="app.py", line=10, call="os.system"),
                       request=req, oracle=OracleSpec(kind="canary-file"), shape={"tag": tag})
        return p

    native = [plan("n1"), plan("n2"), plan("n3")]
    hinted = [plan("h1")]
    hinted[0].recipes = ["recipe-x"]
    merged = merge_plans(native, hinted, budget=2)
    assert len(merged) == 2
    assert merged[0].shape["tag"] == "h1"
    # one native plan is always kept as the fallback
    assert any(p.shape["tag"] in ("n1", "n2", "n3") for p in merged)

    # duplicate fingerprint (hinted equals native) collapses to the native/hinted combined count
    dup_native = plan("n1")
    merged2 = merge_plans([dup_native], [plan("n1")], budget=10)
    assert len(merged2) == 1


def test_merge_plans_budget_object_and_zero_remaining():
    b = StrategyBudget(1)
    b.consume()
    assert merge_plans([], [], b) == []


def test_rebind_plan_replaces_structural_values():
    req = RequestSpec(method="GET", path="/run", query={"cmd": ["pysoldtoken marker"]})
    plan = ExploitPlan(plan_id="p1", finding_id="f1", family="command-injection", verifier="command",
                      framework="fake", sink=SinkTarget(sink_id="f1", file="a.py", line=1, call="os.system"),
                      request=req, oracle=OracleSpec(kind="canary-file", params={"tokens": ["pysoldtoken"]}))
    rebound = rebind_plan(plan, [("pysoldtoken", "pysnewtoken")])
    assert rebound.oracle.params["tokens"] == ["pysnewtoken"]
    assert "pysnewtoken" in rebound.request.query["cmd"][0]
    assert "pysoldtoken" not in rebound.request.query["cmd"][0]


def test_strategy_name_native_vs_recipe():
    req = RequestSpec(method="GET", path="/run")
    p = ExploitPlan(plan_id="", finding_id="f1", family="command-injection", verifier="command", framework="fake",
                    sink=SinkTarget(sink_id="f1", file="a.py", line=1, call="os.system"), request=req,
                    oracle=OracleSpec(kind="canary-file"), shape={"variant": "query", "payload": "semicolon"})
    assert strategy_name(p).startswith("native:")
    p.recipes = ["recipe-1"]
    assert strategy_name(p).startswith("recipe:recipe-1:")


def test_normalise_text_masks_canaries_and_extras():
    text = "value=pysdeadbeef01 dir=/tmp/run-123"
    out = normalise_text(text, extra=["/tmp/run-123"])
    assert "pysdeadbeef01" not in out
    assert "/tmp/run-123" not in out


# --------------------------------------------------------------------------------------------
# recipes_runtime: operator allowlist and a few operators
# --------------------------------------------------------------------------------------------

def test_validate_operators_rejects_unknown():
    validate_operators(["use-native-route"])   # ok
    with pytest.raises(UnknownOperatorError):
        validate_operators(["use-native-route", "run-arbitrary-code"])


def test_allowed_operators_cover_the_contract_list():
    expected = {
        "use-native-route", "resolve-route-from-entry", "infer-required-siblings-from-schema",
        "infer-fixed-guard-values", "move-entry-to-query", "move-entry-to-body", "move-entry-to-path",
        "move-entry-to-header", "encode-as-json", "encode-as-form", "encode-as-multipart",
        "encode-as-base64", "select-payload-family", "select-oracle-family",
        "mint-session-from-discovered-auth-endpoints",
    }
    assert expected <= set(ALLOWED_OPERATORS)


def test_benign_input_value_type_aware():
    assert benign_input_value(InputSpec(name="age", location="query", type_hint="int")) == "1"
    assert benign_input_value(InputSpec(name="flag", location="query", type_hint="bool")) == "true"
    assert benign_input_value(InputSpec(name="email", location="query")) == "pyspector@example.com"
    assert benign_input_value(InputSpec(name="page", location="query")) == "1"
    assert benign_input_value(InputSpec(name="whatever", location="query", default="fixed")) == "fixed"


def test_static_guard_values_finds_equality_and_notequal_guards():
    source = """
def handler(request):
    mode = request.args.get('mode')
    cmd = request.args.get('cmd')
    if mode != 'exec':
        return 'nope'
    os.system(cmd)
"""
    guards = static_guard_values(source, line=7, tainted="cmd")
    assert guards == {"mode": "exec"}


def test_static_guard_values_membership_guard():
    source = """
def handler(request):
    role = request.args.get('role')
    cmd = request.args.get('cmd')
    if role in ('admin', 'root'):
        os.system(cmd)
"""
    guards = static_guard_values(source, line=6, tainted="cmd")
    assert guards == {"role": "admin"}


class FakeRoute:
    def __init__(self, path="/login", methods=("POST",), params=()):
        self.path = path
        self.methods = list(methods)
        self.params = list(params)
        self.body_kind = "form"


class FakeApp:
    def __init__(self, routes):
        self.routes = routes
        self.framework = "fake"


def test_discover_auth_endpoints_finds_login_route():
    login = FakeRoute(path="/auth/login", methods=["POST"])
    other = FakeRoute(path="/users/<id>", methods=["POST"])
    app = FakeApp([other, login])
    found_login, found_register = discover_auth_endpoints(app)
    assert found_login is login
    assert found_register is None


@pytest.mark.parametrize("paths,login,register", [
    (["/api/v1/auth/register", "/api/v1/auth/login", "/api/v1/auth/logout"], "/api/v1/auth/login",
     "/api/v1/auth/register"),                                         # registration under /auth stays registration
    (["/auth/token", "/auth/login", "/users"], "/auth/login", "/users"),  # an explicit login wins over a token route
    (["/session", "/signup"], "/session", "/signup"),
    (["/auth/refresh", "/auth/password/reset", "/auth/logout"], None, None),
])
def test_auth_endpoints_are_judged_by_their_most_specific_segment(paths, login, register):
    found_login, found_register = discover_auth_endpoints(FakeApp([FakeRoute(path=p, methods=["POST"]) for p in paths]))
    assert (found_login.path if found_login else None, found_register.path if found_register else None) == (
        login, register)


@pytest.mark.parametrize("path", [
    "/author/new/", "/api/book/authors/", "/api/author", "/users/acting-authority/new/", "/v1/agent/reauth",
    "/api/drive/oauth/start", "/oauth/microsoft/callback", "/api/publishing/youtube/authorize",
    "/account/login/code/", "/api/auth/code",
])
def test_a_route_that_only_contains_a_login_word_or_exchanges_a_code_is_no_login(path):
    # run43-30d signed in through each of these (taking "author", "oauth", "authorize" for "auth"; a one-time or OAuth
    # code for a password): none was an account route, none ever signed in
    assert discover_auth_endpoints(FakeApp([FakeRoute(path=path, methods=["POST"])]))[0] is None


@pytest.mark.parametrize("path", ["/authentication", "/auth/local/", "/session/new", "/login/email"])
def test_a_login_word_of_its_own_still_marks_a_login(path):
    # login routes of run43-30d's apps named by a segment other than the last
    found, _ = discover_auth_endpoints(FakeApp([FakeRoute(path=path, methods=["POST"])]))
    assert found is not None and found.path == path


def test_the_sandbox_password_shares_nothing_with_the_username_or_the_email():
    # Django's default UserAttributeSimilarityValidator refused "Pyspector-Pass-1" for the user "pyspector" (0.72
    # similar, the limit is 0.7); apps refused a password containing the username or the email
    import re
    from difflib import SequenceMatcher

    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, SANDBOX_USERNAME

    password = SANDBOX_PASSWORD.lower()
    for value in (SANDBOX_USERNAME, SANDBOX_EMAIL):
        assert value.split("@")[0] not in password
        for part in re.split(r"\W+", value) + [value]:
            assert SequenceMatcher(a=password, b=part).quick_ratio() < 0.7, part
    assert all(re.search(p, SANDBOX_PASSWORD) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))


def test_djangos_default_password_validators_accept_the_sandbox_account():
    validation = pytest.importorskip("django.contrib.auth.password_validation")
    from types import SimpleNamespace

    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, SANDBOX_USERNAME

    user = SimpleNamespace(username=SANDBOX_USERNAME, first_name=SANDBOX_USERNAME, last_name=SANDBOX_USERNAME,
                           email=SANDBOX_EMAIL)
    for validator in (validation.UserAttributeSimilarityValidator(), validation.MinimumLengthValidator(),
                      validation.CommonPasswordValidator(), validation.NumericPasswordValidator()):
        validator.validate(SANDBOX_PASSWORD, user)          # raises ValidationError on a refused password


def test_sign_in_bodies_carry_every_field_the_route_requires_under_the_apps_own_names():
    # the runs' FastAPI apps answered 422 "Field required" for contrasena, loginName, userId: the body only carried the
    # fields whose names were recognised
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, _credentials_request

    def route(path, *fields):
        r = FakeRoute(path=path, params=[InputSpec(name=n, location="json", required=True, type_hint="str")
                                         for n in fields])
        r.body_kind = "json"
        return r

    login = _credentials_request(route("/api/v1/auth/login", "email", "contrasena"), registering=False)
    assert login.json["email"] == SANDBOX_EMAIL and login.json["contrasena"] == SANDBOX_PASSWORD
    register = _credentials_request(route("/api/auth/register", "loginName", "password"), registering=True)
    signin = _credentials_request(route("/api/auth/login", "userId", "password"), registering=False)
    assert register.json["loginName"] == signin.json["userId"]          # the same account on both requests
    optional = FakeRoute(path="/auth/login", params=[InputSpec(name="nota", location="form", required=False)])
    assert "nota" not in _credentials_request(optional, registering=False).form


def test_a_declared_body_model_gets_only_its_own_fields():
    # LoginRequest(extra="forbid") with user_id and password answered 422 "extra_forbidden" for the username guess
    from pyspector.verify.recipes_runtime import SANDBOX_PASSWORD, _credentials_request

    route = FakeRoute(path="/api/v1/auth/login", params=[InputSpec(name=n, location="json", required=True,
                                                                    type_hint="str") for n in ("user_id", "password")])
    route.body_kind = "json"
    route.extras = {"body_template": {"user_id": "1", "password": "Sample-pass-1"}}
    assert _credentials_request(route, registering=False).json == {"user_id": SANDBOX_PASSWORD,
                                                                   "password": SANDBOX_PASSWORD}
    route.extras = {}                                     # fields read by the handler only: the guesses still help
    assert "username" in _credentials_request(route, registering=False).json


def test_a_sign_up_keeps_the_values_its_model_constrains():
    # sign-ups answered 422/400 when every required field got the password: a role limited to choices, a flag
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, _credentials_request

    params = [InputSpec(name=n, location="json", required=True, type_hint=h) for n, h in (
        ("user_id", "str"), ("password", "str"), ("email", "email"), ("role", "str"),
        ("must_reset_password", "bool"), ("age", "int"))]
    route = FakeRoute(path="/auth/register", params=params)
    route.body_kind = "json"
    route.extras = {"body_template": {"user_id": "1", "password": "Sample-pass-1", "email": "user@example.com",
                                      "role": "designer", "must_reset_password": True, "age": 18}}
    assert _credentials_request(route, registering=True).json == {
        "user_id": SANDBOX_PASSWORD, "password": SANDBOX_PASSWORD, "email": SANDBOX_EMAIL, "role": "designer",
        "must_reset_password": True, "age": 18}


def test_a_nested_sign_up_model_gets_the_account_inside_its_object():
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, _credentials_request

    route = FakeRoute(path="/api/register", params=[
        InputSpec(name="user/email", location="json", required=True, type_hint="email"),
        InputSpec(name="user/password", location="json", required=True, type_hint="str"),
        InputSpec(name="accept_terms", location="json", required=True, type_hint="bool")])
    route.extras = {"body_template": {"user": {"email": "user@example.com", "password": "Sample-pass-1"},
                                      "accept_terms": True}}
    request = _credentials_request(route, registering=True)
    assert request.encoding == "json" and request.json == {
        "user": {"email": SANDBOX_EMAIL, "password": SANDBOX_PASSWORD}, "accept_terms": True}


def test_discover_auth_endpoints_refuses_when_none_found():
    app = FakeApp([FakeRoute(path="/users/<id>", methods=["POST"])])
    login, register = discover_auth_endpoints(app)
    assert login is None


def test_apply_hint_unknown_operator_raises_before_applying():
    hint = StrategyHint(recipe_id="r1", operators=["move-entry-to-query", "not-an-operator"])

    class Ctx:
        descriptor = make_descriptor()
        app = FakeApp([])
        route = FakeRoute()
        adapter = None
        project_root = None

    with pytest.raises(UnknownOperatorError):
        apply_hint(hint, Ctx())


def test_apply_hint_move_to_body_refused_for_get_only_route():
    hint = StrategyHint(recipe_id="r1", operators=["move-entry-to-body"])
    ctx = OperatorContext(descriptor=make_descriptor(), app=FakeApp([]),
                         route=FakeRoute(methods=["GET"]), adapter=None)
    with pytest.raises(OperatorRefused):
        apply_hint(hint, ctx)


def test_apply_hint_select_payload_family_requires_param():
    hint = StrategyHint(recipe_id="r1", operators=["select-payload-family"], params={})
    ctx = OperatorContext(descriptor=make_descriptor(), app=FakeApp([]), route=FakeRoute(), adapter=None)
    with pytest.raises(OperatorRefused):
        apply_hint(hint, ctx)

    hint2 = StrategyHint(recipe_id="r1", operators=["select-payload-family"],
                         params={"select-payload-family": {"family": "substitution"}})
    recipe = apply_hint(hint2, ctx)
    assert recipe.payload_family == "substitution"


# --------------------------------------------------------------------------------------------
# families.base: registry, PlanContext, helpers
# --------------------------------------------------------------------------------------------

def test_registry_discovers_command_verifier():
    families_base.reset_registry()
    reg = families_base.registry()
    assert "command" in reg
    assert families_base.verifier_for(make_descriptor()).id == "command"
    families_base.reset_registry()


def test_shell_quote_leaves_safe_text_unquoted_and_quotes_dangerous_text():
    assert shell_quote("localhost") == "localhost"
    assert shell_quote("a; b") != "a; b"


def test_plan_context_variants_prefers_recipe_variant_and_builds_request():
    class Adapter:
        def variants(self, app, route, descriptor):
            return ["query", "form"]

        def build_request(self, app, route, descriptor, value, variant):
            return RequestSpec(method="GET", path=route.path, query={"cmd": [value]}, encoding=variant)

    descriptor = make_descriptor()
    route = FakeRoute(path="/run", methods=["GET"])
    factory = CanaryFactory(seed=1)
    ctx = PlanContext(descriptor=descriptor, app=FakeApp([route]), route=route, adapter=Adapter(),
                     canary_factory=factory, canary_dir="/canary", oracle_url="http://x",
                     recipe=RequestRecipe())
    assert ctx.variants() == ["query", "form"]
    req = ctx.request("payload", "query")
    assert req.query["cmd"] == ["payload"]

    ctx.recipe.variant = "form"
    assert ctx.variants() == ["form"]


def test_a_one_segment_path_parameter_is_never_asked_to_carry_a_slash():
    # the server decodes the %2F and splits the segment: the request answers 404 (guessed routes of run43-30d's open
    # redirect, path traversal and SSRF findings)
    from dataclasses import replace
    from urllib.parse import quote

    class Adapter:
        def variants(self, app, route, descriptor):
            return ["path", "query"]

        def build_request(self, app, route, descriptor, value, variant):
            if variant == "path":
                return RequestSpec(method="GET", path="/items/" + quote(value, safe=""), encoding=variant)
            return RequestSpec(method="GET", path="/items/1", query={"item_id": [value]}, encoding=variant)

    descriptor = replace(make_descriptor(), required_inputs=[
        InputSpec(name="item_id", location="path", role="tainted", required=True)])
    for path, refused in (("/items/{item_id}", True), ("/items/{item_id:path}", False), ("/items/<path:item_id>", False)):
        route = FakeRoute(path=path, methods=["GET"])
        ctx = PlanContext(descriptor=descriptor, app=FakeApp([route]), route=route, adapter=Adapter(),
                          canary_factory=CanaryFactory(seed=1), canary_dir="/canary", oracle_url="http://x",
                          recipe=RequestRecipe())
        if refused:
            with pytest.raises(ValueError):
                ctx.request("http://oracle/r", "path")
        else:
            assert ctx.request("http://oracle/r", "path").path.startswith("/items/")
        assert ctx.request("plain", "path").path == "/items/plain"
        assert ctx.request("http://oracle/r", "query").query["item_id"] == ["http://oracle/r"]


def test_new_plan_and_controls_helpers():
    class Adapter:
        def variants(self, app, route, descriptor):
            return ["query"]

        def build_request(self, app, route, descriptor, value, variant):
            return RequestSpec(method="GET", path="/run", query={"cmd": [value]}, encoding=variant)

    descriptor = make_descriptor()
    route = FakeRoute(path="/run", methods=["GET"])
    factory = CanaryFactory(seed=2)

    class V(FamilyVerifier):
        id = "command"
        families = ("command-injection",)

        def build_plans(self, ctx):
            return []

        def evaluate(self, ctx):
            return EvalOutcome(False, OracleEvidence(kind="canary-file", observed=False))

    ctx = PlanContext(descriptor=descriptor, app=FakeApp([route]), route=route, adapter=Adapter(),
                     canary_factory=factory, canary_dir="/canary", oracle_url="http://x")
    neg = negative_control(ctx, "benign", "query")
    legit = legitimate_control(ctx, "benign2", "query")
    assert neg.kind == "negative" and legit.kind == "legitimate"
    plan = new_plan(ctx, verifier=V(), request=ctx.request("x", "query"),
                   oracle=OracleSpec(kind="canary-file", params=canary_plan_params(factory, ["t1"])),
                   controls=[neg, legit])
    assert plan.finding_id == descriptor.finding_id
    assert plan.shape["flow_shape"] == "direct"
    assert plan.oracle.params["tokens"] == ["t1"]
