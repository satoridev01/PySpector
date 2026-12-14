"""Tests for the SQL family verifier: context analysis, payload shapes (harmlessness, per-context
rendering), plan construction (controls, tokens, refusals, replay re-keying) and the differential oracle
(``evaluate``), including the false-verification negatives (error pages, payload echoes, ignored filters,
missing sink binding)."""
from __future__ import annotations

import json
import re
from typing import Callable, Dict, List, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, SourceInfo
from pyspector.verify.families import base as families_base
from pyspector.verify.families import sql as sqlmod
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.sql import (
    SqlContext,
    SqlVerifier,
    Tokens,
    analyze_sql_context,
    first_word,
    marker_expr,
    normalise_body,
    ordered_items,
    render_shape,
    reset_probe_cache,
    row_units,
    scan_sql_state,
    select_columns,
    shapes_for,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, ProbeObservation, RequestSpec, SinkTarget
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import rebind_plan
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp


def descriptor(call="cur.execute", expression="q", source_name="name", flow_shape="concat", line=2,
               index=0, code="cur.execute(q)") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="PY101", family="sql-injection",
        sink_family="db-execute", classification="causal", verifier="sql",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=index, expression=expression)),
        file_path="app.py", line_number=line, code=code, flow_shape=flow_shape, request_encoding="query",
        source=SourceInfo(expression="request.args.get('%s')" % source_name, kind="http-query", name=source_name),
    )


def ctx_of(source: str, call="cur.execute", name="name", line=2, expression="q", index=0) -> SqlContext:
    d = descriptor(call=call, source_name=name, line=line, expression=expression, index=index)
    return analyze_sql_context(d, source_text=source)


# --------------------------------------------------------------------------------------------
# low-level scanners
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("prefix,expected", [
    ("SELECT * FROM t WHERE a = ", ("none", 0)),
    ("SELECT * FROM t WHERE a = '", ("single", 0)),
    ("SELECT * FROM t WHERE a = 'it''s' AND b = '", ("single", 0)),
    ('SELECT * FROM t WHERE a = "', ("double", 0)),
    ("SELECT * FROM t WHERE a IN (", ("none", 1)),
    ("SELECT * FROM t WHERE (a = 1 AND (b = '", ("single", 2)),
    ("SELECT '(' FROM t WHERE a = ", ("none", 0)),     # parenthesis inside a literal does not count
])
def test_scan_sql_state(prefix, expected):
    assert scan_sql_state(prefix) == expected


@pytest.mark.parametrize("prefix,expected", [
    ("SELECT id, name FROM users WHERE n = '", 2),
    ("select id FROM users WHERE n = ", 1),
    ("SELECT * FROM users WHERE id = ", None),
    ("SELECT id, COUNT(a, b) FROM users WHERE ", 2),
    ("SELECT id, ", None),                                 # the slot is inside the select list
    ("SELECT 'a,b', c FROM t WHERE ", 2),
])
def test_select_columns(prefix, expected):
    assert select_columns(prefix) == expected


def test_first_word():
    assert first_word("  SELECT 1") == "select"
    assert first_word("(select 1)") == "select"
    assert first_word("delete from t") == "delete"
    assert first_word("") == ""


# --------------------------------------------------------------------------------------------
# context analysis
# --------------------------------------------------------------------------------------------

def test_context_single_quoted_concat():
    source = (
        "def h(name):\n"
        "    cur.execute(\"SELECT id, name FROM users WHERE name = '\" + name + \"'\")\n"
    )
    sc = ctx_of(source)
    assert (sc.quote, sc.depth, sc.position, sc.statement) == ("single", 0, "value", "select")
    assert sc.closes_quote and not sc.has_tail and sc.columns == 2 and sc.source == "ast"


def test_context_numeric_fstring_with_tail():
    source = (
        "def h(name):\n"
        "    cur.execute(f'SELECT id FROM t WHERE id = {name} ORDER BY id')\n"
    )
    sc = ctx_of(source)
    assert sc.quote == "none" and sc.has_tail and sc.suffix.strip() == "ORDER BY id" and sc.columns == 1


def test_context_in_list_depth_and_percent_format():
    source = (
        "def h(name):\n"
        "    cur.execute('SELECT id FROM t WHERE id IN (%s) ORDER BY id' % name)\n"
    )
    sc = ctx_of(source)
    assert sc.quote == "none" and sc.depth == 1


def test_context_like_wildcard_close():
    source = (
        "def h(name):\n"
        "    cur.execute(\"SELECT id FROM t WHERE body LIKE '%%%s%%'\" % name)\n"
    )
    sc = ctx_of(source)
    assert sc.quote == "single" and sc.closes_quote and sc.wildcard_close and not sc.has_tail


def test_context_variable_built_in_steps_and_taint_survives_assignment():
    source = (
        "def h():\n"
        "    name = request.args.get('name', '')\n"
        "    q = \"SELECT id FROM users WHERE name = '\"\n"
        "    q += name\n"
        "    q += \"'\"\n"
        "    cur.execute(q)\n"
    )
    d = descriptor(line=6, source_name="name", expression="q")
    sc = analyze_sql_context(d, source_text=source)
    assert sc.quote == "single" and sc.closes_quote and sc.position == "value"


def test_context_text_wrapper_is_unwrapped():
    source = (
        "def h(uid):\n"
        "    db.session.execute(text(f\"SELECT * FROM users WHERE id = {uid}\"))\n"
    )
    sc = ctx_of(source, call="db.session.execute", name="uid")
    assert sc.quote == "none" and sc.statement == "select" and sc.refusal is None


def test_context_whole_statement_direct():
    source = "def h(q):\n    cur.execute(q)\n"
    sc = ctx_of(source, name="q")
    assert sc.position == "whole" and sc.statement == "unknown"


def test_context_order_by_position():
    source = "def h(col):\n    cur.execute('SELECT id FROM t ORDER BY ' + col)\n"
    sc = ctx_of(source, name="col")
    assert sc.position == "order"


def test_context_select_list_position():
    source = "def h(col):\n    cur.execute('SELECT ' + col + ' FROM t')\n"
    sc = ctx_of(source, name="col")
    assert sc.position == "select-list"


@pytest.mark.parametrize("sql,fragment", [
    ("INSERT INTO t (a) VALUES ('\" + v + \"')", "write"),
    ("UPDATE t SET a = '\" + v + \"'", "write"),
    ("DELETE FROM t WHERE a = '\" + v + \"'", "write"),
    ("DROP TABLE \" + v + \"", "write"),
])
def test_context_write_statements_are_refused(sql, fragment):
    source = "def h(v):\n    cur.execute(\"%s\")\n" % sql
    sc = ctx_of(source, name="v")
    assert sc.statement == fragment
    assert sc.refusal and "write" in sc.refusal
    assert shapes_for(sc) == []


def test_context_table_and_limit_slots_are_refused():
    sc = ctx_of("def h(t):\n    cur.execute('SELECT * FROM ' + t)\n", name="t")
    assert sc.position == "table" and sc.refusal
    sc = ctx_of("def h(n):\n    cur.execute('SELECT * FROM t LIMIT ' + n)\n", name="n")
    assert sc.position == "limit" and sc.refusal


@pytest.mark.parametrize("call", ["cur.executemany", "conn.executescript"])
def test_context_executemany_and_executescript_are_refused(call):
    sc = ctx_of("def h(n):\n    %s('SELECT 1 WHERE a = ' + n)\n" % call, call=call, name="n")
    assert sc.refusal and "read-only differential" in sc.refusal


def test_context_parameterised_statement_has_no_slot():
    source = "def h(name):\n    cur.execute('SELECT id FROM t WHERE n = ?', (name,))\n"
    sc = ctx_of(source)
    assert sc.refusal and "no attacker-controlled slot" in sc.refusal


@pytest.mark.parametrize("body,line", [
    ("    session.execute(select(User).where(User.email == email).order_by(User.id))\n", 2),
    ("    stmt = select(User.id).where(User.email == email)\n    session.execute(stmt)\n", 3),
    ("    session.execute(update(User).where(User.id == 1).values(email=email))\n", 2),
    ("    session.execute(select(User).where(User.name.in_([email])).where(text('active = 1')))\n", 2),
])
def test_expression_api_statements_bind_their_values(body, line):
    sc = ctx_of("def h(email):\n" + body, call="session.execute", name="email", line=line)
    assert sc.refusal and "SQLAlchemy's expression API" in sc.refusal and "bound parameters" in sc.refusal


@pytest.mark.parametrize("body", [
    "    session.execute(select(User).where(text(f\"email = '{email}'\")))\n",
    "    session.execute(select(User).order_by(literal_column(email)))\n",
    "    session.execute(text(f\"SELECT * FROM users WHERE email = '{email}'\"))\n",
])
def test_raw_sql_inside_or_instead_of_a_construct_is_still_analysed(body):
    sc = ctx_of("def h(email):\n" + body, call="session.execute", name="email")
    assert not (sc.refusal and "expression API" in sc.refusal)


def test_context_without_source_uses_expression_then_flow_shape():
    d = descriptor(expression="\"SELECT 1 FROM t WHERE n = '\" + name + \"'\"")
    sc = analyze_sql_context(d, source_text=None)
    assert sc.source == "expression" and sc.quote == "single"
    d = descriptor(expression="", flow_shape="direct")
    sc = analyze_sql_context(d, source_text=None)
    assert sc.position == "whole" and sc.source == "fallback"
    d = descriptor(expression="", flow_shape="wrapper-call")
    sc = analyze_sql_context(d, source_text=None)
    assert sc.quote == "unknown"


# --------------------------------------------------------------------------------------------
# shapes and payloads
# --------------------------------------------------------------------------------------------

def single_ctx(**kw) -> SqlContext:
    base = dict(quote="single", position="value", statement="select", closes_quote=True, columns=2)
    base.update(kw)
    return SqlContext(**base)


def test_shapes_order_without_tail_prefers_balanced_then_union():
    specs = shapes_for(single_ctx())
    ids = [s.shape_id for s in specs]
    assert ids[0] == "boolean-balanced-single"
    assert ids[1] == "boolean-dash-single"
    assert ids[2].startswith("union-dash-single-2")


def test_shapes_with_tail_prefer_comment():
    specs = shapes_for(single_ctx(has_tail=True))
    assert specs[0].shape_id == "boolean-dash-single"


def test_shapes_unknown_quote_interleaves_quote_states():
    specs = shapes_for(SqlContext(quote="unknown", position="unknown", statement="unknown"))
    booleans = [s for s in specs if s.technique == "boolean"]
    assert [s.quote for s in booleans[:3]] == ["none", "single", "double"]


def test_shapes_whole_statement_is_computed_first():
    specs = shapes_for(SqlContext(quote="none", position="whole", statement="unknown"))
    assert specs[0].technique == "computed" and specs[1].technique == "boolean"


def test_shapes_order_position_uses_row_key_columns():
    specs = shapes_for(SqlContext(quote="none", position="order", statement="select"), key_columns=("rowid", "id"))
    assert [s.shape_id for s in specs] == ["order-case-rowid", "order-case-id"]


def test_shapes_prefer_technique():
    specs = shapes_for(single_ctx(), prefer="union")
    assert specs[0].technique == "union"


FORBIDDEN = re.compile(r"\b(drop|insert|update|delete|attach|pragma|load_extension|create|alter|exec|truncate|"
                       r"replace|vacuum|readfile|writefile)\b|;|xp_|--\s*$", re.I)
ALLOWED_CHARS = re.compile(r"^[A-Za-z0-9_ '\"|=()*,/%.\-]+$")


def test_all_rendered_payloads_are_harmless_reads():
    contexts = [
        single_ctx(), single_ctx(has_tail=True), single_ctx(wildcard_close=True),
        single_ctx(quote="double", closes_quote=False, has_tail=True),
        SqlContext(quote="none", position="value", statement="select", depth=2),
        SqlContext(quote="unknown", position="unknown", statement="unknown"),
        SqlContext(quote="none", position="whole", statement="unknown"),
        SqlContext(quote="none", position="whole", statement="fragment", kind="where"),
        SqlContext(quote="none", position="order", statement="select"),
        SqlContext(quote="none", position="select-list", statement="select"),
        SqlContext(kind="column", quote="none", position="select-list", statement="fragment", alias_key=True),
    ]
    t = Tokens(tok="pysaaaaaaaaaaaaaaaa", h2="pysbbbbbbbbbbbbbbbb", ctl="pysccccccccccccccc")
    seen = 0
    for sc in contexts:
        for spec in shapes_for(sc, key_columns=("rowid", "id")):
            r = render_shape(sc, spec, t)
            for text in (r.attack, r.contradiction, r.baseline, r.benign, r.legit):
                if text is None:
                    continue
                seen += 1
                stripped = re.sub(r"--\s*$", "", text)
                assert not FORBIDDEN.search(stripped), (spec.shape_id, text)
                assert ALLOWED_CHARS.match(text.rstrip()), (spec.shape_id, text)
            assert t.tok in r.attack            # every attack carries the primary token (probe binding)
    assert seen > 50


def test_boolean_payload_rendering_per_context():
    t = Tokens(tok="pysaaaaaaaaaaaaaaaa", h2="", ctl="pysccccccccccccccc")
    sc = single_ctx()
    specs = {s.shape_id: s for s in shapes_for(sc)}
    r = render_shape(sc, specs["boolean-balanced-single"], t)
    assert r.attack == "pysnomatch' OR 'pysaaaaaaaaaaaaaaaa' = 'pysaaaaaaaaaaaaaaaa"
    assert r.contradiction == "pysnomatch' OR 'pysaaaaaaaaaaaaaaaa' = 'pysaaaaaaaaaaaaaaaaz"
    assert r.baseline == "pysnomatch" and r.benign == t.ctl
    r = render_shape(sc, specs["boolean-dash-single"], t)
    assert r.attack == "pysnomatch' OR 'pysaaaaaaaaaaaaaaaa' = 'pysaaaaaaaaaaaaaaaa' -- "
    # LIKE '%x%' context: the open condition is absorbed by the trailing '%'
    like = single_ctx(wildcard_close=True)
    spec = [s for s in shapes_for(like) if s.shape_id == "boolean-balanced-single"][0]
    assert "LIKE" in render_shape(like, spec, t).attack
    # parenthesised numeric slot: parentheses are closed and reopened
    deep = SqlContext(quote="none", position="value", statement="select", depth=1)
    spec = [s for s in shapes_for(deep) if s.shape_id == "boolean-balanced-none"][0]
    assert render_shape(deep, spec, t).attack == "-1) OR ('pysaaaaaaaaaaaaaaaa' = 'pysaaaaaaaaaaaaaaaa'"


def test_union_and_computed_payloads_never_contain_the_joined_marker():
    t = Tokens(tok="pysaaaaaaaaaaaaaaaa", h2="pysbbbbbbbbbbbbbbbb", ctl="pysccccccccccccccc")
    for sc in (single_ctx(), SqlContext(quote="none", position="whole", statement="unknown")):
        for spec in shapes_for(sc):
            if spec.technique not in ("union", "computed"):
                continue
            r = render_shape(sc, spec, t)
            assert r.marker == t.tok + t.h2
            assert r.marker not in r.attack          # a reflected payload can never contain the marker
            assert marker_expr(t.tok, t.h2) in r.attack
    union = [s for s in shapes_for(single_ctx()) if s.technique == "union"][0]
    assert render_shape(single_ctx(), union, t).attack.count("'||'") == 2   # two columns


# --------------------------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------------------------

class FakeAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/users", query={"name": [value]}, encoding=variant)


class FakeRoute:
    path = "/users"
    methods = ["GET"]
    body_kind = "none"
    params: list = []


class FakeApp:
    framework = "fake"
    app_dir = "."


def make_ctx(d: FindingDescriptor, source: Optional[str] = None, limit: int = 8, recipe=None, tmp_path=None) -> PlanContext:
    root = None
    if source is not None:
        assert tmp_path is not None
        (tmp_path / "app.py").write_text(source, encoding="utf-8")
        root = tmp_path
    return PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=7), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=recipe or RequestRecipe(), limit=limit, project_root=root)


class PathAdapter(FakeAdapter):
    def variants(self, app, route, descr):
        return ["path"]

    def build_request(self, app, route, descr, value, variant):
        from urllib.parse import quote
        return RequestSpec(method="GET", path="/items/" + quote(value, safe=""), encoding=variant)


class PathRoute(FakeRoute):
    path = "/items/{item_id}"


def test_a_one_segment_path_parameter_gets_no_payload_with_a_slash(tmp_path):
    # ``-1) OR 'T' = 'T' /*`` in a {item_id} segment: the '/' splits the path and the request answers 404
    from dataclasses import replace
    from urllib.parse import unquote
    from pyspector.findings.model import InputSpec

    d = replace(descriptor(source_name="item_id"),
                required_inputs=[InputSpec(name="item_id", location="path", role="tainted", required=True)])
    (tmp_path / "app.py").write_text('def h(item_id):\n    cur.execute("SELECT * FROM items WHERE id = " + item_id)\n',
                                     encoding="utf-8")
    ctx = PlanContext(descriptor=d, app=FakeApp(), route=PathRoute(), adapter=PathAdapter(),
                      canary_factory=CanaryFactory(seed=7), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=8, project_root=tmp_path)
    plans = SqlVerifier().build_plans(ctx)
    assert plans
    for plan in plans:
        for spec in [plan.request] + [c.request for c in plan.controls]:
            assert "/" not in unquote(spec.path[len("/items/"):]), spec.path


QUOTED = (
    "def h(name):\n"
    "    cur.execute(\"SELECT id, name FROM users WHERE name = '\" + name + \"'\")\n"
)


def test_build_plans_boolean_plan_shape(tmp_path):
    d = descriptor()
    ctx = make_ctx(d, QUOTED, tmp_path=tmp_path)
    plans = SqlVerifier().build_plans(ctx)
    assert len(plans) >= 2
    plan = plans[0]
    assert plan.oracle.kind == "sql-differential" and plan.verifier == "sql"
    params = plan.oracle.params
    tokens = params["tokens"]
    tok, ctl = tokens[0], tokens[-1]
    assert tok in plan.request.query["name"][0]
    assert tok not in plan.controls[0].request.query["name"][0]     # benign control carries no attack token
    assert [c.name for c in plan.controls] == ["negative", "contradiction", "legitimate"]
    assert [c.kind for c in plan.controls] == ["negative", "negative", "legitimate"]
    assert params["controls"]["negative"]["tokens"] == [ctl]
    assert params["controls"]["contradiction"]["role"] == "contradiction"
    # the baseline is a benign value in the same slot
    base = RequestSpec.from_dict(params["baseline_request"])
    assert base.query["name"] == ["pysnomatch"]
    # contradiction = attack with a false condition (differs only after the token)
    assert plan.controls[1].request.query["name"][0] != plan.request.query["name"][0]
    assert plan.shape["technique"] == "boolean" and plan.shape["quote"] == "single"


def test_build_plans_tokens_are_fresh_per_plan(tmp_path):
    ctx = make_ctx(descriptor(), QUOTED, tmp_path=tmp_path)
    plans = SqlVerifier().build_plans(ctx)
    firsts = [p.oracle.params["tokens"][0] for p in plans]
    assert len(set(firsts)) == len(firsts)
    all_tokens = [t for p in plans for t in p.oracle.params["tokens"]]
    assert len(set(all_tokens)) == len(all_tokens)


def test_build_plans_respects_limit_and_recipe_preference(tmp_path):
    ctx = make_ctx(descriptor(), QUOTED, limit=2, tmp_path=tmp_path)
    assert len(SqlVerifier().build_plans(ctx)) == 2
    recipe = RequestRecipe(payload_family="union")
    ctx = make_ctx(descriptor(), QUOTED, recipe=recipe, tmp_path=tmp_path)
    plans = SqlVerifier().build_plans(ctx)
    assert plans[0].shape["technique"] == "union"
    assert plans[0].oracle.params["marker"] == plans[0].oracle.params["tokens"][0] + plans[0].oracle.params["tokens"][1]


def test_build_plans_refuses_write_statement_with_note(tmp_path):
    source = "def h(v):\n    cur.execute(\"UPDATE t SET a = '\" + v + \"'\")\n"
    ctx = make_ctx(descriptor(source_name="v"), source, tmp_path=tmp_path)
    assert SqlVerifier().build_plans(ctx) == []
    assert any("write" in n for n in ctx.notes)


def test_build_plans_refuses_parameterised_statement(tmp_path):
    source = "def h(name):\n    cur.execute('SELECT 1 FROM t WHERE n = ?', (name,))\n"
    ctx = make_ctx(descriptor(), source, tmp_path=tmp_path)
    assert SqlVerifier().build_plans(ctx) == []
    assert any("no attacker-controlled slot" in n for n in ctx.notes)


def test_build_plans_order_slot_uses_row_key_columns(tmp_path):
    source = "def h(name):\n    cur.execute('SELECT id FROM t ORDER BY ' + name)\n"
    ctx = make_ctx(descriptor(), source, tmp_path=tmp_path)
    plans = SqlVerifier().build_plans(ctx)
    assert [p.shape["technique"] for p in plans] == ["order", "order"]
    attack = plans[0].request.query["name"][0]
    assert attack.startswith("CASE WHEN '") and "THEN -rowid ELSE rowid END" in attack
    assert RequestSpec.from_dict(plans[0].oracle.params["baseline_request"]).query["name"] == ["rowid"]


def test_plan_survives_replay_rekeying(tmp_path):
    ctx = make_ctx(descriptor(), QUOTED, recipe=RequestRecipe(payload_family="union"), tmp_path=tmp_path)
    plan = SqlVerifier().build_plans(ctx)[0]
    old = plan.oracle.params["tokens"]
    new = ["pysnew%d%s" % (i, "0" * 10) for i in range(len(old))]
    rebound = rebind_plan(plan, list(zip(old, new)))
    assert rebound.oracle.params["tokens"] == new
    assert rebound.oracle.params["marker"] == new[0] + new[1]
    assert new[0] in rebound.request.query["name"][0]
    assert not any(t in json.dumps(rebound.to_dict()) for t in old)


# --------------------------------------------------------------------------------------------
# evaluate(): fake running app with programmable responses
# --------------------------------------------------------------------------------------------

class FakeRun(RunningApp):
    def __init__(self, handler: Callable[[RequestSpec], HttpResult]):
        self.handler = handler
        self.requests: List[RequestSpec] = []

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        self.requests.append(spec)
        return self.handler(spec)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return False

    def read_file(self, path):
        return None

    def oracle_hits(self, token=None):
        return []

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


def jresp(obj, status=200):
    return HttpResult(status=status, body=json.dumps(obj).encode(), headers={"content-type": "application/json"})


def tresp(text, status=200):
    return HttpResult(status=status, body=text.encode(), headers={"content-type": "text/html; charset=utf-8"})


OBS_OK = ProbeObservation(sink_id="s", file="app.py", line=2, call="cur.execute", matched_planned_sink=True,
                          carries_canary=True)
OBS_NO_CANARY = ProbeObservation(sink_id="s", file="app.py", line=2, call="cur.execute", matched_planned_sink=True,
                                 carries_canary=False)


@pytest.fixture(autouse=True)
def _fresh_cache():
    reset_probe_cache()
    yield
    reset_probe_cache()


def boolean_plan(tmp_path, recipe=None) -> ExploitPlan:
    ctx = make_ctx(descriptor(), QUOTED, recipe=recipe, tmp_path=tmp_path)
    return SqlVerifier().build_plans(ctx)[0]


def eval_ctx(plan: ExploitPlan, run: FakeRun, response: HttpResult, obs=OBS_OK, control: Optional[str] = None):
    ctl = None
    if control is not None:
        ctl = next(c for c in plan.controls if c.name == control)
    return EvalContext(plan=plan, responses=[response], run=run, observation=obs, control=ctl)


def users_handler(rows_for_attack, plan):
    """App model: baseline -> 0 rows; contradiction -> 0 rows; attack -> ``rows_for_attack``."""
    attack_value = plan.request.query["name"][0]

    def handle(spec: RequestSpec) -> HttpResult:
        value = spec.query["name"][0]
        return jresp(rows_for_attack if value == attack_value else [])

    return handle


def test_evaluate_boolean_positive(tmp_path):
    plan = boolean_plan(tmp_path)
    rows = [{"id": 1}, {"id": 2}, {"id": 3}]
    run = FakeRun(users_handler(rows, plan))
    out = SqlVerifier().evaluate(eval_ctx(plan, run, jresp(rows)))
    assert out.effect_observed and out.evidence.kind == "sql-differential"
    assert "rows 3 > baseline 0" in out.evidence.detail
    # one baseline probe + the stability re-checks (3 identical exploit sends + 2 more baselines)
    assert len(run.requests) == 6
    SqlVerifier().evaluate(eval_ctx(plan, run, jresp(rows)))
    assert len(run.requests) == 6                       # cached: repeated polling never re-sends them


def test_evaluate_requires_planned_sink_with_canary(tmp_path):
    plan = boolean_plan(tmp_path)
    rows = [{"id": 1}, {"id": 2}]
    run = FakeRun(users_handler(rows, plan))
    for obs in (None, OBS_NO_CANARY):
        out = SqlVerifier().evaluate(eval_ctx(plan, run, jresp(rows), obs=obs))
        assert not out.effect_observed
        assert "planned sink" in out.evidence.detail


def test_evaluate_error_page_echoing_payload_is_not_a_differential(tmp_path):
    plan = boolean_plan(tmp_path)
    attack = plan.request.query["name"][0]
    page = "<html><body>Query failed: near \"%s\": syntax error</body></html>" % attack
    run = FakeRun(lambda spec: tresp("<html><body></body></html>"))
    out = SqlVerifier().evaluate(eval_ctx(plan, run, tresp(page, 500)))
    assert not out.effect_observed
    out = SqlVerifier().evaluate(eval_ctx(plan, run, tresp(page, 200)))      # even with a 200 status
    assert not out.effect_observed and "database error" in out.evidence.detail


def test_evaluate_payload_echo_alone_does_not_widen(tmp_path):
    """A page that merely repeats the payload (HTML-escaped too) has more bytes but no more rows."""
    import html

    plan = boolean_plan(tmp_path)
    attack = plan.request.query["name"][0]
    body = "<html><body><ul></ul><p>You searched for %s</p></body></html>" % html.escape(attack)
    empty = "<html><body><ul></ul><p>You searched for </p></body></html>"
    run = FakeRun(lambda spec: tresp(empty))
    out = SqlVerifier().evaluate(eval_ctx(plan, run, tresp(body)))
    assert not out.effect_observed


def test_evaluate_same_rows_as_baseline_is_not_effect(tmp_path):
    plan = boolean_plan(tmp_path)
    rows = [{"id": 1}, {"id": 2}]
    run = FakeRun(lambda spec: jresp(rows))                 # the app ignores the filter: baseline returns everything
    out = SqlVerifier().evaluate(eval_ctx(plan, run, jresp(rows)))
    assert not out.effect_observed and "rows 2 vs baseline 2" in out.evidence.detail


def test_evaluate_baseline_failure_is_not_effect(tmp_path):
    plan = boolean_plan(tmp_path)
    run = FakeRun(lambda spec: tresp("boom", 500))
    out = SqlVerifier().evaluate(eval_ctx(plan, run, jresp([{"id": 1}])))
    assert not out.effect_observed and "baseline" in out.evidence.detail


def test_evaluate_control_roles(tmp_path):
    plan = boolean_plan(tmp_path)
    rows = [{"id": 1}, {"id": 2}]
    run = FakeRun(users_handler(rows, plan))
    verifier = SqlVerifier()
    clean = verifier.evaluate(eval_ctx(plan, run, jresp([]), control="contradiction"))
    assert not clean.effect_observed
    widened_control = verifier.evaluate(eval_ctx(plan, run, jresp(rows), control="contradiction"))
    assert widened_control.effect_observed            # the false condition widened: the proof must fail
    benign = verifier.evaluate(eval_ctx(plan, run, jresp([]), control="negative"))
    assert not benign.effect_observed


def test_evaluate_union_marker(tmp_path):
    plan = SqlVerifier().build_plans(make_ctx(descriptor(), QUOTED, recipe=RequestRecipe(payload_family="union"),
                                              tmp_path=tmp_path))[0]
    marker = plan.oracle.params["marker"]
    run = FakeRun(lambda spec: jresp([]))
    verifier = SqlVerifier()
    assert verifier.evaluate(eval_ctx(plan, run, jresp([{"name": marker}]))).effect_observed
    # reflecting the payload itself (the halves are separated by '||') never contains the marker
    echo = tresp("error near %s" % plan.request.query["name"][0])
    assert not verifier.evaluate(eval_ctx(plan, run, echo)).effect_observed
    assert not verifier.evaluate(eval_ctx(plan, run, jresp([{"name": marker}], 500))).effect_observed
    assert not verifier.evaluate(eval_ctx(plan, run, jresp([{"name": marker}]), obs=OBS_NO_CANARY)).effect_observed


def test_evaluate_order_reversal(tmp_path):
    source = "def h(name):\n    cur.execute('SELECT id FROM t ORDER BY ' + name)\n"
    plan = SqlVerifier().build_plans(make_ctx(descriptor(), source, tmp_path=tmp_path))[0]
    asc = [{"id": 1}, {"id": 2}, {"id": 3}]
    run = FakeRun(lambda spec: jresp(asc))                  # baseline order
    verifier = SqlVerifier()
    assert verifier.evaluate(eval_ctx(plan, run, jresp(asc[::-1]))).effect_observed
    assert not verifier.evaluate(eval_ctx(plan, run, jresp(asc))).effect_observed
    single = FakeRun(lambda spec: jresp([{"id": 1}]))
    reset_probe_cache()
    assert not verifier.evaluate(eval_ctx(plan, single, jresp([{"id": 1}]))).effect_observed


def test_evaluate_unknown_technique_is_not_effect(tmp_path):
    plan = boolean_plan(tmp_path)
    plan.oracle.params["technique"] = "mystery"
    out = SqlVerifier().evaluate(eval_ctx(plan, FakeRun(lambda s: jresp([])), jresp([])))
    assert not out.effect_observed


# --------------------------------------------------------------------------------------------
# body analysis helpers
# --------------------------------------------------------------------------------------------

def test_normalise_body_removes_every_echo_form():
    value = "x' OR 'tok'='tok' -- "
    import html
    import urllib.parse
    body = "a %s b %s c %s d %s" % (value, html.escape(value), json.dumps(value)[1:-1], urllib.parse.quote(value))
    assert normalise_body(body, [value]) == "a  b  c  d "
    assert normalise_body("token pys0123456789abcdef here", []) == "token  here"


def test_row_units_variants():
    assert row_units("") == 0
    assert row_units(json.dumps([{"a": 1}, {"a": 2}])) == 2
    assert row_units(json.dumps({"results": [1, 2, 3], "count": 3})) == 6
    assert row_units(json.dumps({"error": "nope"})) == 0
    assert row_units("<ul><li>a</li><li>b</li></ul>") == 2
    assert row_units("alice\nbob\n") == 2
    assert row_units("3 results") == 4                      # one line + the stated count


def test_ordered_items_variants():
    assert ordered_items(json.dumps([{"id": 2}, {"id": 1}])) == ['{"id": 2}', '{"id": 1}']
    assert ordered_items("<ul><li>b</li><li> a </li></ul>") == ["b", "a"]
    assert ordered_items("alice, bob") == ["alice", "bob"]
    assert ordered_items("x\ny") == ["x", "y"]
    assert ordered_items("") == []


# --------------------------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------------------------

def test_sql_verifier_is_auto_discovered():
    families_base.reset_registry()
    try:
        verifier = families_base.get_verifier("sql")
        assert isinstance(verifier, SqlVerifier)
        assert "sql" not in families_base.registry_errors()
        assert verifier.families == ("sql-injection",) and verifier.oracle_kinds == ("sql-differential",)
        assert verifier.supports(descriptor())
    finally:
        families_base.reset_registry()



# two statements of the online run: one built with SQLAlchemy's expression API (refused), one from SQL text
EXPRESSION_API = """from sqlalchemy import select, update


def refresh(body, db, stored):
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == stored.user_id)
        .values(revoked=True)
    )
"""
SQL_TEXT = """def search(conn, author):
    rows = conn.execute(f"SELECT id, author, body FROM comments WHERE author = '{author}'").fetchall()
    return rows
"""


def _at(path, line, expression):
    return FindingDescriptor(
        finding_id="pys1-%016x" % line, fingerprint="f" * 40, rule_id="SQL", family="sql-injection",
        sink_family="db-execute", classification="causal",
        sink=SinkInfo(call="db.execute", location=Location(file=path, line=line),
                      argument=ArgumentInfo(index=0, expression=expression)),
        verifier="sql", file_path=path, line_number=line, code="db.execute(")


def test_a_statement_built_with_the_expression_api_is_refused_from_its_source_before_any_app_is_built(tmp_path):
    (tmp_path / "auth.py").write_text(EXPRESSION_API)
    (tmp_path / "comments.py").write_text(SQL_TEXT)
    refused = sqlmod.VERIFIER.static_refusal(_at("auth.py", 5, "update(RefreshToken)"), tmp_path)
    assert refused and "expression API (update(...))" in refused
    assert sqlmod.VERIFIER.static_refusal(_at("comments.py", 2, "f'SELECT ...'"), tmp_path) is None
    assert sqlmod.VERIFIER.static_refusal(_at("missing.py", 1, "x"), tmp_path) is None     # unreadable: no opinion
