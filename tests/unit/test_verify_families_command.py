"""Tests for the command-injection family verifier: quoting-context analysis, payload shapes
(harmlessness, per-context rendering) and ``evaluate``/``precheck``."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, TraceStep
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.command import (
    BENIGN_WORD,
    CommandContext,
    CommandVerifier,
    analyze_command_context,
    argv_option_spec,
    marker_action,
    scan_shell_quote,
    shell_payload_specs,
    sink_kind,
)
from pyspector.verify.models import OracleSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp
from pyspector.verify.models import RequestSpec


def descriptor(call="os.system", expression=None, code="os.system(cmd)", source_name="cmd",
              flow_shape="direct", argument_index=0, argument_keyword=None, line=5) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="SHELL100",
        family="command-injection", sink_family="os-system", classification="causal",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=argument_index, keyword=argument_keyword,
                                            expression=expression or source_name)),
        verifier="command", file_path="app.py", line_number=line, code=code, flow_shape=flow_shape,
        request_encoding="query",
        trace=[TraceStep(kind="param", location=Location(file="app.py", line=1), expression=source_name)],
    )


# --------------------------------------------------------------------------------------------
# sink_kind / scan_shell_quote
# --------------------------------------------------------------------------------------------

def test_sink_kind_classification():
    assert sink_kind("os.system") == "shell"
    assert sink_kind("os.popen") == "shell"
    assert sink_kind("subprocess.run") == "subprocess"
    assert sink_kind("subprocess.Popen") == "subprocess"
    assert sink_kind("os.execvp") == "exec"
    assert sink_kind("asyncio.create_subprocess_exec") == "exec"
    assert sink_kind("asyncio.create_subprocess_shell") == "shell"
    assert sink_kind("math.floor") == "unknown"


@pytest.mark.parametrize("prefix,expected", [
    ("ping -c 1 ", "none"),
    ("ping -c 1 '", "single"),
    ('ping -c 1 "', "double"),
    ("echo 'it\\'s'", "single"),     # backslash is literal inside single quotes (POSIX); 's' reopens a quote
    ("echo 'a", "single"),
])
def test_scan_shell_quote(prefix, expected):
    assert scan_shell_quote(prefix) == expected


# --------------------------------------------------------------------------------------------
# analyze_command_context: from project source (AST path)
# --------------------------------------------------------------------------------------------

def test_context_unquoted_argument_with_suffix():
    source = (
        "def handler(host):\n"
        "    os.system('ping -c 1 ' + host + ' -W 2')\n"
    )
    d = descriptor(source_name="host", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.mode == "shell"
    assert ctx.quote == "none"
    assert ctx.position == "argument"
    assert ctx.has_suffix is True
    assert ctx.source == "ast"


def test_context_single_quoted_argument_no_suffix():
    source = (
        "def handler(host):\n"
        "    os.system(\"ping -c 1 '\" + host + \"'\")\n"
    )
    d = descriptor(source_name="host", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.quote == "single"
    assert ctx.has_suffix is False


def test_context_double_quoted_argument_no_suffix():
    source = (
        "def handler(host):\n"
        "    os.system('ping -c 1 \"' + host + '\"')\n"
    )
    d = descriptor(source_name="host", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.quote == "double"
    assert ctx.has_suffix is False


def test_context_whole_command_direct_flow():
    source = (
        "def handler(cmd):\n"
        "    os.system(cmd)\n"
    )
    d = descriptor(source_name="cmd", flow_shape="direct", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.position == "whole"


def test_context_first_word_position():
    source = (
        "def handler(prog):\n"
        "    os.system(prog + ' --version')\n"
    )
    d = descriptor(source_name="prog", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.position == "first-word"


def test_context_fstring_and_percent_and_format_are_evaluated():
    for code in (
        "os.system(f'ping -c 1 {host}')",
        "os.system('ping -c 1 %s' % host)",
        "os.system('ping -c 1 {}'.format(host))",
    ):
        source = "def handler(host):\n    %s\n" % code
        d = descriptor(source_name="host", line=2)
        ctx = analyze_command_context(d, source_text=source)
        assert ctx.quote == "none" and ctx.position == "argument", code


def test_context_argv_sink_locates_element_and_program():
    source = (
        "def handler(host):\n"
        "    subprocess.run(['ping', '-c', '1', host])\n"
    )
    d = descriptor(call="subprocess.run", source_name="host", code="subprocess.run([...])", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.mode == "argv"
    assert ctx.argv_index == 3
    assert ctx.argv[0] == "ping"


def test_context_argv_sh_dash_c_recurses_into_shell_context():
    source = (
        "def handler(host):\n"
        "    subprocess.run(['sh', '-c', 'ping -c 1 ' + host])\n"
    )
    d = descriptor(call="subprocess.run", source_name="host", code="subprocess.run([...])", line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.mode == "shell"
    assert ctx.position == "argument"


def test_context_exec_sink():
    source = (
        "def handler(host):\n"
        "    os.execvp('ping', ['ping', '-c', '1', host])\n"
    )
    d = descriptor(call="os.execvp", source_name="host", code="os.execvp(...)", argument_index=1, line=2)
    ctx = analyze_command_context(d, source_text=source)
    assert ctx.mode == "argv"


def test_context_falls_back_without_source_using_expression():
    d = descriptor(expression="host", source_name="host", code="os.system('ping -c 1 ' + host)")
    ctx = analyze_command_context(d, source_text=None)
    assert ctx.mode == "shell"


def test_context_unreadable_source_falls_back_to_flow_shape():
    d = descriptor(expression="???not-parseable(((", source_name="host", flow_shape="direct")
    ctx = analyze_command_context(d, source_text=None)
    assert ctx.source == "fallback"
    assert ctx.position == "whole"


# --------------------------------------------------------------------------------------------
# payload shapes: rendering, quote balance, harmlessness
# --------------------------------------------------------------------------------------------

def _assert_harmless(value: str, token: str, path: str) -> None:
    """The rendered attacker value only identifies the sandbox user and writes ``token`` to ``path``."""
    for forbidden in ("rm ", "curl", "wget", "nc ", "python", "mkfifo", "chmod", "sudo"):
        assert forbidden not in value, (forbidden, value)
    assert "echo" in value
    assert "id; echo" in value
    assert token in value
    assert path in value
    # the only redirection is the one writing the marker into the canary path
    assert value.count(">") == 1 and (" > " + path) in value


@pytest.mark.parametrize("quote", ["none", "single", "double"])
def test_shell_payload_specs_are_harmless_and_quote_balanced(quote):
    ctx = CommandContext(mode="shell", quote=quote, position="argument", has_suffix=False)
    specs = shell_payload_specs(ctx)
    assert {s.shape_id for s in specs} >= {"semicolon", "substitution", "and", "or", "newline", "pipe", "backtick"}
    token, path = "pysdeadbeef01", "/canary/pysdeadbeef01_cmd.txt"
    action = marker_action(token, path)
    for spec in specs:
        value = spec.render(action)
        _assert_harmless(value, token, path)
        if quote == "single":
            assert value.count("'") % 2 == 0
        elif quote == "double":
            assert value.count('"') % 2 == 0


def test_shell_payload_specs_whole_command_includes_direct_command_shape():
    ctx = CommandContext(mode="shell", quote="none", position="whole")
    specs = shell_payload_specs(ctx)
    assert specs[0].shape_id == "command"
    token, path = "pysdeadbeef02", "/canary/pysdeadbeef02_cmd.txt"
    value = specs[0].render(marker_action(token, path))
    assert value == marker_action(token, path)


def test_shell_payload_specs_unknown_quote_covers_all_three_contexts():
    ctx = CommandContext(mode="shell", quote="unknown", position="argument")
    specs = shell_payload_specs(ctx)
    labels = {s.label for s in specs}
    assert labels == {"shell/none", "shell/double", "shell/single"}


def test_shell_payload_specs_payload_family_preference_reorders():
    ctx = CommandContext(mode="shell", quote="none", position="argument")
    specs = shell_payload_specs(ctx, prefer="substitution")
    assert specs[0].family == "substitution"


def test_argv_option_spec_refuses_program_itself_and_unknown_program():
    ctx0 = CommandContext(mode="argv", argv=[None], argv_index=0)
    spec, reason = argv_option_spec(ctx0)
    assert spec is None and "program itself" in reason

    ctx_unknown = CommandContext(mode="argv", argv=["mytool", "-x", None], argv_index=2)
    spec, reason = argv_option_spec(ctx_unknown)
    assert spec is None and "no harmless gadget" in reason


def test_argv_option_spec_accepts_shell_dash_c():
    ctx = CommandContext(mode="argv", argv=["sh", "-c", None], argv_index=2)
    spec, reason = argv_option_spec(ctx)
    assert spec is not None and reason == ""
    assert spec.render("whatever") == "whatever"   # passes the nested shell string through unchanged


# --------------------------------------------------------------------------------------------
# verifier: build_plans end to end (no project source -> expression fallback)
# --------------------------------------------------------------------------------------------

class FakeAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/run", query={"cmd": [value]}, encoding=variant)


class FakeRoute:
    path = "/run"
    methods = ["GET"]
    body_kind = "none"
    params = []


class FakeApp:
    framework = "fake"


def make_ctx(d: FindingDescriptor, limit: int = 8) -> PlanContext:
    return PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                      canary_factory=CanaryFactory(seed=123), canary_dir="/canary",
                      oracle_url="http://oracle", recipe=RequestRecipe(), limit=limit)


def test_build_plans_whole_command_produces_multiple_ordered_plans():
    d = descriptor(source_name="cmd", expression="cmd", code="os.system(cmd)", flow_shape="direct")
    ctx = make_ctx(d)
    plans = CommandVerifier().build_plans(ctx)
    assert len(plans) >= 2
    assert plans[0].shape["payload"] == "command"
    for plan in plans:
        assert plan.oracle.kind == "canary-file"
        assert plan.request.query["cmd"][0]   # non-empty value
        assert plan.controls and any(c.kind == "negative" for c in plan.controls)
        assert any(c.kind == "legitimate" for c in plan.controls)


def test_build_plans_respects_limit():
    d = descriptor(source_name="cmd", expression="cmd", flow_shape="direct")
    ctx = make_ctx(d, limit=2)
    plans = CommandVerifier().build_plans(ctx)
    assert len(plans) == 2


def test_build_plans_argv_unknown_program_yields_no_plans_with_note():
    source_descr = descriptor(call="subprocess.run", source_name="host", argument_index=0,
                              code="subprocess.run([...])")
    # force argv mode via expression fallback: list literal with unknown program
    d = descriptor(call="subprocess.run", expression="['curlx', '--data', host]", source_name="host",
                   code="subprocess.run([...])")
    ctx = make_ctx(d)
    plans = CommandVerifier().build_plans(ctx)
    assert plans == []
    assert ctx.notes and "no harmless gadget" in ctx.notes[0]


# --------------------------------------------------------------------------------------------
# evaluate() / precheck(): in-memory fake RunningApp
# --------------------------------------------------------------------------------------------

class FakeRunningApp(RunningApp):
    def __init__(self, files: Optional[Dict[str, bytes]] = None):
        self.files = dict(files or {})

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
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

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


def make_plan_for_eval(token="pystoken000", path="/canary/pystoken000_cmd.txt"):
    from pyspector.verify.models import ExploitPlan, SinkTarget

    return ExploitPlan(
        plan_id="p1", finding_id="f1", family="command-injection", verifier="command", framework="fake",
        sink=SinkTarget(sink_id="f1", file="app.py", line=5, call="os.system"),
        request=RequestSpec(method="GET", path="/run", query={"cmd": ["x"]}),
        oracle=OracleSpec(kind="canary-file", params={"tokens": [token], "marker_path": path,
                                                      "canary_dir": "/canary"}),
    )


def test_evaluate_observes_marker_with_correct_token():
    plan = make_plan_for_eval()
    run = FakeRunningApp({"/canary/pystoken000_cmd.txt": b"pystoken000\n"})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = CommandVerifier().evaluate(ctx)
    assert outcome.effect_observed is True
    assert outcome.evidence.observed is True


def test_evaluate_absent_marker_is_not_observed():
    plan = make_plan_for_eval()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = CommandVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_marker_with_wrong_content_is_not_observed():
    plan = make_plan_for_eval()
    run = FakeRunningApp({"/canary/pystoken000_cmd.txt": b"someone-else\n"})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = CommandVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_precheck_refuses_preexisting_marker():
    plan = make_plan_for_eval()
    run = FakeRunningApp({"/canary/pystoken000_cmd.txt": b"stale\n"})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    reason = CommandVerifier().precheck(ctx)
    assert reason is not None and "already exists" in reason


def test_precheck_passes_when_marker_absent():
    plan = make_plan_for_eval()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    assert CommandVerifier().precheck(ctx) is None


# --------------------------------------------------------------------------------------------
# a path parameter that matches one segment carries no "/"
# --------------------------------------------------------------------------------------------

class PathAdapter:
    def variants(self, app, route, descr):
        return ["path"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/api/logs/" + value, encoding=variant)


class PathRoute:
    path = "/api/logs/{code}"
    methods = ["GET"]
    body_kind = "none"
    params = []


def test_a_one_segment_path_parameter_gets_a_payload_without_a_slash():
    # the run's os.popen(f"journalctl -u psiphon-{code} ...") answered 404 to every payload: "> /canary/..." put a
    # "/" in {code}, which never matches it, so the handler never ran
    from pyspector.findings.model import InputSpec

    code = 'logs = os.popen(f"journalctl -u psiphon-{code} -n 50 --no-pager").read()'
    d = descriptor(call="os.popen", source_name="code", expression='f"journalctl -u psiphon-{code} -n 50 --no-pager"',
                   code=code, flow_shape="f-string")
    d.required_inputs = [InputSpec(name="code", location="path", role="tainted", required=True)]
    ctx = PlanContext(descriptor=d, app=FakeApp(), route=PathRoute(), adapter=PathAdapter(),
                      canary_factory=CanaryFactory(seed=123), canary_dir="/canary", oracle_url="http://oracle",
                      recipe=RequestRecipe(), limit=8)
    plans = CommandVerifier().build_plans(ctx)
    assert plans
    for plan in plans:
        value = plan.request.path[len("/api/logs/"):]
        marker = plan.oracle.params["marker_path"]
        assert "/" not in value and "cd $PYSPECTOR_CANARY_DIR" in value
        assert marker.startswith("/canary/") and marker.rsplit("/", 1)[1] in value
    # a query value keeps the marker's full path
    query = CommandVerifier().build_plans(make_ctx(descriptor(source_name="cmd", expression="cmd",
                                                              code="os.system(cmd)", flow_shape="direct")))
    assert all(plan.oracle.params["marker_path"] in plan.request.query["cmd"][0] for plan in query)
