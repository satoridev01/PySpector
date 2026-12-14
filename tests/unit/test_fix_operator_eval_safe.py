"""Tests for the ``safe-parse-instead-of-eval`` operator: exact output, formatting preservation, parse validity,
REAL behaviour (original vs fixed code executed on benign and malicious input), contract refusals, parameters and
engine integration."""
from __future__ import annotations

import ast
import shutil
import json
import io
import tokenize
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.findings.model import InputSpec
from pyspector.fix import registry
from pyspector.fix.engine import FixEngine
from pyspector.fix.operators import eval_safe
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import call_span, dedent, line_of, make_descriptor, run_python, scratch_dir

OP = "safe-parse-instead-of-eval"
FAMILY = "code-injection"
HELPER = eval_safe.HELPER_SOURCE.rstrip("\n")


def run_op(source: str, call: str = "eval", *, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
           raw: Optional[bytes] = None, **desc_kw: Any) -> Edit:
    """Apply the operator to ``source``; raises :class:`NoSafeFix` on refusal, asserts it matched."""
    src = dedent(source) if raw is None else raw.decode(tokenize.detect_encoding(io.BytesIO(raw).readline)[0])
    line = line_of(src, needle or (call.split(".")[-1] + "("))
    holder = scratch_dir()
    (holder / "app.py").write_bytes(raw if raw is not None else src.encode("utf-8"))
    ctx = build_context(holder, make_descriptor("app.py", line, call, family=FAMILY, **desc_kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    ast.parse(edit.new_source)
    return edit


def refusal(source: str, call: str = "eval", **kw: Any) -> str:
    kw.setdefault("needle", "return eval(" if "return eval(" in source else None)
    with pytest.raises(NoSafeFix) as info:
        run_op(source, call, **kw)
    return info.value.reason


# --------------------------------------------------------------------------------------------
# registration / schema
# --------------------------------------------------------------------------------------------

def test_registered_with_id_family_and_typed_schema():
    op = registry.get(OP)
    assert op.families == (FAMILY,)
    assert OP in [o.id for o in registry.for_family(FAMILY)]
    assert registry.validate_params(OP, {}) == {"parser": "auto", "strict_types": True}
    assert registry.validate_params(OP, {"parser": "json"})["parser"] == "json"
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"parser": "pickle"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"strict_types": "yes"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"code": "x"})


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param(
        'def f(a):\n    return int(eval(a["n"]))\n', {},
        'def f(a):\n    return int(a["n"])\n', id="int-wrapper-unwrapped"),
    pytest.param(
        'def f(a):\n    return float(eval(a["n"]))  # keep\n', {},
        'def f(a):\n    return float(a["n"])  # keep\n', id="float-wrapper-comment-kept"),
    pytest.param(
        'def f(a):\n    total = int(\n        eval(a["n"]),\n    )\n    return total\n', {},
        'def f(a):\n    total = int(\n        a["n"],\n    )\n    return total\n', id="int-wrapper-multiline"),
    pytest.param(
        'def f(a):\n    return int(eval(a["n"]))\n', {"parser": "literal"},
        '<<H>>def f(a):\n    return int(_safe_literal_eval(a["n"]))\n', id="int-wrapper-explicit-literal"),
    pytest.param(
        'def f(a):\n    n = eval(a.get("n", "2"))\n    return n\n', {},
        '<<H>>def f(a):\n    n = _safe_literal_eval(a.get("n", "2"))\n    return n\n', id="literal-fallback-evidence"),
    pytest.param(
        'def f(a):\n    n = eval(a.get("n") or "[1, 2]")\n    return n\n', {},
        '<<H>>def f(a):\n    n = _safe_literal_eval(a.get("n") or "[1, 2]")\n    return n\n', id="or-fallback-evidence"),
    pytest.param(
        'def f(body):\n    cfg = eval(body)\n    return cfg["k"]\n', {},
        '<<H>>def f(body):\n    cfg = _safe_literal_eval(body)\n    return cfg["k"]\n', id="container-usage-subscript"),
    pytest.param(
        'def f(body):\n    rows = eval(body)\n    return [r for r in rows]\n', {},
        '<<H>>def f(body):\n    rows = _safe_literal_eval(body)\n    return [r for r in rows]\n', id="container-usage-iteration"),
    pytest.param(
        'def f(body):\n    return eval(body)\n', {"parser": "literal"},
        '<<H>>def f(body):\n    return _safe_literal_eval(body)\n', id="explicit-literal-no-evidence"),
    pytest.param(
        'def f(body):\n    return eval(body)\n', {"parser": "int"},
        'def f(body):\n    return int(body)\n', id="explicit-int"),
    pytest.param(
        'def f(body):\n    return eval(body)\n', {"parser": "float"},
        'def f(body):\n    return float(body)\n', id="explicit-float"),
    pytest.param(
        'def f(body):\n    return eval(  body  )\n', {"parser": "int"},
        'def f(body):\n    return int(body)\n', id="explicit-int-argument-whitespace-normalised"),
    pytest.param(
        'def f(body):\n    return eval(body)\n', {"parser": "json"},
        'import json\ndef f(body):\n    return json.loads(body)\n', id="json-adds-import"),
    pytest.param(
        'import json as j\n\ndef f(body):\n    return eval(body)\n', {"parser": "json"},
        'import json as j\n\ndef f(body):\n    return j.loads(body)\n', id="json-reuses-aliased-import"),
    pytest.param(
        'def f(body):\n    return eval(body)\n', {"parser": "literal", "strict_types": False},
        'import ast\ndef f(body):\n    return ast.literal_eval(body)\n', id="plain-literal-eval-adds-import"),
    pytest.param(
        'import ast\n\ndef f(body):\n    return eval(body)\n', {"parser": "literal", "strict_types": False},
        'import ast\n\ndef f(body):\n    return ast.literal_eval(body)\n', id="plain-literal-eval-reuses-import"),
    pytest.param(
        'import ast as parser_ast\n\ndef f(body):\n    return eval(body)\n',
        {"parser": "literal", "strict_types": False},
        'import ast as parser_ast\n\ndef f(body):\n    return parser_ast.literal_eval(body)\n',
        id="plain-literal-eval-reuses-alias"),
]


@pytest.mark.parametrize("source,params,expected", EXACT)
def test_exact_output(source, params, expected):
    edit = run_op(source, params=params)
    assert edit.new_source == expected.replace("<<H>>", HELPER + "\n\n\n")


def test_helper_is_inserted_once_for_two_sinks():
    source = 'def f(a):\n    return eval(a.get("n", "1"))\n\ndef g(a):\n    return eval(a.get("m", "2"))\n'
    first = run_op(source, needle="return eval(a.get(\"n\"")
    holder = scratch_dir()
    (holder / "app.py").write_text(first.new_source, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", line_of(first.new_source, "eval(a.get(\"m\""), "eval",
                                                family=FAMILY))
    op = registry.get(OP)
    second = op.apply(op.match(ctx), registry.validate_params(OP, {}))
    assert second.new_source.count("def _safe_literal_eval") == 1
    assert second.new_source.count("_safe_literal_eval(") == 3        # def + two calls
    assert "eval(a" not in second.new_source.replace("_safe_literal_eval(a", "")


def test_helper_is_placed_after_docstring_and_imports():
    source = '"""Doc."""\nfrom __future__ import annotations\n\nimport os\n\nVALUE = 1\n\n\ndef f(a):\n    return eval(a.get("n", "1"))\n'
    out = run_op(source).new_source
    assert out.startswith('"""Doc."""\nfrom __future__ import annotations\n\nimport os\n\n\ndef _safe_literal_eval')
    assert out.index("def _safe_literal_eval") < out.index("VALUE = 1") < out.index("def f(a)")


def test_existing_different_helper_name_clash_refuses():
    source = 'def _safe_literal_eval(x):\n    return x\n\ndef f(a):\n    return eval(a.get("n", "1"))\n'
    assert "already defined differently" in refusal(source, needle="return eval(")


def test_non_ascii_source_comments_and_spans_survive():
    source = ('# café ☕\n'
              'def f(a):\n'
              '    café = "é"; n = eval(a.get("n", "2"))  # éè\n'
              '    return n, café\n')
    line = line_of(source, "eval(")
    span = call_span(source, line)
    edit = run_op(source, **span)
    assert '    café = "é"; n = _safe_literal_eval(a.get("n", "2"))  # éè\n' in edit.new_source
    assert edit.new_source.startswith("# café ☕\n")
    assert edit.encoding == "utf-8"


def test_crlf_and_bom_are_preserved():
    raw = b'\xef\xbb\xbfdef f(a):\r\n    return int(eval(a["n"]))\r\n'
    edit = run_op("", raw=raw)
    assert edit.encoding == "utf-8-sig"
    assert edit.new_source == 'def f(a):\r\n    return int(a["n"])\r\n'


def test_latin1_cookie_file_keeps_its_encoding():
    raw = '# -*- coding: latin-1 -*-\ndef f(a):\n    x = "é"; return int(eval(a["n"])), x\n'.encode("latin-1")
    edit = run_op("", raw=raw)
    assert edit.encoding.lower().replace("_", "-") in ("iso-8859-1", "latin-1")
    assert edit.new_source.encode(edit.encoding).decode("latin-1").count('x = "é"') == 1


def test_notes_describe_the_behaviour_change():
    edit = run_op('def f(a):\n    return int(eval(a["n"]))\n')
    assert any("0x10" in n for n in edit.notes) and any("ValueError" in n for n in edit.notes)


# --------------------------------------------------------------------------------------------
# refusals: the contract cannot be inferred or no parser preserves it
# --------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param('def f(a):\n    return eval(a["x"])\n', {}, "cannot tell data parsing from expression evaluation",
                 id="no-evidence-calculator-shape"),
    pytest.param('def f(a):\n    expr = a.get("expr", "1+1")\n    return eval(expr)\n', {},
                 "fallback value '1+1' is not accepted", id="calculator-fallback"),
    pytest.param('def f(a):\n    return eval(a.get("e", "2 * 3"))\n', {}, "relies on expression evaluation",
                 id="inline-calculator-fallback"),
    pytest.param('def f(a):\n    return eval(a["x"], {"y": 1})\n', {"parser": "literal"}, "explicit namespace",
                 id="namespace-globals"),
    pytest.param('def f(a):\n    return eval(a["x"], {}, {"y": 1})\n', {}, "explicit namespace", id="namespace-locals"),
    pytest.param('def f(a, extra):\n    return eval(*extra)\n', {}, "*args", id="star-args"),
    pytest.param('def f(a):\n    return eval("[" + a["x"] + "]")\n', {"parser": "literal"},
                 "built from constant text", id="concat-built-code"),
    pytest.param('def f(a):\n    return eval(f"{a[\'x\']} * 2")\n', {"parser": "literal"}, "built from constant text",
                 id="fstring-built-code"),
    pytest.param('def f(a):\n    return eval("%s + 1" % a["x"])\n', {"parser": "literal"}, "built from constant text",
                 id="percent-built-code"),
    pytest.param('def f(a):\n    code = "(" + a["x"] + ")"\n    return eval(code)\n', {"parser": "literal"},
                 "built from constant text", id="built-code-through-a-local"),
    pytest.param('def f(a):\n    return int(eval(a["n"]))\n', {"parser": "float"}, "contradicts", id="wrapper-contradiction"),
    pytest.param('def eval(x):\n    return x\n\ndef f(a):\n    return eval(a["n"])\n', {"parser": "literal"},
                 "not the builtin", id="shadowed-eval"),
    pytest.param('def f(a, int):\n    return int(eval(a["n"]))\n', {}, "shadowed", id="shadowed-int"),
]


@pytest.mark.parametrize("source,params,reason", REFUSALS)
def test_refusals(source, params, reason):
    assert reason in refusal(source, params=params)


def test_exec_and_compile_and_imagemath_sinks_are_refused_with_a_reason():
    for call, text in (("exec", "exec"), ("compile", "compile"), ("ImageMath.eval", "ImageMath")):
        src = "def f(a):\n    %s(a['x'])\n" % call
        reason = refusal(src, call, needle=call.split(".")[-1] + "(")
        assert text in reason


def test_a_non_eval_call_is_not_this_operators_business():
    src = "def f(a):\n    return len(a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, make_descriptor("app.py", 2, "len", family=FAMILY))
    assert registry.get(OP).match(ctx) is None


def test_dangerous_argument_must_be_the_evaluated_text():
    src = "def f(a):\n    return eval(a['x'])\n"
    reason = refusal(src, params={"parser": "int"}, arg_index=1)
    assert "dangerous argument" in reason


def test_comments_inside_the_call_are_refused_not_dropped():
    src = 'def f(a):\n    return eval(  # why\n        a.get("n", "1"))\n'
    assert "comments" in refusal(src)


def test_unparseable_file_is_refused_by_the_context_builder():
    holder = scratch_dir()
    (holder / "app.py").write_text("def f(:\n", encoding="utf-8")
    with pytest.raises(NoSafeFix):
        build_context(holder, make_descriptor("app.py", 1, "eval", family=FAMILY))


# --------------------------------------------------------------------------------------------
# REAL behaviour: execute the original and the fixed module
# --------------------------------------------------------------------------------------------

DRIVER = (
    "import sys, json, case\n"
    "raw = open('value.txt', encoding='utf-8', newline='').read()\n"   # not argv: Linux caps one argument at 128 KiB
    "try:\n"
    "    out = case.f({'n': raw, 'x': raw, 'k': raw}) if sys.argv[1] == 'dict' else case.f(raw)\n"
    "    print('OK', repr(out))\n"
    "except BaseException as exc:\n"
    "    print('ERR', type(exc).__name__)\n"
)


def run_case(source: str, value: str, mode: str = "dict") -> str:
    holder = scratch_dir()
    (holder / "case.py").write_text(source, encoding="utf-8")
    (holder / "value.txt").write_bytes(value.encode("utf-8"))
    proc = run_python(DRIVER, holder, mode)
    return proc.stdout.strip() or ("STDERR " + proc.stderr.strip()[-300:])


MALICIOUS = "__import__('pathlib').Path('pwned.txt').write_text('x')"


@pytest.mark.parametrize("snippet,params,benign", [
    pytest.param('def f(a):\n    return int(eval(a["n"]))\n', {}, ["5", " 42 ", "-7", "1_000"], id="int"),
    pytest.param('def f(a):\n    return float(eval(a["n"]))\n', {}, ["1.5", "3", "-2.25"], id="float"),
    pytest.param('def f(a):\n    return eval(a.get("n", "2"))\n', {},
                 ["7", "'text'", "[1, 2, 3]", "{'a': 1, 'b': [True, None]}", "(1, 'x')", "-3.5", "None"], id="literal"),
    pytest.param('def f(a):\n    cfg = eval(a["x"])\n    return cfg["k"]\n', {}, ["{'k': 5}", "{'k': [1, 2]}"],
                 id="container"),
    pytest.param('def f(a):\n    return eval(a["x"])\n', {"parser": "json"}, ["[1, 2]", '{"a": 1}', "5", '"s"'],
                 id="json-benign"),
])
def test_benign_behaviour_is_identical(snippet, params, benign):
    fixed = run_op(snippet, params=params).new_source
    for value in benign:
        assert run_case(snippet, value) == run_case(fixed, value), value
        assert run_case(snippet, value).startswith("OK")


@pytest.mark.parametrize("snippet,params", [
    pytest.param('def f(a):\n    return int(eval(a["n"]))\n', {}, id="int"),
    pytest.param('def f(a):\n    return eval(a.get("n", "2"))\n', {}, id="literal"),
    pytest.param('def f(a):\n    cfg = eval(a["x"])\n    return cfg\n    # cfg["k"]\n', {"parser": "literal"}, id="explicit"),
    pytest.param('def f(a):\n    return eval(a["x"])\n', {"parser": "json"}, id="json"),
    pytest.param('def f(a):\n    return float(eval(a["n"]))\n', {"parser": "float"}, id="float"),
])
def test_malicious_expression_is_neutralised(snippet, params):
    fixed = run_op(snippet, params=params).new_source
    # the original really executes the payload ...
    holder = scratch_dir()
    (holder / "case.py").write_text(snippet.replace("int(eval", "(eval").replace("float(eval", "(eval"),
                                    encoding="utf-8")
    (holder / "value.txt").write_text(MALICIOUS, encoding="utf-8")
    proc = run_python(DRIVER, holder, "dict")
    assert proc.stdout.startswith("OK"), proc.stderr
    assert (holder / "pwned.txt").exists()
    # ... the fixed one rejects it and creates nothing
    holder2 = scratch_dir()
    (holder2 / "case.py").write_text(fixed, encoding="utf-8")
    (holder2 / "value.txt").write_text(MALICIOUS, encoding="utf-8")
    proc2 = run_python(DRIVER, holder2, "dict")
    assert proc2.stdout.startswith("ERR"), proc2.stdout
    assert not (holder2 / "pwned.txt").exists()


STRICT_REJECTS = ["1+1", "{1, 2}", "b'x'", "1j", "[1, {2, 3}]", "__import__('os')", "(1).real", "[1, 2][0]", "lambda: 1"]


@pytest.mark.parametrize("value", STRICT_REJECTS)
def test_strict_types_reject_non_data(value):
    fixed = run_op('def f(a):\n    return eval(a.get("n", "2"))\n').new_source
    assert run_case(fixed, value).startswith("ERR")


def test_non_strict_literal_eval_still_blocks_code_but_allows_sets():
    fixed = run_op('def f(a):\n    return eval(a.get("n", "2"))\n', params={"strict_types": False}).new_source
    assert run_case(fixed, "{1, 2}") == "OK {1, 2}"
    assert run_case(fixed, "__import__('os')").startswith("ERR")


def test_hostile_nesting_becomes_a_value_error_not_a_crash():
    fixed = run_op('def f(a):\n    return eval(a.get("n", "2"))\n').new_source
    assert run_case(fixed, "[" * 100000 + "]" * 100000) in ("ERR ValueError", "ERR SyntaxError", "ERR MemoryError")


def test_bytes_input_is_decoded_like_eval_did():
    fixed = run_op('def f(a):\n    return eval(a.get("n", "2"))\n').new_source
    holder = scratch_dir()
    (holder / "case.py").write_text(fixed, encoding="utf-8")
    proc = run_python("import case; print(repr(case.f({'n': b'[1, 2]'})))", holder)
    assert proc.stdout.strip() == "[1, 2]", proc.stderr
    proc = run_python("import case; print(repr(case.f({'n': 5})))", holder)
    assert "TypeError" in proc.stderr


# --------------------------------------------------------------------------------------------
# engine integration
# --------------------------------------------------------------------------------------------

def test_fix_engine_proposes_the_operator_with_a_whole_diff(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = 'from flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/v")\ndef v():\n    n = eval(request.args.get("n", "2"))\n    return str(n)\n'
    (root / "app.py").write_text(src, encoding="utf-8")
    descriptor = make_descriptor("app.py", line_of(src, "eval("), "eval", family=FAMILY, **call_span(src, line_of(src, "eval(")))
    proposal = FixEngine().propose(root, descriptor)
    assert not isinstance(proposal, NoSafeFix), proposal
    assert proposal.operator == OP and proposal.files == ["app.py"]
    assert "+    n = _safe_literal_eval(request.args.get(\"n\", \"2\"))" in proposal.diff
    assert (root / "app.py").read_text(encoding="utf-8") == src            # the project is never written


def test_fix_engine_reports_no_safe_fix_for_a_calculator(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    src = 'from flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/c")\ndef c():\n    return str(eval(request.args.get("expr", "1+1")))\n'
    (root / "app.py").write_text(src, encoding="utf-8")
    descriptor = make_descriptor("app.py", line_of(src, "eval("), "eval", family=FAMILY)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix) and "expression evaluation" in result.reason


# --------------------------------------------------------------------------------------------
# fixture projects (multi-sink files, progressively fixed, helper deduplicated)
# --------------------------------------------------------------------------------------------

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "eval_safe"


def _span(text: str, line: int, call: str) -> Dict[str, int]:
    name = call.split(".")[-1]
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call) and node.lineno == line:
            func = node.func
            if (isinstance(func, ast.Name) and func.id == name) or (isinstance(func, ast.Attribute) and func.attr == name):
                found.append(node)
    if len(found) != 1:
        return {}
    return {"col": found[0].col_offset, "end_line": found[0].end_lineno, "end_col": found[0].end_col_offset}


@pytest.mark.parametrize("project", sorted(p.name for p in FIXTURE_ROOT.iterdir() if p.is_dir()))
def test_fixture_project_sinks(project, tmp_path):
    root = tmp_path / project
    shutil.copytree(FIXTURE_ROOT / project, root)
    expect = json.loads((root / "EXPECT.json").read_text(encoding="utf-8"))
    (root / "EXPECT.json").unlink()
    fixed = []
    for sink in expect["sinks"]:
        path = root / sink["file"]
        text = path.read_text(encoding="utf-8")
        line = line_of(text, sink["needle"])
        descriptor = make_descriptor(sink["file"], line, sink["call"], family=expect["family"],
                                     arg_index=sink.get("arg_index"), **_span(text, line, sink["call"]))
        descriptor.required_inputs = [InputSpec(name=n, role="tainted") for n in sink.get("tainted", [])]
        result = FixEngine().propose(root, descriptor)
        if sink["outcome"] == "fixed":
            assert not isinstance(result, NoSafeFix), "%s: %s" % (sink["needle"], result.reason)
            assert result.operator == OP and result.file == sink["file"]
            for needle in sink["contains"]:
                assert needle in result.diff, (needle, result.diff)
            result.apply_to(root)
            fixed.append(sink)
        else:
            assert isinstance(result, NoSafeFix), sink["needle"]
            assert sink["reason"] in result.reason, (sink["reason"], result.reason)
    assert fixed
    for py in root.rglob("*.py"):
        compile(py.read_text(encoding="utf-8"), str(py), "exec")      # every patched file still compiles
        text = py.read_text(encoding="utf-8")
        for helper in ("def _safe_literal_eval", "def _escape_format_braces", "def _safe_format"):
            assert text.count(helper) <= 1, "%s defined twice in %s" % (helper, py.name)


# --------------------------------------------------------------------------------------------
# an app whose documented use of the input is arithmetic
# --------------------------------------------------------------------------------------------

CALCULATOR = """\
from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        try:
            expression = request.form.get("val", "")
            output = eval(expression)
            return render_template("lab2.html", output=str(output))
        except Exception as e:
            return render_template("lab2.html", output=str(e))
    return render_template("lab2.html")
"""


def _calculator_edit(facts: Dict[str, Any]) -> Edit:
    holder = scratch_dir()
    (holder / "app.py").write_text(CALCULATOR, encoding="utf-8")
    descriptor = make_descriptor("app.py", line_of(CALCULATOR, "eval("), "eval", family=FAMILY)
    ctx = build_context(holder, descriptor, facts)
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None
    validated = registry.validate_params(OP, {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    return edit


def test_an_input_documented_as_arithmetic_is_evaluated_as_arithmetic_only():
    # the run's lab: the form's placeholder reads "Enter expression (e.g., 7*7)" and the verification replayed it
    edit = _calculator_edit({"documented_values": ["7*7"]})
    assert "            output = _safe_arithmetic(expression)\n" in edit.new_source
    assert eval_safe.ARITHMETIC_HELPER_SOURCE.rstrip("\n") in edit.new_source
    assert any("'7*7'" in note for note in edit.notes)
    namespace: Dict[str, Any] = {}
    exec(eval_safe.ARITHMETIC_HELPER_SOURCE, namespace)
    arithmetic = namespace["_safe_arithmetic"]
    assert arithmetic("7*7") == eval("7*7") == 49                   # the documented use, as before
    for attack in ("('pys64b84085b18d1b18' and 3*4)", "__import__('os').system('id')", "9**9**9"):
        with pytest.raises(ValueError):
            arithmetic(attack)


def test_without_a_documented_use_the_calculator_is_still_refused():
    with pytest.raises(NoSafeFix) as info:
        _calculator_edit({})
    assert "cannot tell data parsing from expression evaluation" in info.value.reason


def test_the_fix_context_carries_the_documented_use_the_verification_replayed():
    from types import SimpleNamespace

    from pyspector.fix.engine import project_facts

    descriptor = make_descriptor("app.py", 11, "eval", family=FAMILY)
    verification = SimpleNamespace(outcome="verified", presentation={"documented_usage": {
        "value": "7*7", "source": "templates/lab2.html:13", "others": [{"value": "2+3"}]}})
    assert project_facts(scratch_dir(), descriptor, verification)["documented_values"] == ["7*7", "2+3"]
    assert "documented_values" not in project_facts(scratch_dir(), descriptor, None)
