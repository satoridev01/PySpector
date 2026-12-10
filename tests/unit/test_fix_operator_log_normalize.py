"""Tests for the ``normalize-log-crlf`` operator: which logging shapes are rewritten and how (escape / strip /
repr modes), exact output, formatting preservation, REAL behaviour (a forged record can no longer be written;
printable values and numeric arguments are logged exactly as before) and refusals."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.operators import log_normalize
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import make_descriptor, run_python, scratch_dir

OP = "normalize-log-crlf"
ESC = log_normalize.ESCAPE_SOURCE.rstrip("\n")
STRIP = log_normalize.STRIP_SOURCE.rstrip("\n")


def descriptor_for(src: str, needle: str, call: str, arg_index: Optional[int] = 1, nth: int = 0,
                   rel: str = "app.py"):
    tree = ast.parse(src)
    line = next(i for i, t in enumerate(src.split("\n"), 1) if needle in t)
    last = call.split(".")[-1]
    found = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno <= line <= n.end_lineno
                    and isinstance(n.func, ast.Attribute) and n.func.attr == last),
                   key=lambda n: (n.lineno, n.col_offset))
    node = found[nth]
    return make_descriptor(rel, node.lineno, call, col=node.col_offset, end_line=node.end_lineno,
                           end_col=node.end_col_offset, family="log-injection", arg_index=arg_index)


def fix(src: str, needle: str = "logging.", call: str = "logging.info", params: Optional[Dict[str, Any]] = None,
        **kw: Any):
    holder = scratch_dir()
    (holder / "app.py").write_bytes(src.encode("utf-8"))
    ctx = build_context(holder, descriptor_for(src, needle, call, **kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit


def fixed(*a: Any, **kw: Any) -> str:
    return fix(*a, **kw).new_source


def refusal(*a: Any, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as exc:
        fix(*a, **kw)
    return exc.value.reason


def wrap(body: str, helper: str = ESC, imports: str = "import logging\n") -> str:
    """``imports`` + ``helper`` (PEP 8 spacing) + ``body``."""
    return imports + "\n\n" + helper + "\n\n\n" + body


# --------------------------------------------------------------------------------------------
# contract + helpers
# --------------------------------------------------------------------------------------------

def test_registered_with_typed_parameters():
    op = registry.get(OP)
    assert op.id == OP and op.families == ("log-injection",)
    assert registry.validate_params(OP, {}) == {"mode": "escape"}
    for bad in ({"mode": "json"}, {"mode": 1}, {"x": 1}):
        with pytest.raises(ParamError):
            registry.validate_params(OP, bad)


def load(source: str) -> Dict[str, Any]:
    ns: Dict[str, Any] = {}
    exec(source, ns)
    return ns


class Evil:
    def __str__(self):
        return "a\nb"


@pytest.mark.parametrize("value,expected", [
    ("plain", "plain"), ("with space and 日本語 ñ", "with space and 日本語 ñ"), ("a\nb", "a\\nb"), ("a\r\nb", "a\\r\\nb"),
    ("a\rb", "a\\rb"), ("a\tb", "a\\tb"), ("\x1b[31mred", "\\x1b[31mred"), ("x\x7fy", "x\\x7fy"),
    ("x\x85y", "x\\x85y"), ("x\u2028y\u2029z", "x\\u2028y\\u2029z"), ("\x00", "\\x00"), ("é", "é"),
    (12, "12"), (None, "None"), (b"a\nb", "b'a\\nb'"), (Evil(), "a\\nb"), ("", ""),
])
def test_escape_helper(value, expected):
    assert load(log_normalize.ESCAPE_SOURCE)["_log_safe"](value) == expected


@pytest.mark.parametrize("value,expected", [
    ("plain", "plain"), ("a\nb", "ab"), ("a\r\nb", "ab"), ("\x1b[31m", "[31m"), ("x\u2028y", "xy"), ("日本\n語", "日本語"),
    (7, "7"), (Evil(), "ab"),
])
def test_strip_helper(value, expected):
    assert load(log_normalize.STRIP_SOURCE)["_log_strip"](value) == expected


# --------------------------------------------------------------------------------------------
# exact output (escape mode)
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param("def f(user):\n    logging.info(\"login attempt for user %s\", user)\n",
                 "def f(user):\n    logging.info(\"login attempt for user %s\", _log_safe(user))\n",
                 "logging.info", id="percent-arg"),
    pytest.param("def f(user, n):\n    logging.info(\"attempt %d for user %s\", n, user)\n",
                 "def f(user, n):\n    logging.info(\"attempt %d for user %s\", n, _log_safe(user))\n",
                 "logging.info", id="numeric-conversion-untouched"),
    pytest.param("def f(a, b):\n    logging.warning('%s -> %s', a, b)\n",
                 "def f(a, b):\n    logging.warning('%s -> %s', _log_safe(a), _log_safe(b))\n",
                 "logging.warning", id="two-arguments"),
    pytest.param("def f(a, b):\n    logging.warning('%r and %s', a, b)\n",
                 "def f(a, b):\n    logging.warning('%r and %s', a, _log_safe(b))\n",
                 "logging.warning", id="r-conversion-already-escaped"),
    pytest.param("def f(a):\n    logging.error('100%% sure: %s', a)\n",
                 "def f(a):\n    logging.error('100%% sure: %s', _log_safe(a))\n", "logging.error",
                 id="escaped-percent"),
    pytest.param("def f(a, items):\n    logging.debug('%s has %s items', a, len(items))\n",
                 "def f(a, items):\n    logging.debug('%s has %s items', _log_safe(a), len(items))\n",
                 "logging.debug", id="len-result-is-numeric"),
    pytest.param("def f(a):\n    logging.info('%s %s', a, 'const')\n",
                 "def f(a):\n    logging.info('%s %s', _log_safe(a), 'const')\n", "logging.info",
                 id="literal-argument-untouched"),
    pytest.param("def f(q):\n    logging.warning(\"search query: \" + q)\n",
                 "def f(q):\n    logging.warning(\"search query: \" + _log_safe(q))\n", "logging.warning",
                 id="concat"),
    pytest.param("def f(q, ip):\n    logging.warning(\"search \" + q + \" from \" + ip)\n",
                 "def f(q, ip):\n    logging.warning(\"search \" + _log_safe(q) + \" from \" + _log_safe(ip))\n",
                 "logging.warning", id="concat-two-operands"),
    pytest.param("def f(token, ip):\n    logging.error(f\"bad token {token} from {ip} ({len(ip)})\")\n",
                 "def f(token, ip):\n    logging.error(f\"bad token {_log_safe(token)} from {_log_safe(ip)} ({len(ip)})\")\n",
                 "logging.error", id="fstring"),
    pytest.param("def f(a, b):\n    logging.info(\"%s/%s\" % (a, b))\n",
                 "def f(a, b):\n    logging.info(\"%s/%s\" % (_log_safe(a), _log_safe(b)))\n",
                 "logging.info", id="percent-built-message"),
    pytest.param("def f(a):\n    logging.info(\"user {}\".format(a))\n",
                 "def f(a):\n    logging.info(\"user {}\".format(_log_safe(a)))\n", "logging.info", id="format-built"),
    pytest.param("def f(a):\n    logging.info(\"user %d\" % int(a))\n", None, "logging.info", id="__refused__"),
    pytest.param("def f(msg):\n    logging.info(msg)\n", "def f(msg):\n    logging.info(_log_safe(msg))\n",
                 "logging.info", id="message-variable"),
    pytest.param("def f(a):\n    logging.info(\"a: \"\n                 \"%s\", a)\n",
                 "def f(a):\n    logging.info(\"a: \"\n                 \"%s\", _log_safe(a))\n", "logging.info", id="implicit-concat-format"),
    pytest.param("def f(a):\n    logging.exception(\"failed for %s\", a, exc_info=True, extra={'k': 1})\n",
                 "def f(a):\n    logging.exception(\"failed for %s\", _log_safe(a), exc_info=True, extra={'k': 1})\n",
                 "logging.exception", id="keywords-preserved"),
    pytest.param("def f(a):\n    logging.log(logging.INFO, \"v=%s\", a)\n",
                 "def f(a):\n    logging.log(logging.INFO, \"v=%s\", _log_safe(a))\n", "logging.log",
                 id="log-with-level"),
]
EXACT = [p for p in EXACT if p.id != "__refused__"]


@pytest.mark.parametrize("body,expected,call", EXACT)
def test_exact_output(body, expected, call):
    out = fixed("import logging\n\n\n" + body, needle=call + "(", call=call)
    assert out == wrap(expected)


LOGGERS = [
    ("logger = logging.getLogger(__name__)\n\n\ndef f(a):\n    logger.info('x %s', a)\n", "logger.info"),
    ("def f(a, app):\n    app.logger.warning('x %s', a)\n", "app.logger.warning"),
    ("class C:\n    def f(self, a):\n        self.log.error('x %s', a)\n", "self.log.error"),
    ("LOG = logging.getLogger('x')\n\n\ndef f(a):\n    LOG.debug('x %s', a)\n", "LOG.debug"),
    ("def f(a):\n    logging.getLogger('x').info('x %s', a)\n", "logging.getLogger('x').info"),
    ("audit = logging.getLogger('audit')\n\n\ndef f(a):\n    audit.critical('x %s', a)\n", "audit.critical"),
]


@pytest.mark.parametrize("body,call", LOGGERS)
def test_logger_receivers(body, call):
    out = fixed("import logging\n\n\n" + body, needle=call.split(".")[-1] + "(", call=call)
    assert "_log_safe(a)" in out and out.count("def _log_safe") == 1
    ast.parse(out)


def test_helper_is_idempotent_when_already_present():
    src = wrap("def f(a):\n    logging.info('x %s', a)\n")
    assert fixed(src.replace("_log_safe(a)", "a"), "logging.info", "logging.info").count("def _log_safe") == 1


def test_comments_blank_lines_crlf_and_non_ascii_are_preserved():
    body = ("# audit trail\ndef f(a):\n    # who\n    label = 'ñandú'; logging.info('user %s', a)  # コメント\n\n"
            "    return label  # done\n")
    src = ("import logging\n\n\n" + body).replace("\n", "\r\n")
    holder = scratch_dir()
    (holder / "app.py").write_bytes(src.encode("utf-8"))
    plain = src.replace("\r\n", "\n")
    ctx = build_context(holder, descriptor_for(plain, "logging.info", "logging.info"))
    op = registry.get(OP)
    out = op.apply(op.match(ctx), registry.validate_params(OP, {})).new_source
    assert "\r\n" in out and "\n" not in out.replace("\r\n", "")
    assert "    label = 'ñandú'; logging.info('user %s', _log_safe(a))  # コメント\r\n" in out
    assert "# audit trail\r\ndef f(a):\r\n    # who\r\n" in out and out.endswith("    return label  # done\r\n")
    ast.parse(out)


# --------------------------------------------------------------------------------------------
# modes
# --------------------------------------------------------------------------------------------

def test_strip_mode():
    out = fixed("import logging\n\n\ndef f(a, q):\n    logging.info('u %s', a)\n    logging.info('q ' + q)\n",
                needle="u %s", call="logging.info", params={"mode": "strip"})
    assert out == wrap("def f(a, q):\n    logging.info('u %s', _log_strip(a))\n    logging.info('q ' + q)\n", STRIP)


def test_repr_mode_percent_arguments_and_fstrings():
    out = fixed("import logging\n\n\ndef f(a, n):\n    logging.info(\"user %s has %d items\", a, n)\n",
                needle="logging.info", call="logging.info", params={"mode": "repr"})
    assert out == "import logging\n\n\ndef f(a, n):\n    logging.info(\"user %r has %d items\", a, n)\n"
    out = fixed("import logging\n\n\ndef f(a, n):\n    logging.info(f\"user {a} n={len(n)} {a.name}\")\n",
                needle="logging.info", call="logging.info", params={"mode": "repr"})
    assert out == "import logging\n\n\ndef f(a, n):\n    logging.info(f\"user {a!r} n={len(n)} {a.name!r}\")\n"
    out = fixed("import logging\n\n\ndef f(a):\n    logging.info('100%% %s %%s %s', a, a)\n", needle="logging.info",
                call="logging.info", params={"mode": "repr"})
    assert out == "import logging\n\n\ndef f(a):\n    logging.info('100%% %r %%s %r', a, a)\n"


@pytest.mark.parametrize("stmt,fragment", [
    ("logging.info('a ' + q)", "repr mode supports"),
    ("logging.info(msg)", "repr mode supports"),
    ("logging.info('a %s' % q)", "repr mode supports"),
    ("logging.info('a \\n %s', q)", "plain single-literal format string without escapes"),
    ("logging.info('a' 'b %s', q)", "single-literal"),
])
def test_repr_mode_unsupported_shapes(stmt, fragment):
    reason = refusal("import logging\n\n\ndef f(q, msg):\n    " + stmt + "\n", needle="logging.info", call="logging.info",
                     params={"mode": "repr"})
    assert fragment in reason


# --------------------------------------------------------------------------------------------
# REAL behaviour: capture the log stream, original vs fixed
# --------------------------------------------------------------------------------------------

HARNESS = ('import io\nimport logging\n\n\ndef setup():\n    stream = io.StringIO()\n    handler = logging.StreamHandler(stream)\n'
           '    handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))\n'
           '    for name in (None, "t"):\n        lg = logging.getLogger(name)\n        lg.handlers[:] = [handler]\n'
           '        lg.setLevel(logging.DEBUG)\n    logging.getLogger("t").propagate = False\n    return stream\n\n\n')


def captured(statement_fn: str, value: str, tmp: Path) -> str:
    (tmp / "case.py").write_text(statement_fn, encoding="utf-8")
    proc = run_python("import case, sys; print(repr(case.f(sys.argv[1])))", tmp, value)
    assert proc.returncode == 0, proc.stderr
    return ast.literal_eval(proc.stdout.strip())


FORGE = "alice\nINFO:pysforged:TOKEN"
CRLF = "bob\r\nWARNING:t:forged"

BEHAVIOUR = [
    "logging.info('login attempt for user %s', value)",
    "logging.getLogger('t').warning('search: ' + value)",
    "logging.getLogger('t').error(f'note by {value}')",
    "logging.info('%s/%s', value, value.upper())",
    "logging.getLogger('t').info('user {}'.format(value))",
]


@pytest.mark.parametrize("statement", BEHAVIOUR)
@pytest.mark.parametrize("mode", ["escape", "strip"])
def test_forged_records_are_neutralised_and_benign_output_is_unchanged(statement, mode):
    original = HARNESS + "def f(value):\n    stream = setup()\n    " + statement + "\n    return stream.getvalue()\n"
    needle = "logging.getLogger('t')." if "getLogger" in statement else "logging.info"
    call = "logging.getLogger('t')." + statement.split(".")[2].split("(")[0] if "getLogger" in statement else "logging.info"
    patched = fixed(original, needle=needle, call=call, params={"mode": mode})
    o, p = scratch_dir(), scratch_dir()
    for benign in ("alice", "Zoë 日本", "a b  c", "100% sure", "o'neil", "x=1&y=2"):
        assert captured(original, benign, o) == captured(patched, benign, p), benign
    for evil in (FORGE, CRLF, "x\ry", "\x1b[2J spoof"):
        before, after = captured(original, evil, o), captured(patched, evil, p)
        assert before != after
        assert len(after.strip().splitlines()) == 1, after                       # ONE record, one line
        assert not any(c in after[:-1] for c in "\r\n\x1b"), repr(after)
    assert "\nINFO:pysforged:TOKEN" in captured(original, FORGE, o)                # the original forges a record
    assert "\nINFO:pysforged:TOKEN" not in captured(patched, FORGE, p)
    if mode == "escape":
        assert "alice\\nINFO:pysforged:TOKEN" in captured(patched, FORGE, p)      # visible, not lost


def test_repr_mode_behaviour_and_numeric_arguments():
    original = HARNESS + "def f(value):\n    stream = setup()\n    logging.info('n=%d user %s', 3, value)\n    return stream.getvalue()\n"
    patched = fixed(original, needle="logging.info", call="logging.info", params={"mode": "repr"})
    o, p = scratch_dir(), scratch_dir()
    assert captured(patched, "alice", p) == "INFO:root:n=3 user 'alice'\n" and captured(original, "alice", o) == "INFO:root:n=3 user alice\n"
    assert captured(patched, FORGE, p).count("\n") == 1 and "\\n" in captured(patched, FORGE, p)


def test_extra_and_exc_info_keep_working():
    original = (HARNESS + "def f(value):\n    stream = setup()\n    try:\n        1 / 0\n    except ZeroDivisionError:\n"
                "        logging.exception('boom %s', value, extra={'who': value})\n    return stream.getvalue().splitlines()[0]\n")
    patched = fixed(original, needle="logging.exception", call="logging.exception")
    assert captured(original, "alice", scratch_dir()) == captured(patched, "alice", scratch_dir()) == "ERROR:root:boom alice"
    assert "_log_safe(value)" in patched and "extra={'who': value}" in patched


def test_lazy_percent_style_is_kept():
    patched = fixed("import logging\n\n\ndef f(a):\n    logging.info('x %s', a)\n", needle="logging.info", call="logging.info")
    assert "logging.info('x %s', _log_safe(a))" in patched and "f'" not in patched and ".format(" not in patched


# --------------------------------------------------------------------------------------------
# refusals / not applicable
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("stmt,fragment", [
    ("logging.info(*args)", "*args/**kwargs"),
    ("logging.info('x', **extra)", "*args/**kwargs"),
    ("logging.info('login', user=a)", "structured keyword field 'user'"),
    ("logging.info(FMT, a)", "format string is not a literal"),
    ("logging.info('%(u)s', {'u': a})", "mapping"),
    ("logging.info('%c', a)", "%c"),
    ("logging.info('%*d', 5, a)", "'*' width"),
    ("logging.info('%s %s', a)", "2 conversion(s) but 1"),
    ("logging.info('x %s', a, a)", "1 conversion(s) but 2"),
    ("logging.info('constant')", "no arguments"),
    ("logging.info('x %d', 3)", "nothing to normalise"),
    ("logging.info('x %s', 'lit')", "nothing to normalise"),
    ("logging.info('x ' + str(len(a)))", "nothing to normalise"),
    ("logging.info(f'x {1}')", "constant"),
    ("logging.info('x ' + a, a)", "also has format arguments"),
    ("logging.info('x ' +  # why\n                 a)", "comments inside"),
    ("logging.info('x %s' % (*a,))", "cannot be decomposed"),
    ("logging.info()", "no message argument"),
])
def test_refusals(stmt, fragment):
    reason = refusal("import logging\n\n\ndef f(a, args, extra, FMT):\n    " + stmt + "\n", needle="logging.info",
                     call="logging.info")
    assert fragment in reason


def test_builtin_str_shadowed_is_refused():
    assert "'str' is shadowed" in refusal("import logging\n\n\ndef f(a):\n    str = lambda x: x\n    logging.info('x %s', a)\n",
                                          needle="logging.info('x", call="logging.info")


def test_helper_name_taken_is_refused():
    src = "import logging\n\n\ndef _log_safe(v):\n    return v\n\n\ndef f(a):\n    logging.info('x %s', a)\n"
    assert "already defined differently" in refusal(src, needle="logging.info('x", call="logging.info")


def test_non_logger_receivers_are_not_applicable():
    src = "import requests\n\n\ndef f(client, a):\n    client.info('x %s', a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(holder, descriptor_for(src, "client.info", "client.info"))
    assert registry.get(OP).match(ctx) is None


def test_sink_that_is_not_a_logging_call_is_not_applicable():
    src = "def f(a):\n    print('x %s' % a)\n"
    holder = scratch_dir()
    (holder / "app.py").write_text(src, encoding="utf-8")
    from test_fix_support import call_span
    d = make_descriptor("app.py", 2, "print", family="log-injection", **call_span(src, 2))
    assert registry.get(OP).match(build_context(holder, d)) is None


def test_engine_integration(tmp_path):
    from pyspector.fix.engine import FixEngine, FixProposal
    src = "import logging\n\n\ndef f(a):\n    logging.info('x %s', a)\n"
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    proposal = FixEngine().propose(tmp_path, descriptor_for(src, "logging.info", "logging.info"))
    assert isinstance(proposal, FixProposal) and proposal.operator == OP
    proposal.apply_to(tmp_path)
    ast.parse((tmp_path / "app.py").read_text(encoding="utf-8"))
    assert "logging.info('x %s', _log_safe(a))" in (tmp_path / "app.py").read_text(encoding="utf-8")


# --------------------------------------------------------------------------------------------
# a whole project: every logging call fixed in turn
# --------------------------------------------------------------------------------------------

def _run_checks(root: Path) -> Dict[str, Any]:
    import json
    proc = run_python("import runpy; runpy.run_path('checks.py', run_name='__main__')", root)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("mode", ["escape", "strip"])
def test_project_logging_calls_are_fixed_one_by_one(tmp_path, mode):
    import shutil
    from pyspector.fix.engine import FixCandidate, FixEngine, FixProposal
    from test_fix_support import FIXTURES
    root = tmp_path / "audit"
    shutil.copytree(FIXTURES / "log_normalize" / "audit_project", root)
    before = _run_checks(root)
    assert all("\nINFO:audit:forged record" in out for out in before["forged"])          # forged records today

    class Recipes:
        def fix_candidates(self, d):
            return [FixCandidate(operator=OP, params={"mode": mode}, recipe_id="rcp-mode", maturity="stable")]

    for needle, call in (("login attempt", "log.info"), ("search query", "log.warning"), ("upload {name}", "log.error"),
                         ("renamed", "log.info"), ("note: {}", "log.debug")):
        src = (root / "audit.py").read_text(encoding="utf-8")
        d = descriptor_for(src, needle, call, rel="audit.py")
        proposal = FixEngine().propose(root, d, None, Recipes())
        assert isinstance(proposal, FixProposal), (needle, getattr(proposal, "reason", proposal))
        proposal.apply_to(root)
    after = _run_checks(root)
    assert after["benign"] == before["benign"]                                          # printable values: identical
    for out in after["forged"]:
        assert out.count("\n") == 1 and "\nINFO:audit:forged record" not in out, out    # one record per call
    text = (root / "audit.py").read_text(encoding="utf-8")
    helper = "_log_safe" if mode == "escape" else "_log_strip"
    assert text.count("def " + helper) == 1 and "100% sure" not in text
    assert 'log.info("login attempt %d for user %s", attempt, ' + helper + '(user))' in text
    assert 'log.debug("note: {}".format(' + helper + '(text)), exc_info=exc, extra={"origin": "web"})' in text
    ast.parse(text)
