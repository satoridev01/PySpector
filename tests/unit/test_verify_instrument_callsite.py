"""Call-site rewriting: semantic equivalence (rewritten programs are EXECUTED and compared with the
original), column conversion, ambiguity, refusals, idempotency, safety of the original tree."""
from __future__ import annotations

import ast
import os
import shutil
import sys
from pathlib import Path

import pytest

from pyspector.verify.instrument.callsite import instrument_source, instrument_tree, name_rank
from pyspector.verify.models import SinkTarget

from test_verify_instrument_helpers import compare, run_python, sink_at


def _assert_equivalent(c, sinks, *, same_stderr_tail: bool = False):
    assert c.result.failed == [], c.result.failed
    assert sorted(c.result.rewritten) == sorted(s.sink_id for s in sinks)
    assert c.rewritten.returncode == c.original.returncode, c.rewritten.stderr
    assert c.rewritten.stdout == c.original.stdout
    if same_stderr_tail:
        assert c.rewritten.stderr.strip().splitlines()[-1] == c.original.stderr.strip().splitlines()[-1]
    seen = {e["sink_id"] for e in c.events if e.get("kind") == "sink"}
    return seen


ORDER = '''\
trace = []
def t(name, v=None):
    trace.append(name)
    return v
class A:
    def m(self, x, y=0):
        trace.append("m")
        return (x, y)
a = A()
print(t("recv", a).m(t("x", 1), y=t("y", 2)), trace)
print(a.m(*[3], **{"y": 4}), trace)
'''

BUILTINS = '''\
x = 5
def f(v):
    local = 10
    r = eval("v + local + x")
    exec("never_visible = v * 2")
    return r, eval("v", {"v": 99}), eval("v", {"v": 1}, {"v": 2})
print(f(1))
exec("zz = 41 + 1")
print(zz)
ns = {}
exec("q = 1", ns)
print(ns["q"])
def h(path):
    with open(path) as fh:
        return len(fh.read()) > 0
print(h(__file__), getattr(f, "__name__"), getattr(object, "nope", "dflt"))
class Engine:
    def eval(self, s):
        return "engine:" + s
print(Engine().eval("v"))
'''

CFUNCS = '''\
import os, sqlite3, sys
sys.stdout.flush()
os.system("echo hello-from-shell")
conn = sqlite3.connect(":memory:")
cur = conn.cursor()
cur.execute("create table t(a)")
cur.execute("insert into t values (?)", (7,))
print(cur.execute("select a from t").fetchall())
'''

STARRED = '''\
def f(*a, **k):
    return (a, sorted(k.items()))
args = [1, 2]; kw = {"z": 3}
print(f(*args, 9, k=1, **kw))
print(f(
    1,
    *args,
    z=3,
))
print(f(
    # comment inside
    "multi", "line",  # trailing
))
'''

ASYNC = '''\
import asyncio, inspect
async def co(x):
    return x + 1
async def main():
    v = await co(1)
    c = co(2)
    print(v, inspect.iscoroutine(c), type(c).__name__)
    print(await c)
    print(await asyncio.gather(co(3), co(4)))
    async with asyncio.timeout(5) if hasattr(asyncio, "timeout") else asyncio.Lock():
        pass
asyncio.run(main())
'''

CONSTRUCTS = '''\
def c1(x): return x * 2
def c2(x): return x * 3
def c3(x): return x * 4
def c4(x): return x * 5
def c5(x): return x * 6
def c6(x): return x * 7
def c7(x): return x * 8
def c8(x): return x * 9
def deco(n):
    def d(fn):
        fn.n = n
        return fn
    return d
@deco(c1(2))
def g(): pass
def h(v=c2(10)): return v
sq = [c3(i) for i in range(3)]
lam = lambda y: c4(y)
print(f"val={c5(4)!r:>5} {c6(5):>4}", g.n, h(), sq, lam(6))
if (w := c7(7)) > 5: print(w)
print({i: i for i in range(2)}, [i for i in range(2) if c8(i) > 8])
'''

EXCEPTIONS = '''\
def boom(x):
    raise ValueError("bad %s" % x)
try:
    boom(1)
except ValueError as e:
    print("caught", e, type(e).__name__)
def gen():
    yield 1
print(list(gen()))
boom(2)
'''

LOGGING = '''\
import logging, sys
logging.basicConfig(stream=sys.stdout, format="%(funcName)s:%(lineno)d:%(filename)s:%(message)s", level=logging.INFO)
log = logging.getLogger("x")
def work():
    log.info("hello")
    logging.warning("warn")
work()
'''

CLASSES = '''\
class B:
    def __init__(self, v):
        self.v = v
class C(B):
    def __init__(self, v):
        super().__init__(v)
        self.__priv = self._mk(v)
    def _mk(self, v):
        return v * 2
    def __p(self):
        return self.__priv
    def run(self):
        return self.__p()
print(C(3).run())
'''


def test_evaluation_order_methods_keywords_starred(tmp_path):
    sinks = [sink_at(ORDER, 'print(t("recv"', 't("recv",a).m', sid="s1"),
             sink_at(ORDER, "a.m(*[3]", "a.m", sid="s2", argument_index=0)]
    c = compare(tmp_path, {"m.py": ORDER}, sinks)
    seen = _assert_equivalent(c, sinks)
    assert seen == {"s1", "s2"}
    # the trace printed by the program proves recv, x, y were evaluated in the original order
    assert "['recv', 'x', 'y', 'm']" in c.rewritten.stdout


def test_builtins_eval_exec_open_getattr(tmp_path):
    sinks = [
        sink_at(BUILTINS, 'r = eval("v + local + x")', "eval", sid="e1", argument_index=0),
        sink_at(BUILTINS, 'exec("never_visible', "exec", sid="x1", argument_index=0),
        sink_at(BUILTINS, 'exec("zz = 41 + 1")', "exec", sid="x2", argument_index=0),
        sink_at(BUILTINS, 'exec("q = 1", ns)', "exec", sid="x3", argument_index=0),
        sink_at(BUILTINS, "with open(path)", "open", sid="o1", argument_index=0),
        sink_at(BUILTINS, 'print(Engine().eval("v"))', "Engine().eval", sid="en"),
    ]
    c = compare(tmp_path, {"m.py": BUILTINS}, sinks)
    seen = _assert_equivalent(c, sinks)
    assert seen == {s.sink_id for s in sinks}
    assert "(16, 99, 2)" in c.rewritten.stdout and "42" in c.rewritten.stdout
    assert "engine:v" in c.rewritten.stdout
    text = (c.copy_dir / "m.py").read_text()
    assert '("v + local + x", globals(), locals())' in text          # implicit namespace made explicit
    assert '("q = 1", ns)' in text                                    # explicit namespace left alone
    assert 'Engine().eval' in text and 'eval("v", globals()' not in text  # attribute .eval is not the builtin


def test_user_defined_eval_gets_no_extra_arguments(tmp_path):
    src = 'def eval(s):\n    return "mine:" + s\nprint(eval("x"))\n'
    sinks = [sink_at(src, 'print(eval("x"))', "eval", argument_index=0)]
    c = compare(tmp_path, {"m.py": src}, sinks)
    _assert_equivalent(c, sinks)
    assert "globals()" not in (c.copy_dir / "m.py").read_text()


def test_c_functions_os_system_and_sqlite_cursor(tmp_path):
    sinks = [sink_at(CFUNCS, "os.system(", "os.system", sid="sys", argument_index=0),
             sink_at(CFUNCS, 'cur.execute("insert', "cur.execute", sid="ins", argument_index=0),
             sink_at(CFUNCS, 'cur.execute("select', "cur.execute", sid="sel", argument_index=0)]
    c = compare(tmp_path, {"m.py": CFUNCS}, sinks)
    seen = _assert_equivalent(c, sinks)
    assert seen == {"sys", "ins", "sel"}
    assert "hello-from-shell" in c.rewritten.stdout and "[(7,)]" in c.rewritten.stdout


def test_starred_keyword_and_multiline_calls(tmp_path):
    sinks = [sink_at(STARRED, "print(f(*args", "f", sid="a", argument_index=0),
             SinkTarget(sink_id="b", file="m.py", line=5, end_line=9, call="f", argument_index=0),
             SinkTarget(sink_id="c", file="m.py", line=10, end_line=13, call="f")]
    c = compare(tmp_path, {"m.py": STARRED}, sinks)
    assert c.result.failed == [], c.result.failed
    # line 5 is `print(f(` - the f call starts on line 5; line 10 is `print(f(` of the third
    seen = _assert_equivalent(c, sinks)
    assert seen == {"a", "b", "c"}
    text = (c.copy_dir / "m.py").read_text().splitlines()
    # the file starts with a compound statement: one import line was inserted and the shift recorded
    assert len(text) == len(STARRED.splitlines()) + 1
    assert c.result.line_shifts == {"m.py": (1, 1)}


def test_await_returns_original_awaitable_untouched(tmp_path):
    third = ASYNC.index("co(3)")
    line_text = ASYNC.split("\n")[8]
    sinks = [sink_at(ASYNC, "v = await co(1)", "co", sid="aw", argument_index=0),
             sink_at(ASYNC, "c = co(2)", "co", sid="raw", argument_index=0),
             SinkTarget(sink_id="g3", file="m.py", line=9, call="co",
                        col=len(line_text[:line_text.index("co(3)")].encode()))]
    c = compare(tmp_path, {"m.py": ASYNC}, sinks)
    seen = _assert_equivalent(c, sinks)
    assert seen == {"aw", "raw", "g3"}
    assert "True coroutine" in c.rewritten.stdout     # not awaited by the proxy, still a coroutine object
    assert third > 0


def test_fstring_comprehension_lambda_decorator_default_walrus(tmp_path):
    names = [("@deco(c1(2))", "c1"), ("def h(v=c2(10))", "c2"), ("sq = [c3(i)", "c3"), ("lam = lambda y: c4(y)", "c4"),
             ('print(f"val={c5(4)', "c5"), ('print(f"val={c5(4)', "c6"), ("if (w := c7(7))", "c7"),
             ("if c8(i) > 8", "c8")]
    sinks = []
    for n, (marker, call) in enumerate(names):
        sinks.append(sink_at(CONSTRUCTS, marker, call, sid="k%d" % n, argument_index=0))
    c = compare(tmp_path, {"m.py": CONSTRUCTS}, sinks, py_version=(3, 9))
    seen = _assert_equivalent(c, sinks)
    assert seen == {s.sink_id for s in sinks}
    text = (c.copy_dir / "m.py").read_text()
    ast.parse(text)
    # the f-string wrapper uses the other quote style than the enclosing f-string
    assert "f\"val={__pyspector_probe__.wrap('k4'" in text


def test_exception_transparency(tmp_path):
    sinks = [sink_at(EXCEPTIONS, "    boom(1)", "boom", sid="b1", argument_index=0),
             sink_at(EXCEPTIONS, "boom(2)", "boom", sid="b2", argument_index=0)]
    c = compare(tmp_path, {"m.py": EXCEPTIONS}, sinks)
    seen = _assert_equivalent(c, sinks, same_stderr_tail=True)
    assert seen == {"b1", "b2"}
    assert c.rewritten.returncode == 1
    assert "caught bad 1 ValueError" in c.rewritten.stdout


def test_logging_call_metadata_is_unchanged(tmp_path):
    sinks = [sink_at(LOGGING, 'log.info("hello")', "log.info", argument_index=0),
             sink_at(LOGGING, 'logging.warning("warn")', "logging.warning", argument_index=0)]
    c = compare(tmp_path, {"m.py": LOGGING}, sinks)
    _assert_equivalent(c, sinks)
    assert "work:5:m.py:hello" in c.rewritten.stdout and "work:6:m.py:warn" in c.rewritten.stdout


def test_super_and_private_name_mangling(tmp_path):
    sinks = [sink_at(CLASSES, "super().__init__(v)", "super().__init__", argument_index=0),
             sink_at(CLASSES, "self.__p()", "self.__p")]
    c = compare(tmp_path, {"m.py": CLASSES}, sinks)
    _assert_equivalent(c, sinks)
    assert c.rewritten.stdout.strip() == "6"


def test_non_ascii_columns_are_converted_from_utf8_bytes(tmp_path):
    src = ('def a(x): return x\n'
           'def b(x): return x\n'
           's = "é€😀"; r = a("ü") + b(a("ñ"))\n'
           'print(s, r)\n')
    line = src.split("\n")[2]
    byte_col = len(line[:line.index('a("ñ")')].encode("utf-8"))
    assert byte_col != line.index('a("ñ")')           # characters and bytes really differ here
    sink = SinkTarget(sink_id="inner", file="m.py", line=3, call="a", col=byte_col, argument_index=0,
                      end_col=byte_col + len('a("ñ")'.encode("utf-8")), end_line=3)
    c = compare(tmp_path, {"m.py": src}, [sink])
    _assert_equivalent(c, [sink])
    text = (c.copy_dir / "m.py").read_text(encoding="utf-8")
    assert text.count("__pyspector_probe__.wrap(") == 1
    assert 'wrap(\'inner\', \'m.py\', 3, \'a\', 0, None)(a)("ñ")' in text
    assert '+ a("ü")' not in text and 'a("ü") +' in text


def test_column_of_first_of_two_same_name_calls(tmp_path):
    src = 'def a(x): return x\nr = a(1) + a(2); print(r)\n'
    line = src.split("\n")[1]
    s1 = SinkTarget(sink_id="first", file="m.py", line=2, call="a", col=line.index("a(1)"))
    s2 = SinkTarget(sink_id="second", file="m.py", line=2, call="a", col=line.index("a(2)"))
    c = compare(tmp_path, {"m.py": src}, [s1, s2])
    seen = _assert_equivalent(c, [s1, s2])
    assert seen == {"first", "second"}
    text = (c.copy_dir / "m.py").read_text()
    assert "(a)(1)" in text and "(a)(2)" in text


def test_ambiguity_without_columns_is_refused_not_guessed():
    src = "def a(x): return x\nr = a(1) + a(2)\n"
    res = instrument_source(src, [SinkTarget(sink_id="amb", file="m.py", line=2, call="a")])
    assert res.rewritten == [] and not res.changed
    assert res.failed and res.failed[0][0] == "amb" and "ambiguous" in res.failed[0][1]
    assert res.data == src.encode()


def test_wrong_line_wrong_call_and_wrong_column_are_refused():
    src = "import os\nos.system('a')\nos.popen('b')\n"
    wrong_line = instrument_source(src, [SinkTarget(sink_id="w1", file="m.py", line=9, call="os.system")])
    assert wrong_line.failed and not wrong_line.changed
    wrong_call = instrument_source(src, [SinkTarget(sink_id="w2", file="m.py", line=2, call="os.popen")])
    assert wrong_call.failed and "no call named" in wrong_call.failed[0][1]
    # column given but pointing elsewhere AND the name only matches loosely -> refuse
    loose = instrument_source("x.os_system('a')\n", [SinkTarget(sink_id="w3", file="m.py", line=1, call="os.system", col=5)])
    assert loose.failed


def test_outer_and_nested_same_name_distinguished_by_columns(monkeypatch):
    import types
    monkeypatch.setitem(sys.modules, "pyspector_probe", types.SimpleNamespace(wrap=lambda *a: (lambda fn: fn)))
    src = "def f(x): return x\nr = f(f(1))\n"
    line = src.split("\n")[1]
    inner = SinkTarget(sink_id="in", file="m.py", line=2, call="f", col=line.index("f(1)"))
    outer = SinkTarget(sink_id="out", file="m.py", line=2, call="f", col=line.index("f(f"))
    res = instrument_source(src, [inner, outer])
    assert res.failed == [] and sorted(res.rewritten) == ["in", "out"]
    ns = {}
    exec(compile(res.data.decode(), "m", "exec"), {"__name__": "m"}, ns)
    assert ns["r"] == 1


@pytest.mark.parametrize("src,call,reason", [
    ("class A:\n    def __init__(self):\n        s = super()\n", "super", "frame"),
    ("def f():\n    return locals()\n", "locals", "frame"),
    ("def f():\n    return globals()\n", "globals", "frame"),
    ("def f():\n    return vars()\n", "vars", "frame"),
    ("def f():\n    return dir()\n", "dir", "frame"),
    ("import sys\ndef f():\n    return sys._getframe()\n", "sys._getframe", "frame"),
    ("import inspect\ndef f():\n    return inspect.currentframe()\n", "inspect.currentframe", "frame"),
    ("def f(a):\n    return eval(*a)\n", "eval", "starred"),
    ("def f(a):\n    return exec(**a)\n", "exec", "starred"),
    ("def g(x):\n    return f'{os.getcwd()=}'\n", "os.getcwd", "'='"),
    ("def f(x:\n", "f", "cannot parse"),
])
def test_calls_without_a_safe_rewrite_are_reported_failed(src, call, reason):
    line = next((i for i, l in enumerate(src.split("\n"), 1) if call.split(".")[-1] + "(" in l), 1)
    res = instrument_source(src, [SinkTarget(sink_id="r", file="m.py", line=line, call=call)])
    assert res.rewritten == [] and not res.changed, res
    assert res.failed and reason in res.failed[0][1], res.failed
    assert res.data == src.encode()


def test_vars_with_argument_and_dir_with_argument_are_fine():
    src = "o = object()\nprint(len(vars(type('T', (), {}))) > 0, dir(o) != [])\n"
    res = instrument_source(src, [sink_at(src, "vars(", "vars"), sink_at(src, "dir(", "dir")])
    assert res.failed == [] and len(res.rewritten) == 2


def test_decorator_call_needs_python_39():
    src = "def deco(n):\n    return lambda f: f\n@deco(1)\ndef g(): pass\n"
    sink = sink_at(src, "@deco(1)", "deco")
    assert instrument_source(src, [sink], py_version=(3, 8)).failed
    assert instrument_source(src, [sink], py_version=(3, 9)).rewritten == ["s3"]


def test_fstring_literal_that_cannot_be_quoted_is_refused():
    src = 'x = f"{d[\'k\'].run(1)}"\n'
    res = instrument_source(src, [SinkTarget(sink_id="q", file="m.py", line=1, call="d['k'].run")])
    assert res.failed and "f-string" in res.failed[0][1]
    assert not res.changed


def test_idempotent_same_bytes_and_single_event(tmp_path):
    src = 'import os\nprint(os.getcwd() != "")\n'
    sinks = [sink_at(src, "os.getcwd", "os.getcwd")]
    c = compare(tmp_path, {"m.py": src}, sinks)
    first = (c.copy_dir / "m.py").read_bytes()
    again = instrument_tree(c.copy_dir, sinks)
    assert again.rewritten == [sinks[0].sink_id] and again.failed == [] and again.files == []
    assert (c.copy_dir / "m.py").read_bytes() == first
    assert first.count(b"wrap(") == 1 and first.count(b"import pyspector_probe") == 1
    assert len([e for e in c.events if e["kind"] == "sink"]) == 1


def test_two_sinks_on_one_call_nest_wrappers_and_both_fire(tmp_path):
    src = "import os\nprint(os.getcwd() != '')\n"
    s1 = sink_at(src, "os.getcwd", "os.getcwd", sid="one")
    s2 = sink_at(src, "os.getcwd", "os.getcwd", sid="two")
    c = compare(tmp_path, {"m.py": src}, [s1, s2])
    seen = _assert_equivalent(c, [s1, s2])
    assert seen == {"one", "two"}
    # re-running with both is a no-op
    again = instrument_tree(c.copy_dir, [s1, s2])
    assert sorted(again.rewritten) == ["one", "two"] and again.files == []


@pytest.mark.parametrize("src,shift", [
    ('"""doc"""\nfrom __future__ import annotations\nimport os\nx = os.getcwd()\n', None),
    ('"""doc"""\nimport os\nx = os.getcwd()\n', None),
    ('import os\nx = os.getcwd()\n', None),
    ('#!/usr/bin/env python\n# comment\nimport os\nx = os.getcwd()\n', None),
    ('def noop():\n    pass\nimport os\nx = os.getcwd()\n', (1, 1)),
    ('if True:\n    import os\nx = os.getcwd()\n', (1, 1)),
    ('from __future__ import (\n    annotations,\n)\nimport os\nx = os.getcwd()\n', None),
])
def test_import_insertion_keeps_modules_valid_and_reports_line_shifts(src, shift):
    sink = sink_at(src, "os.getcwd()", "os.getcwd")
    res = instrument_source(src, [sink])
    assert res.failed == [] and res.changed
    text = res.data.decode()
    tree = ast.parse(text)
    assert res.line_shift == shift
    if shift is None:
        assert len(text.splitlines()) == len(src.splitlines())
    else:
        assert len(text.splitlines()) == len(src.splitlines()) + 1
    assert text.count("import pyspector_probe as __pyspector_probe__") == 1
    # __future__ imports must still be first
    mods = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module == "__future__"]
    assert all(tree.body.index(m) <= 2 for m in mods)
    compile(text, "m.py", "exec")


def test_crlf_tabs_bom_and_legacy_encoding_round_trip(tmp_path):
    crlf = ('import os\r\ndef f(x):\r\n\treturn x\r\nif True:\r\n\tv = f(os.getcwd() != "")\r\n\tprint(v)\r\n'
            .encode())
    bom = b"\xef\xbb\xbf" + '# h\u00e9llo\nx = len("\u00e9")\nprint(x)\n'.encode("utf-8")
    latin = '# -*- coding: latin-1 -*-\nname = "caf\u00e9"\nprint(len(name))\n'.encode("latin-1")
    sinks = [SinkTarget(sink_id="crlf", file="crlf.py", line=5, call="f", argument_index=0),
             SinkTarget(sink_id="bom", file="bom.py", line=2, call="len", argument_index=0),
             SinkTarget(sink_id="lat", file="latin.py", line=3, call="print", argument_index=0)]
    c = compare(tmp_path, {"m.py": "pass\n"}, sinks,
                raw={"crlf.py": crlf, "bom.py": bom, "latin.py": latin}, entry="m.py")
    assert c.result.failed == [] and sorted(c.result.rewritten) == ["bom", "crlf", "lat"]
    data = (c.copy_dir / "crlf.py").read_bytes()
    assert data.count(b"\r\n") == crlf.count(b"\r\n") and data.count(b"\n") == data.count(b"\r\n")
    assert b"\tv = __pyspector_probe__.wrap(" in data
    assert (c.copy_dir / "bom.py").read_bytes().startswith(b"\xef\xbb\xbf")
    lat = (c.copy_dir / "latin.py").read_bytes()
    assert "café".encode("latin-1") in lat and lat.startswith(b"# -*- coding: latin-1")
    for name in ("crlf.py", "bom.py", "latin.py"):
        o = run_python(c.copy_dir.parent / "orig" / name, c.copy_dir.parent / "orig")
        r = run_python(c.copy_dir / name, c.copy_dir, pythonpath=[c.probe_dir], env=c.result.env)
        assert (r.returncode, r.stdout) == (o.returncode, o.stdout), (name, r.stderr)


def test_original_tree_is_never_modified(tmp_path):
    src = "import os\nx = os.getcwd()\n"
    c = compare(tmp_path, {"m.py": src}, [sink_at(src, "os.getcwd", "os.getcwd")])
    assert (tmp_path / "orig" / "m.py").read_text() == src
    assert (c.copy_dir / "m.py").read_text() != src


def test_hard_link_to_the_original_is_not_written_through(tmp_path):
    orig = tmp_path / "orig"
    orig.mkdir()
    (orig / "m.py").write_text("import os\nx = os.getcwd()\n")
    copy = tmp_path / "copy"
    copy.mkdir()
    os.link(orig / "m.py", copy / "m.py")
    res = instrument_tree(copy, [SinkTarget(sink_id="h", file="m.py", line=2, call="os.getcwd")])
    assert res.rewritten == ["h"]
    assert (orig / "m.py").read_text() == "import os\nx = os.getcwd()\n"
    assert "wrap(" in (copy / "m.py").read_text()


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
def test_symlink_leaving_the_root_and_path_escapes_are_refused(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("import os\nx = os.getcwd()\n")
    root = tmp_path / "root"
    root.mkdir()
    (root / "link.py").symlink_to(outside)
    sinks = [SinkTarget(sink_id="l", file="link.py", line=2, call="os.getcwd"),
             SinkTarget(sink_id="e", file="../outside.py", line=2, call="os.getcwd"),
             SinkTarget(sink_id="a", file=str(outside), line=2, call="os.getcwd"),
             SinkTarget(sink_id="m", file="missing.py", line=2, call="os.getcwd"),
             SinkTarget(sink_id="t", file="notes.txt", line=2, call="os.getcwd")]
    (root / "notes.txt").write_text("x")
    res = instrument_tree(root, sinks)
    assert res.rewritten == []
    reasons = dict(res.failed)
    assert set(reasons) == {"l", "e", "a", "m", "t"}
    assert "outside" in reasons["l"] and "escapes" in reasons["e"] and "outside" in reasons["a"]
    assert "not found" in reasons["m"] and "not a Python" in reasons["t"]
    assert outside.read_text() == "import os\nx = os.getcwd()\n"


def test_name_rank_levels():
    assert name_rank("os . system", "os.system") == 3
    assert name_rank("system", "os.system") == 2
    assert name_rank("self.conn.cursor().execute", "cursor.execute") == 1
    assert name_rank("os.popen", "os.system") == 0
    assert name_rank("", "x") == 0


def test_tail_only_name_match_requires_unique_call():
    src = "def f(db):\n    return db.conn.cursor().execute('x')\n"
    res = instrument_source(src, [SinkTarget(sink_id="t", file="m.py", line=2, call="cursor.execute")])
    assert res.rewritten == ["t"]


# --------------------------------------------------------------------------------------------
# assignment sinks: ``container["key"] = value`` (the value is wrapped, the assignment is unchanged)
# --------------------------------------------------------------------------------------------

HEADERS = '''\
class Response:
    def __init__(self):
        self.headers = {}
def grant(origin, both=False):
    response = Response()
    if origin:
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    if both:
        response.headers["Access-Control-Allow-Origin"] = response.headers["X-Other"] = origin, "x"
    return response.headers
print(grant("http://pysassignkey.example"))
print(grant(None))
print(grant("pysassignkey", both=True))
'''


def test_an_assignment_sink_records_the_assigned_value_and_assigns_it_unchanged(tmp_path):
    sink = sink_at(HEADERS, "response.headers['Access-Control-Allow-Origin']",
                   'response.headers["Access-Control-Allow-Origin"]', sid="cors", col=8)
    c = compare(tmp_path, {"m.py": HEADERS}, [sink], canaries=["pysassignkey"])
    assert _assert_equivalent(c, [sink]) == {"cors"}
    events = [e for e in c.events if e.get("kind") == "sink"]
    assert len(events) == 2 and all(e["canaries"] == ["pysassignkey"] for e in events)   # grant(None) assigns none
    assert events[0]["call"] == 'response.headers["Access-Control-Allow-Origin"]' and events[0]["line"] == sink.line
    text = (c.copy_dir / "m.py").read_text()
    assert "__pyspector_probe__.passthrough)(origin)" in text
    # instrumenting the instrumented copy again changes nothing
    again = instrument_source(text, [sink])
    assert again.rewritten == ["cors"] and not again.changed


def test_an_assignment_sink_is_found_by_its_key_without_regard_to_case_and_never_guessed():
    src = "def f(r, v):\n    r.headers['access-control-allow-origin'] = v\n    r.headers['X-Other'] = v\n"
    ok = instrument_source(src, [SinkTarget(sink_id="k", file="m.py", line=2,
                                            call='r.headers["Access-Control-Allow-Origin"]')])
    assert ok.rewritten == ["k"] and ok.failed == []
    for call, line in (('r.headers["X-Missing"]', 2), ('r.headers["Access-Control-Allow-Origin"]', 3),
                       ('other["Access-Control-Allow-Origin"]', 2)):
        res = instrument_source(src, [SinkTarget(sink_id="x", file="m.py", line=line, call=call)])
        assert res.rewritten == [] and res.failed and res.failed[0][0] == "x"
        assert not res.changed


def test_a_tuple_assigned_to_a_subscript_stays_one_value(tmp_path):
    sink = sink_at(HEADERS, 'response.headers["Access-Control-Allow-Origin"] = response',
                   'response.headers["Access-Control-Allow-Origin"]', sid="both")
    c = compare(tmp_path, {"m.py": HEADERS}, [sink], canaries=["pysassignkey"])
    assert _assert_equivalent(c, [sink]) == {"both"}
