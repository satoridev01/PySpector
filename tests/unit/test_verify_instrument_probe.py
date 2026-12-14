"""Probe runtime (``_probe_runtime.py``), ``prepare_probe`` output and the audit-hook corroboration."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from pyspector.verify.instrument import _probe_runtime as probe
from pyspector.verify.instrument.events import audit_events, observation_for, read_events, sink_events
from pyspector.verify.instrument.prepare import SITECUSTOMIZE, add_canaries, prepare_probe
from pyspector.verify.models import SinkTarget

from test_verify_instrument_helpers import compare, run_python, sink_at


@pytest.fixture
def probe_env(tmp_path, monkeypatch):
    """Point the in-process probe at a fresh out file and plan with canaries."""
    out = tmp_path / "out.jsonl"
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"canaries": ["pysCANARY", "31337"], "root": str(tmp_path)}))
    monkeypatch.setenv("PYSPECTOR_PROBE_OUT", str(out))
    monkeypatch.setenv("PYSPECTOR_PROBE_PLAN", str(plan))
    monkeypatch.setenv("PYSPECTOR_RUN_ID", "run-xyz")
    monkeypatch.delenv("PYSPECTOR_PROBE_URL", raising=False)
    return out, plan


def events(out):
    return [json.loads(l) for l in out.read_text().splitlines()] if out.exists() else []


# ------------------------------------------------------------------ canary detection

class Weird:
    def __repr__(self):
        return "Weird(pysCANARY)"


class Boom:
    def __repr__(self):
        raise RuntimeError("no repr")


@pytest.mark.parametrize("value,expected", [
    ("echo pysCANARY", ["pysCANARY"]),
    (b"echo pysCANARY", ["pysCANARY"]),
    (bytearray(b"x pysCANARY"), ["pysCANARY"]),
    (["a", ("b", {"k": "pysCANARY"})], ["pysCANARY"]),
    ({"pysCANARY": 1}, ["pysCANARY"]),
    ({"x", frozenset(["pysCANARY"])}, ["pysCANARY"]),
    (Weird(), ["pysCANARY"]),
    (31337, ["31337"]),
    ("n" * 10, []),
    (["clean", {"a": b"also clean"}], []),
    (Boom(), []),
    (None, []),
    (b"\xff\xfe pysCANARY", ["pysCANARY"]),
])
def test_carried_tokens(value, expected):
    assert probe.carried_tokens([value], ["pysCANARY", "31337"], [b"pysCANARY", b"31337"]) == expected


def test_carried_tokens_is_bounded_and_does_not_consume_iterators():
    deep = "pysCANARY"
    for _ in range(12):
        deep = [deep]
    # beyond the traversal depth the repr fallback still sees the token; pathological nesting is harmless
    assert probe.carried_tokens([deep], ["pysCANARY"], [b"pysCANARY"]) == ["pysCANARY"]
    for _ in range(5000):
        deep = [deep]
    assert isinstance(probe.carried_tokens([deep], ["pysCANARY"], [b"pysCANARY"]), list)  # never raises
    big = ["x"] * 100000 + ["pysCANARY"]
    t0 = time.time()
    assert probe.carried_tokens([big], ["pysCANARY"], [b"pysCANARY"]) == []    # beyond the node bound
    assert time.time() - t0 < 2
    consumed = []

    def gen():
        consumed.append(1)
        yield "pysCANARY"
    g = gen()
    assert probe.carried_tokens([g], ["pysCANARY"], [b"pysCANARY"]) == []
    assert consumed == [] and next(g) == "pysCANARY"


@pytest.mark.parametrize("value,operators", [
    ({"username": {"$ne": "pysCANARY"}, "password": "31337"}, ["pysCANARY"]),     # an operator object
    ({"username": "{'$ne': 'pysCANARY'}"}, []),                                   # the same, made a string
    ({"username": "pysCANARY"}, []),                                              # a plain value
    ({"tags": {"$in": ["x", "pysCANARY"]}}, ["pysCANARY"]),                      # a list an operator applies to
    ([{"$match": {"name": "pysCANARY"}}], []),                                    # the app's own stage, a value
    ({"$where": "this.n == 'pysCANARY'"}, ["pysCANARY"]),
])
def test_tokens_under_a_query_operator_key_are_told_apart(value, operators):
    ops = []
    assert "pysCANARY" in probe.carried_tokens([value], ["pysCANARY", "31337"], [b"pysCANARY", b"31337"], ops)
    assert ops == operators


def test_container_subclasses_use_builtin_iteration():
    class D(dict):
        def items(self):  # pragma: no cover - must not be called
            raise AssertionError("overridden items() was called")

    assert probe.carried_tokens([D(a="pysCANARY")], ["pysCANARY"], [b"pysCANARY"]) == ["pysCANARY"]


# ------------------------------------------------------------------ wrap()

def test_wrap_records_digest_not_data_and_returns_result(probe_env):
    out, _ = probe_env
    secret_arg = "ls pysCANARY SUPERSECRETVALUE"
    result = probe.wrap("pys1-x", "app/v.py", 7, "os.system", 0, None)(lambda cmd, flag=1: ("ran", cmd, flag))(secret_arg, flag=2)
    assert result == ("ran", secret_arg, 2)
    (rec,) = events(out)
    assert rec["kind"] == "sink" and rec["sink_id"] == "pys1-x" and rec["file"] == "app/v.py"
    assert rec["line"] == 7 and rec["call"] == "os.system" and rec["arg_index"] == 0
    assert rec["carries_canary"] is True and rec["canaries"] == ["pysCANARY"]
    assert rec["run_id"] == "run-xyz" and rec["pid"] == os.getpid() and isinstance(rec["ts"], float)
    assert len(rec["digest"]) == 64 and rec["digest"] == hashlib.sha256(repr([secret_arg]).encode()).hexdigest()
    assert "SUPERSECRETVALUE" not in out.read_text()


def test_a_sink_asked_to_observe_its_result_records_the_tokens_it_returned(probe_env):
    out, _ = probe_env
    decode = lambda token, **kw: {"sub": "pysCANARY", "role": "admin"} if token.endswith("pysCANARY") else {}
    assert probe.wrap("pys1-j", "app.py", 9, "jwt.decode", 0, None, True)(decode)("a.b.pysCANARY") == {
        "sub": "pysCANARY", "role": "admin"}
    sink, result = events(out)
    assert sink["kind"] == "sink" and result["kind"] == "sink-result" and result["sink_id"] == "pys1-j"
    assert result["canaries"] == ["pysCANARY"] and result["carries_canary"] is True
    probe.wrap("pys1-j", "app.py", 9, "jwt.decode", 0, None)(decode)("a.b.pysCANARY")     # not asked: no record
    assert [e["kind"] for e in events(out)] == ["sink", "sink-result", "sink"]


def test_a_sink_that_raises_records_no_result(probe_env):
    out, _ = probe_env

    def decode(token, **kw):
        raise ValueError("Signature verification failed")
    with pytest.raises(ValueError):
        probe.wrap("pys1-j", "app.py", 9, "jwt.decode", 0, None, True)(decode)("a.b.pysCANARY")
    assert [e["kind"] for e in events(out)] == ["sink"]


def test_wrap_selects_keyword_and_index(probe_env):
    out, _ = probe_env
    f = lambda *a, **k: None
    probe.wrap("k", "a.py", 1, "f", None, "sql")(f)("pysCANARY-in-positional", sql="clean")
    probe.wrap("i", "a.py", 1, "f", 1, None)(f)("pysCANARY", "clean")
    probe.wrap("m", "a.py", 1, "f", 3, None)(f)("pysCANARY")                  # selected arg absent
    probe.wrap("kw", "a.py", 1, "f", None, "sql")(f)(sql="pysCANARY")
    recs = {r["sink_id"]: r for r in events(out)}
    assert recs["k"]["carries_canary"] is False       # canary sits in an argument that is NOT the selected one
    assert recs["i"]["carries_canary"] is False
    assert recs["m"]["carries_canary"] is False
    assert recs["kw"]["carries_canary"] is True and recs["kw"]["arg_kind"] == "keyword"


def test_wrap_without_selector_checks_receiver_and_all_arguments(probe_env):
    out, _ = probe_env

    class R:
        def method(self, *a):
            return a

        def __repr__(self):
            return "R(pysCANARY)"
    probe.wrap("recv", "a.py", 1, "R.method")(R().method)("clean")
    probe.wrap("all", "a.py", 1, "f")(lambda *a, **k: None)("a", k="pysCANARY")
    recs = {r["sink_id"]: r for r in events(out)}
    assert recs["recv"]["carries_canary"] and recs["recv"]["arg_kind"] == "receiver+args"
    assert recs["all"]["carries_canary"]


def test_wrap_is_exception_transparent(probe_env):
    out, _ = probe_env
    err = ValueError("boom")

    def f():
        raise err
    with pytest.raises(ValueError) as ei:
        probe.wrap("e", "a.py", 1, "f")(f)()
    assert ei.value is err
    assert len(events(out)) == 1   # recorded before the call


def test_wrap_returns_awaitables_untouched(probe_env):
    import asyncio

    async def co():
        return 5
    c = probe.wrap("c", "a.py", 1, "co")(co)()
    assert asyncio.iscoroutine(c)
    assert asyncio.run(c) == 5


def test_wrap_is_a_plain_delegate_without_output_configuration(monkeypatch, tmp_path):
    for name in ("PYSPECTOR_PROBE_OUT", "PYSPECTOR_PROBE_URL", "PYSPECTOR_PROBE_PLAN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    assert probe.wrap("x", "a.py", 1, "f")(lambda a: a + 1)(1) == 2
    assert list(tmp_path.iterdir()) == []


def test_recording_failures_never_raise(probe_env, monkeypatch, tmp_path):
    monkeypatch.setenv("PYSPECTOR_PROBE_OUT", str(tmp_path / "no" / "such" / "dir" / "out.jsonl"))
    assert probe.wrap("x", "a.py", 1, "f", 0)(lambda a: a)("v") == "v"
    out, _ = probe_env
    monkeypatch.setenv("PYSPECTOR_PROBE_OUT", str(out))
    assert probe.wrap("x", "a.py", 1, "f", 0)(lambda a: a)(Boom()).__class__ is Boom   # unrepr-able argument
    (rec,) = events(out)
    assert rec["digest"] == hashlib.sha256(b"<unrepr>").hexdigest()


def test_reentrant_instrumented_calls_inside_repr_do_not_recurse(probe_env):
    out, _ = probe_env

    class Evil:
        def __repr__(self):
            probe.wrap("inner", "a.py", 2, "g", 0)(lambda x: x)("pysCANARY")
            return "Evil()"
    probe.wrap("outer", "a.py", 1, "f", 0)(lambda x: x)(Evil())
    assert [r["sink_id"] for r in events(out)] == ["outer"]


def test_plan_reload_picks_up_added_canaries(probe_env, tmp_path):
    out, plan = probe_env
    probe.wrap("a", "a.py", 1, "f", 0)(lambda x: x)("late-token-1")
    time.sleep(0.01)
    plan.write_text(json.dumps({"canaries": ["late-token-1"], "root": str(tmp_path), "pad": "x" * 10}))
    probe.wrap("b", "a.py", 1, "f", 0)(lambda x: x)("late-token-1")
    recs = {r["sink_id"]: r for r in events(out)}
    assert not recs["a"]["carries_canary"] and recs["b"]["carries_canary"]


def test_concurrent_writers_produce_only_complete_lines(probe_env):
    out, _ = probe_env
    big = "pysCANARY" + "x" * 6000

    def work(n):
        f = probe.wrap("t%d" % n, "a.py", 1, "f", 0)(lambda x: x)
        for _ in range(60):
            f(big)
    threads = [threading.Thread(target=work, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = out.read_text().splitlines()
    assert len(lines) == 360 and all(json.loads(l)["carries_canary"] for l in lines)


class _Collector(http.server.BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        type(self).received.append(json.loads(body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def test_http_delivery_is_best_effort_and_never_blocks(probe_env, monkeypatch):
    out, _ = probe_env
    _Collector.received = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("PYSPECTOR_PROBE_URL", "http://127.0.0.1:%d/probe" % server.server_address[1])
        probe.wrap("http1", "a.py", 1, "f", 0)(lambda x: x)("pysCANARY")
        probe.flush(3.0)
        deadline = time.time() + 5
        while not _Collector.received and time.time() < deadline:
            time.sleep(0.02)
        assert [r["sink_id"] for r in _Collector.received] == ["http1"]
        assert _Collector.received[0]["carries_canary"] is True
    finally:
        server.shutdown()
        server.server_close()
    # nothing listens any more: the call must neither raise nor block
    t0 = time.time()
    for i in range(20):
        assert probe.wrap("dead", "a.py", 1, "f", 0)(lambda x: x)(i) == i
    assert time.time() - t0 < 1.0
    assert len(events(out)) == 21        # file delivery is unaffected


# ------------------------------------------------------------------ prepare_probe output

def test_prepare_probe_writes_probe_dir_and_env(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.py").write_text("import os\nos.system('true')\n")
    probe_dir = tmp_path / "probe"
    out = tmp_path / "ev.jsonl"
    sink = SinkTarget(sink_id="s1", file="a.py", line=2, call="os.system", argument_index=0)
    bad = SinkTarget(sink_id="s2", file="a.py", line=40, call="os.system")
    res = prepare_probe(root, [sink, bad], canaries=["tok1", "tok2"], probe_dir=probe_dir, out_path=str(out),
                        oracle_url="http://oracle:9/probe", run_id="r9")
    assert res.rewritten == ["s1"] and [s for s, _ in res.failed] == ["s2"]
    assert sorted(p.name for p in probe_dir.iterdir()) == ["plan.json", "pyspector_probe.py", "sitecustomize.py"]
    assert (probe_dir / "pyspector_probe.py").read_text() == Path(probe.__file__).read_text()
    assert (probe_dir / "sitecustomize.py").read_text() == SITECUSTOMIZE
    plan = json.loads((probe_dir / "plan.json").read_text())
    assert plan["canaries"] == ["tok1", "tok2"] and plan["rewritten"] == ["s1"] and plan["run_id"] == "r9"
    assert res.env["PYSPECTOR_PROBE_PLAN"] == str((probe_dir / "plan.json").resolve())
    assert res.env["PYSPECTOR_PROBE_OUT"] == str(out) and res.env["PYSPECTOR_PROBE_URL"] == "http://oracle:9/probe"
    assert res.env["PYSPECTOR_RUN_ID"] == "r9"
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in res.env.items())
    assert res.files == ["a.py"] and res.probe_dir == probe_dir
    remapped = res.env_for("/probe", out_path="/out/e.jsonl", url="http://x/y", root="/app")
    assert remapped["PYSPECTOR_PROBE_PLAN"] == "/probe/plan.json" and remapped["PYSPECTOR_PROBE_OUT"] == "/out/e.jsonl"
    assert res.env["PYSPECTOR_PROBE_PLAN"] != remapped["PYSPECTOR_PROBE_PLAN"]   # original untouched
    assert add_canaries(probe_dir, ["tok2", "tok3"]) == ["tok1", "tok2", "tok3"]
    assert json.loads((probe_dir / "plan.json").read_text())["canaries"] == ["tok1", "tok2", "tok3"]


def test_prepare_probe_without_url_has_no_url_key_and_runtime_is_py38_compatible(tmp_path):
    import ast
    root = tmp_path / "t"
    root.mkdir()
    res = prepare_probe(root, [], canaries=[], probe_dir=tmp_path / "p", out_path=str(tmp_path / "o"))
    assert "PYSPECTOR_PROBE_URL" not in res.env and res.rewritten == [] and res.failed == []
    src = (tmp_path / "p" / "pyspector_probe.py").read_text()
    ast.parse(src, feature_version=(3, 8))
    ast.parse(SITECUSTOMIZE, feature_version=(3, 8))
    for banned in ("match ", ":=", "removeprefix", "from pyspector"):
        assert banned not in src.replace("case-insensitive", "")


def test_sink_event_binds_to_planned_sink_end_to_end(tmp_path):
    src = "import os\nprint(len('x' + os.getcwd()) > 1)\n"
    sink = sink_at(src, "os.getcwd", "os.getcwd", sid="pys1-e2e")
    c = compare(tmp_path, {"m.py": src}, [sink], canaries=["nevermatches"])
    obs = observation_for(sink, c.events, ["nevermatches"])
    assert obs.matched_planned_sink and not obs.carries_canary


def test_canary_in_dangerous_argument_is_carried_end_to_end(tmp_path):
    src = "import os, sys\nos.system('echo ' + sys.argv[1])\nprint('done')\n"
    sink = SinkTarget(sink_id="pys1-c", file="m.py", line=2, call="os.system", argument_index=0)
    orig = tmp_path / "orig"
    orig.mkdir()
    (orig / "m.py").write_text(src)
    import shutil
    copy = tmp_path / "copy"
    shutil.copytree(orig, copy)
    out = tmp_path / "e.jsonl"
    res = prepare_probe(copy, [sink], canaries=["pysTOKEN123"], probe_dir=tmp_path / "pr", out_path=str(out))
    for arg, expect in (("pysTOKEN123;id", True), ("benign", False)):
        p = run_python(copy / "m.py", copy, pythonpath=[res.probe_dir], env=res.env, args=[arg])
        assert p.returncode == 0, p.stderr
        evs = sink_events(read_events(out))
        obs = observation_for(sink, evs[-1:], ["pysTOKEN123"])
        assert obs.matched_planned_sink and obs.carries_canary is expect


# ------------------------------------------------------------------ audit-hook corroboration

AUDIT_SRC = '''\
import os, subprocess, socket, sys
os.system("echo audit-os-system " + os.environ.get("CANARY", ""))
subprocess.run(["echo", "audit-popen"])
open("data.txt", "w").close()
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", int(os.environ["DEAD_PORT"])))
except OSError:
    pass
s.close()
exec("exec_value = 41 + 1")
code = compile("1 + 1", "<audit>", "eval")
__import__("colorsys")
os.mkdir("adir")
os.symlink("data.txt", "alink")
os.rename("data.txt", "renamed.txt")
os.remove("renamed.txt")
print("finished")
'''


def _dead_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _line(src, marker):
    return next(i for i, l in enumerate(src.split("\n"), 1) if marker in l)


def _run_audit(tmp_path, src, canaries=("pysAUDITCANARY",), env_extra=None, entry="m.py"):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / entry).write_text(src)
    out = tmp_path / "audit.jsonl"
    res = prepare_probe(tree, [], canaries=list(canaries), probe_dir=tmp_path / "probe", out_path=str(out))
    env = dict(res.env)
    env.update(env_extra or {})
    proc = run_python(tree / entry, tree, pythonpath=[res.probe_dir], env=env)
    return proc, read_events(out), tree


def test_audit_hook_records_caller_file_and_line(tmp_path):
    proc, evs, _ = _run_audit(tmp_path, AUDIT_SRC, env_extra={"CANARY": "pysAUDITCANARY", "DEAD_PORT": str(_dead_port())})
    assert proc.returncode == 0, proc.stderr
    assert "finished" in proc.stdout
    aud = audit_events(evs)
    by = {}
    for e in aud:
        by.setdefault(e["event"], []).append(e)
    expect = {
        "os.system": _line(AUDIT_SRC, "os.system("),
        "subprocess.Popen": _line(AUDIT_SRC, "subprocess.run("),
        "socket.connect": _line(AUDIT_SRC, "s.connect("),
        "exec": _line(AUDIT_SRC, "exec(\"exec_value"),
        "compile": _line(AUDIT_SRC, "compile("),
        "os.mkdir": _line(AUDIT_SRC, "os.mkdir("),
        "os.symlink": _line(AUDIT_SRC, "os.symlink("),
        "os.rename": _line(AUDIT_SRC, "os.rename("),
        "os.remove": _line(AUDIT_SRC, "os.remove("),
    }
    for name, line in expect.items():
        hits = [e for e in by.get(name, []) if e["file"] == "m.py" and e["line"] == line]
        assert hits, (name, line, [(e["file"], e["line"]) for e in by.get(name, [])])
        assert hits[0]["stack"][0] == "m.py:%d" % line and hits[0]["pid"] > 0 and hits[0]["kind"] == "audit"
    opens = [e for e in by["open"] if e["file"] == "m.py" and e["line"] == _line(AUDIT_SRC, 'open("data.txt"')]
    assert opens and "data.txt" in opens[0]["arg"]
    imp = [e for e in by["import"] if e["arg"] == "colorsys"]
    assert imp and imp[0]["file"] == "m.py" and imp[0]["line"] == _line(AUDIT_SRC, "__import__(")
    # the canary in the command line is flagged; the clean subprocess is not
    sysc = next(e for e in by["os.system"] if e["file"] == "m.py")
    assert sysc["carries_canary"] and sysc["canaries"] == ["pysAUDITCANARY"] and "echo audit-os-system" in sysc["arg"]
    assert not next(e for e in by["subprocess.Popen"] if e["file"] == "m.py")["carries_canary"]
    # the probe never records its own output file or its own frames
    assert not any("audit.jsonl" in e.get("arg", "") for e in aud)
    assert not any("pyspector_probe" in e["file"] for e in aud)


def test_audit_hook_is_a_no_op_without_plan_and_never_breaks_the_app(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "m.py").write_text("import os\nos.system('echo ok')\n")
    probe_dir = tmp_path / "probe"
    out = tmp_path / "o.jsonl"
    prepare_probe(tree, [], canaries=[], probe_dir=probe_dir, out_path=str(out))
    # PYTHONPATH has the probe dir but PYSPECTOR_PROBE_PLAN is unset
    p = run_python(tree / "m.py", tree, pythonpath=[probe_dir])
    assert p.returncode == 0 and "ok" in p.stdout and out.read_text() == ""   # touched by prepare, no records
    # broken plan file / unwritable output must not break startup
    (probe_dir / "plan.json").write_text("{not json")
    p = run_python(tree / "m.py", tree, pythonpath=[probe_dir],
                   env={"PYSPECTOR_PROBE_PLAN": str(probe_dir / "plan.json"),
                        "PYSPECTOR_PROBE_OUT": str(tmp_path / "missing" / "o.jsonl")})
    assert p.returncode == 0 and "ok" in p.stdout


def test_audit_event_lines_are_mapped_back_when_an_import_line_was_inserted(tmp_path):
    src = ('def helper():\n    return 1\n'
           'import os\n'
           'os.system("echo mapped")\n'
           'print(helper())\n')
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "m.py").write_text(src)
    sink = SinkTarget(sink_id="sh", file="m.py", line=4, call="os.system", argument_index=0)
    out = tmp_path / "e.jsonl"
    res = prepare_probe(tree, [sink], canaries=[], probe_dir=tmp_path / "probe", out_path=str(out))
    assert res.line_shifts == {"m.py": (1, 1)}
    p = run_python(tree / "m.py", tree, pythonpath=[res.probe_dir], env=res.env)
    assert p.returncode == 0, p.stderr
    evs = read_events(out)
    sink_ev = next(e for e in sink_events(evs))
    assert sink_ev["line"] == 4                      # the recorded line is the ORIGINAL line
    aud = next(e for e in audit_events(evs, ["os.system"]) if e["file"] == "m.py")
    assert aud["line"] == 4                          # runtime line 5 mapped back through plan.line_shifts
    obs = observation_for(sink, evs, [])
    assert obs.matched_planned_sink


def test_sitecustomize_chains_to_the_next_sitecustomize(tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    marker = tmp_path / "chained.txt"
    (other / "sitecustomize.py").write_text("open(%r, 'w').write('yes')\n" % str(marker))
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "m.py").write_text("print('hi')\n")
    res = prepare_probe(tree, [], canaries=[], probe_dir=tmp_path / "probe", out_path=str(tmp_path / "o.jsonl"))
    p = run_python(tree / "m.py", tree, pythonpath=[res.probe_dir, other], env=res.env)
    assert p.returncode == 0 and marker.read_text() == "yes"
