"""Tests for the path-traversal family verifier and the filesystem machinery it shares with ``fileops``:
operation classification, static slot analysis, payload shapes (each shape really reaches the canary file
through the filter/join semantics it was built for), harmlessness of every plan, seeding, ``precheck`` and
``evaluate`` (positive cases and false-verification negatives)."""
from __future__ import annotations

import os
import posixpath
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.findings.model import (
    ArgumentInfo,
    FindingDescriptor,
    InputSpec,
    Location,
    SinkInfo,
    SourceInfo,
)
from pyspector.verify.families import base as families_base
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.path import (
    HOPS,
    OP_COOKIE,
    OP_DELETE,
    OP_MKDIR,
    OP_READ,
    OP_RENDER,
    OP_SYMLINK,
    OP_WRITE,
    PathSlot,
    PathVerifier,
    SeedError,
    analyze_path_slot,
    benign_value,
    operation_of,
    path_shapes,
    path_value,
    seed_entries,
    split_suffix,
)
from pyspector.verify.models import ProbeObservation, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, RunningApp

CANARY = "/sandbox/canary"


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def make_descriptor(source: str, call: str, *, marker: Optional[str] = None, index: Optional[int] = 0,
                    receiver: bool = False, keyword: Optional[str] = None, family: str = "path-traversal",
                    verifier: str = "path", rule: str = "OPEN1149", flow: str = "join",
                    file: str = "app.py") -> FindingDescriptor:
    needle = marker or call.rsplit(".", 1)[-1]
    line = next(i for i, text in enumerate(source.split("\n"), 1) if needle in text)
    code = source.split("\n")[line - 1].strip()
    return FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id=rule, family=family,
        sink_family="open", classification="causal",
        sink=SinkInfo(call=call, location=Location(file=file, line=line),
                      argument=ArgumentInfo(index=None if receiver else index, keyword=keyword, receiver=receiver)),
        verifier=verifier, file_path=file, line_number=line, code=code, flow_shape=flow, request_encoding="query",
        source=SourceInfo(expression="request.args.get('name')", kind="http-query", name="name"),
        required_inputs=[InputSpec(name="name", location="query", role="tainted", required=True)],
    )


class FakeAdapter:
    def variants(self, app, route, descr):
        return ["query"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="GET", path="/read", query={"name": [value]}, encoding=variant)


class FakeRoute:
    path = "/read"
    methods = ["GET"]
    body_kind = "none"
    params: List[Any] = []


class FakeApp:
    framework = "fake"


def project(tmp_path: Path, source: str, name: str = "app.py") -> Path:
    root = tmp_path / "proj"
    root.mkdir(exist_ok=True)
    (root / name).write_text(source, encoding="utf-8")
    return root


def make_ctx(d: FindingDescriptor, root: Optional[Path] = None, limit: int = 8, **kw: Any) -> PlanContext:
    return PlanContext(descriptor=d, app=FakeApp(), route=FakeRoute(), adapter=FakeAdapter(),
                       canary_factory=CanaryFactory(seed=7), canary_dir=CANARY, oracle_url="http://oracle",
                       recipe=kw.pop("recipe", RequestRecipe()), limit=limit, project_root=root, **kw)


class FakeRunningApp(RunningApp):
    """In-memory sandbox: files + a request log; ``write_file``/``make_dir`` model the seeding hooks."""

    def __init__(self, files: Optional[Dict[str, bytes]] = None, canary_dir: str = CANARY, log: str = "") -> None:
        self.files = dict(files or {})
        self.dirs: set = set()
        self._canary = canary_dir
        self.log = log

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"

    @property
    def canary_dir(self) -> str:
        return self._canary

    def request(self, spec): return HttpResult(status=200)
    def logs(self): return self.log
    def probe_events(self): return []
    def file_exists(self, path): return path in self.files or path in self.dirs
    def read_file(self, path): return self.files.get(path)
    def oracle_hits(self, token=None): return []
    def oracle_put(self, name, value): pass
    def oracle_get(self, name): return None
    def oracle_clear(self): pass
    def is_running(self): return True
    def stop(self): pass

    def write_file(self, path, data):
        self.files[path] = data

    def make_dir(self, path):
        self.dirs.add(path)


def observation(matched: bool = True, carries: bool = True) -> ProbeObservation:
    return ProbeObservation(sink_id="s", file="app.py", line=5, call="open", matched_planned_sink=matched,
                            carries_canary=carries)


READ_SOURCE = '''\
import os
from flask import Flask, request
app = Flask(__name__)
BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")

@app.route("/read")
def read():
    name = request.args.get("name")
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()

@app.route("/note")
def note():
    title = request.args.get("name")
    with open(BASE + "/" + title + ".txt") as fh:
        return fh.read()
'''


# --------------------------------------------------------------------------------------------
# discovery
# --------------------------------------------------------------------------------------------

def test_the_three_verifiers_are_discovered():
    families_base.reset_registry()
    reg = families_base.registry()
    assert {"path", "fileops", "dynamic_import"} <= set(reg)
    assert not {k: v for k, v in families_base.registry_errors().items() if k in ("path", "fileops", "dynamic_import")}
    d = make_descriptor(READ_SOURCE, "open")
    assert families_base.verifier_for(d).id == "path"


# --------------------------------------------------------------------------------------------
# operation classification
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call,expected", [
    ("open", OP_READ), ("send_file", OP_READ), ("flask.send_from_directory", OP_READ),
    ("read_text", OP_READ), ("pathlib.Path.read_bytes", OP_READ),
    ("write_text", OP_WRITE), ("write_bytes", OP_WRITE), ("touch", OP_WRITE),
    ("unlink", OP_DELETE), ("os.remove", OP_DELETE), ("shutil.rmtree", OP_DELETE), ("os.rmdir", OP_DELETE),
    ("mkdir", OP_MKDIR), ("os.makedirs", OP_MKDIR),
    ("os.symlink", OP_SYMLINK), ("symlink_to", OP_SYMLINK),
    ("MozillaCookieJar", OP_COOKIE), ("http.cookiejar.LWPCookieJar", OP_COOKIE),
    ("render", OP_RENDER), ("render_template", OP_RENDER), ("get_template", OP_RENDER),
    ("something.else", "unknown"),
])
def test_operation_of(call, expected):
    assert operation_of(call) == expected


@pytest.mark.parametrize("code,expected", [
    ("open(p)", OP_READ), ("open(p, 'rb')", OP_READ), ("open(p, 'w')", OP_WRITE),
    ("open(p, mode='a')", OP_WRITE), ("open(p, 'x')", OP_WRITE), ("open(p, 'r+')", OP_READ),
])
def test_open_mode_decides_read_or_write(code, expected):
    import ast
    node = ast.parse(code, mode="eval").body
    assert operation_of("open", node) == expected
    assert operation_of("open", None, code) == expected      # the regex fallback agrees without an AST


# --------------------------------------------------------------------------------------------
# slot analysis
# --------------------------------------------------------------------------------------------

def test_slot_join_with_dirname_root():
    d = make_descriptor(READ_SOURCE, "open", marker="os.path.join(BASE, name)")
    slot = analyze_path_slot(d, READ_SOURCE)
    assert slot.op == OP_READ and slot.source == "ast"
    assert slot.joined and slot.has_prefix and slot.prefix_ends_sep and slot.suffix == ""


def test_slot_concat_prefix_and_suffix():
    d = make_descriptor(READ_SOURCE, "open", marker='BASE + "/" + title', flow="concat")
    slot = analyze_path_slot(d, READ_SOURCE)
    assert not slot.joined and slot.has_prefix and slot.prefix_ends_sep
    assert slot.suffix == ".txt"


def test_slot_prefix_without_separator():
    src = "def f(name):\n    return open('/srv/data' + name)\n"
    d = make_descriptor(src, "open", flow="concat")
    slot = analyze_path_slot(d, src)
    assert slot.has_prefix and not slot.prefix_ends_sep and not slot.joined


def test_slot_whole_value():
    src = "def f(name):\n    return open(name)\n"
    d = make_descriptor(src, "open", flow="direct")
    slot = analyze_path_slot(d, src)
    assert not slot.has_prefix and not slot.joined and slot.suffix == ""


def test_slot_pathlib_division_and_receiver():
    src = ("from pathlib import Path\nROOT = Path(__file__).resolve().parent / 'files'\n"
           "def f(name):\n    return (ROOT / name).read_text()\n")
    d = make_descriptor(src, "read_text", receiver=True, flow="direct", rule="PATH813")
    slot = analyze_path_slot(d, src)
    assert slot.op == OP_READ and slot.joined and slot.has_prefix


def test_slot_filter_hints():
    src = "def f(name):\n    return open('/data/' + name.lstrip('/'))\n"
    slot = analyze_path_slot(make_descriptor(src, "open", flow="concat"), src)
    assert "no-abs" in slot.hints
    src = "def f(name):\n    return open('/data/' + name.replace('../', ''))\n"
    slot = analyze_path_slot(make_descriptor(src, "open", flow="concat"), src)
    assert "dotdot-filter" in slot.hints


def test_slot_without_source_uses_expression_then_flow_shape():
    d = make_descriptor("x = open(BASE + name)\n", "open", flow="concat")
    d.sink.argument.expression = "BASE + '/' + name + '.log'"
    slot = analyze_path_slot(d, None)
    assert slot.source == "expression" and slot.suffix == ".log" and slot.has_prefix
    d2 = make_descriptor("x = open(p)\n", "open", flow="f-string")
    slot2 = analyze_path_slot(d2, None)
    assert slot2.source == "fallback" and slot2.has_prefix and not slot2.prefix_ends_sep


def test_slot_send_from_directory_tainted_directory_with_literal_file():
    src = "def f(d):\n    return send_from_directory(d, 'logo.png')\n"
    d = make_descriptor(src, "send_from_directory", flow="direct")
    slot = analyze_path_slot(d, src)
    assert slot.arg_role == "dir" and slot.suffix == "/logo.png" and slot.literal_other == "logo.png"
    assert split_suffix(slot) == ("", "/logo.png")


def test_slot_symlink_roles_and_static_link_path():
    src = "import os\ndef f(t):\n    os.symlink(t, 'links/current')\n"
    d = make_descriptor(src, "os.symlink", index=0, flow="direct", rule="SYMLINK816")
    slot = analyze_path_slot(d, src)
    assert slot.arg_role == "src" and slot.link_path == "links/current"
    src2 = "import os\ndef f(t):\n    os.symlink('/etc/hostname', t)\n"
    d2 = make_descriptor(src2, "os.symlink", index=1, flow="direct", rule="SYMLINK816")
    assert analyze_path_slot(d2, src2).arg_role == "dst"
    src3 = "from pathlib import Path\ndef f(t):\n    Path(t).symlink_to('/etc/hostname')\n"
    d3 = make_descriptor(src3, "symlink_to", receiver=True, flow="direct", rule="SYMLINK816")
    assert analyze_path_slot(d3, src3).arg_role == "dst"


def test_file_dir_expressions_are_literal_directories():
    src = ("import os\nfrom pathlib import Path\nA = os.path.dirname(os.path.abspath(__file__))\n"
           "def f(name):\n    return open(os.path.join(A, 'x', name))\n")
    d = make_descriptor(src, "open", file="pkg/app.py")
    slot = analyze_path_slot(d, src)
    assert slot.has_prefix and slot.joined


# --------------------------------------------------------------------------------------------
# payload shapes
# --------------------------------------------------------------------------------------------

def test_shape_order_follows_the_slot():
    joined = PathSlot(joined=True, has_prefix=True)
    assert path_shapes(joined, "join")[0] == "absolute"
    concat = PathSlot(has_prefix=True, prefix_ends_sep=True)
    assert path_shapes(concat, "concat")[0] == "traversal" and "absolute" not in path_shapes(concat, "concat")
    whole = PathSlot()
    assert path_shapes(whole, "direct")[0] == "absolute"
    assert path_shapes(PathSlot(has_prefix=True, joined=True, hints=["no-abs"]), "join")[0] == "traversal"
    assert path_shapes(PathSlot(has_prefix=True, hints=["dotdot-filter"]), "concat")[0] == "nested"
    assert path_shapes(whole, "direct", prefer="encoded")[:2] == ["nested", "percent"]
    assert path_shapes(whole, "direct", prefer="traversal")[0] == "traversal"


@pytest.mark.parametrize("shape", ["absolute", "traversal", "nested", "percent"])
def test_every_shape_reaches_the_target_through_its_own_semantics(shape):
    target = "/sandbox/canary/pys0123_secret.txt"
    slot = PathSlot(joined=True, has_prefix=True)
    value = path_value(shape, target, slot)
    root = "/srv/app/files"
    if shape == "nested":
        value = value.replace("../", "")          # the naive single-pass filter the shape defeats
        assert value == "../" * HOPS + target.lstrip("/")
    if shape == "percent":
        value = urllib.parse.unquote(value)       # the extra decode the shape survives
        assert value == "../" * HOPS + target.lstrip("/")
    if shape == "absolute":
        assert os.path.join(root, value) == target
    else:
        assert posixpath.normpath(posixpath.join(root, value)) == target


def test_prefix_without_separator_gets_a_leading_slash():
    slot = PathSlot(has_prefix=True, prefix_ends_sep=False)
    value = path_value("traversal", "/c/x", slot)
    assert value.startswith("/../")
    assert posixpath.normpath("/srv/data" + value) == "/c/x"
    assert benign_value("tok", slot) == "/tok"
    assert benign_value("tok", PathSlot()) == "tok"


# --------------------------------------------------------------------------------------------
# plans: harmlessness, controls, freshness
# --------------------------------------------------------------------------------------------

def all_read_plans(tmp_path, **kw):
    root = project(tmp_path, READ_SOURCE)
    d = make_descriptor(READ_SOURCE, "open", marker="os.path.join(BASE, name)")
    ctx = make_ctx(d, root, **kw)
    return PathVerifier().build_plans(ctx), ctx


def read_plans(tmp_path, **kw):
    plans, ctx = all_read_plans(tmp_path, **kw)
    return [p for p in plans if p.oracle.kind == "response-contains"], ctx


def test_read_plans_try_shadow_then_passwd_before_the_unique_canary(tmp_path):
    plans, _ = all_read_plans(tmp_path)
    assert [p.oracle.kind for p in plans[:3]] == ["distinctive-system", "distinctive-system",
                                                 "response-contains"]
    shadow, passwd = plans[:2]
    assert shadow.oracle.params["system_path"] == "/etc/shadow"
    assert shadow.oracle.params["expected"] == "root:"
    assert passwd.oracle.params["system_path"] == "/etc/passwd"
    assert passwd.oracle.params["expected"] == "root:x:0:0:root:"
    assert "/etc/shadow" in urllib.parse.unquote(shadow.request.query["name"][0])
    assert "/etc/passwd" in urllib.parse.unquote(passwd.request.query["name"][0])
    assert [c.kind for c in shadow.controls].count("negative") == 2
    assert all("pyspector-" in urllib.parse.unquote(c.request.query["name"][0])
               for c in shadow.controls if c.kind == "negative")
    control_params = shadow.oracle.params["controls"]
    assert all(len(params["tokens"]) == 1 for params in control_params.values())
    assert all(params["tokens"][0] in params["system_path"] for params in control_params.values())


def test_read_plans_shape_controls_and_oracle(tmp_path):
    plans, ctx = read_plans(tmp_path)
    assert len(plans) >= 2
    assert plans[0].shape["payload"] == "absolute"
    for plan in plans:
        assert plan.oracle.kind == "response-contains"
        names = {c.kind for c in plan.controls}
        assert names == {"negative", "legitimate"}
        legit = [c for c in plan.controls if c.kind == "legitimate"][0]
        assert 404 in legit.expect_status and 500 in legit.expect_status       # the benign file may not exist
        p = plan.oracle.params
        assert p["tokens"][0] in plan.request.query["name"][0]               # the path token is IN the dangerous value
        assert p["secret"] in p["tokens"] and p["secret"] not in plan.request.query["name"][0]
        assert p["controls"]["negative"]["tokens"][0] in plan.controls[0].request.query["name"][0]
        assert p["seed"] == [{"path": p["target_path"], "content": p["secret"] + "\n"}]


def test_read_plans_are_harmless_and_fresh(tmp_path):
    plans, ctx = read_plans(tmp_path)
    seen_tokens = set()
    for plan in plans:
        p = plan.oracle.params
        assert posixpath.dirname(p["target_path"]) == CANARY
        for entry in p["seed"]:
            assert entry["path"].startswith(CANARY + "/")
        # the only filesystem location the request names is the per-run canary directory
        value = plan.request.query["name"][0]
        value = urllib.parse.unquote(value).replace("....//", "../")
        resolved = posixpath.normpath(posixpath.join("/srv/app/files", value))
        assert resolved == p["target_path"] and resolved.startswith(CANARY + "/")
        assert plan.request.method == "GET" and not plan.request.cookies
        assert not (set(p["tokens"]) & seen_tokens)                         # nothing reused across plans
        seen_tokens |= set(p["tokens"])
    assert all(t in ctx.canary_factory.issued for t in seen_tokens)


def test_read_plans_respect_limit_and_recipe_preference(tmp_path):
    plans, _ = all_read_plans(tmp_path, limit=2)
    assert len(plans) == 2
    root = project(tmp_path, READ_SOURCE)
    d = make_descriptor(READ_SOURCE, "open", marker="os.path.join(BASE, name)")
    ctx = make_ctx(d, root, recipe=RequestRecipe(payload_family="traversal"))
    assert PathVerifier().build_plans(ctx)[0].shape["payload"] == "traversal"


def test_concat_slot_with_suffix_names_the_canary_file_with_the_suffix(tmp_path):
    root = project(tmp_path, READ_SOURCE)
    d = make_descriptor(READ_SOURCE, "open", marker='BASE + "/" + title', flow="concat")
    plans = [p for p in PathVerifier().build_plans(make_ctx(d, root))
             if p.oracle.kind == "response-contains"]
    assert plans[0].shape["payload"] == "traversal"
    p = plans[0].oracle.params
    assert p["target_path"].endswith("_secret.txt")
    assert not plans[0].request.query["name"][0].endswith(".txt")        # the app appends the suffix itself


def test_send_from_directory_with_tainted_directory_plans_a_subpath(tmp_path):
    src = "def f(d):\n    return send_from_directory(d, 'logo.png')\n"
    root = project(tmp_path, src)
    d = make_descriptor(src, "send_from_directory", flow="direct")
    plans = [p for p in PathVerifier().build_plans(make_ctx(d, root))
             if p.oracle.kind == "response-contains"]
    p = plans[0].oracle.params
    assert p["target_path"].endswith("_secret/logo.png")
    assert plans[0].request.query["name"][0].endswith("_secret")


def test_template_name_sinks_are_refused_with_a_reason(tmp_path):
    src = "def f(name):\n    return render(request, name)\n"
    root = project(tmp_path, src)
    d = make_descriptor(src, "render", index=1, flow="direct", rule="PATH813", family="file-operation",
                        verifier="fileops")
    ctx = make_ctx(d, root)
    assert PathVerifier().build_plans(ctx) == []
    assert any("template" in n for n in ctx.notes)


def test_unknown_sink_is_refused(tmp_path):
    src = "def f(name):\n    return frobnicate(name)\n"
    d = make_descriptor(src, "frobnicate", flow="direct")
    ctx = make_ctx(d, project(tmp_path, src))
    assert PathVerifier().build_plans(ctx) == [] and ctx.notes


def test_write_mode_open_is_delegated_to_the_fileops_oracles(tmp_path):
    src = "def f(name):\n    with open('/data/' + name, 'w') as fh:\n        fh.write('x')\n"
    d = make_descriptor(src, "open", flow="concat", marker="open(")
    plans = PathVerifier().build_plans(make_ctx(d, project(tmp_path, src)))
    assert plans and plans[0].oracle.params["mode"] == "write"
    assert plans[0].verifier == "path"
    assert PathVerifier().bypass_variants(plans[0], FakeRunningApp()) == []     # only reads have variants


# --------------------------------------------------------------------------------------------
# bypass variants (the fix proof)
# --------------------------------------------------------------------------------------------

def reached(value: str, base: str = "/srv/app/files") -> str:
    """Where a value lands through the semantics each shape is built for: ``....//`` after one removal of ``../``,
    ``..%2f`` after one more decoding."""
    if "....//" in value:
        value = value.replace("../", "")
    if "%2f" in value:
        value = urllib.parse.unquote(value)
    return posixpath.normpath(posixpath.join(base, value))


def test_a_verified_read_is_replayed_with_the_same_file_written_in_every_other_shape(tmp_path):
    plans, _ = all_read_plans(tmp_path)
    for plan in [p for p in plans if p.shape["payload"] == "absolute"]:
        params = plan.oracle.params
        target = params.get("system_path") or posixpath.join(CANARY, "%s_secret" % params["tokens"][0])
        assert plan.request.query["name"] == [target]
        variants = PathVerifier().bypass_variants(plan, FakeRunningApp())
        assert [v.variant_id for v in variants] == ["dot-dot-path", "nested-dot-dot", "percent-encoded"]
        assert [v.plan.shape["payload"] for v in variants] == ["traversal", "nested", "percent"]
        for variant in variants:
            value = variant.plan.request.query["name"][0]
            assert value != target and reached(value) == target, variant.variant_id      # the same file each time
            assert variant.plan.oracle == plan.oracle and variant.plan.controls == plan.controls
            assert variant.label and variant.advice and target not in variant.label
        assert plan.request.query["name"] == [target]                                     # unchanged


def test_a_climbing_read_is_replayed_with_the_path_written_absolutely(tmp_path):
    """JSSpector's control: a repair that rejects ``..`` still opens the file the route takes as an absolute path."""
    plans, _ = all_read_plans(tmp_path, recipe=RequestRecipe(payload_family="traversal"))
    plan = plans[0]
    assert plan.shape["payload"] == "traversal" and plan.oracle.params["system_path"] == "/etc/shadow"
    variants = PathVerifier().bypass_variants(plan, FakeRunningApp())
    absolute = variants[0]
    assert absolute.variant_id == "absolute-path" and absolute.plan.request.query["name"] == ["/etc/shadow"]
    assert absolute.label == "the path is written absolutely, with no `..` segment"
    assert "instead of rejecting `..`" in absolute.advice
    assert [v.variant_id for v in variants[1:]] == ["nested-dot-dot", "percent-encoded"]


def test_a_read_behind_a_prefix_keeps_its_leading_slash_in_every_shape(tmp_path):
    src = "BASE = '/srv/data'\n\ndef f(name):\n    with open(BASE + name) as fh:\n        return fh.read()\n"
    d = make_descriptor(src, "open", flow="concat", marker="open(")
    plan = [p for p in PathVerifier().build_plans(make_ctx(d, project(tmp_path, src)))
            if p.oracle.kind == "response-contains"][0]
    value = plan.request.query["name"][0]
    assert plan.shape["payload"] == "traversal" and value.startswith("/../")
    target = posixpath.join(CANARY, "%s_secret" % plan.oracle.params["tokens"][0])
    by_id = {v.variant_id: v.plan.request.query["name"][0]
             for v in PathVerifier().bypass_variants(plan, FakeRunningApp())}
    assert by_id["nested-dot-dot"].startswith("/....//") and by_id["percent-encoded"].startswith("/..%2f")
    for variant_id in ("nested-dot-dot", "percent-encoded"):
        assert reached(by_id[variant_id], "/srv/data") == target
    assert by_id["absolute-path"] == target


def test_a_pathlib_read_verified_by_fileops_gets_the_same_variants(tmp_path):
    from pyspector.verify.families.fileops import FileOpsVerifier

    plans, _ = all_read_plans(tmp_path)
    assert [v.variant_id for v in FileOpsVerifier().bypass_variants(plans[0], FakeRunningApp())] == [
        "dot-dot-path", "nested-dot-dot", "percent-encoded"]


def test_no_variant_when_the_request_does_not_carry_the_path_as_the_family_wrote_it(tmp_path):
    plans, _ = all_read_plans(tmp_path)
    plan = plans[0]
    plan.request.query["name"] = ["L2V0Yy9zaGFkb3c="]                              # a recipe encoded the value
    assert PathVerifier().bypass_variants(plan, FakeRunningApp()) == []


# --------------------------------------------------------------------------------------------
# precheck / seeding
# --------------------------------------------------------------------------------------------

def eval_ctx(plan, run, responses=None, observation=None, control=None, events=None):
    return EvalContext(plan=plan, responses=responses if responses is not None else [HttpResult(status=200)],
                       run=run, observation=observation, control=control, events=events or [], request_ts=0.0)


def test_precheck_seeds_the_secret_inside_the_canary_dir(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    run = FakeRunningApp()
    assert PathVerifier().precheck(eval_ctx(plan, run)) is None
    target = plan.oracle.params["target_path"]
    assert run.files[target] == (plan.oracle.params["secret"] + "\n").encode()
    assert all(path.startswith(CANARY + "/") for path in run.files)


def test_precheck_refuses_stale_evidence(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    run = FakeRunningApp({plan.oracle.params["target_path"]: b"old"})
    reason = PathVerifier().precheck(eval_ctx(plan, run))
    assert reason and "already exists" in reason


def test_precheck_does_not_seed_for_controls(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    run = FakeRunningApp()
    assert PathVerifier().precheck(eval_ctx(plan, run, control=plan.controls[0])) is None
    assert run.files == {}


def test_seed_entries_refuse_paths_outside_the_canary_dir():
    run = FakeRunningApp()
    for bad in ("/etc/passwd", CANARY + "/../etc/x", "relative/x", CANARY + "x/y", ""):
        with pytest.raises(SeedError):
            seed_entries(run, CANARY, [{"path": bad, "content": "x"}])
    assert run.files == {}
    # a refused entry anywhere in the batch writes nothing at all
    with pytest.raises(SeedError):
        seed_entries(run, CANARY, [{"path": CANARY + "/ok", "content": "x"}, {"path": "/etc/x", "content": "y"}])
    assert run.files == {}


class HostCanaryRun(FakeRunningApp):
    """A runtime without write hooks whose canary directory is a real host directory (the local sandbox)."""

    write_file = None          # type: ignore[assignment]
    make_dir = None            # type: ignore[assignment]


def test_seed_entries_write_the_host_canary_dir_directly(tmp_path):
    canary = str(tmp_path / "canary")
    os.makedirs(canary)
    run = HostCanaryRun(canary_dir=canary)
    seed_entries(run, canary, [{"path": canary + "/a/b/secret.txt", "content": "hello"},
                               {"path": canary + "/empty", "dir": True}])
    assert (tmp_path / "canary" / "a" / "b" / "secret.txt").read_text() == "hello"
    assert (tmp_path / "canary" / "empty").is_dir()


def test_seed_without_any_way_to_write_fails_cleanly(tmp_path):
    run = HostCanaryRun(canary_dir=str(tmp_path / "does-not-exist"))
    with pytest.raises(SeedError):
        seed_entries(run, run.canary_dir, [{"path": run.canary_dir + "/x", "content": "y"}])


class DockerLikeRun(FakeRunningApp):
    write_file = None          # type: ignore[assignment]
    make_dir = None            # type: ignore[assignment]

    def __init__(self):
        super().__init__()
        self.calls: List[List[str]] = []
        outer = self

        class Cli:
            def run(self, args, timeout=0, input=None, check=True):
                outer.calls.append(list(args))
                outer.files[args[-1]] = input if input is not None else b""

                class R:
                    returncode = 0
                return R()
        self.cli = Cli()
        self.app_name = "pyspector-app-test"


def test_seed_entries_use_docker_exec_for_container_apps():
    run = DockerLikeRun()
    seed_entries(run, CANARY, [{"path": CANARY + "/x/secret", "content": "s3"}])
    argv = run.calls[0]
    assert argv[:3] == ["exec", "-i", "pyspector-app-test"] and argv[-1] == CANARY + "/x/secret"
    assert run.files[CANARY + "/x/secret"] == b"s3"


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

def test_evaluate_secret_in_response_is_observed(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    secret = plan.oracle.params["secret"]
    resp = HttpResult(status=200, body=("data %s\n" % secret).encode())
    out = PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [resp], observation()))
    assert out.effect_observed and out.evidence.kind == "response-contains" and out.evidence.observed


def test_outside_the_container_no_system_file_read_takes_an_attempt_from_the_later_shapes(tmp_path):
    # the local runtime is the host and refuses system-file proofs: planned there, two of every three attempts went
    # to them and the recursive filter's ``percent`` shape (the third) fell past the attempt limit
    source = (Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask" / "path_vuln_read" / "app.py"
              ).read_text(encoding="utf-8")
    d = make_descriptor(source, "open", marker="# sink: decoded", flow="concat")
    plans = PathVerifier().build_plans(make_ctx(d, project(tmp_path, source), limit=6, system_files=False))
    assert {p.oracle.kind for p in plans} == {"response-contains"}
    assert "percent" in [p.shape["payload"] for p in plans]
    inside = PathVerifier().build_plans(make_ctx(d, project(tmp_path, source), limit=6))
    assert "distinctive-system" in {p.oracle.kind for p in inside}          # the container still reads them


def test_evaluate_system_file_requires_the_planned_sink_and_two_clean_miss_controls(tmp_path):
    plans, _ = all_read_plans(tmp_path)
    plan = plans[0]
    response = HttpResult(status=200, body=b"root:$6$hash:19000:0:99999:7:::\n")
    matched_without_canary = observation(carries=False)
    out = PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [response], matched_without_canary))
    assert out.effect_observed and out.evidence.kind == "distinctive-system"
    assert out.evidence.data == {"target": "/etc/shadow"}
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [response], None)).effect_observed
    for control in [c for c in plan.controls if c.kind == "negative"]:
        assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(),
                                                    [HttpResult(status=404, body=b"missing")], None,
                                                    control=control)).effect_observed
        assert PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [response], None,
                                                control=control)).effect_observed


def test_evaluate_error_page_echoing_the_payload_is_not_proof(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    echoed = "cannot open %s" % plan.request.query["name"][0]
    resp = HttpResult(status=500, body=echoed.encode())
    out = PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [resp], observation()))
    assert not out.effect_observed


def test_evaluate_requires_the_sink_observation_for_the_exploit(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    resp = HttpResult(status=200, body=plan.oracle.params["secret"].encode())
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [resp], None)).effect_observed
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [resp], observation(matched=False))).effect_observed
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [resp], observation(carries=False))).effect_observed


def test_evaluate_negative_control_effect_is_reported(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    ctl = plan.controls[0]
    leak = HttpResult(status=200, body=plan.oracle.params["secret"].encode())
    clean = HttpResult(status=404, body=b"not found")
    assert PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [leak], None, control=ctl)).effect_observed
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [clean], None, control=ctl)).effect_observed


def test_an_open_audit_event_alone_is_not_proof_of_a_read(tmp_path):
    plans, _ = read_plans(tmp_path)
    plan = plans[0]
    token = plan.oracle.params["tokens"][0]
    event = {"kind": "audit", "event": "open", "file": "app.py", "line": plan.sink.line, "ts": 5.0,
             "canaries": [token], "arg": "x mode=r", "stack": ["app.py:%d" % plan.sink.line]}
    out = PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp(), [HttpResult(status=200, body=b"ok")],
                                           observation(), events=[event]))
    assert not out.effect_observed


def test_evaluate_without_recorded_secret_is_not_observed():
    from pyspector.verify.models import ExploitPlan, OracleSpec, SinkTarget
    plan = ExploitPlan(plan_id="p", finding_id="f", family="path-traversal", verifier="path", framework="fake",
                       sink=SinkTarget(sink_id="f", file="app.py", line=1, call="open"),
                       request=RequestSpec(), oracle=OracleSpec(kind="response-contains", params={"mode": "read"}))
    assert not PathVerifier().evaluate(eval_ctx(plan, FakeRunningApp())).effect_observed


def test_legitimate_expect_accepts_missing_files():
    expect = PathVerifier().legitimate_expect()
    assert 200 in expect and 404 in expect and 500 in expect and 100 not in expect


def test_host_seeding_refuses_a_symlink_planted_in_the_canary_dir(tmp_path):
    canary = tmp_path / "canary"
    canary.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (canary / "evil").symlink_to(outside, target_is_directory=True)
    run = HostCanaryRun(canary_dir=str(canary))
    with pytest.raises(SeedError):
        seed_entries(run, str(canary), [{"path": str(canary / "evil" / "secret.txt"), "content": "x"}])
    assert not (outside / "secret.txt").exists()
    (canary / "link.txt").symlink_to(outside / "target.txt")
    with pytest.raises(SeedError):
        seed_entries(run, str(canary), [{"path": str(canary / "link.txt"), "content": "x"}])
    assert not (outside / "target.txt").exists()
