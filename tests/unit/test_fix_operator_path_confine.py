"""Tests for the ``canonical-root-confinement`` operator: exact output, formatting preservation (CRLF, BOM,
non-ASCII), parse validity, REAL behaviour (the fixed code behaves like the original on benign input and
neither reads, writes, deletes nor creates anything outside its directory for traversal / absolute / symlink
payloads) and refusals (no trustworthy base, contract that leaves the base, descriptor mismatches...)."""
from __future__ import annotations

import ast
import os
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import path_confine
from pyspector.fix.operators.base import NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import dedent, make_descriptor, run_python, scratch_dir, write_project

OP = path_confine.OPERATOR_ID
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "fix" / "path_confine"
CONFINE = path_confine.confine_helper_source().rstrip("\n")
SUBPATH = path_confine.subpath_helper_source().rstrip("\n")


# --------------------------------------------------------------------------------------------
# harness
# --------------------------------------------------------------------------------------------

def line_with(src: str, needle: str, nth: int = 0) -> int:
    hits = [i for i, text in enumerate(src.split("\n"), 1) if needle in text]
    assert len(hits) > nth, "%r not found" % needle
    return hits[nth]


def named_call_span(src: str, line: int, call: str, nth: int = 0) -> Dict[str, int]:
    """The ast span (UTF-8 byte columns) of the ``nth`` call named like ``call`` that starts on ``line``."""
    last = call.rsplit(".", 1)[-1]
    found = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and node.lineno == line:
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if name == last:
                found.append(node)
    found.sort(key=lambda n: n.col_offset)
    node = found[nth]
    return {"col": node.col_offset, "end_line": node.end_lineno, "end_col": node.end_col_offset}


def descriptor_for(src: str, needle: str, call: str, family: str = "path-traversal", *, nth: int = 0,
                   call_nth: int = 0, receiver: bool = False, index: Optional[int] = None,
                   keyword: Optional[str] = None):
    line = line_with(src, needle, nth)
    desc = make_descriptor("app.py", line, call, family=family, arg_index=index, arg_keyword=keyword,
                           **named_call_span(src, line, call, call_nth))
    desc.sink.argument.receiver = receiver
    return desc


def run_op(src: Any, needle: str, call: str, params: Optional[Dict[str, Any]] = None, *, root: Optional[Path] = None,
           family: str = "path-traversal", **kw: Any):
    """``(edit, ctx)``; ``NoSafeFix`` on refusal, ``AssertionError`` when the operator does not match."""
    raw = src if isinstance(src, bytes) else dedent(src).encode("utf-8")
    text = raw.decode("utf-8-sig")
    holder = root or scratch_dir()
    holder.mkdir(parents=True, exist_ok=True)
    (holder / "app.py").write_bytes(raw)
    ctx = build_context(holder, descriptor_for(text, needle, call, family, **kw))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    problems = op.postconditions(ctx, edit, validated)
    assert not problems, problems
    return edit, ctx


def fixed(src: str, needle: str, call: str, params: Optional[Dict[str, Any]] = None, **kw: Any) -> str:
    out = run_op(src, needle, call, params, **kw)[0].new_source
    ast.parse(out)
    return out


def refusal(src: Any, needle: str, call: str, params: Optional[Dict[str, Any]] = None, **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as info:
        run_op(src, needle, call, params, **kw)
    return info.value.reason


def with_helper(head: str, tail: str, helper: str = CONFINE) -> str:
    """The expected file: ``head`` (the import block), the helper, then ``tail``."""
    return head + "\n\n" + helper + "\n\n\n" + tail


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

JOIN_HEAD = 'import os\n'
JOIN_SRC = JOIN_HEAD + '''
BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


def read(name):
    with open(os.path.join(BASE, name)) as handle:
        return handle.read()
'''
JOIN_TAIL = '''BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


def read(name):
    with open(_confine_path(BASE, os.path.join(BASE, name))) as handle:
        return handle.read()
'''


def test_exact_output_join():
    assert fixed(JOIN_SRC, "with open", "open") == with_helper(JOIN_HEAD, JOIN_TAIL)


EXACT = [
    pytest.param(
        'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return open(BASE + "/" + n + ".txt").read()\n',
        'import os\n', 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, BASE + "/" + n + ".txt")).read()\n',
        "open(", "open", {}, id="concat-with-suffix"),
    pytest.param(
        'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return open(f"{BASE}/{n}.txt").read()\n',
        'import os\n', 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, f"{BASE}/{n}.txt")).read()\n',
        "open(", "open", {}, id="fstring"),
    pytest.param(
        'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return open("%s/%s" % (BASE, n)).read()\n',
        'import os\n', 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, "%s/%s" % (BASE, n))).read()\n',
        "open(", "open", {}, id="percent"),
    pytest.param(
        'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return open("{}/{}".format(BASE, n)).read()\n',
        'import os\n', 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, "{}/{}".format(BASE, n))).read()\n',
        "open(", "open", {}, id="format"),
    pytest.param(
        'def f(n):\n    return open("/srv/docs/" + n).read()\n',
        '', 'def f(n):\n    return open(_confine_path("/srv/docs", "/srv/docs/" + n)).read()\n',
        "open(", "open", {}, id="literal-prefix-base"),
    pytest.param(
        'def f(n):\n    return open("data/pre_" + n).read()\n',
        '', 'def f(n):\n    return open(_confine_path("data", "data/pre_" + n)).read()\n',
        "open(", "open", {}, id="relative-literal-prefix-keeps-directory-part"),
    pytest.param(
        'from pathlib import Path\nROOT = Path(__file__).resolve().parent / "files"\n\n\ndef f(n):\n    return (ROOT / n).read_text()\n',
        'from pathlib import Path\n',
        'ROOT = Path(__file__).resolve().parent / "files"\n\n\ndef f(n):\n    return _confine_path(ROOT, ROOT / n).read_text()\n',
        "read_text", "read_text", {"receiver": True}, id="pathlib-receiver-parenthesised"),
    pytest.param(
        'from pathlib import Path\nROOT = Path("/srv/docs")\n\n\ndef f(n):\n    target = ROOT / n\n    return target.read_bytes()\n',
        'from pathlib import Path\n',
        'ROOT = Path("/srv/docs")\n\n\ndef f(n):\n    target = ROOT / n\n    return _confine_path(ROOT, target).read_bytes()\n',
        "read_bytes", "read_bytes", {"receiver": True}, id="receiver-through-a-local-variable"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n):\n    path = os.path.join(ROOT, "a", n)\n    with open(path, "rb") as fh:\n        return fh.read()\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    path = os.path.join(ROOT, "a", n)\n    with open(_confine_path(ROOT, path), "rb") as fh:\n        return fh.read()\n',
        "with open", "open", {}, id="argument-through-a-local-variable-keeps-mode"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n, data):\n    open(file=os.path.join(ROOT, n), mode="w").write(data)\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n, data):\n    open(file=_confine_path(ROOT, os.path.join(ROOT, n)), mode="w").write(data)\n',
        "open(", "open", {"keyword": "file"}, id="keyword-file-argument"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n):\n    os.makedirs(os.path.join(ROOT, n), exist_ok=True)\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    os.makedirs(_confine_path(ROOT, os.path.join(ROOT, n)), exist_ok=True)\n',
        "os.makedirs", "os.makedirs", {"index": 0}, id="makedirs"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n):\n    os.remove(os.path.join(ROOT, n))\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    os.remove(_confine_path(ROOT, os.path.join(ROOT, n)))\n',
        "os.remove", "os.remove", {}, id="remove"),
    pytest.param(
        'import shutil\nROOT = "/srv/docs"\n\n\ndef f(n):\n    shutil.rmtree(ROOT + "/" + n)\n',
        'import shutil\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    shutil.rmtree(_confine_path(ROOT, ROOT + "/" + n))\n',
        "shutil.rmtree", "shutil.rmtree", {}, id="rmtree"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n):\n    os.symlink("/srv/docs/current", os.path.join(ROOT, n))\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    os.symlink("/srv/docs/current", _confine_path(ROOT, os.path.join(ROOT, n)))\n',
        "os.symlink", "os.symlink", {"index": 1}, id="symlink-link-name"),
    pytest.param(
        'import os\nROOT = "/srv/docs"\n\n\ndef f(n):\n    os.symlink(os.path.join(ROOT, n), "/srv/docs/current")\n',
        'import os\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    os.symlink(_confine_path(ROOT, os.path.join(ROOT, n)), "/srv/docs/current")\n',
        "os.symlink", "os.symlink", {"index": 0}, id="symlink-target"),
    pytest.param(
        'from http.cookiejar import MozillaCookieJar\nROOT = "/srv/jars"\n\n\ndef f(n):\n    jar = MozillaCookieJar(ROOT + "/" + n)\n    jar.load()\n',
        'from http.cookiejar import MozillaCookieJar\n',
        'ROOT = "/srv/jars"\n\n\ndef f(n):\n    jar = MozillaCookieJar(_confine_path(ROOT, ROOT + "/" + n))\n    jar.load()\n',
        "MozillaCookieJar(", "MozillaCookieJar", {"index": 0}, id="cookie-jar"),
    pytest.param(
        'import io\nROOT = "/srv/docs"\n\n\ndef f(n):\n    return io.open(ROOT + "/" + n, encoding="utf-8").read()\n',
        'import io\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    return io.open(_confine_path(ROOT, ROOT + "/" + n), encoding="utf-8").read()\n',
        "io.open", "io.open", {}, id="io-open"),
    pytest.param(
        'import os\nimport os.path as osp\nROOT = "/srv/docs"\n\n\ndef f(n):\n    return open(osp.join(ROOT, n)).read()\n',
        'import os\nimport os.path as osp\n',
        'ROOT = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(ROOT, osp.join(ROOT, n))).read()\n',
        "open(", "open", {}, id="aliased-os-path"),
    pytest.param(
        'import os\nROOT = os.environ.get("DOCS_DIR", "/srv/docs")\n\n\ndef f(n):\n    return open(os.path.join(ROOT, n)).read()\n',
        'import os\n',
        'ROOT = os.environ.get("DOCS_DIR", "/srv/docs")\n\n\ndef f(n):\n    return open(_confine_path(ROOT, os.path.join(ROOT, n))).read()\n',
        "open(", "open", {}, id="environment-configured-base"),
    pytest.param(
        'import os\nfrom flask import current_app\n\n\ndef f(n):\n    return open(os.path.join(current_app.config["UPLOAD_FOLDER"], n)).read()\n',
        'import os\nfrom flask import current_app\n',
        'def f(n):\n    return open(_confine_path(current_app.config["UPLOAD_FOLDER"], os.path.join(current_app.config["UPLOAD_FOLDER"], n))).read()\n',
        "open(", "open", {}, id="framework-config-base"),
    pytest.param(
        'import os\nfrom django.conf import settings\n\n\ndef f(n):\n    return open(os.path.join(settings.MEDIA_ROOT, n)).read()\n',
        'import os\nfrom django.conf import settings\n',
        'def f(n):\n    return open(_confine_path(settings.MEDIA_ROOT, os.path.join(settings.MEDIA_ROOT, n))).read()\n',
        "open(", "open", {}, id="django-settings-base"),
    pytest.param(
        'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return open(os.path.normpath(os.path.join(BASE, n))).read()\n',
        'import os\n',
        'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, os.path.normpath(os.path.join(BASE, n)))).read()\n',
        "open(", "open", {}, id="normpath-wrapper-is-kept"),
    pytest.param(
        'from pathlib import Path\nBASE = Path("/srv/docs")\n\n\ndef f(n):\n    return BASE.joinpath("x", n).read_text()\n',
        'from pathlib import Path\n',
        'BASE = Path("/srv/docs")\n\n\ndef f(n):\n    return _confine_path(BASE, BASE.joinpath("x", n)).read_text()\n',
        "read_text", "read_text", {"receiver": True}, id="joinpath"),
]


@pytest.mark.parametrize("source,tail,needle,call,kw", [(p.values[0], p.values[2], p.values[3], p.values[4],
                                                        p.values[5]) for p in EXACT], ids=[p.id for p in EXACT])
def test_exact_output(source, tail, needle, call, kw):
    out = fixed(source, needle, call, **kw)
    # the helper is inserted once after the leading import block; everything else is the original text
    helper_at = out.index("def _confine_path(")
    assert out.count("def _confine_path(") == 1
    assert out[helper_at:].startswith(CONFINE)
    after = out[helper_at + len(CONFINE):].lstrip("\n")
    assert after == tail
    ast.parse(out)


def test_exact_whole_file_output_when_the_file_has_no_imports():
    src = 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(BASE + "/" + n).read()\n'
    expected = CONFINE + "\n\n\n" + 'BASE = "/srv/docs"\n\n\ndef f(n):\n    return open(_confine_path(BASE, BASE + "/" + n)).read()\n'
    assert fixed(src, "return open", "open") == expected      # the helper is the first statement: no leading blank lines


def test_send_from_directory_gets_a_subpath_check():
    src = 'from flask import send_from_directory\nimport os\nDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\ndef f(n):\n    return send_from_directory(DIR, n)\n'
    out = fixed(src, "send_from_directory(", "send_from_directory", index=1)
    assert "return send_from_directory(DIR, _confine_subpath(DIR, n))" in out
    assert out.count("def _confine_subpath(") == 1 and SUBPATH in out
    assert "_confine_path(" not in out


def test_send_file_with_a_statically_absolute_base():
    src = ('import os\nfrom flask import send_file\nROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
           'def f(doc):\n    return send_file(os.path.join(str(ROOT), doc))\n')
    out = fixed(src, "send_file(", "send_file", index=0)
    assert "return send_file(_confine_path(str(ROOT), os.path.join(str(ROOT), doc)))" in out


# --------------------------------------------------------------------------------------------
# formatting preservation
# --------------------------------------------------------------------------------------------

def test_only_the_sink_line_and_the_helper_change():
    src = dedent('''
        """Module doc."""
        import os

        # comment kept
        BASE = "/srv/docs"   # trailing comment kept


        def f(n):
            x = 1  # keep
            with open(os.path.join(BASE, n)) as fh:  # and this
                return fh.read()   # and that
        ''')
    out = fixed(src, "with open", "open")
    before, after = src.split("\n"), out.split("\n")
    assert [l for l in before if l not in after] == ["    with open(os.path.join(BASE, n)) as fh:  # and this"]
    assert "    with open(_confine_path(BASE, os.path.join(BASE, n))) as fh:  # and this" in after
    assert '"""Module doc."""' == after[0] and "# comment kept" in out and "# trailing comment kept" in out


def test_crlf_and_bom_are_preserved(tmp_path):
    src = ('\ufeff# -*- coding: utf-8 -*-\r\nimport os\r\nBASE = "/srv/docs"\r\n\r\ndef f(n):\r\n'
           '    return open(os.path.join(BASE, n)).read()  # c\r\n')
    edit, _ = run_op(src.encode("utf-8"), "return open", "open", root=tmp_path / "p")
    assert edit.encoding == "utf-8-sig"
    assert "\r\n" in edit.new_source and "\n" not in edit.new_source.replace("\r\n", "")
    assert edit.new_source.endswith("    return open(_confine_path(BASE, os.path.join(BASE, n))).read()  # c\r\n")
    assert edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")


def test_non_ascii_source_uses_byte_offsets_correctly():
    src = ('import os\nBASE = "/srv/döcs"\n\n\ndef f(n):\n'
           '    café = "ééé"; data = open(os.path.join(BASE, n)).read()  # über\n'
           '    return café + data\n')
    out = fixed(src, "data = open", "open")
    assert '    café = "ééé"; data = open(_confine_path(BASE, os.path.join(BASE, n))).read()  # über' in out
    assert 'BASE = "/srv/döcs"' in out


def test_two_sinks_on_one_line_are_located_by_their_span():
    src = ('import os\nBASE = "/srv/docs"\n\n\ndef f(a, b):\n'
           '    return open(os.path.join(BASE, a)).read() + open(os.path.join(BASE, b)).read()\n')
    out = fixed(src, "return open", "open", call_nth=1)
    assert out.count("_confine_path(BASE, os.path.join(BASE, b))") == 1
    assert "open(os.path.join(BASE, a))" in out


def test_helper_goes_after_future_imports_and_is_idempotent():
    src = dedent('''
        from __future__ import annotations

        import os

        BASE = "/srv/docs"


        def a(n):
            return open(os.path.join(BASE, n)).read()


        def b(n):
            return open(BASE + "/" + n).read()
        ''')
    once = fixed(src, "return open(os.path", "open")
    assert once.index("from __future__") < once.index("def _confine_path")
    twice = fixed(once, 'return open(BASE + "/"', "open")
    assert twice.count("def _confine_path") == 1
    assert "_confine_path(BASE, os.path.join(BASE, n))" in twice and '_confine_path(BASE, BASE + "/" + n)' in twice


def test_a_different_existing_helper_of_the_same_name_is_refused():
    src = ('import os\nBASE = "/srv/docs"\n\n\ndef _confine_path(a, b):\n    return b\n\n\n'
           'def f(n):\n    return open(os.path.join(BASE, n)).read()\n')
    assert "already defined differently" in refusal(src, "return open", "open")


# --------------------------------------------------------------------------------------------
# parameters
# --------------------------------------------------------------------------------------------

def test_violation_parameter_selects_the_exception():
    out = fixed(JOIN_SRC, "with open", "open", {"violation": "FileNotFoundError"})
    assert out.count("raise FileNotFoundError(") == 2 and "PermissionError" not in out
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"violation": "SystemExit"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"contract": "guess"})
    with pytest.raises(ParamError):
        registry.validate_params(OP, {"anything": 1})


def test_leaf_only_exact_output_and_auto_inference_for_upload_filenames():
    src = ('import os\nBASE = "/srv/up"\n\n\ndef save(f, data):\n'
           '    open(os.path.join(BASE, f.filename), "wb").write(data)\n')
    out = fixed(src, "open(", "open")                      # auto: '.filename' operand -> leaf-only
    assert 'open(_confine_path(BASE, os.path.join(BASE, _leaf_name(f.filename))), "wb")' in out
    assert out.count("def _leaf_name(") == 1 and out.count("def _confine_path(") == 1
    plain = fixed(src, "open(", "open", {"contract": "confine"})
    assert "_leaf_name" not in plain and "_confine_path(BASE, os.path.join(BASE, f.filename))" in plain
    other = ('import os\nBASE = "/srv/up"\n\n\ndef save(name, data):\n    open(os.path.join(BASE, name), "wb").write(data)\n')
    assert "_leaf_name" not in fixed(other, "open(", "open")                      # auto: not a file name
    forced = fixed(other, "open(", "open", {"contract": "leaf-only"})
    assert "_leaf_name(name)" in forced


def test_leaf_only_in_string_builds():
    src = ('BASE = "/srv/up"\n\n\ndef f(a, b):\n    return open(f"{BASE}/{a}-{b}.txt").read()\n')
    out = fixed(src, "open(", "open", {"contract": "leaf-only"})
    assert 'open(_confine_path(BASE, f"{BASE}/{_leaf_name(a)}-{_leaf_name(b)}.txt"))' in out


def test_leaf_only_refusals():
    via_name = 'import os\nBASE = "/srv/up"\n\n\ndef f(n):\n    p = os.path.join(BASE, n)\n    return open(p).read()\n'
    assert "built at the call" in refusal(via_name, "return open", "open", {"contract": "leaf-only"})
    nothing = 'BASE = "/srv/up"\n\n\ndef f(n):\n    return open(BASE + "/" + n).read()\n'
    out = fixed(nothing, "return open", "open", {"contract": "leaf-only"})
    assert "_leaf_name(n)" in out


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

REFUSE = [
    pytest.param('def f(name):\n    return open(name).read()\n', "return open", "open", {},
                 "no trustworthy base", id="bare-parameter"),
    pytest.param('from flask import request\n\n\ndef f():\n    return open(request.args["p"]).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="request-value"),
    pytest.param('import os\n\n\ndef f(base, name):\n    return open(os.path.join(base, name)).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-is-an-argument"),
    pytest.param('import os\nfrom flask import request\n\n\ndef f(name):\n    return open(os.path.join(request.args["root"], name)).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-from-request"),
    pytest.param('import os\n\n\ndef home():\n    return "/x"\n\n\ndef f(name):\n    return open(os.path.join(home(), name)).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-from-a-function-call"),
    pytest.param('import os\nBASE = "/a"\nBASE = "/b"\n\n\ndef f(name):\n    return open(os.path.join(BASE, name)).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-rebound"),
    pytest.param('import os\nBASE = "/a"\n\n\ndef set_base(v):\n    global BASE\n    BASE = v\n\n\ndef f(name):\n    return open(os.path.join(BASE, name)).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-rebound-through-global"),
    pytest.param('import os\nBASE = "/a"\n\n\ndef f(name):\n    BASE = name\n    return open(os.path.join(BASE, "x")).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="base-shadowed-by-a-local"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(BASE + name).read() + ""\n',
                 "return open", "open", {}, "no trustworthy base", id="concat-without-literal-separator-text"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(BASE + "x" + name).read()\n',
                 "return open", "open", {}, "without a path separator", id="concat-without-separator"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(os.path.join(BASE, "..", "shared", name)).read()\n',
                 "return open", "open", {}, "steps out of the base", id="constant-parent-step"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(os.path.join(BASE, "/etc", name)).read()\n',
                 "return open", "open", {}, "absolute path", id="constant-absolute-operand"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(BASE + "/../shared/" + name).read()\n',
                 "return open", "open", {}, "steps out of the base", id="constant-parent-step-in-a-string-build"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f():\n    return open(os.path.join(BASE, "index.html")).read()\n',
                 "return open", "open", {}, "only from constants", id="path-is-constant"),
    pytest.param('from pathlib import Path\n\n\ndef f(name):\n    return Path(name).read_text()\n',
                 "read_text", "read_text", {"receiver": True}, "no trustworthy base", id="pathlib-without-base"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(os.path.join(BASE, name)).read()\n',
                 "return open", "open", {"index": 1}, "not a path argument", id="descriptor-names-another-argument"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(os.path.join(BASE, name)).read()\n',
                 "return open", "open", {"receiver": True}, "receiver", id="descriptor-says-receiver-for-a-function-sink"),
    pytest.param('from pathlib import Path\nBASE = Path("/srv/docs")\n\n\ndef f(name, data):\n    (BASE / name).write_text(data)\n',
                 "write_text", "write_text", {"index": 0}, "not the path", id="descriptor-says-argument-for-a-method-sink"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    os.symlink(os.path.join(BASE, name), BASE + "/cur")\n',
                 "os.symlink", "os.symlink", {}, "several path arguments", id="symlink-without-argument-position"),
    pytest.param('import os\nBASE = "/srv/docs"\nARGS = [os.path.join(BASE, "x")]\n\n\ndef f(name):\n    return open(*ARGS).read()\n',
                 "return open", "open", {}, "*args", id="star-args"),
    pytest.param('import os\nfrom flask import send_file\n\n\ndef f(name):\n    return send_file(os.path.join("files", name))\n',
                 "send_file(", "send_file", {"index": 0}, "not statically absolute", id="send-file-relative-base"),
    pytest.param('from flask import send_from_directory\n\n\ndef f(name):\n    return send_from_directory("static", name)\n',
                 "send_from_directory(", "send_from_directory", {"index": 1}, "not statically absolute",
                 id="send-from-directory-relative-base"),
    pytest.param('from flask import send_from_directory\n\n\ndef f(d, name):\n    return send_from_directory(d, name)\n',
                 "send_from_directory(", "send_from_directory", {"index": 1}, "not a constant",
                 id="send-from-directory-dynamic-directory"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name, cond):\n    if cond:\n        p = os.path.join(BASE, name)\n    return open(p).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="conditional-assignment-is-not-followed"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    p = os.path.join(BASE, name)\n    p = p + ".txt"\n    return open(p).read()\n',
                 "return open", "open", {}, "no trustworthy base", id="reassigned-local-is-not-followed"),
    pytest.param('import os\nBASE = "/srv/docs"\n\n\ndef f(name):\n    return open(_confine_path(BASE, os.path.join(BASE, name))).read()\n',
                 "return open", "open", {}, "already confined", id="already-confined"),
]


@pytest.mark.parametrize("source,needle,call,kw,reason", REFUSE)
def test_refusals(source, needle, call, kw, reason):
    assert reason in refusal(source, needle, call, **kw)


def test_unrelated_calls_do_not_match():
    src = 'import os\nBASE = "/srv/docs"\n\n\ndef f(n):\n    return os.path.join(BASE, n)\n'
    scratch = scratch_dir()
    (scratch / "app.py").write_text(src)
    ctx = build_context(scratch, descriptor_for(src, "return os.path", "os.path.join"))
    assert registry.get(OP).match(ctx) is None
    tmpl = 'from flask import render_template\n\n\ndef f(n):\n    return render_template(n)\n'
    (scratch / "app.py").write_text(tmpl)
    ctx = build_context(scratch, descriptor_for(tmpl, "render_template(", "render_template"))
    assert registry.get(OP).match(ctx) is None


# --------------------------------------------------------------------------------------------
# registry / engine
# --------------------------------------------------------------------------------------------

def test_registered_with_the_path_families():
    op = registry.get(OP)
    assert op is path_confine.OPERATOR
    assert set(op.families) == {"path-traversal", "file-operation", "symlink", "cookie-file"}
    for family in op.families:
        assert op in registry.for_family(family)
    assert registry.validate_params(OP, {}) == {"contract": "auto", "violation": "PermissionError"}


def test_fix_engine_proposes_a_whole_applicable_diff(tmp_path):
    project = tmp_path / "proj"
    write_project(project, {"app.py": JOIN_SRC, "files/readme.txt": "hi\n"})
    desc = descriptor_for(JOIN_SRC, "with open", "open", index=0)
    proposal = FixEngine().propose(project, desc)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OP and proposal.files == ["app.py"] and "def _confine_path" in proposal.diff
    before = (project / "app.py").read_bytes()
    proposal.apply_to(project)
    assert b"_confine_path(BASE, os.path.join(BASE, name))" in (project / "app.py").read_bytes()
    proposal.restore(project)
    assert (project / "app.py").read_bytes() == before


def test_fix_engine_reports_no_safe_fix_for_a_parameter_path(tmp_path):
    src = 'def f(name):\n    return open(name).read()\n'
    write_project(tmp_path / "p", {"app.py": src})
    result = FixEngine().propose(tmp_path / "p", descriptor_for(src, "return open", "open", index=0))
    assert isinstance(result, NoSafeFix) and "no trustworthy base" in result.reason


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()) if FIXTURES.exists() else [])
def test_fixture_projects_are_fixable_or_refused_as_documented(fixture, tmp_path):
    root = tmp_path / fixture
    import shutil
    shutil.copytree(FIXTURES / fixture, root)
    src = (root / "app.py").read_text(encoding="utf-8")
    expected = (root / "EXPECT").read_text(encoding="utf-8").strip() if (root / "EXPECT").exists() else "fix"
    desc = descriptor_for(src, "# sink", "open", index=0)
    result = FixEngine().propose(root, desc)
    if expected == "fix":
        assert isinstance(result, FixProposal), getattr(result, "reason", result)
    else:
        assert isinstance(result, NoSafeFix) and expected in result.reason


# --------------------------------------------------------------------------------------------
# REAL behaviour: original vs fixed
# --------------------------------------------------------------------------------------------

def make_tree(root: Path) -> Path:
    write_project(root, {"files/readme.txt": "hello readme", "files/sub/deep.txt": "deep file",
                         "secret.txt": "TOP SECRET", "shared/common.txt": "shared"})
    return root


def execute(source: str, root: Path, call: str):
    """Run ``case.<call>`` in ``root`` (``case.py`` = ``source``); returns the CompletedProcess."""
    (root / "case.py").write_bytes(source.encode("utf-8"))
    return run_python("import case\nr = %s\nprint(repr(r))" % call, root)


READ_CASES = [
    pytest.param('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
                 'def read(name):\n    with open(os.path.join(BASE, name)) as handle:  # sink\n        return handle.read()\n',
                 "open", {}, ["readme.txt", "sub/deep.txt", "sub/../readme.txt"],
                 ["../secret.txt", "sub/../../secret.txt", "{secret}"], id="os-path-join"),
    pytest.param('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
                 'def read(name):\n    with open(BASE + "/" + name) as handle:  # sink\n        return handle.read()\n',
                 "open", {}, ["readme.txt", "sub/deep.txt"], ["../secret.txt", "sub/../../secret.txt"],
                 id="concatenation"),
    pytest.param('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
                 'def read(name):\n    return open(f"{BASE}/{name}").read()  # sink\n',
                 "open", {}, ["readme.txt", "sub/deep.txt"], ["../secret.txt"], id="fstring"),
    pytest.param('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
                 'def read(name):\n    return open("%s/%s" % (BASE, name)).read()  # sink\n',
                 "open", {}, ["readme.txt", "sub/deep.txt"], ["../secret.txt"], id="percent"),
    pytest.param('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
                 'def read(name):\n    return open("{}/{}.txt".format(BASE, name)).read()  # sink\n',
                 "open", {}, ["readme", "sub/deep"], ["../secret", "sub/../../secret"], id="format-with-suffix"),
    pytest.param('from pathlib import Path\nROOT = Path(__file__).resolve().parent / "files"\n\n\n'
                 'def read(name):\n    return (ROOT / name).read_text()  # sink\n',
                 "read_text", {"receiver": True}, ["readme.txt", "sub/deep.txt", "sub/../readme.txt"],
                 ["../secret.txt", "{secret}"], id="pathlib-div"),
    pytest.param('from pathlib import Path\nROOT = Path(__file__).resolve().parent / "files"\n\n\n'
                 'def read(name):\n    target = ROOT.joinpath(name)\n    return target.read_bytes().decode()  # sink\n',
                 "read_bytes", {"receiver": True}, ["readme.txt"], ["../secret.txt", "{secret}"],
                 id="pathlib-joinpath-variable"),
    pytest.param('import os\nHERE = os.path.dirname(os.path.abspath(__file__))\nBASE = os.path.join(HERE, "files")\n\n\n'
                 'def read(name):\n    path = os.path.join(BASE, name)\n    return open(path).read()  # sink\n',
                 "open", {}, ["readme.txt", "sub/deep.txt"], ["../secret.txt", "{secret}"],
                 id="through-a-variable-and-two-constants"),
]


@pytest.mark.parametrize("source,call,kw,benign,attacks", READ_CASES)
def test_reads_behave_the_same_for_benign_input_and_are_blocked_for_traversal(source, call, kw, benign, attacks,
                                                                              tmp_path):
    out = fixed(source, "# sink", call, **kw)
    original, patched = make_tree(tmp_path / "orig"), make_tree(tmp_path / "fixed")
    for value in benign + ["nope.txt"]:
        a = execute(source, original, "case.read(%r)" % value)
        b = execute(out, patched, "case.read(%r)" % value)
        assert (a.returncode, a.stdout) == (b.returncode, b.stdout), (value, a.stderr, b.stderr)
        if value == "nope.txt":
            assert "FileNotFoundError" in a.stderr and "FileNotFoundError" in b.stderr
        else:
            assert a.returncode == 0 and ("hello readme" in a.stdout or "deep file" in a.stdout)
    for n, value in enumerate(attacks):
        leak = execute(source, original, "case.read(%r)" % value.replace("{secret}", str(original / "secret.txt")))
        assert "TOP SECRET" in leak.stdout, ("the original must be vulnerable", value, leak.stderr)
        safe_root = make_tree(tmp_path / ("fixed-%d" % n))
        safe = execute(out, safe_root, "case.read(%r)" % value.replace("{secret}", str(safe_root / "secret.txt")))
        assert "TOP SECRET" not in safe.stdout and safe.returncode != 0 and "PermissionError" in safe.stderr, value


def test_absolute_operand_that_replaces_the_base_is_blocked(tmp_path):
    source = ('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
              'def read(name):\n    return open(os.path.join(BASE, name)).read()  # sink\n')
    root, froot = make_tree(tmp_path / "o"), make_tree(tmp_path / "x")
    target = str(root / "secret.txt")
    assert "TOP SECRET" in execute(source, root, "case.read(%r)" % target).stdout
    froot_secret = str(froot / "secret.txt")
    res = execute(fixed(source, "# sink", "open"), froot, "case.read(%r)" % froot_secret)
    assert res.returncode != 0 and "TOP SECRET" not in res.stdout and "PermissionError" in res.stderr


def test_a_symlink_inside_the_base_that_points_outside_is_blocked(tmp_path):
    source = ('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
              'def read(name):\n    return open(os.path.join(BASE, name)).read()  # sink\n')
    out = fixed(source, "# sink", "open")
    a, b = make_tree(tmp_path / "a"), make_tree(tmp_path / "b")
    for root in (a, b):
        os.symlink(str(root / "secret.txt"), str(root / "files" / "link.txt"))
        os.symlink(str(root / "files" / "readme.txt"), str(root / "files" / "inner.txt"))
    assert "TOP SECRET" in execute(source, a, "case.read('link.txt')").stdout
    res = execute(out, b, "case.read('link.txt')")
    assert res.returncode != 0 and "TOP SECRET" not in res.stdout and "PermissionError" in res.stderr
    inner = execute(out, b, "case.read('inner.txt')")                     # a symlink that stays inside is fine
    assert inner.returncode == 0 and "hello readme" in inner.stdout


def test_prefix_sibling_directory_is_not_inside(tmp_path):
    """``files-evil`` shares the string prefix ``files`` but is not inside it (commonpath, not startswith)."""
    source = ('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
              'def read(name):\n    return open(os.path.join(BASE, name)).read()  # sink\n')
    out = fixed(source, "# sink", "open")
    root = make_tree(tmp_path / "p")
    write_project(root, {"files-evil/x.txt": "EVIL"})
    assert "EVIL" in execute(source, root, "case.read('../files-evil/x.txt')").stdout
    res = execute(out, root, "case.read('../files-evil/x.txt')")
    assert res.returncode != 0 and "EVIL" not in res.stdout


def test_nul_bytes_are_rejected(tmp_path):
    source = ('import os\nBASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")\n\n\n'
              'def read(name):\n    return open(os.path.join(BASE, name)).read()  # sink\n')
    root = make_tree(tmp_path / "n")
    res = execute(fixed(source, "# sink", "open"), root, "case.read('readme.txt\\x00.png')")
    assert res.returncode != 0 and "NUL" in res.stderr


def test_writes_deletes_and_mkdir_outside_the_directory_are_blocked(tmp_path):
    source = dedent('''
        import os
        import shutil
        from pathlib import Path

        BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
        ROOT = Path(BASE)


        def write(name):
            Path(os.path.join(BASE, name)).write_text("written")  # sink-write
            return "ok"


        def write_open(name):
            with open(os.path.join(BASE, name), "w") as fh:  # sink-write_open
                fh.write("written")
            return "ok"


        def remove(name):
            os.remove(os.path.join(BASE, name))  # sink-remove
            return "ok"


        def mkdir(name):
            os.makedirs(os.path.join(BASE, name), exist_ok=True)  # sink-mkdir
            return "ok"


        def mkdir2(name):
            (ROOT / name).mkdir(parents=True, exist_ok=True)  # sink-mkdir2
            return "ok"


        def unlink(name):
            (ROOT / name).unlink()  # sink-unlink
            return "ok"


        def rmtree(name):
            shutil.rmtree(os.path.join(BASE, name))  # sink-rmtree
            return "ok"
        ''')
    # (function, marker call, extra descriptor arguments)
    sinks = [("write", "write_text", {"receiver": True}), ("write_open", "open", {}),
             ("remove", "os.remove", {}), ("mkdir", "os.makedirs", {}),
             ("mkdir2", "mkdir", {"receiver": True}), ("unlink", "unlink", {"receiver": True}),
             ("rmtree", "shutil.rmtree", {})]
    out = source
    for func, call, kw in sinks:                # each fix is applied on top of the previous (helper reused)
        out = run_op(out, "# sink-" + func, call, **kw)[0].new_source
    ast.parse(out)
    assert out.count("def _confine_path(") == 1

    def world(name: str) -> Path:
        root = make_tree(tmp_path / name)
        write_project(root, {"files/old.txt": "old", "files/gone/x.txt": "x", "victim.txt": "victim",
                             "victimdir/y.txt": "y"})
        return root

    # benign behaviour is identical
    for fixture_source, label in ((source, "orig"), (out, "fixed")):
        root = world("benign-" + label)
        for call in ("write('new.txt')", "write_open('new2.txt')", "mkdir('made/sub')", "mkdir2('made2')",
                     "unlink('old.txt')", "rmtree('gone')", "remove('readme.txt')"):
            res = execute(fixture_source, root, "case." + call)
            assert res.returncode == 0 and "'ok'" in res.stdout, (label, call, res.stderr)
        assert (root / "files" / "new.txt").read_text() == "written" and (root / "files" / "new2.txt").exists()
        assert (root / "files" / "made" / "sub").is_dir() and (root / "files" / "made2").is_dir()
        assert not (root / "files" / "old.txt").exists() and not (root / "files" / "gone").exists()
    # malicious input: the original escapes, the fixed code does not
    attacks = [("write('../pwned.txt')", "pwned.txt"), ("write_open('../pwned2.txt')", "pwned2.txt"),
               ("mkdir('../pwndir')", "pwndir"), ("mkdir2('../pwndir2')", "pwndir2")]
    deletes = [("remove('../victim.txt')", "victim.txt"), ("unlink('../victim.txt')", "victim.txt"),
               ("rmtree('../victimdir')", "victimdir")]
    for call, artefact in attacks:
        original = world("orig-" + artefact)
        assert execute(source, original, "case." + call).returncode == 0 and (original / artefact).exists(), call
        safe = world("fix-" + artefact)
        res = execute(out, safe, "case." + call)
        assert res.returncode != 0 and "PermissionError" in res.stderr and not (safe / artefact).exists(), call
    for call, artefact in deletes:
        original = world("odel-" + call[:6] + artefact)
        assert execute(source, original, "case." + call).returncode == 0 and not (original / artefact).exists(), call
        safe = world("fdel-" + call[:6] + artefact)
        res = execute(out, safe, "case." + call)
        assert res.returncode != 0 and (safe / artefact).exists(), call


def test_symlink_and_cookie_jar_sinks_are_confined(tmp_path):
    source = dedent('''
        import os
        from http.cookiejar import MozillaCookieJar

        BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


        def link(name):
            os.symlink(os.path.join(BASE, "readme.txt"), os.path.join(BASE, name))  # sink-link
            return "ok"


        def jar(name):
            return MozillaCookieJar(os.path.join(BASE, name))  # sink-jar
        ''')
    out = run_op(source, "# sink-link", "os.symlink", index=1, family="symlink")[0].new_source
    out = run_op(out, "# sink-jar", "MozillaCookieJar", index=0, family="cookie-file")[0].new_source
    ast.parse(out)
    a, b = make_tree(tmp_path / "a"), make_tree(tmp_path / "b")
    assert execute(source, a, "case.link('inside.lnk')").returncode == 0
    assert execute(out, b, "case.link('inside.lnk')").returncode == 0 and (b / "files" / "inside.lnk").is_symlink()
    assert execute(source, a, "case.link('../escaped.lnk')").returncode == 0 and (a / "escaped.lnk").is_symlink()
    res = execute(out, b, "case.link('../escaped.lnk')")
    assert res.returncode != 0 and not os.path.lexists(str(b / "escaped.lnk"))
    ok = execute(out, b, "case.jar('c.txt').filename.endswith('c.txt')")
    assert ok.returncode == 0 and "True" in ok.stdout
    bad = execute(out, b, "case.jar('../secret.txt')")
    assert bad.returncode != 0 and "PermissionError" in bad.stderr
    assert execute(source, a, "case.jar('../secret.txt').filename.endswith('secret.txt')").stdout.strip() == "True"


def test_leaf_only_upload_filenames_cannot_traverse(tmp_path):
    source = dedent('''
        import os

        BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


        class Upload:
            def __init__(self, filename):
                self.filename = filename


        def save(filename, data):
            f = Upload(filename)
            with open(os.path.join(BASE, f.filename), "w") as fh:  # sink
                fh.write(data)
            return "saved"
        ''')
    out = fixed(source, "# sink", "open")
    assert "_leaf_name(f.filename)" in out
    a, b = make_tree(tmp_path / "a"), make_tree(tmp_path / "b")
    assert execute(source, a, "case.save('../evil.txt', 'x')").returncode == 0 and (a / "evil.txt").exists()
    res = execute(out, b, "case.save('../evil.txt', 'x')")
    assert res.returncode == 0 and not (b / "evil.txt").exists()
    assert (b / "files" / "evil.txt").read_text() == "x"              # reduced to the leaf name, stays inside
    assert execute(out, b, "case.save('ok.txt', 'y')").returncode == 0 and (b / "files" / "ok.txt").read_text() == "y"
    ab = execute(out, b, "case.save('..', 'x')")                      # '..' as a leaf still cannot escape
    assert ab.returncode != 0


def test_subpath_helper_behaviour(tmp_path):
    ns: Dict[str, Any] = {}
    exec(compile(SUBPATH, "helper", "exec"), ns)
    helper = ns["_confine_subpath"]
    root = make_tree(tmp_path / "s")
    base = str(root / "files")
    assert helper(base, "readme.txt") == "readme.txt" and helper(base, "sub/deep.txt") == "sub/deep.txt"
    for bad in ("../secret.txt", "sub/../../secret.txt", str(root / "secret.txt"), "x\x00y"):
        with pytest.raises(PermissionError):
            helper(base, bad)
    os.symlink(str(root / "secret.txt"), str(root / "files" / "l"))
    with pytest.raises(PermissionError):
        helper(base, "l")


def test_confine_helper_returns_pathlib_for_pathlib_input(tmp_path):
    ns: Dict[str, Any] = {}
    exec(compile(CONFINE, "helper", "exec"), ns)
    helper = ns["_confine_path"]
    root = make_tree(tmp_path / "s")
    got = helper(Path(root / "files"), Path(root / "files") / "readme.txt")
    assert isinstance(got, Path) and got.read_text() == "hello readme"
    got_str = helper(str(root / "files"), os.path.join(str(root / "files"), "readme.txt"))
    assert isinstance(got_str, str) and os.path.isabs(got_str)
    assert helper(str(root / "files"), str(root / "files")) == os.path.realpath(str(root / "files"))   # the base itself
    assert helper(root / "files", os.fsencode(str(root / "files" / "readme.txt"))).endswith("readme.txt")


# --------------------------------------------------------------------------------------------
# a path built and opened in the same block, and the directory its documented uses name
# --------------------------------------------------------------------------------------------

BLOG_READER = """\
from flask import Flask, render_template, request
import os

app = Flask(__name__)


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        file = request.form.get("blog")
        try:
            file_path = os.path.join(os.path.dirname(__file__), file)
            with open(file_path, "r") as f:
                blog_content = f.read()
            return render_template("lab1.html", blog=blog_content)
        except:
            return render_template("lab1.html", blog="No blog found")
    return render_template("lab1.html", blog="Read Blog About SSRF")
"""
BLOGS = ["blogs/blog1.txt", "blogs/blog2.txt", "blogs/blog3.txt", "blogs/blog4.txt"]


def _blog_fix(facts: Optional[Dict[str, Any]] = None) -> Any:
    holder = scratch_dir()
    (holder / "app.py").write_text(BLOG_READER, encoding="utf-8")
    ctx = build_context(holder, descriptor_for(BLOG_READER, 'with open(file_path, "r")', "open"), facts or {})
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None
    validated = registry.validate_params(OP, {})
    edit = op.apply(match, validated)
    assert not op.postconditions(ctx, edit, validated)
    return edit


def test_a_path_built_in_the_block_that_opens_it_is_confined_to_its_base():
    # the run's lab: the path is built and opened inside the same try body, under an if
    out = _blog_fix().new_source
    assert '            with open(_confine_path(os.path.dirname(__file__), file_path), "r") as f:\n' in out


def test_a_path_whose_documented_uses_name_one_directory_is_confined_to_it(tmp_path):
    # the lab's form submits blogs/blog1.txt ... blogs/blog4.txt: the application's own files beside them
    # (its source, with the secret key) are no blogs
    edit = _blog_fix({"documented_values": BLOGS})
    assert ('            with open(_confine_path(os.path.join(os.path.dirname(__file__), "blogs"), file_path), "r")'
            ' as f:\n') in edit.new_source
    assert any("'blogs'" in note and "'blogs/blog1.txt'" in note for note in edit.notes)
    namespace: Dict[str, Any] = {}
    exec(path_confine.confine_helper_source(), namespace)
    confine = namespace["_confine_path"]
    (tmp_path / "blogs").mkdir()
    (tmp_path / "blogs" / "blog1.txt").write_text("a blog")
    (tmp_path / "app.py").write_text('app.secret_key = "your_secret_key_here"')
    base = os.path.join(str(tmp_path), "blogs")
    assert open(confine(base, os.path.join(str(tmp_path), "blogs/blog1.txt"))).read() == "a blog"
    for attack in ("app.py", "../../../../etc/passwd", "blogs/../app.py"):
        with pytest.raises(PermissionError):
            confine(base, os.path.join(str(tmp_path), attack))


@pytest.mark.parametrize("values", [[], ["blog1.txt"], ["blogs/blog1.txt", "notes/n.txt"], ["blogs/../app.py"],
                                    ["/etc/passwd"]], ids=["none", "no-directory", "two-directories", "traversal",
                                                           "absolute"])
def test_without_one_documented_directory_the_base_stays(values):
    out = _blog_fix({"documented_values": values}).new_source
    assert "_confine_path(os.path.dirname(__file__), file_path)" in out
