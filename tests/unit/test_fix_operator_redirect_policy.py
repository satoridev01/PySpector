"""Tests for the ``redirect-destination-policy`` operator.

* exact output for Flask/werkzeug, Django (+ class-based views), aiohttp and Starlette/FastAPI redirect shapes
  (formatting, comments, keyword/positional targets, quote style, non-ASCII source, CRLF/BOM preserved, helper
  injected once, never ``import pyspector``);
* refusals: every shape whose redirect contract cannot be inferred safely;
* REAL behaviour by executing the injected helpers (stdlib variant and the Django-native variant) over benign
  targets and the classic bypasses (``//host``, ``///host``, backslashes, ``scheme:host``, control characters,
  userinfo, look-alike hosts, ``javascript:``), a real Flask app original vs fixed, aiohttp/Starlette/Django
  handlers executed for real;
* the real scanner's descriptors drive the operator through ``FixEngine``.
"""
from __future__ import annotations

import asyncio
import ast
import io
import json
import shutil
import tokenize
import types
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from pyspector.findings.model import Location
from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import redirect_policy as op_mod
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from test_fix_support import (
    FIXTURES,
    apply_unified_diff,
    dedent,
    line_of,
    make_descriptor,
    run_python,
    scratch_dir,
)

OP = "redirect-destination-policy"
HELPER, DJANGO_HELPER = op_mod.HELPER_SOURCE, op_mod.DJANGO_HELPER_SOURCE


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def _tail(func: ast.AST) -> str:
    return func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")


def _call_node(text: str, line: int, call: str, nth: int = 0) -> ast.Call:
    last = call.rsplit(".", 1)[-1]
    calls = sorted((n for n in ast.walk(ast.parse(text))
                    if isinstance(n, ast.Call) and n.lineno == line and _tail(n.func) == last),
                   key=lambda n: (n.col_offset, -n.end_col_offset))
    return calls[nth]


def make(source: Any, call: str, needle: Optional[str] = None, *, nth: int = 0, arg_index: Optional[int] = 0,
         arg_keyword: Optional[str] = None, family: str = "open-redirect", arg_span: bool = True):
    text = source if isinstance(source, str) else source.decode(tokenize.detect_encoding(io.BytesIO(source).readline)[0])
    line = line_of(text, needle or (call + "("))
    node = _call_node(text, line, call, nth)
    desc = make_descriptor("app.py", line, call, family=family, arg_index=arg_index, arg_keyword=arg_keyword,
                           col=node.col_offset, end_line=node.end_lineno, end_col=node.end_col_offset)
    if arg_span:
        if arg_keyword is not None:
            arg = [k.value for k in node.keywords if k.arg == arg_keyword][0]
        elif arg_index is not None and arg_index < len(node.args):
            arg = node.args[arg_index]
        else:
            arg = None
        if arg is not None:
            desc.sink.argument.location = Location(file="app.py", line=arg.lineno, col=arg.col_offset,
                                                   end_line=arg.end_lineno, end_col=arg.end_col_offset)
    return desc


def context(source: Any, call: str, needle: Optional[str] = None, **kw: Any):
    raw = source if isinstance(source, bytes) else source.encode("utf-8")
    holder = scratch_dir()
    (holder / "app.py").write_bytes(raw)
    return build_context(holder, make(source, call, needle, **kw))


def fix(source: Any, call: str, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
        **kw: Any) -> Edit:
    ctx = context(source, call, needle, **kw)
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None, "operator did not match"
    validated = registry.validate_params(OP, params or {})
    edit = op.apply(match, validated)
    assert op.postconditions(ctx, edit, validated) == []
    ast.parse(edit.new_source.encode(edit.encoding))
    assert "import pyspector" not in edit.new_source and "from pyspector" not in edit.new_source
    return edit


def build(head: str, tail: str, *helpers: str) -> str:
    return head + "\n\n" + "\n\n\n".join(h.rstrip("\n") for h in helpers) + "\n\n\n" + tail


def refusal(source: Any, call: str, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
            **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as info:
        fix(source, call, needle, params, **kw)
    return info.value.reason


FLASK_HEAD = "from flask import Flask, redirect, request\n"
FLASK_PRE = "\n\napp = Flask(__name__)\n\n\n@app.route(\"/go\")\ndef go():\n"


def flask_src(body: str, head: str = FLASK_HEAD, extra: str = "") -> str:
    return head + extra + FLASK_PRE + body


def flask_exp(body: str, head: str = FLASK_HEAD, extra: str = "", helper: str = HELPER) -> str:
    tail = (extra.lstrip("\n") + FLASK_PRE + body) if extra else (FLASK_PRE.lstrip("\n") + body)
    return build(head, tail, helper)


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

EXACT = [
    pytest.param(
        flask_src('    target = request.args.get("next", "/")\n    return redirect(target)\n'),
        "redirect", None, {}, {},
        flask_exp('    target = request.args.get("next", "/")\n    return redirect(_safe_redirect_target(target, own_host=request.host))\n'),
        id="flask-name-default-slash"),
    pytest.param(
        flask_src('    target = request.args.get("next", "/home")\n    return redirect(target)\n'),
        "redirect", None, {}, {},
        flask_exp('    target = request.args.get("next", "/home")\n    return redirect(_safe_redirect_target(target, fallback="/home", own_host=request.host))\n'),
        id="flask-fallback-derived-from-get-default"),
    pytest.param(
        flask_src('    return redirect(request.args.get("next") or "/dash")\n'),
        "redirect", None, {}, {},
        flask_exp('    return redirect(_safe_redirect_target(request.args.get("next") or "/dash", fallback="/dash", own_host=request.host))\n'),
        id="flask-fallback-derived-from-or"),
    pytest.param(
        flask_src('    return redirect(request.args.get("next"))\n'),
        "redirect", None, {"fallback": "/welcome"}, {},
        flask_exp('    return redirect(_safe_redirect_target(request.args.get("next"), fallback="/welcome", own_host=request.host))\n'),
        id="flask-fallback-param"),
    pytest.param(
        flask_src('    target = request.args.get("next", "/home")\n    return redirect(target)\n'),
        "redirect", None, {"fallback": "/other"}, {},
        flask_exp('    target = request.args.get("next", "/home")\n    return redirect(_safe_redirect_target(target, fallback="/other", own_host=request.host))\n'),
        id="flask-fallback-param-beats-derived"),
    pytest.param(
        flask_src('    return redirect(request.args["next"])\n'),
        "redirect", None, {"allowed_hosts": ["Accounts.Example.com", ".partner.example.org"]}, {},
        flask_exp('    return redirect(_safe_redirect_target(request.args["next"], allowed_hosts=("accounts.example.com", ".partner.example.org"), own_host=request.host))\n'),
        id="flask-allowed-hosts-param"),
    pytest.param(
        flask_src('    return redirect(request.args["next"])\n', extra='\nALLOWED_REDIRECT_HOSTS = ("a.example", "b.example")\n'),
        "redirect", None, {}, {},
        flask_exp('    return redirect(_safe_redirect_target(request.args["next"], allowed_hosts=ALLOWED_REDIRECT_HOSTS, own_host=request.host))\n',
                  extra='\nALLOWED_REDIRECT_HOSTS = ("a.example", "b.example")\n'),
        id="flask-allowlist-constant"),
    pytest.param(
        flask_src('    return redirect(request.args["next"])\n'),
        "redirect", None, {"same_origin": False}, {},
        flask_exp('    return redirect(_safe_redirect_target(request.args["next"]))\n'),
        id="flask-same-origin-off"),
    pytest.param(
        "import flask\n\napp = flask.Flask(__name__)\n\n\n@app.route(\"/go\")\ndef go():\n    return flask.redirect(flask.request.args[\"next\"])\n",
        "flask.redirect", None, {}, {},
        build("import flask\n", "app = flask.Flask(__name__)\n\n\n@app.route(\"/go\")\ndef go():\n    return flask.redirect(_safe_redirect_target(flask.request.args[\"next\"], own_host=flask.request.host))\n", HELPER),
        id="flask-module-attribute-form"),
    pytest.param(
        "from flask import Flask, redirect, request as req\n\napp = Flask(__name__)\n\n\n@app.route(\"/go\")\ndef go():\n    return redirect(req.args[\"next\"])\n",
        "redirect", None, {}, {},
        build("from flask import Flask, redirect, request as req\n", "app = Flask(__name__)\n\n\n@app.route(\"/go\")\ndef go():\n    return redirect(_safe_redirect_target(req.args[\"next\"], own_host=req.host))\n", HELPER),
        id="flask-request-alias"),
    pytest.param(
        "from flask import redirect, request\n\n\ndef go(request):\n    return redirect(request.args[\"next\"])\n",
        "redirect", None, {}, {},
        build("from flask import redirect, request\n", "def go(request):\n    return redirect(_safe_redirect_target(request.args[\"next\"]))\n", HELPER),
        id="flask-request-shadowed-by-a-parameter-no-same-origin"),
    pytest.param(
        "from werkzeug.utils import redirect\n\n\ndef go(environ, nxt):\n    return redirect(nxt)\n",
        "redirect", None, {}, {},
        build("from werkzeug.utils import redirect\n", "def go(environ, nxt):\n    return redirect(_safe_redirect_target(nxt))\n", HELPER),
        id="werkzeug-no-request-object-visible"),
    pytest.param(
        flask_src('    nxt = request.args.get("next", "/dashboard")\n    return redirect(nxt, code=303)  # back where the user came from\n'),
        "redirect", None, {}, {},
        flask_exp('    nxt = request.args.get("next", "/dashboard")\n    return redirect(_safe_redirect_target(nxt, fallback="/dashboard", own_host=request.host), code=303)  # back where the user came from\n'),
        id="flask-extra-args-and-comment-preserved"),
    pytest.param(
        flask_src('    return redirect(location=request.args["next"], code=301)\n'),
        "redirect", None, {}, {"arg_index": None, "arg_keyword": "location"},
        flask_exp('    return redirect(location=_safe_redirect_target(request.args["next"], own_host=request.host), code=301)\n'),
        id="flask-location-keyword"),
    pytest.param(
        flask_src('    return redirect(\n        request.args["next"],\n        code=302,\n    )\n'),
        "redirect", None, {}, {},
        flask_exp('    return redirect(\n        _safe_redirect_target(request.args["next"], own_host=request.host),\n        code=302,\n    )\n'),
        id="flask-multiline-call-layout-preserved"),
    pytest.param(
        flask_src('    label = "héllo"; return redirect(request.args["next"])\n'),
        "redirect", None, {}, {},
        flask_exp('    label = "héllo"; return redirect(_safe_redirect_target(request.args["next"], own_host=request.host))\n'),
        id="flask-non-ascii-before-call-on-the-line"),
    pytest.param(
        flask_src("    return redirect(request.args['next'])\n", head="from flask import Flask, redirect, request\n"
                  ).replace('@app.route("/go")', "@app.route('/go')"),
        "redirect", None, {"allowed_hosts": ["a.example"]}, {},
        build(FLASK_HEAD, "app = Flask(__name__)\n\n\n@app.route('/go')\ndef go():\n    return redirect(_safe_redirect_target(request.args['next'], allowed_hosts=('a.example',), own_host=request.host))\n", HELPER),
        id="flask-single-quote-style"),
    pytest.param(
        flask_src('    host = request.args["host"]\n    return redirect("https://" + host)\n', extra='\nALLOWED_HOSTS = {"docs.example.com"}\n'),
        "redirect", None, {}, {},
        flask_exp('    host = request.args["host"]\n    return redirect(_safe_redirect_target("https://" + host, allowed_hosts=ALLOWED_HOSTS, own_host=request.host))\n',
                  extra='\nALLOWED_HOSTS = {"docs.example.com"}\n'),
        id="flask-scheme-plus-host-with-allowlist"),
    pytest.param(
        flask_src('    host = request.args["host"]\n    return redirect(f"https://{host}")\n'),
        "redirect", None, {"allowed_hosts": ["docs.example.com"]}, {},
        flask_exp('    host = request.args["host"]\n    return redirect(_safe_redirect_target(f"https://{host}", allowed_hosts=("docs.example.com",), own_host=request.host))\n'),
        id="flask-fstring-authority-with-param-allowlist"),
    # Django ----------------------------------------------------------------------------------
    pytest.param(
        "from django.http import HttpResponseRedirect\n\n\ndef after_login(request):\n    return HttpResponseRedirect(request.GET.get(\"next\", \"/account/\"))\n",
        "HttpResponseRedirect", None, {}, {},
        build("from django.http import HttpResponseRedirect\n", "def after_login(request):\n    return HttpResponseRedirect(_safe_redirect_target(request.GET.get(\"next\", \"/account/\"), fallback=\"/account/\", own_host=request.get_host()))\n", DJANGO_HELPER),
        id="django-http-response-redirect"),
    pytest.param(
        "from django.http import HttpResponsePermanentRedirect\n\n\ndef moved(request):\n    return HttpResponsePermanentRedirect(request.GET[\"to\"])\n",
        "HttpResponsePermanentRedirect", None, {}, {},
        build("from django.http import HttpResponsePermanentRedirect\n", "def moved(request):\n    return HttpResponsePermanentRedirect(_safe_redirect_target(request.GET[\"to\"], own_host=request.get_host()))\n", DJANGO_HELPER),
        id="django-permanent-redirect"),
    pytest.param(
        "from django.shortcuts import redirect\n\n\ndef shortcut(request):\n    return redirect(request.POST.get(\"next\"))\n",
        "redirect", None, {}, {},
        build("from django.shortcuts import redirect\n", "def shortcut(request):\n    return redirect(_safe_redirect_target(request.POST.get(\"next\"), own_host=request.get_host()))\n", DJANGO_HELPER),
        id="django-shortcuts-redirect"),
    pytest.param(
        "from django.http import HttpResponseRedirect\nfrom django.views import View\n\n\nclass Landing(View):\n    def get(self, *args, **kwargs):\n        return HttpResponseRedirect(self.request.GET.get(\"next\") or \"/\")\n",
        "HttpResponseRedirect", None, {}, {},
        build("from django.http import HttpResponseRedirect\nfrom django.views import View\n", "class Landing(View):\n    def get(self, *args, **kwargs):\n        return HttpResponseRedirect(_safe_redirect_target(self.request.GET.get(\"next\") or \"/\", own_host=self.request.get_host()))\n", DJANGO_HELPER),
        id="django-class-based-view-self-request"),
    pytest.param(
        "from django.http import HttpResponseRedirect\n\n\ndef helper(url):\n    return HttpResponseRedirect(url)\n",
        "HttpResponseRedirect", None, {}, {},
        build("from django.http import HttpResponseRedirect\n", "def helper(url):\n    return HttpResponseRedirect(_safe_redirect_target(url))\n", DJANGO_HELPER),
        id="django-no-request-in-scope"),
    pytest.param(
        "from django.http import HttpResponseRedirect\n\n\ndef v(request):\n    return HttpResponseRedirect(request.GET[\"n\"])\n",
        "HttpResponseRedirect", None, {"allowed_hosts": ["Accounts.Example.com:8443"], "same_origin": False}, {},
        build("from django.http import HttpResponseRedirect\n", "def v(request):\n    return HttpResponseRedirect(_safe_redirect_target(request.GET[\"n\"], allowed_hosts=(\"accounts.example.com:8443\",)))\n", DJANGO_HELPER),
        id="django-allowlist-param-without-same-origin"),
    # aiohttp / Starlette ---------------------------------------------------------------------
    pytest.param(
        "from aiohttp import web\n\n\nasync def go(request):\n    raise web.HTTPFound(location=request.query[\"next\"])\n",
        "web.HTTPFound", None, {}, {"arg_index": None, "arg_keyword": "location"},
        build("from aiohttp import web\n", "async def go(request):\n    raise web.HTTPFound(location=_safe_redirect_target(request.query[\"next\"], own_host=request.host))\n", HELPER),
        id="aiohttp-http-found-keyword"),
    pytest.param(
        "from aiohttp.web import HTTPSeeOther\n\n\nasync def go(request):\n    raise HTTPSeeOther(request.query.get(\"next\", \"/\"))\n",
        "HTTPSeeOther", None, {}, {},
        build("from aiohttp.web import HTTPSeeOther\n", "async def go(request):\n    raise HTTPSeeOther(_safe_redirect_target(request.query.get(\"next\", \"/\"), own_host=request.host))\n", HELPER),
        id="aiohttp-see-other-from-import"),
    pytest.param(
        "from starlette.responses import RedirectResponse\n\n\nasync def go(request):\n    return RedirectResponse(request.query_params[\"next\"], status_code=303)\n",
        "RedirectResponse", None, {}, {},
        build("from starlette.responses import RedirectResponse\n", "async def go(request):\n    return RedirectResponse(_safe_redirect_target(request.query_params[\"next\"], own_host=request.url.netloc), status_code=303)\n", HELPER),
        id="starlette-redirect-response"),
    pytest.param(
        "from fastapi.responses import RedirectResponse\n\n\ndef go(next: str):\n    return RedirectResponse(url=next)\n",
        "RedirectResponse", None, {}, {"arg_index": None, "arg_keyword": "url"},
        build("from fastapi.responses import RedirectResponse\n", "def go(next: str):\n    return RedirectResponse(url=_safe_redirect_target(next))\n", HELPER),
        id="fastapi-redirect-response-no-request"),
]


@pytest.mark.parametrize("source,call,needle,params,kw,expected", EXACT)
def test_exact_output(source, call, needle, params, kw, expected):
    edit = fix(source, call, needle, params, **kw)
    assert edit.new_source == expected
    assert edit.notes and edit.file == "app.py"


def test_helpers_are_stdlib_only_and_django_helper_uses_only_django_native_api():
    tree = ast.parse(HELPER)
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported == {"urllib.parse"} and "pyspector" not in HELPER.replace(op_mod.HELPER_NAME, "")
    dj = ast.parse(DJANGO_HELPER)
    modules = {n.module for n in ast.walk(dj) if isinstance(n, ast.ImportFrom)}
    assert modules == {"django.utils.http"} and "pyspector" not in DJANGO_HELPER.replace(op_mod.HELPER_NAME, "")
    assert "url_has_allowed_host_and_scheme" in DJANGO_HELPER and "is_safe_url" in DJANGO_HELPER


def test_crlf_source_stays_crlf_including_the_helper():
    src = flask_src('    return redirect(request.args["next"])  # keep\n').replace("\n", "\r\n")
    edit = fix(src, "redirect")
    assert "\n" not in edit.new_source.replace("\r\n", "") and "# keep\r\n" in edit.new_source
    assert "_safe_redirect_target(request.args[\"next\"], own_host=request.host)" in edit.new_source


def test_bom_source_keeps_its_bom():
    raw = b"\xef\xbb\xbf" + flask_src('    return redirect(request.args["next"])\n').encode("utf-8")
    edit = fix(raw, "redirect")
    assert edit.encoding == "utf-8-sig" and edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")


def test_helper_is_injected_once_and_idempotently():
    src = flask_src('    return redirect(request.args["next"])\n\n\n@app.route("/two")\ndef two():\n'
                    '    return redirect(request.args["back"])\n')
    first = fix(src, "redirect", 'redirect(request.args["next"])').new_source
    second = fix(first, "redirect", 'redirect(request.args["back"])').new_source
    assert second.count("def _safe_redirect_target(") == 1
    assert second.count("_safe_redirect_target(request.args") == 2 and ast.parse(second)


def test_module_docstring_and_future_import_stay_first():
    src = '"""Doc."""\nfrom __future__ import annotations\n\nfrom flask import redirect, request\n\n\ndef go():\n    return redirect(request.args["n"])\n'
    out = fix(src, "redirect").new_source
    assert out.startswith('"""Doc."""\nfrom __future__ import annotations\n\nfrom flask import redirect, request\n\n\ndef _safe_redirect_target(')


def test_operator_metadata_and_registry_membership():
    op = registry.get(OP)
    assert op is op_mod.OPERATOR and op.id == OP and op.families == ("open-redirect",)
    assert set(op.param_schema["properties"]) == {"allowed_hosts", "same_origin", "fallback"}
    assert op.param_schema["additionalProperties"] is False and op.describe()
    assert OP in registry.ids() and op in registry.for_family("open-redirect")
    assert registry.validate_params(OP, {}) == {"allowed_hosts": [], "same_origin": True}


@pytest.mark.parametrize("params", [
    {"same_origin": "yes"}, {"fallback": ""}, {"fallback": 3}, {"allowed_hosts": "a.example"}, {"allowed_hosts": [3]},
    {"allowed_hosts": [""]}, {"mode": "x"}, {"allowed_hosts": ["a"] * 65}, {"fallback": "/" * 2049},
])
def test_parameters_are_validated_by_the_registry(params):
    with pytest.raises(ParamError):
        registry.validate_params(OP, params)


def test_non_redirect_findings_are_not_this_operators_business():
    ctx = context(flask_src('    return redirect(request.args["n"])\n'), "redirect", family="ssrf")
    assert registry.get(OP).match(ctx) is None


def test_diff_proposed_by_the_engine_is_whole_exact_and_touches_only_the_call_and_the_helper():
    src = dedent('''
        from flask import Flask, redirect, request

        app = Flask(__name__)


        @app.route("/go")
        def go():
            # keep this comment
            nxt = request.args.get("next", "/")  # and this one
            return redirect(nxt)
    ''')
    root = scratch_dir()
    (root / "app.py").write_text(src, encoding="utf-8")
    proposal = FixEngine().propose(root, make(src, "redirect"))
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OP and proposal.files == ["app.py"]
    assert apply_unified_diff(src, proposal.diff) == proposal.new_contents["app.py"].decode()
    removed = [ln for ln in proposal.diff.splitlines() if ln.startswith("-") and not ln.startswith("---")]
    assert removed == ["-    return redirect(nxt)"]
    assert (root / "app.py").read_text(encoding="utf-8") == src


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

def test_refuses_star_args_and_kwargs():
    assert "*args/**kwargs" in refusal(flask_src("    return redirect(*request.args['n'])\n"), "redirect")
    assert "*args/**kwargs" in refusal(flask_src("    return redirect(request.args['n'], **{})\n"), "redirect")


def test_refuses_when_the_target_is_passed_twice():
    assert "passed twice" in refusal(flask_src("    return redirect(request.args['n'], location='/')\n"), "redirect")


def test_refuses_when_there_is_no_target():
    reason = refusal(flask_src("    return redirect(code=302)\n"), "redirect", arg_span=False)
    assert "no redirect target" in reason


def test_refuses_when_the_dangerous_argument_is_not_the_target():
    reason = refusal(flask_src("    return redirect('/x', code=int(request.args['c']))\n"), "redirect",
                     arg_index=None, arg_keyword="code")
    assert "'code'" in reason


def test_refuses_when_the_argument_span_names_another_expression():
    src = flask_src("    return redirect('/x', code=int(request.args['c']))\n")
    ctx = context(src, "redirect")
    other = [i for i, ln in enumerate(src.split("\n"), 1) if "return redirect" in ln][0]
    ctx.descriptor.sink.argument.location = Location(file="app.py", line=other, col=42, end_line=other, end_col=60)
    with pytest.raises(NoSafeFix) as info:
        registry.get(OP).match(ctx)
    assert "not the redirect target" in info.value.reason or "not the" in info.value.reason


def test_refuses_constant_targets():
    assert "constant" in refusal(flask_src("    return redirect('/home')\n"), "redirect")


def test_refuses_when_the_host_is_sealed_by_a_literal():
    reason = refusal(flask_src("    return redirect('https://example.com/' + request.args['p'])\n"), "redirect")
    assert "fixed by a literal" in reason


def test_refuses_when_the_host_is_sealed_through_an_assigned_target():
    reason = refusal(flask_src("    p = request.args['p']\n    t = f'https://example.com/{p}'\n    return redirect(t)\n"),
                     "redirect")
    assert "fixed by a literal" in reason


def test_refuses_scheme_plus_attacker_host_without_an_allowlist():
    reason = refusal(flask_src("    return redirect('https://' + request.args['host'])\n"), "redirect")
    assert "contract cannot be inferred" in reason


def test_refuses_scheme_plus_attacker_host_through_an_assigned_target():
    reason = refusal(flask_src("    t = 'https://' + request.args['host']\n    return redirect(t)\n"), "redirect")
    assert "contract cannot be inferred" in reason


def test_allowlist_makes_scheme_plus_host_fixable():
    out = fix(flask_src("    return redirect('https://' + request.args['host'])\n"), "redirect", None,
              {"allowed_hosts": ["ok.example"]}).new_source
    assert "allowed_hosts=(\"ok.example\",)" in out.replace("'", '"')


def test_refuses_an_already_guarded_target():
    src = flask_src("    return redirect(_safe_redirect_target(request.args['n']))\n")
    assert "already passed through" in refusal(src, "redirect", arg_span=False)


def test_refuses_unsupported_redirect_calls():
    src = "from flask import make_response\n\n\ndef go(n):\n    r = make_response('', 302)\n    return r\n"
    assert "not a supported framework redirect" in refusal(src, "make_response")


@pytest.mark.parametrize("decl,needle_reason", [
    pytest.param('ALLOWED_REDIRECT_HOSTS = load()\n', "not a literal", id="non-literal"),
    pytest.param('ALLOWED_REDIRECT_HOSTS = ["a.example"]\nALLOWED_REDIRECT_HOSTS += ["b.example"]\n', "rebound or extended", id="extended"),
    pytest.param('ALLOWED_REDIRECT_HOSTS = ["https://a.example/x"]\n', "not a bare host name", id="urls"),
    pytest.param('ALLOWED_REDIRECT_HOSTS = []\n', "non-empty", id="empty"),
    pytest.param('ALLOWED_REDIRECT_HOSTS = ["a.example"]\nTRUSTED_HOSTS = ["b.example"]\n', "ambiguous", id="two"),
])
def test_refuses_an_allowlist_constant_it_cannot_use(decl, needle_reason):
    src = flask_src("    return redirect(request.args['n'])\n", extra="\n" + decl)
    assert needle_reason in refusal(src, "redirect")


def test_refuses_an_allowlist_constant_defined_after_a_module_level_redirect():
    src = "from flask import redirect, request\n\nresponse = redirect(request.args['n'])\n\nALLOWED_HOSTS = {'a.example'}\n"
    assert "defined after the call" in refusal(src, "redirect")


def test_django_refuses_suffix_entries_because_its_check_compares_hosts_exactly():
    src = "from django.http import HttpResponseRedirect\n\n\ndef v(request):\n    return HttpResponseRedirect(request.GET['n'])\n"
    assert "exactly" in refusal(src, "HttpResponseRedirect", None, {"allowed_hosts": [".example.com"]})
    src2 = ("from django.http import HttpResponseRedirect\n\nALLOWED_HOSTS = {'.example.com'}\n\n\ndef v(request):\n"
            "    return HttpResponseRedirect(request.GET['n'])\n")
    assert "not a bare host name" in refusal(src2, "HttpResponseRedirect")


@pytest.mark.parametrize("fallback", ["//evil.com", "http://evil.com", "/\\evil.com", "relative", "/a\nb", "/a\tb", "/\x00"])
def test_refuses_an_unusable_fallback(fallback):
    assert "not a same-site path" in refusal(flask_src("    return redirect(request.args['n'])\n"), "redirect", None,
                                            {"fallback": fallback})


@pytest.mark.parametrize("fallback", ["/", "/home", "/a/b?x=1", "/ünï"])
def test_accepts_same_site_fallbacks(fallback):
    out = fix(flask_src("    return redirect(request.args['n'])\n"), "redirect", None, {"fallback": fallback}).new_source
    assert "_safe_redirect_target(request.args['n']" in out


def test_unsafe_default_in_the_code_is_not_used_as_the_fallback():
    src = flask_src('    t = request.args.get("next", "//evil.example")\n    return redirect(t)\n')
    out = fix(src, "redirect").new_source
    assert "fallback=" not in out.split("def go")[1]


@pytest.mark.parametrize("host", ["http://evil", "a b", "a/b", "-x", "a:b"])
def test_malformed_allowed_hosts_entries_refuse(host):
    assert "not a bare host name" in refusal(flask_src("    return redirect(request.args['n'])\n"), "redirect", None,
                                            {"allowed_hosts": [host]})


def test_refuses_a_conflicting_helper_definition():
    src = flask_src("    return redirect(request.args['n'])\n", extra="\n\ndef _safe_redirect_target(t):\n    return t\n")
    assert "already defined differently" in refusal(src, "redirect", "return redirect(request")


def test_refuses_mixing_the_two_helper_variants_in_one_module():
    src = ("from django.http import HttpResponseRedirect\nfrom flask import redirect, request\n\n\ndef a(request):\n"
           "    return HttpResponseRedirect(request.GET['n'])\n\n\ndef b():\n    return redirect(request.args['n'])\n")
    first = fix(src, "HttpResponseRedirect").new_source
    assert "already defined differently" in refusal(first, "redirect", "return redirect(request")


def test_engine_reports_the_refusal_and_never_writes(tmp_path):
    src = flask_src("    return redirect('https://' + request.args['host'])\n")
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    result = FixEngine().propose(tmp_path, make(src, "redirect"))
    assert isinstance(result, NoSafeFix) and result.operator == OP and "contract cannot be inferred" in result.reason
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == src


# --------------------------------------------------------------------------------------------
# behaviour of the injected helpers
# --------------------------------------------------------------------------------------------

def load(source: str) -> Dict[str, Any]:
    ns: Dict[str, Any] = {"__name__": "case"}
    exec(compile(source, "case.py", "exec"), ns)
    return ns


OWN = "app.example:8000"
HOSTS = ("accounts.example.com", ".partner.example.org")

PASS_THROUGH = [
    "/dashboard", "/", "/a/b?x=1#f", "dashboard", "?page=2", "#top", "../up", "/path/with:colon", "/ünïcode",
    "/search?q=http://evil.com", "/redirect?to=//evil.com", "http://app.example:8000/x", "HTTPS://APP.EXAMPLE:8000/",
    "https://accounts.example.com/welcome", "https://a.partner.example.org/x", "//accounts.example.com/x",
    "https://accounts.example.com:443/x", "https://x.y.partner.example.org/",
]
REFUSED = [
    "//evil.com", "///evil.com", "////evil.com", "/\\evil.com", "\\\\evil.com", "\\/evil.com", "http:evil.com",
    "https:evil.com", "https:/evil.com", "javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,x",
    "vbscript:x", "http://evil.com", "https://evil.com@accounts.example.com", "http://accounts.example.com@evil.com/",
    "http://accounts.example.com.evil.com/", "http://evilaccounts.example.com/", "http://evil.com#.accounts.example.com",
    "http://evil.com/?.accounts.example.com", "https://partner.example.org/", "https://xpartner.example.org",
    "http://app.example:8001/", "http://app.example/", "/\t/evil.com", "/\n/evil.com", "/\r\nSet-Cookie: x=1",
    "\t//evil.com", " //evil.com", "//evil.com ", "\x00//evil.com", "http://evil.com\\.accounts.example.com",
    "http://[::1]/", "http://accounts.example.com:99999/", "ftp://accounts.example.com/",
    "http://accounts.example.com:abc/", "http://accounts。example。com/", "mailto:a@b.c", "tel:123", "file:///etc/passwd",
    "", None, 42, b"/x", ["/x"], "http://", "http:///evil.com", "//", "/\\", "http://app.example:8000@evil.com/",
]


@pytest.fixture(scope="module")
def generic_helper():
    src = flask_src('    return redirect(request.args["n"])\n')
    return load(fix(src, "redirect").new_source)["_safe_redirect_target"]


@pytest.fixture(scope="module")
def django_helper():
    pytest.importorskip("django")
    src = "from django.http import HttpResponseRedirect\n\n\ndef v(request):\n    return HttpResponseRedirect(request.GET['n'])\n"
    return load(fix(src, "HttpResponseRedirect").new_source)["_safe_redirect_target"]


@pytest.mark.parametrize("target", PASS_THROUGH)
def test_generic_helper_lets_same_site_and_allowlisted_targets_through_unchanged(generic_helper, target):
    assert generic_helper(target, fallback="/fb", allowed_hosts=HOSTS, own_host=OWN) == target


@pytest.mark.parametrize("target", REFUSED, ids=[repr(t)[:40] for t in REFUSED])
def test_generic_helper_replaces_everything_else_with_the_fallback(generic_helper, target):
    assert generic_helper(target, fallback="/fb", allowed_hosts=HOSTS, own_host=OWN) == "/fb"


def test_generic_helper_without_policy_arguments_allows_only_relative_targets(generic_helper):
    assert generic_helper("/x") == "/x" and generic_helper("http://app.example/x") == "/"
    assert generic_helper("https://accounts.example.com/") == "/" and generic_helper("//evil.com") == "/"


def test_generic_helper_own_host_comparison_is_exact_including_port(generic_helper):
    assert generic_helper("http://app.example:8000/", own_host="app.example:8000") == "http://app.example:8000/"
    assert generic_helper("http://app.example:8000/", own_host="app.example") == "/"
    assert generic_helper("http://app.example/", own_host="app.example") == "http://app.example/"


DJANGO_STRICTER = ("HTTPS://APP.EXAMPLE:8000/", "https://accounts.example.com:443/x")      # exact, case-sensitive netlocs


@pytest.mark.parametrize("target", [t for t in PASS_THROUGH if not t.startswith("https://a.") and ".partner" not in t
                                    and "x.y" not in t and t not in DJANGO_STRICTER])
def test_django_helper_lets_the_same_targets_through(django_helper, target):
    assert django_helper(target, fallback="/fb", allowed_hosts=("accounts.example.com",), own_host=OWN) == target


@pytest.mark.parametrize("target", [t for t in REFUSED if not (isinstance(t, str) and "partner" in t)],
                         ids=[repr(t)[:40] for t in REFUSED if not (isinstance(t, str) and "partner" in t)])
def test_django_helper_replaces_everything_else_with_the_fallback(django_helper, target):
    assert django_helper(target, fallback="/fb", allowed_hosts=("accounts.example.com",), own_host=OWN) == "/fb"


@pytest.mark.parametrize("target", DJANGO_STRICTER)
def test_django_helper_is_exact_about_netlocs_so_it_errs_on_the_safe_side(django_helper, target):
    assert django_helper(target, fallback="/fb", allowed_hosts=("accounts.example.com",), own_host=OWN) == "/fb"


def test_django_helper_does_not_widen_the_policy_when_no_hosts_are_given(django_helper):
    assert django_helper("/x") == "/x" and django_helper("http://app.example/x") == "/"


# -- real handlers: original vs fixed ---------------------------------------------------------

FLASK_APP = dedent('''
    from flask import Flask, redirect, request

    app = Flask(__name__)


    @app.route("/go")
    def go():
        target = request.args.get("next", "/home")
        return redirect(target)
''')


def flask_pair():
    pytest.importorskip("flask")
    root = scratch_dir()
    (root / "app.py").write_text(FLASK_APP, encoding="utf-8")
    desc = make(FLASK_APP, "redirect")
    proposal = FixEngine().propose(root, desc)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    return load(FLASK_APP)["app"], load(proposal.new_contents["app.py"].decode())["app"]


def location(app, value: Optional[str], **extra: str) -> Any:
    query = dict(extra)
    if value is not None:
        query["next"] = value
    response = app.test_client().get("/go", query_string=query)
    return response.status_code, response.headers.get("Location")


@pytest.mark.parametrize("value", [None, "/dashboard", "/a?b=1#c", "http://localhost/own-origin", "relative/path"])
def test_flask_benign_redirects_are_identical(value):
    original, patched = flask_pair()
    assert location(patched, value) == location(original, value)


@pytest.mark.parametrize("value", ["https://evil.example/x", "//evil.example/x", "///evil.example", "/\\evil.example",
                                   "http:evil.example", "javascript:alert(1)", "http://localhost@evil.example/",
                                   "http://localhost.evil.example/"])
def test_flask_off_site_targets_no_longer_reach_the_location_header(value):
    original, patched = flask_pair()
    status, loc = location(original, value)
    assert status == 302 and loc is not None and ("evil" in loc or loc.startswith("javascript:"))
    status, loc = location(patched, value)
    assert status == 302 and loc == "/home"                 # the code's own default, derived from the source


def test_flask_header_splitting_attempt_is_neutralised():
    original, patched = flask_pair()
    status, loc = location(patched, "/x\r\nSet-Cookie: pwned=1")
    assert status == 302 and loc == "/home"


AIOHTTP_APP = "from aiohttp import web\n\n\nasync def go(request):\n    raise web.HTTPFound(location=request.query.get('next', '/'))\n"


def _run_aiohttp(source: str, value: Optional[str]) -> Optional[str]:
    ns = load(source)
    request = types.SimpleNamespace(query={} if value is None else {"next": value}, host="app.example:8000")
    try:
        asyncio.run(ns["go"](request))
    except Exception as exc:  # web.HTTPFound is an exception
        return getattr(exc, "location", None) and str(exc.location)
    return None


@pytest.mark.parametrize("value,expected", [(None, "/"), ("/ok", "/ok"), ("http://app.example:8000/p", "http://app.example:8000/p"),
                                            ("https://evil.example/", "/"), ("//evil.example", "/"), ("/\\evil.example", "/")])
def test_aiohttp_handler_original_vs_fixed(value, expected):
    pytest.importorskip("aiohttp")
    patched_src = fix(AIOHTTP_APP, "web.HTTPFound", None, {}, arg_index=None, arg_keyword="location").new_source
    assert _run_aiohttp(patched_src, value) == expected
    if value not in (None, "/ok") and expected == "/":
        assert _run_aiohttp(AIOHTTP_APP, value) == value          # the original redirected off-site


STARLETTE_APP = ("from starlette.responses import RedirectResponse\n\n\nasync def go(request):\n"
                 "    return RedirectResponse(request.query_params.get('next', '/'), status_code=303)\n")


@pytest.mark.parametrize("value,expected", [(None, "/"), ("/ok", "/ok"), ("http://app.example:8000/p", "http://app.example:8000/p"),
                                            ("https://evil.example/", "/"), ("//evil.example", "/")])
def test_starlette_handler_original_vs_fixed(value, expected):
    pytest.importorskip("starlette")
    patched = load(fix(STARLETTE_APP, "RedirectResponse").new_source)
    original = load(STARLETTE_APP)
    request = types.SimpleNamespace(query_params={} if value is None else {"next": value},
                                    url=types.SimpleNamespace(netloc="app.example:8000"))
    response = asyncio.run(patched["go"](request))
    assert response.status_code == 303 and response.headers["location"] == expected
    if expected == "/" and value is not None:
        assert asyncio.run(original["go"](request)).headers["location"] == value


DJANGO_SCRIPT = r'''
import json, sys, types
import django
from django.conf import settings
stub = types.ModuleType("urlconf_stub")
stub.urlpatterns = []
sys.modules["urlconf_stub"] = stub
settings.configure(ALLOWED_HOSTS=["testserver", "app.example"], SECRET_KEY="x", DEFAULT_CHARSET="utf-8",
                   ROOT_URLCONF="urlconf_stub")
django.setup()
from django.test import RequestFactory
ns = {"__name__": "views"}
exec(compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec"), ns)
rf = RequestFactory()
values = json.loads(sys.argv[2])
out = {}
for name, method in (("after_login", "get"), ("moved", "get"), ("shortcut", "post")):
    out[name] = []
    for value in values:
        data = {} if value is None else ({"to": value} if name == "moved" else {"next": value})
        request = getattr(rf, method)("/x", data, HTTP_HOST="app.example")
        try:
            response = ns[name](request)
            out[name].append([response.status_code, response["Location"]])
        except Exception as exc:
            out[name].append([type(exc).__name__])
print(json.dumps(out))
'''

DJANGO_VIEWS = '''from django.http import HttpResponsePermanentRedirect, HttpResponseRedirect
from django.shortcuts import redirect


def after_login(request):
    return HttpResponseRedirect(request.GET.get("next", "/account/"))


def moved(request):
    return HttpResponsePermanentRedirect(request.GET.get("to") or "/")


def shortcut(request):
    return redirect(request.POST.get("next") or "/")
'''


def test_django_views_original_vs_fixed_in_a_real_django_process():
    pytest.importorskip("django")
    root = scratch_dir()
    (root / "views.py").write_text(DJANGO_VIEWS, encoding="utf-8")
    patched = DJANGO_VIEWS
    for fn, call, needle in (("after_login", "HttpResponseRedirect", "HttpResponseRedirect(request.GET.get"),
                             ("moved", "HttpResponsePermanentRedirect", "HttpResponsePermanentRedirect(request"),
                             ("shortcut", "redirect", "return redirect(")):
        ctx_root = scratch_dir()
        (ctx_root / "app.py").write_text(patched, encoding="utf-8")
        ctx = build_context(ctx_root, make(patched, call, needle))
        op = registry.get(OP)
        patched = op.apply(op.match(ctx), registry.validate_params(OP, {})).new_source
    (root / "patched.py").write_text(patched, encoding="utf-8")
    values = [None, "/dash", "http://app.example/own", "https://evil.example/x", "//evil.example", "///evil.example",
              "/\\evil.example", "http:evil.example", "javascript:alert(1)", "/ok?x=1"]

    def run(path: str) -> Dict[str, Any]:
        proc = run_python(DJANGO_SCRIPT, root, str(root / path), json.dumps(values))
        assert proc.returncode == 0, proc.stderr[-2000:]
        return json.loads(proc.stdout.strip().splitlines()[-1])

    original, fixed = run("views.py"), run("patched.py")
    for view in ("after_login", "moved", "shortcut"):
        for value, before, after in zip(values, original[view], fixed[view]):
            if value in (None, "/dash", "http://app.example/own", "/ok?x=1"):
                assert after == before or (value is None and view == "after_login"), (view, value, before, after)
            else:
                assert len(after) == 2 and after[1] in ("/", "/account/"), (view, value, before, after)
    # the original really did send visitors off-site
    assert original["after_login"][3][1] == "https://evil.example/x"
    assert fixed["after_login"][3][1] == "/account/"                # derived from the code's own default


# --------------------------------------------------------------------------------------------
# real-looking projects
# --------------------------------------------------------------------------------------------

FLASK_PROJECT = FIXTURES / "redirect_policy" / "flask_project"
DJANGO_PROJECT = FIXTURES / "redirect_policy" / "django_project"


def project_proposal(tmp_path: Path, project: Path, rel: str, needle: str, call: str, **kw: Any):
    root = tmp_path / "proj"
    if not root.exists():
        shutil.copytree(project, root)
    src = (root / rel).read_text(encoding="utf-8")
    desc = make(src, call, needle, **kw)
    desc.file_path = rel
    desc.sink.location = Location(file=rel, line=desc.sink.location.line, col=desc.sink.location.col,
                                  end_line=desc.sink.location.end_line, end_col=desc.sink.location.end_col)
    return root, src, FixEngine().propose(root, desc)


def test_flask_project_login_redirect_uses_the_visible_allowlist_and_its_own_default(tmp_path):
    root, src, proposal = project_proposal(tmp_path, FLASK_PROJECT, "app.py", "return redirect(nxt, code=303)", "redirect")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    new = proposal.new_contents["app.py"].decode("utf-8")
    assert ('    return redirect(_safe_redirect_target(nxt, fallback="/dashboard", '
            'allowed_hosts=ALLOWED_REDIRECT_HOSTS, own_host=request.host), code=303)  # back where the user came from\n') in new
    assert apply_unified_diff(src, proposal.diff) == new
    removed = [ln for ln in proposal.diff.splitlines() if ln.startswith("-") and not ln.startswith("---")]
    assert len(removed) == 1
    assert new.startswith('"""Login flow')


def test_flask_project_logout_or_default(tmp_path):
    root, src, proposal = project_proposal(tmp_path, FLASK_PROJECT, "app.py", 'return redirect(request.args.get("return_to") or "/")',
                                           "redirect")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    new = proposal.new_contents["app.py"].decode("utf-8")
    assert 'redirect(_safe_redirect_target(request.args.get("return_to") or "/", allowed_hosts=ALLOWED_REDIRECT_HOSTS, own_host=request.host))' in new


def test_flask_project_internal_url_for_redirect_is_not_attacker_controlled_but_still_a_valid_target(tmp_path):
    # a redirect of a framework-built URL has no tainted part: the operator still produces a (harmless) guard
    root, src, proposal = project_proposal(tmp_path, FLASK_PROJECT, "app.py", 'return redirect(url_for("login"))',
                                           "redirect")
    assert isinstance(proposal, FixProposal) and "_safe_redirect_target(url_for(\"login\")" in proposal.diff


def test_flask_project_scheme_plus_host_with_a_literal_path_suffix_uses_the_allowlist(tmp_path):
    root, src, proposal = project_proposal(tmp_path, FLASK_PROJECT, "app.py", 'return redirect("https://" + host + "/welcome")',
                                           "redirect")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert 'redirect(_safe_redirect_target("https://" + host + "/welcome", allowed_hosts=ALLOWED_REDIRECT_HOSTS' in proposal.diff


def test_flask_project_fixed_module_imports_and_runs(tmp_path):
    pytest.importorskip("flask")
    root, src, proposal = project_proposal(tmp_path, FLASK_PROJECT, "app.py", 'return redirect(request.args.get("return_to") or "/")',
                                           "redirect")
    ns = load(proposal.new_contents["app.py"].decode("utf-8"))
    client = ns["app"].test_client()
    assert client.get("/logout?return_to=//evil.example").headers["Location"] == "/"
    assert client.get("/logout?return_to=https://accounts.example.com/x").headers["Location"] == "https://accounts.example.com/x"
    assert client.get("/logout?return_to=https://sub.partner.example.org/x").headers["Location"] == "https://sub.partner.example.org/x"
    assert client.get("/logout?return_to=/inbox").headers["Location"] == "/inbox"


def test_django_project_views(tmp_path):
    root, src, proposal = project_proposal(tmp_path, DJANGO_PROJECT, "views.py", "return HttpResponseRedirect(request.GET.get(\"next\", \"/account/\"))",
                                           "HttpResponseRedirect")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert ('return HttpResponseRedirect(_safe_redirect_target(request.GET.get("next", "/account/"), '
            'fallback="/account/", own_host=request.get_host()))') in proposal.diff
    assert "url_has_allowed_host_and_scheme" in proposal.diff


def test_django_project_class_based_view(tmp_path):
    root, src, proposal = project_proposal(tmp_path, DJANGO_PROJECT, "views.py",
                                           'return HttpResponseRedirect(self.request.GET.get("next") or "/")', "HttpResponseRedirect")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert 'own_host=request.get_host()' in proposal.diff      # the view's own ``request`` parameter wins


# --------------------------------------------------------------------------------------------
# the real scanner's descriptors drive the operator
# --------------------------------------------------------------------------------------------

def scan_descriptors(root: Path):
    import warnings

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules
    from pyspector.findings import enrich

    files = []
    for p in sorted(root.rglob("*.py")):
        code = p.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files.append({"file_path": str(p.relative_to(root)), "content": code, "ast_json": ast_json})
    issues = list(run_scan(str(root), get_default_rules(), {"exclude": []}, files))
    return [(i, d) for i, d in zip(issues, enrich.descriptors_from_issues(issues, str(root)))
            if d.family == "open-redirect" and d.classification == "causal"]


FLASK_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "apps" / "flask"


def test_real_scanner_finding_is_fixed(tmp_path_factory):
    root = tmp_path_factory.mktemp("scan") / "proj"          # not under tests/fixtures, not named test_*
    shutil.copytree(FLASK_FIXTURES / "fix_redirect_next", root)
    found = scan_descriptors(root)
    assert found, "the scanner reported no open-redirect finding"
    issue, descriptor = found[0]
    if getattr(issue, "semantic_json", None) is None:
        pytest.skip("this build of the Rust core does not emit semantic_json")
    proposal = FixEngine().propose(root, descriptor)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OP
    assert "return redirect(_safe_redirect_target(target, own_host=request.host))" in proposal.diff


def test_real_scanner_scheme_plus_host_without_allowlist_is_refused(tmp_path_factory):
    root = tmp_path_factory.mktemp("scan") / "proj"
    shutil.copytree(FLASK_FIXTURES / "fix_redirect_authority", root)
    found = scan_descriptors(root)
    assert found
    result = FixEngine().propose(root, found[0][1])
    assert isinstance(result, NoSafeFix) and "contract cannot be inferred" in result.reason


def test_real_scanner_scheme_plus_host_with_allowlist_is_fixed(tmp_path_factory):
    root = tmp_path_factory.mktemp("scan") / "proj"
    shutil.copytree(FLASK_FIXTURES / "fix_redirect_allowlist", root)
    found = scan_descriptors(root)
    assert found
    proposal = FixEngine().propose(root, found[0][1])
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert "allowed_hosts=ALLOWED_REDIRECT_HOSTS" in proposal.diff
