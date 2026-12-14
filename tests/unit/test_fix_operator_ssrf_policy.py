"""Tests for the ``ssrf-destination-policy`` operator.

* exact output for many real-looking call shapes (formatting, comments, multi-line calls, quote style, non-ASCII
  source, CRLF/BOM preserved, helpers injected once and idempotently, never ``import pyspector``);
* refusals: every shape whose redirect/host contract cannot be reproduced safely;
* REAL behaviour by executing original vs fixed code: benign public fetches are identical, malicious destinations
  (cloud metadata, loopback, private, numeric IP spellings, mapped IPv6, internal names, credentials, odd schemes,
  redirects to any of those) are blocked before a connection is made, an allowlist works against real loopback
  servers, ``redirects='disable'`` never follows;
* the real scanner's descriptors drive the operator through ``FixEngine``.
"""
from __future__ import annotations

import ast
import email.message
import http.server
import io
import ipaddress
import shutil
import socket
import threading
import tokenize
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

requests = pytest.importorskip("requests")

from pyspector.fix import registry
from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators import ssrf_policy as op_mod
from pyspector.fix.operators.base import Edit, NoSafeFix, build_context
from pyspector.fix.registry import ParamError
from pyspector.findings.model import Location
from test_fix_support import (
    FIXTURES,
    apply_unified_diff,
    dedent,
    line_of,
    make_descriptor,
    scratch_dir,
)

OP = "ssrf-destination-policy"
SAFE, GUARD, URLOPEN = op_mod.HELPER_SOURCE, op_mod.GUARD_SOURCE, op_mod.URLOPEN_SOURCE
PINNED = op_mod.PINNED_SOURCE
PINNED_HTTPX = op_mod.PINNED_HTTPX_SOURCE
HOOK = '{"response": _outbound_redirect_guard()}'


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def _tail(func: ast.AST) -> str:
    return func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")


def _call_node(text: str, line: int, call: str, nth: int = 0) -> ast.Call:
    """The ``nth`` call on ``line`` whose callee ends with the last segment of ``call`` (outermost first)."""
    last = call.rsplit(".", 1)[-1]
    tree = ast.parse(text)
    calls = sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line and _tail(n.func) == last),
                   key=lambda n: (n.col_offset, -n.end_col_offset))
    return calls[nth]


def make(source: Any, call: str, needle: Optional[str] = None, *, nth: int = 0, arg_index: Optional[int] = 0,
         arg_keyword: Optional[str] = None, family: str = "ssrf", arg_span: bool = True):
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
    """Run the operator; ``NoSafeFix`` propagates; asserts postconditions, parse validity, no pyspector import."""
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
    """Expected file: the import block, then the injected helpers (two blank lines apart), then the rest."""
    return head + "\n\n" + "\n\n\n".join(h.rstrip("\n") for h in helpers) + "\n\n\n" + tail


def refusal(source: Any, call: str, needle: Optional[str] = None, params: Optional[Dict[str, Any]] = None,
            **kw: Any) -> str:
    with pytest.raises(NoSafeFix) as info:
        fix(source, call, needle, params, **kw)
    return info.value.reason


# --------------------------------------------------------------------------------------------
# exact output
# --------------------------------------------------------------------------------------------

REQ = "import requests\n"

EXACT = [
    pytest.param(
        "import requests\n\n\ndef fetch(url):\n    return requests.get(url, timeout=3).text\n",
        "requests.get", None, {}, {},
        build(REQ, 'def fetch(url):\n    return _public_http().get(url, timeout=3).text\n',
              PINNED),
        id="requests-get-hook-appended"),
    pytest.param(
        "import requests\n\n\ndef push(url, body):\n    return requests.post(url, data=body)\n",
        "requests.post", None, {}, {},
        build(REQ, 'def push(url, body):\n    return _public_http().post(url, data=body)\n',
              PINNED),
        id="requests-post"),
    pytest.param(
        "import requests\n\n\ndef fetch(url):\n    return requests.get(url=url)\n",
        "requests.get", None, {}, {"arg_index": None, "arg_keyword": "url"},
        build(REQ, 'def fetch(url):\n    return _public_http().get(url=url)\n', PINNED),
        id="requests-url-keyword"),
    pytest.param(
        'import requests\n\n\ndef fetch(url):\n    return requests.request("GET", url, timeout=2)\n',
        "requests.request", None, {}, {"arg_index": 1},
        build(REQ, 'def fetch(url):\n    return _public_http().request("GET", url, timeout=2)\n',
              PINNED),
        id="requests-request-url-is-second"),
    pytest.param(
        "import requests\n\n\ndef fetch(url):\n    return requests.get(url, allow_redirects=False)\n",
        "requests.get", None, {}, {},
        build(REQ, "def fetch(url):\n    return _public_http().get(url, allow_redirects=False)\n", PINNED),
        id="requests-no-redirects-no-guard"),
    pytest.param(
        "import requests\n\n\ndef fetch(url):\n    return requests.head(url)\n",
        "requests.head", None, {}, {},
        build(REQ, "def fetch(url):\n    return _public_http().head(url)\n", PINNED),
        id="requests-head-does-not-follow-by-default"),
    pytest.param(
        "from requests import get\n\n\ndef f(u):\n    return get(u)\n",
        "get", None, {}, {},
        build("from requests import get\n", "def f(u):\n    return _public_http().get(u)\n", PINNED),
        id="requests-from-import"),
    pytest.param(
        "import requests as rq\n\n\ndef f(u):\n    return rq.get(u)\n",
        "rq.get", None, {}, {},
        build("import requests as rq\n", "def f(u):\n    return _public_http().get(u)\n", PINNED),
        id="requests-aliased-module"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(\n        u,\n        timeout=3,\n    )\n",
        "requests.get", None, {}, {},
        build(REQ, "def f(u):\n    return _public_http().get(\n        u,\n        timeout=3,\n"
                   "    )\n", PINNED),
        id="requests-multiline-trailing-comma"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(\n        u,\n        timeout=3\n    )\n",
        "requests.get", None, {}, {},
        build(REQ, "def f(u):\n    return _public_http().get(\n        u,\n        timeout=3\n    )\n", PINNED),
        id="requests-multiline-no-trailing-comma"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(\n        u,\n    )\n",
        "requests.get", None, {}, {},
        build(REQ, "def f(u):\n    return _public_http().get(\n        u,\n"
                   "    )\n", PINNED),
        id="requests-multiline-single-argument"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    r = requests.get(u)  # fetch it\n    return r\n",
        "requests.get", None, {}, {},
        build(REQ, "def f(u):\n    r = _public_http().get(u)  # fetch it\n    return r\n",
              PINNED),
        id="requests-trailing-comment-preserved"),
    pytest.param(
        "import requests\n\n\nclass Fetcher:\n    async def go(self, u):\n        return requests.get(u)\n",
        "requests.get", None, {}, {},
        build(REQ, "class Fetcher:\n    async def go(self, u):\n        return _public_http().get(u)\n",
              PINNED),
        id="requests-in-async-method"),
    pytest.param(
        "import requests\n\n\ndef f(host):\n    return requests.get('http://' + host)\n",
        "requests.get", None, {"allowed_hosts": ["Api.Example.com"]}, {},
        build(REQ, "def f(host):\n    return requests.get(_safe_outbound_url('http://' + host, "
                   "allowed_hosts=('api.example.com',)), hooks={'response': "
                   "_outbound_redirect_guard(allowed_hosts=('api.example.com',))})\n", SAFE, GUARD),
        id="requests-allowed-hosts-param-single-quote-style"),
    pytest.param(
        'import requests\n\nALLOWED_HOSTS = {"a.example", "b.example"}\n\n\ndef f(u):\n    return requests.get(u)\n',
        "requests.get", None, {}, {},
        build(REQ, 'ALLOWED_HOSTS = {"a.example", "b.example"}\n\n\ndef f(u):\n    return requests.get('
                   '_safe_outbound_url(u, allowed_hosts=ALLOWED_HOSTS), hooks={"response": '
                   '_outbound_redirect_guard(allowed_hosts=ALLOWED_HOSTS)})\n', SAFE, GUARD),
        id="requests-allowlist-constant"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(u)\n",
        "requests.get", None, {"schemes": ["https"], "allowed_hosts": ["a.example", "b.example:8443", ".c.example"]}, {},
        build(REQ, 'def f(u):\n    return requests.get(_safe_outbound_url(u, allowed_hosts=("a.example", '
                   '"b.example:8443", ".c.example"), schemes=("https",)), hooks={"response": '
                   '_outbound_redirect_guard(allowed_hosts=("a.example", "b.example:8443", ".c.example"), '
                   'schemes=("https",))})\n', SAFE, GUARD),
        id="requests-schemes-and-hosts-params"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(u, allow_redirects=True)\n",
        "requests.get", None, {"redirects": "disable"}, {},
        build(REQ, "def f(u):\n    return _public_http().get(u, allow_redirects=False)\n", PINNED),
        id="requests-redirects-disabled-replaces-true"),
    pytest.param(
        "import requests\n\n\ndef f(u):\n    return requests.get(u, timeout=1)\n",
        "requests.get", None, {"redirects": "disable"}, {},
        build(REQ, "def f(u):\n    return _public_http().get(u, timeout=1, allow_redirects=False)\n", PINNED),
        id="requests-redirects-disabled-appended"),
    pytest.param(
        'import requests\n\n\ndef f(u):\n    label = "héllo"; r = requests.get(u)\n    return label, r\n',
        "requests.get", None, {}, {},
        build(REQ, 'def f(u):\n    label = "héllo"; r = _public_http().get(u)\n    return label, r\n',
              PINNED),
        id="requests-non-ascii-before-call-on-the-line"),
    pytest.param(
        "import requests\n\n\ndef f(host):\n    return requests.get(f\"http://{host}/health\")\n",
        "requests.get", None, {}, {},
        build(REQ, 'def f(host):\n    return _public_http().get(f"http://{host}/health")\n',
              PINNED),
        id="requests-fstring-authority"),
    pytest.param(
        'import requests\n\n\ndef f(host):\n    url = "https://" + host\n    return requests.get(url)\n',
        "requests.get", None, {}, {},
        build(REQ, 'def f(host):\n    url = "https://" + host\n    return _public_http().get(url)\n',
              PINNED),
        id="requests-url-resolved-through-assignment"),
    # urllib -------------------------------------------------------------------------------
    pytest.param(
        "import urllib.request\n\n\ndef f(url):\n    return urllib.request.urlopen(url, timeout=3).read()\n",
        "urllib.request.urlopen", None, {}, {},
        build("import urllib.request\n", "def f(url):\n    return _safe_urlopen(url, timeout=3).read()\n", SAFE, URLOPEN),
        id="urlopen-qualified"),
    pytest.param(
        'from urllib.request import urlopen\n\n\ndef f(host):\n    return urlopen("http://" + host)\n',
        "urlopen", None, {}, {},
        build("from urllib.request import urlopen\n", 'def f(host):\n    return _safe_urlopen("http://" + host)\n',
              SAFE, URLOPEN),
        id="urlopen-from-import-authority"),
    pytest.param(
        "import urllib.request\n\n\ndef f(url, ctx):\n    return urllib.request.urlopen(url, None, 5, context=ctx)\n",
        "urllib.request.urlopen", None, {}, {},
        build("import urllib.request\n", "def f(url, ctx):\n    return _safe_urlopen(url, None, 5, context=ctx)\n",
              SAFE, URLOPEN),
        id="urlopen-positional-timeout-and-context"),
    pytest.param(
        "import urllib.request\n\n\ndef f(url):\n    return urllib.request.urlopen(url)\n",
        "urllib.request.urlopen", None, {"redirects": "disable"}, {},
        build("import urllib.request\n", "def f(url):\n    return _safe_urlopen(url, follow_redirects=False)\n",
              SAFE, URLOPEN),
        id="urlopen-redirects-disabled"),
    pytest.param(
        "import urllib.request\n\nALLOWED_HOSTS = ('a.example',)\n\n\ndef f(url):\n    return urllib.request.urlopen(url, timeout=3)\n",
        "urllib.request.urlopen", None, {"schemes": ["https"]}, {},
        build("import urllib.request\n", "ALLOWED_HOSTS = ('a.example',)\n\n\ndef f(url):\n    return "
                                          "_safe_urlopen(url, timeout=3, allowed_hosts=ALLOWED_HOSTS, schemes=('https',))\n",
              SAFE, URLOPEN),
        id="urlopen-allowlist-constant-and-schemes"),
    # httpx ---------------------------------------------------------------------------------
    pytest.param(
        "import httpx\n\n\ndef f(url):\n    return httpx.get(url, timeout=3)\n",
        "httpx.get", None, {}, {},
        build("import httpx\n", "def f(url):\n    return httpx.get(_safe_outbound_url(url), timeout=3)\n", SAFE),
        id="httpx-get"),
    pytest.param(
        'import httpx\n\n\ndef f(url):\n    return httpx.request("GET", url, follow_redirects=False)\n',
        "httpx.request", None, {}, {"arg_index": 1},
        build("import httpx\n", 'def f(url):\n    return httpx.request("GET", _safe_outbound_url(url), follow_redirects=False)\n', SAFE),
        id="httpx-request-explicit-no-redirects"),
    pytest.param(
        'import httpx\n\n\ndef f(url):\n    with httpx.stream("GET", url) as r:\n        return r.read()\n',
        "httpx.stream", None, {}, {"arg_index": 1},
        build("import httpx\n", 'def f(url):\n    with httpx.stream("GET", _safe_outbound_url(url)) as r:\n        return r.read()\n', SAFE),
        id="httpx-stream"),
    pytest.param(
        "import httpx\n\n\nasync def f(url):\n    async with httpx.AsyncClient(timeout=5) as client:\n"
        "        return await client.get(url)\n",
        "httpx.AsyncClient.get", "client.get(", {}, {},
        build("import httpx\n", "async def f(url):\n    async with httpx.AsyncClient(timeout=5) as client:\n"
                                "        return await client.get(_safe_outbound_url(url))\n", SAFE),
        id="httpx-async-client-built-in-scope"),
    pytest.param(
        # a content extractor that follows redirects
        "import httpx\n\n\ndef f(url, headers):\n    return httpx.get(url, headers=headers, timeout=20, follow_redirects=True)\n",
        "httpx.get", None, {}, {},
        build("import httpx\n", "def f(url, headers):\n"
                                "    return _public_httpx(timeout=20).get(url, headers=headers, follow_redirects=True)\n",
              SAFE, PINNED_HTTPX),
        id="httpx-get-following-redirects-goes-through-the-validating-client"),
    pytest.param(
        "import httpx\n\n\ndef f(u, fr):\n    return httpx.get(u, follow_redirects=fr)\n",
        "httpx.get", None, {}, {},
        build("import httpx\n", "def f(u, fr):\n    return _public_httpx().get(u, follow_redirects=fr)\n",
              SAFE, PINNED_HTTPX),
        id="httpx-get-that-may-follow-redirects"),
    pytest.param(
        "import httpx\n\n\ndef f(url):\n    return httpx.get(url, timeout=20, follow_redirects=True)\n",
        "httpx.get", None, {"redirects": "disable"}, {},
        build("import httpx\n", "def f(url):\n    return httpx.get(_safe_outbound_url(url), timeout=20, follow_redirects=False)\n",
              SAFE),
        id="httpx-get-redirects-disabled"),
    # aiohttp -------------------------------------------------------------------------------
    pytest.param(
        "import aiohttp\n\n\nasync def f(url):\n    async with aiohttp.ClientSession() as session:\n"
        "        async with session.get(url, allow_redirects=False) as resp:\n            return await resp.text()\n",
        "aiohttp.ClientSession.get", "session.get(", {}, {},
        build("import aiohttp\n", "async def f(url):\n    async with aiohttp.ClientSession() as session:\n"
                                  "        async with session.get(_safe_outbound_url(url), allow_redirects=False) as resp:\n"
                                  "            return await resp.text()\n", SAFE),
        id="aiohttp-session-explicit-no-redirects"),
    pytest.param(
        "from aiohttp import ClientSession\n\n\nasync def f(url):\n    session = ClientSession()\n"
        "    resp = await session.post(url, data=b'x')\n    return resp\n",
        "aiohttp.ClientSession.post", "session.post(", {"redirects": "disable"}, {},
        build("from aiohttp import ClientSession\n", "async def f(url):\n    session = ClientSession()\n"
                                                    "    resp = await session.post(_safe_outbound_url(url), data=b'x', allow_redirects=False)\n"
                                                    "    return resp\n", SAFE),
        id="aiohttp-assigned-session-redirects-disabled"),
    # http.client ---------------------------------------------------------------------------
    pytest.param(
        "import http.client\n\n\ndef f(host):\n    return http.client.HTTPSConnection(host, timeout=5)\n",
        "http.client.HTTPSConnection", None, {}, {},
        build("import http.client\n", "def f(host):\n    return http.client.HTTPSConnection(_safe_outbound_url(host, host_only=True), timeout=5)\n", SAFE),
        id="http-client-host-positional"),
    pytest.param(
        "from http.client import HTTPConnection\n\n\ndef f(h):\n    return HTTPConnection(host=h)\n",
        "HTTPConnection", None, {}, {"arg_index": None, "arg_keyword": "host"},
        build("from http.client import HTTPConnection\n", "def f(h):\n    return HTTPConnection(host=_safe_outbound_url(h, host_only=True))\n", SAFE),
        id="http-client-host-keyword"),
]


@pytest.mark.parametrize("source,call,needle,params,kw,expected", EXACT)
def test_exact_output(source, call, needle, params, kw, expected):
    edit = fix(source, call, needle, params, **kw)
    assert edit.new_source == expected
    assert edit.notes and edit.file == "app.py" and edit.encoding == "utf-8"


def test_helpers_are_independent_of_pyspector_and_stdlib_only():
    for src in (SAFE, GUARD, URLOPEN):
        tree = ast.parse(src)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef) and len(tree.body) == 1
        assert "pyspector" not in src.replace(op_mod.HELPER_NAME, "").replace(op_mod.GUARD_NAME, "").replace(
            op_mod.URLOPEN_NAME, "")
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        assert imported <= {"ipaddress", "socket", "urllib"}, imported


def test_crlf_source_stays_crlf_including_the_injected_helpers():
    src = "import requests\r\n\r\n\r\ndef f(u):\r\n    return requests.get(u)  # keep\r\n"
    edit = fix(src, "requests.get")
    assert "\r\n" in edit.new_source and "\n" not in edit.new_source.replace("\r\n", "")
    assert "_public_http().get(u)  # keep\r\n" in edit.new_source


def test_bom_source_keeps_its_bom_and_encoding():
    raw = b"\xef\xbb\xbfimport requests\n\n\ndef f(u):\n    return requests.get(u)\n"
    edit = fix(raw, "requests.get")
    assert edit.encoding == "utf-8-sig"
    assert edit.new_source.encode(edit.encoding).startswith(b"\xef\xbb\xbf")


def test_coding_cookie_source_keeps_its_codec():
    raw = "# -*- coding: latin-1 -*-\nimport requests\n\n\ndef f(u):\n    x = 'caf\xe9'; return requests.get(u)\n".encode("latin-1")
    edit = fix(raw, "requests.get")
    assert edit.encoding.lower().replace("_", "-") in ("iso-8859-1", "latin-1", "latin1")
    assert "caf\xe9" in edit.new_source
    assert edit.new_source.encode(edit.encoding)


def test_module_docstring_and_future_import_stay_first():
    src = '"""Doc."""\nfrom __future__ import annotations\n\nimport requests\n\n\ndef f(u):\n    return requests.get(u)\n'
    out = fix(src, "requests.get").new_source
    assert out.startswith('"""Doc."""\nfrom __future__ import annotations\n\nimport requests\n\n\ndef _public_http(')


def test_helpers_are_injected_once_and_idempotently():
    src = ("import requests\n\n\ndef a(u):\n    return requests.get(u)\n\n\ndef b(v):\n    return requests.get(v)\n")
    first = fix(src, "requests.get", "return requests.get(u)").new_source
    second = fix(first, "requests.get", "return requests.get(v)").new_source
    assert second.count("def _public_http(") == 1 and "_safe_outbound_url" not in second
    assert "_public_http().get(u)" in second and "_public_http().get(v)" in second
    assert ast.parse(second)


def test_redirect_policy_helper_and_this_one_do_not_collide_in_one_module():
    src = ("import requests\n\n\ndef a(u):\n    return requests.get(u)\n")
    out = fix(src, "requests.get").new_source
    assert "_public_http" in out and "_safe_redirect_target" not in out


def test_operator_metadata_and_registry_membership():
    op = registry.get(OP)
    assert op is op_mod.OPERATOR and op.id == OP and op.families == ("ssrf",)
    assert set(op.param_schema["properties"]) == {"mode", "allowed_hosts", "schemes", "redirects"}
    assert op.param_schema["additionalProperties"] is False
    assert OP in registry.ids() and op in registry.for_family("ssrf")
    assert op.describe()


@pytest.mark.parametrize("params", [
    {"mode": "everything"}, {"redirects": "follow"}, {"schemes": ["ftp"]}, {"schemes": "https"},
    {"allowed_hosts": "a.example"}, {"allowed_hosts": [1]}, {"allowed_hosts": [""]}, {"bogus": True},
    {"allowed_hosts": ["a"] * 65}, {"mode": 1},
])
def test_parameters_are_validated_by_the_registry(params):
    with pytest.raises(ParamError):
        registry.validate_params(OP, params)


def test_default_parameters():
    assert registry.validate_params(OP, {}) == {"mode": "auto", "allowed_hosts": [], "schemes": ["https", "http"],
                                                "redirects": "validate"}


def test_non_ssrf_findings_are_not_this_operators_business():
    ctx = context("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get",
                  family="path-traversal")
    assert registry.get(OP).match(ctx) is None


def test_diff_proposed_by_the_engine_is_whole_exact_and_touches_only_the_call_and_helpers():
    src = dedent('''
        import requests


        def f(u):
            # keep this comment
            r = requests.get(u, timeout=3)  # and this one
            return r.text
    ''')
    root = scratch_dir()
    (root / "app.py").write_text(src, encoding="utf-8")
    ctx = build_context(root, make(src, "requests.get"))
    proposal = FixEngine().propose(root, ctx.descriptor)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OP and proposal.files == ["app.py"]
    assert apply_unified_diff(src, proposal.diff) == proposal.new_contents["app.py"].decode()
    removed = [ln for ln in proposal.diff.splitlines() if ln.startswith("-") and not ln.startswith("---")]
    assert removed == ["-    r = requests.get(u, timeout=3)  # and this one"]
    assert (root / "app.py").read_text(encoding="utf-8") == src            # propose never writes


# --------------------------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------------------------

def test_refuses_star_kwargs_that_may_hide_redirect_settings():
    reason = refusal("import requests\n\n\ndef f(u, **kw):\n    return requests.get(u, **kw)\n", "requests.get")
    assert "*args/**kwargs" in reason


def test_refuses_star_args():
    assert "*args/**kwargs" in refusal("import requests\n\n\ndef f(a):\n    return requests.get(*a)\n",
                                       "requests.get")


def test_refuses_when_the_url_is_passed_twice():
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(u, url=u)\n", "requests.get")
    assert "passed twice" in reason


def test_refuses_when_there_is_no_destination_argument():
    reason = refusal("import requests\n\n\ndef f():\n    return requests.get(timeout=3)\n", "requests.get",
                     arg_index=0, arg_span=False)
    assert "no destination argument" in reason


def test_refuses_when_the_dangerous_argument_is_not_the_url():
    reason = refusal('import requests\n\n\ndef f(u, p):\n    return requests.post(u, data=p)\n', "requests.post",
                     arg_index=None, arg_keyword="data")
    assert "'data'" in reason and "not the destination" in reason


def test_refuses_when_the_dangerous_argument_span_is_another_expression():
    src = 'import requests\n\n\ndef f(u, p):\n    return requests.post(u, data=p)\n'
    ctx = context(src, "requests.post")
    ctx.descriptor.sink.argument.location = Location(file="app.py", line=5, col=36, end_line=5, end_col=37)
    with pytest.raises(NoSafeFix) as info:
        registry.get(OP).match(ctx)
    assert "not the destination expression" in info.value.reason


def test_refuses_index_mismatch():
    reason = refusal('import requests\n\n\ndef f(u):\n    return requests.request("GET", u)\n', "requests.request",
                     arg_index=0)
    assert "index 0" in reason and "index 1" in reason


def test_refuses_receiver_findings():
    ctx = context("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get")
    ctx.descriptor.sink.argument.receiver = True
    with pytest.raises(NoSafeFix) as info:
        registry.get(OP).match(ctx)
    assert "receiver" in info.value.reason


def test_refuses_constant_url():
    reason = refusal('import requests\n\n\ndef f():\n    return requests.get("https://example.com/x")\n',
                     "requests.get")
    assert "constant" in reason


def test_refuses_when_the_destination_host_is_fixed_by_a_literal():
    reason = refusal('import requests\n\n\ndef f(p):\n    return requests.get("https://api.example.com/v1/" + p)\n',
                     "requests.get")
    assert "fixed by a literal" in reason


def test_refuses_when_the_host_is_fixed_through_an_assigned_url():
    reason = refusal('import requests\n\n\ndef f(p):\n    url = f"https://api.example.com/v1/{p}"\n'
                     "    return requests.get(url)\n", "requests.get")
    assert "fixed by a literal" in reason


def test_refuses_an_already_guarded_destination():
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(_safe_outbound_url(u))\n",
                     "requests.get", arg_span=False)
    assert "already passed through" in reason


def test_a_session_built_in_the_function_is_pinned_but_one_configured_elsewhere_is_refused():
    src = "import requests\n\n\ndef f(u):\n    s = requests.Session()\n    return s.get(u)\n"
    assert "    s = _public_http()\n    return s.get(u)\n" in fix(src, "requests.Session.get", "s.get(").new_source
    hooked = src.replace("    return s.get(u)\n", "    s.hooks['response'].append(print)\n    return s.get(u)\n")
    reason = refusal(hooked, "requests.Session.get", "s.get(")
    assert "Session reuse" in reason and "hooks" in reason


def test_refuses_a_client_whose_construction_is_not_visible():
    reason = refusal("def f(session, u):\n    return session.get(u)\n", "session.get", "session.get(")
    assert "not constructed in a visible binding" in reason
    reason = refusal("class C:\n    def f(self, u):\n        return self.session.get(u)\n", "session.get",
                     "self.session.get(")
    assert "not constructed in a visible binding" in reason or "not a supported" in reason


def test_refuses_a_client_rebound_in_two_places():
    src = ("import httpx\n\n\ndef f(u, flag):\n    c = httpx.Client()\n    if flag:\n        c = httpx.Client(follow_redirects=True)\n"
           "    return c.get(u)\n")
    assert "not constructed in a visible binding" in refusal(src, "httpx.Client.get", "c.get(")


def test_refuses_an_unsupported_call():
    reason = refusal("import ftplib\n\n\ndef f(h):\n    return ftplib.FTP(h)\n", "ftplib.FTP")
    assert "not a supported" in reason


@pytest.mark.parametrize("src,call,needle,idx,needle_reason", [
    ("import httpx\n\n\ndef f(u):\n    with httpx.Client() as c:\n        return c.get(u, follow_redirects=True)\n",
     "httpx.Client.get", "c.get(", 0, "client call follows redirects"),
    ('import httpx\n\n\ndef f(u):\n    with httpx.stream("GET", u, follow_redirects=True) as r:\n        return r.read()\n',
     "httpx.stream", None, 1, "httpx.stream follows redirects"),
    ("import httpx\n\n\ndef f(u):\n    with httpx.Client(follow_redirects=True) as c:\n        return c.get(u)\n",
     "httpx.Client.get", "c.get(", 0, "client follows redirects"),
    ("import httpx\n\n\ndef f(u):\n    with httpx.Client(base_url='https://a.example') as c:\n        return c.get(u)\n",
     "httpx.Client.get", "c.get(", 0, "base_url"),
    ("import httpx\n\n\ndef f(u, kw):\n    with httpx.Client(**kw) as c:\n        return c.get(u)\n",
     "httpx.Client.get", "c.get(", 0, "*args/**kwargs"),
    ("import requests\n\n\ndef f(u, h):\n    return requests.get(u, hooks=h)\n", "requests.get", None, 0,
     "hooks="),
    ("import urllib.request\n\n\ndef f(u):\n    return urllib.request.urlopen(u, cafile='ca.pem')\n",
     "urllib.request.urlopen", None, 0, "cafile"),
    ("import urllib.request\n\nurllib.request.install_opener(urllib.request.build_opener())\n\n\n"
     "def f(u):\n    return urllib.request.urlopen(u)\n", "urllib.request.urlopen", None, 0, "global urllib opener"),
    ("import aiohttp\n\n\nasync def f(u, kw):\n    async with aiohttp.ClientSession(**kw) as s:\n"
     "        return await s.get(u, allow_redirects=False)\n", "aiohttp.ClientSession.get", "s.get(", 0,
     "*args/**kwargs"),
])
def test_refuses_unsafe_call_shapes(src, call, needle, idx, needle_reason):
    assert needle_reason in refusal(src, call, needle, arg_index=idx)


def test_refuses_aiohttp_calls_that_follow_redirects_when_validating():
    src = ("import aiohttp\n\n\nasync def f(u):\n    async with aiohttp.ClientSession() as s:\n"
           "        return await s.get(u)\n")
    reason = refusal(src, "aiohttp.ClientSession.get", "s.get(")
    assert "no per-request redirect hook" in reason and "allow_redirects=False" in reason
    # the recipe can opt into disabling them: that is then a documented behaviour change, not a guess
    assert "allow_redirects=False" in fix(src, "aiohttp.ClientSession.get", "s.get(",
                                          {"redirects": "disable"}).new_source


def test_refuses_aiohttp_with_a_non_literal_allow_redirects():
    src = ("import aiohttp\n\n\nasync def f(u, follow):\n    async with aiohttp.ClientSession() as s:\n"
           "        return await s.get(u, allow_redirects=follow)\n")
    assert "no per-request redirect hook" in refusal(src, "aiohttp.ClientSession.get", "s.get(")


ALLOWLIST_PROBLEMS = [
    pytest.param('ALLOWED_HOSTS = load_hosts()\n', "not a literal", id="non-literal"),
    pytest.param('ALLOWED_HOSTS = {"a.example"}\nALLOWED_HOSTS |= {"b.example"}\n', "rebound or extended", id="extended"),
    pytest.param('ALLOWED_HOSTS = {"a.example"}\nALLOWED_HOSTS = {"b.example"}\n', "rebound or extended", id="rebound"),
    pytest.param('ALLOWED_HOSTS = {"http://a.example/x"}\n', "not a bare host name", id="urls-not-hosts"),
    pytest.param('ALLOWED_HOSTS = set()\n', "non-empty", id="empty"),
    pytest.param('ALLOWED_HOSTS = {"a.example", 3}\n', "not a literal", id="mixed-types"),
    pytest.param('ALLOWED_HOSTS = {"a.example"}\nTRUSTED_HOSTS = {"b.example"}\n', "ambiguous", id="two-constants"),
]


@pytest.mark.parametrize("decl,needle_reason", ALLOWLIST_PROBLEMS)
def test_refuses_an_allowlist_constant_it_cannot_use(decl, needle_reason):
    src = "import requests\n\n" + decl + "\n\ndef f(u):\n    return requests.get(u)\n"
    assert needle_reason in refusal(src, "requests.get")


def test_refuses_an_allowlist_constant_defined_after_a_module_level_call():
    src = 'import requests\n\nr = requests.get(URL)\n\nALLOWED_HOSTS = {"a.example"}\n'
    assert "defined after the call" in refusal(src, "requests.get")


def test_refuses_public_policy_when_the_function_itself_uses_a_private_destination():
    src = ('import requests\nfrom flask import request\n\n\ndef poll():\n'
           '    url = request.args.get("url", "http://localhost:9000/status")\n    return requests.get(url)\n')
    reason = refusal(src, "requests.get")
    assert "private destination 'localhost'" in reason and "allowed_hosts" in reason


@pytest.mark.parametrize("literal", [
    "http://10.1.2.3:8080/x", "https://169.254.169.254/latest", "http://192.168.0.5", "http://[::1]:80/",
    "http://svc.internal/api", "http://db.local", "127.0.0.1:5000", "localhost", "http://user:pw@127.0.0.1/",
])
def test_private_literals_in_the_function_are_a_contract_signal(literal):
    src = ("import requests\n\n\ndef f(u):\n    base = %r\n    return requests.get(u)\n" % literal)
    assert "private destination" in refusal(src, "requests.get")


def test_private_literal_in_a_referenced_module_constant_is_a_contract_signal():
    src = 'import requests\n\nLOCAL = "http://127.0.0.1:9000"\n\n\ndef f(u):\n    x = LOCAL\n    return requests.get(u)\n'
    assert "private destination" in refusal(src, "requests.get")


def test_unrelated_private_literals_do_not_block_the_fix():
    src = ('import requests\n\nLOCAL = "http://127.0.0.1:9000"\n\n\ndef other():\n    """Talks to http://localhost."""\n'
           "    return LOCAL\n\n\ndef f(u):\n    return requests.get(u)  # not http://localhost\n")
    assert "_public_http().get(u)" in fix(src, "requests.get").new_source


def test_private_literal_does_not_block_an_explicit_allowlist():
    src = ('import requests\n\n\ndef poll(u):\n    default = "http://localhost:9000/status"\n'
           "    return requests.get(u or default)\n")
    out = fix(src, "requests.get", None, {"allowed_hosts": ["localhost:9000"]}).new_source
    assert 'allowed_hosts=("localhost:9000",)' in out


def test_mode_allowlist_without_any_hosts_refuses():
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get", None,
                     {"mode": "allowlist"})
    assert "no host allowlist is visible" in reason


def test_contradictory_parameters_refuse():
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get", None,
                     {"mode": "public-address", "allowed_hosts": ["a.example"]})
    assert "contradict" in reason


@pytest.mark.parametrize("host", ["http://evil", "a b", "a/b", "-x", "exa mple.com", "a..b:abc", ".", "a:b"])
def test_malformed_allowed_hosts_entries_refuse(host):
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get", None,
                     {"allowed_hosts": [host]})
    assert "not a bare host name" in reason


def test_empty_scheme_list_refuses():
    reason = refusal("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get", None,
                     {"schemes": []})
    assert "no URL scheme" in reason


def test_refuses_a_conflicting_helper_definition():
    for helper in ("_public_http():\n    return None", "_safe_outbound_url(url):\n    return url"):
        src = ("import requests, urllib.request\n\n\ndef %s\n\n\ndef f(u):\n"
               "    return requests.get(u)\n\n\ndef g(u):\n    return urllib.request.urlopen(u)\n" % helper)
        sink = "requests.get" if helper.startswith("_public_http") else "urllib.request.urlopen"
        assert "already defined differently" in refusal(src, sink, "return %s(u)" % sink)


def test_refuses_when_the_sink_call_is_ambiguous():
    src = "import requests\n\n\ndef f(u):\n    return (requests.get(u), requests.get(u))\n"
    ctx = context(src, "requests.get")
    ctx.descriptor.sink.location = Location(file="app.py", line=5, col=0, end_line=None, end_col=None)
    with pytest.raises(NoSafeFix) as info:
        registry.get(OP).match(ctx)
    assert "cannot locate" in info.value.reason


def test_refuses_unparseable_or_missing_files_through_the_context(tmp_path):
    (tmp_path / "app.py").write_text("def f(:\n", encoding="utf-8")
    with pytest.raises(NoSafeFix):
        build_context(tmp_path, make_descriptor("app.py", 1, "requests.get", family="ssrf"))
    with pytest.raises(NoSafeFix):
        build_context(tmp_path, make_descriptor("missing.py", 1, "requests.get", family="ssrf"))


def test_engine_reports_the_refusal_reason_and_never_writes(tmp_path):
    src = "import requests\n\n\ndef f(u, **kw):\n    return requests.get(u, **kw)\n"
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    result = FixEngine().propose(tmp_path, make(src, "requests.get"))
    assert isinstance(result, NoSafeFix) and "*args/**kwargs" in result.reason and result.operator == OP
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == src


# --------------------------------------------------------------------------------------------
# behaviour: execute original vs fixed code
# --------------------------------------------------------------------------------------------

FAKE_DNS: Dict[str, List[str]] = {
    "public.example": ["93.184.216.34"],
    "other-public.example": ["151.101.1.1"],
    "xn--bcher-kva.example": ["93.184.216.34"],
    "v6public.example": ["2606:2800:220:1:248:1893:25c8:1946"],
    "metadata.example": ["169.254.169.254"],
    "internal.example": ["10.0.0.5"],
    "mixed.example": ["93.184.216.34", "10.0.0.5"],
    "cgnat.example": ["100.100.100.200"],
    "mapped.example": ["::ffff:10.0.0.5"],
    "nat64.example": ["64:ff9b::a00:5"],
    "sixtofour.example": ["2002:7f00:1::1"],
    "multicast.example": ["224.0.0.251"],
    "reserved.example": ["240.0.0.1"],
}
REAL_NAMES = {"localhost"}


class FakeNet:
    """Offline network: a scripted resolver and scripted ``requests``/``urllib`` transports (no sockets)."""

    def __init__(self, monkeypatch) -> None:
        self.seen: List[str] = []
        self.script: Dict[str, Tuple[int, Dict[str, str], bytes]] = {}
        self._real_getaddrinfo = socket.getaddrinfo
        monkeypatch.setattr(socket, "getaddrinfo", self._getaddrinfo)
        net = self
        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", lambda adapter, request, **kw: net._requests_send(request))
        monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", lambda handler, req: net._urllib_open(req))
        monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", lambda handler, req: net._urllib_open(req))

    # resolver ------------------------------------------------------------------------------
    def _getaddrinfo(self, host, port, *args, **kwargs):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host in FAKE_DNS:
            out = []
            for ip in FAKE_DNS[host]:
                family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                sockaddr = (ip, port or 0, 0, 0) if family == socket.AF_INET6 else (ip, port or 0)
                out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
            return out
        try:
            ipaddress.ip_address(host)
            numeric = True
        except ValueError:
            try:
                socket.inet_aton(host)
                numeric = True
            except OSError:
                numeric = False
        if numeric or host in REAL_NAMES:
            return self._real_getaddrinfo(host, port, *args, **kwargs)
        raise socket.gaierror(socket.EAI_NONAME, "no such host (offline test resolver)")

    # transports ----------------------------------------------------------------------------
    def _answer(self, url: str) -> Tuple[int, Dict[str, str], bytes]:
        self.seen.append(url)
        return self.script.get(url, (200, {}, b"public-body"))

    def _requests_send(self, request):
        status, headers, body = self._answer(request.url)
        resp = requests.Response()
        resp.status_code = status
        resp.headers = requests.structures.CaseInsensitiveDict(headers)
        resp._content = body
        resp._content_consumed = True
        resp.url = request.url
        resp.request = request
        resp.encoding = "utf-8"
        resp.raw = io.BytesIO(body)
        return resp

    def _urllib_open(self, req):
        status, headers, body = self._answer(req.full_url)
        return _FakeResponse(req.full_url, status, headers, body)


class _FakeResponse:
    def __init__(self, url: str, code: int, headers: Dict[str, str], body: bytes) -> None:
        self.url, self.code, self.status, self.msg = url, code, code, "scripted"
        self.headers = email.message.Message()
        for key, value in headers.items():
            self.headers[key] = value
        self._body = io.BytesIO(body)

    def read(self, *args):
        return self._body.read(*args)

    def info(self):
        return self.headers

    def geturl(self):
        return self.url

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture()
def net(monkeypatch):
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    return FakeNet(monkeypatch)


def load(source: str) -> Dict[str, Any]:
    ns: Dict[str, Any] = {"__name__": "case"}
    exec(compile(source, "case.py", "exec"), ns)
    return ns


REQUESTS_APP = "import requests\n\n\ndef run(url):\n    return requests.get(url, timeout=3).text\n"
URLLIB_APP = ("import urllib.request\n\n\ndef run(url):\n"
              "    return urllib.request.urlopen(url, timeout=3).read().decode()\n")
HTTPX_APP = "import httpx\n\n\ndef run(url):\n    return httpx.get(url, timeout=3, follow_redirects=True).text\n"
APPS = {"requests": (REQUESTS_APP, "requests.get"), "urllib": (URLLIB_APP, "urllib.request.urlopen"),
        "httpx": (HTTPX_APP, "httpx.get")}


def pair(kind: str, params: Optional[Dict[str, Any]] = None):
    source, call = APPS[kind]
    return load(source), load(fix(source, call, None, params).new_source)


@pytest.mark.parametrize("kind", ["requests", "urllib"])
@pytest.mark.parametrize("url", [
    "https://public.example/data", "http://public.example:8080/x?y=1#frag", "https://other-public.example/a/b",
    "https://xn--bcher-kva.example/", "https://bücher.example/", "https://v6public.example/",
    "HTTPS://PUBLIC.EXAMPLE/UPPER", "https://public.example./trailing-dot", "https://93.184.216.34/literal",
])
def test_benign_public_fetches_behave_identically(net, kind, url):
    original, patched = pair(kind)
    expected = original["run"](url)
    original_seen, net.seen = list(net.seen), []
    assert patched["run"](url) == expected == "public-body"
    assert net.seen == original_seen and len(net.seen) == 1


BLOCKED = [
    "http://169.254.169.254/latest/meta-data/", "http://metadata.example/", "http://internal.example/admin",
    "http://mixed.example/", "http://cgnat.example/", "http://mapped.example/", "http://nat64.example/",
    "http://sixtofour.example/", "http://multicast.example/", "http://reserved.example/",
    "http://localhost:8080/", "http://LOCALHOST./", "http://127.0.0.1:5000/", "http://127.1/",
    "http://2130706433/", "http://0x7f000001/", "http://017700000001/", "http://0/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://[fd00:ec2::254]/", "http://100.64.0.1/", "http://192.168.1.1/",
    "http://10.0.0.1:22/", "http://172.16.0.1/", "http://224.0.0.1/", "http://169.254.170.2/",
    "http://metadata.google.internal/", "http://db.internal/", "http://printer.local/", "http://app.localhost/",
    "http://user@public.example/", "http://public.example:80@169.254.169.254/", "http://unresolvable.example/",
    "ftp://public.example/", "file:///etc/passwd", "gopher://public.example/", "javascript:alert(1)",
    "http://public.example\\@evil.example/", "http://public.example/\r\nHost: evil", "http://public.example/ x",
    "http://public.example/\tx", "", "http://", "http:///x", "https:public.example", "//public.example/x",
    "public.example/x", "http://public.example:99999/",
]


@pytest.mark.parametrize("kind", ["requests", "urllib"])
@pytest.mark.parametrize("url", BLOCKED)
def test_malicious_destinations_are_refused_before_any_connection(net, kind, url):
    _original, patched = pair(kind)
    with pytest.raises(ValueError):
        patched["run"](url)
    assert net.seen == []


REACHABLE_WITHOUT_THE_FIX = [
    "http://169.254.169.254/latest/meta-data/", "http://metadata.example/", "http://internal.example/admin",
    "http://localhost:8080/", "http://127.0.0.1:5000/", "http://10.0.0.1:22/", "http://[::1]/",
    "http://192.168.1.1/", "http://user@public.example/", "http://mixed.example/",
]


@pytest.mark.parametrize("kind", ["requests", "urllib"])
@pytest.mark.parametrize("url", REACHABLE_WITHOUT_THE_FIX)
def test_the_same_destinations_are_reached_by_the_original_code(net, kind, url):
    original, _patched = pair(kind)
    assert original["run"](url) == "public-body"
    assert len(net.seen) == 1


@pytest.mark.parametrize("kind", ["requests", "urllib"])
@pytest.mark.parametrize("location", [
    "http://169.254.169.254/latest/", "http://internal.example/", "//metadata.example/x", "http://localhost/",
    "ftp://public.example/f", "file:///etc/passwd", "http://user@other-public.example/", "http://127.1/",
])
def test_redirects_to_forbidden_destinations_are_not_followed(net, kind, location):
    start = "https://public.example/start"
    net.script[start] = (302, {"Location": location}, b"")
    _original, patched = pair(kind)
    if kind == "requests":
        with pytest.raises(ValueError):
            patched["run"](start)
    else:
        with pytest.raises(urllib.error.HTTPError) as info:
            patched["run"](start)
        assert info.value.code == 302
    assert net.seen == [start]


@pytest.mark.parametrize("kind", ["requests", "urllib"])
@pytest.mark.parametrize("location", [
    "https://other-public.example/final", "/relative/next", "final", "//other-public.example/x",
])
def test_redirects_to_allowed_destinations_are_followed_like_before(net, kind, location):
    start = "https://public.example/start"
    net.script[start] = (302, {"Location": location}, b"")
    original, patched = pair(kind)
    assert original["run"](start) == "public-body"
    original_seen, net.seen = list(net.seen), []
    assert patched["run"](start) == "public-body"
    assert net.seen == original_seen and len(net.seen) == 2


@pytest.mark.parametrize("kind", ["requests", "urllib"])
def test_a_forbidden_hop_later_in_a_redirect_chain_is_still_caught(net, kind):
    a, b, c = "https://public.example/a", "https://other-public.example/b", "http://169.254.169.254/c"
    net.script[a] = (301, {"Location": b}, b"")
    net.script[b] = (307, {"Location": c}, b"")
    original, patched = pair(kind)
    assert original["run"](a) == "public-body" and net.seen == [a, b, c]
    net.seen.clear()
    with pytest.raises((ValueError, urllib.error.HTTPError)):
        patched["run"](a)
    assert net.seen == [a, b]


def test_requests_redirects_disabled_returns_the_redirect_response_itself(net):
    start = "https://public.example/start"
    net.script[start] = (302, {"Location": "https://other-public.example/final"}, b"redirect-body")
    patched = load(fix(REQUESTS_APP.replace(".text", ""), "requests.get", None, {"redirects": "disable"}).new_source)
    response = patched["run"](start)
    assert response.status_code == 302 and net.seen == [start]


def test_urllib_redirects_disabled_raises_http_error_without_following(net):
    start = "https://public.example/start"
    net.script[start] = (302, {"Location": "https://other-public.example/final"}, b"")
    _o, patched = pair("urllib", {"redirects": "disable"})
    with pytest.raises(urllib.error.HTTPError):
        patched["run"](start)
    assert net.seen == [start]


def test_disabled_redirects_still_validate_the_initial_destination(net):
    _o, patched = pair("urllib", {"redirects": "disable"})
    with pytest.raises(ValueError):
        patched["run"]("http://169.254.169.254/")
    assert net.seen == []


# -- the helper itself ------------------------------------------------------------------------

@pytest.fixture()
def safe_url(net):
    # the URL policy helper the non-pinned clients get (urllib here; requests gets the pinned session)
    return load(fix(URLLIB_APP, "urllib.request.urlopen").new_source)["_safe_outbound_url"]


def test_helper_returns_the_very_same_object_when_allowed(safe_url):
    url = "https://public.example/x"
    assert safe_url(url) is url


def test_helper_accepts_request_objects_bytes_and_url_like_objects(safe_url):
    req = urllib.request.Request("https://public.example/x")
    assert safe_url(req) is req
    assert safe_url(b"https://public.example/x") == b"https://public.example/x"

    class UrlLike:
        def __str__(self):
            return "https://public.example/y"

    value = UrlLike()
    assert safe_url(value) is value
    for bad in (urllib.request.Request("http://localhost/x"), b"http://10.0.0.1/", b"\xff\xfe", None):
        with pytest.raises(ValueError):
            safe_url(bad)


def test_helper_scheme_allowlist(safe_url):
    assert safe_url("http://public.example/") and safe_url("https://public.example/")
    with pytest.raises(ValueError):
        safe_url("https://public.example/", schemes=("http",))
    assert safe_url("https://public.example/", schemes=("https",))


def test_helper_resolves_every_address_not_just_the_first(safe_url):
    with pytest.raises(ValueError):
        safe_url("https://mixed.example/")


def test_helper_unicode_host_is_checked_in_its_idna_form(safe_url):
    assert safe_url("https://bücher.example/")
    with pytest.raises(ValueError):
        safe_url("https://bücher\u3002internal/")        # ideographic full stop decodes to '.', then *.internal


def test_helper_allowlist_semantics(safe_url):
    hosts = ("api.example.com", "Cdn.Example.com:8443", ".svc.example.com", "127.0.0.1")
    for ok in ("https://api.example.com/x", "https://API.example.com./x", "http://api.example.com:81/y",
               "https://cdn.example.com:8443/z", "https://a.svc.example.com/", "https://a.b.svc.example.com/",
               "http://127.0.0.1:9/"):
        assert safe_url(ok, allowed_hosts=hosts) == ok
    for bad in ("https://cdn.example.com/z", "https://cdn.example.com:9/z", "https://svc.example.com/",
                "https://evil.com/api.example.com", "https://api.example.com.evil.com/", "https://xapi.example.com/",
                "https://api.example.com@evil.com/", "https://evil.com#@api.example.com", "https://localhost/",
                "ftp://api.example.com/", "https://api.example.com\\@evil.com/", "https://2130706433/",
                "https://api%2eexample.com/", "https://evil.com\u3002api.example.com/"):
        with pytest.raises(ValueError):
            safe_url(bad, allowed_hosts=hosts)
    with pytest.raises(ValueError):
        safe_url("https://api.example.com/", allowed_hosts=())          # an empty allowlist denies everything


def test_helper_allowlist_mode_does_not_resolve_names(safe_url, net):
    calls: List[str] = []
    real = socket.getaddrinfo
    socket.getaddrinfo = lambda host, *a, **k: calls.append(host) or real(host, *a, **k)  # type: ignore[assignment]
    try:
        assert safe_url("https://api.example.com/", allowed_hosts=("api.example.com",))
    finally:
        socket.getaddrinfo = real                                         # type: ignore[assignment]
    assert calls == []


def test_helper_host_only_mode(safe_url):
    assert safe_url("public.example", host_only=True) == "public.example"
    assert safe_url("public.example:8443", host_only=True)
    for bad in ("public.example/x", "public.example?x", "u@public.example", "localhost", "10.0.0.1:80",
                "::1", "public.example#x", "", "[::1]:80"):
        with pytest.raises(ValueError):
            safe_url(bad, host_only=True)
    assert safe_url("api.example.com:80", allowed_hosts=("api.example.com",), host_only=True)


def test_helper_error_messages_do_not_echo_the_url(safe_url):
    secret = "http://internal.example/SECRET-TOKEN-123"
    with pytest.raises(ValueError) as info:
        safe_url(secret)
    assert "SECRET-TOKEN-123" not in str(info.value) and "internal.example" not in str(info.value)


def test_http_client_host_is_checked_before_a_connection_object_exists(net):
    src = "import http.client\n\n\ndef run(host):\n    return http.client.HTTPSConnection(host, timeout=5)\n"
    original = load(src)
    patched = load(fix(src, "http.client.HTTPSConnection").new_source)
    assert patched["run"]("public.example").host == original["run"]("public.example").host == "public.example"
    assert patched["run"]("public.example:8443").port == 8443
    for bad in ("127.0.0.1:8080", "localhost", "10.0.0.5", "metadata.example", "internal.example:22",
                "169.254.169.254", "u@public.example", "public.example/x"):
        assert original["run"](bad) is not None
        with pytest.raises(ValueError):
            patched["run"](bad)


# -- allowlist against REAL loopback servers --------------------------------------------------

class _Servers:
    """Two loopback HTTP servers: ``good`` (the allowed one) and ``evil`` (counts hits)."""

    def __init__(self) -> None:
        self.hits: List[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                port = self.server.server_address[1]
                outer.hits.append("%d%s" % (port, self.path))
                if self.path == "/redir-to-evil":
                    self.send_response(302)
                    self.send_header("Location", "http://localhost:%d/steal" % outer.evil_port)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/redir-to-good":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:%d/ok" % outer.good_port)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"stolen" if self.path.startswith("/steal") else b"ok-body"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.good = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.evil = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.good_port = self.good.server_address[1]
        self.evil_port = self.evil.server_address[1]
        self.threads = [threading.Thread(target=lambda srv=s: srv.serve_forever(poll_interval=0.05), daemon=True) for s in (self.good, self.evil)]
        for t in self.threads:
            t.start()

    def close(self) -> None:
        for server in (self.good, self.evil):
            server.shutdown()
            server.server_close()
        for t in self.threads:
            t.join(timeout=5)


@pytest.fixture()
def servers(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    s = _Servers()
    try:
        yield s
    finally:
        s.close()


ALLOW_APPS = {
    "requests": ('import requests\n\nALLOWED_HOSTS = ("127.0.0.1",)\n\n\ndef run(url):\n'
                 '    return requests.get(url, timeout=5).text\n', "requests.get"),
    "urllib": ('import urllib.request\n\nALLOWED_HOSTS = ("127.0.0.1",)\n\n\ndef run(url):\n'
               '    return urllib.request.urlopen(url, timeout=5).read().decode()\n', "urllib.request.urlopen"),
}


@pytest.mark.parametrize("kind", ["requests", "urllib"])
def test_allowlist_policy_against_real_servers(servers, kind):
    source, call = ALLOW_APPS[kind]
    original = load(source)
    patched = load(fix(source, call).new_source)
    good, evil = servers.good_port, servers.evil_port
    # benign: an allowed host answers identically
    ok = "http://127.0.0.1:%d/ok" % good
    assert original["run"](ok) == patched["run"](ok) == "ok-body"
    # a redirect between allowed destinations is still followed
    hop = "http://127.0.0.1:%d/redir-to-good" % good
    assert original["run"](hop) == patched["run"](hop) == "ok-body"
    # the original reaches the evil server through every trick ...
    servers.hits.clear()
    tricks = ["http://localhost:%d/steal" % evil, "http://127.0.0.1:%d/redir-to-evil" % good]
    if kind == "requests":      # urllib keeps ``user@`` inside the host name; urllib3 honours it as credentials
        tricks.append("http://127.0.0.1@localhost:%d/steal" % evil)
    for url in tricks:
        assert original["run"](url) == "stolen", url
    assert any(h.startswith("%d/steal" % evil) for h in servers.hits)
    # ... the patched code never does
    servers.hits.clear()
    for url in tricks:
        with pytest.raises((ValueError, urllib.error.HTTPError)):
            patched["run"](url)
    assert not [h for h in servers.hits if h.startswith(str(evil))]


def test_requests_hook_guard_works_with_real_redirects(servers):
    source, call = ALLOW_APPS["requests"]
    patched = load(fix(source, call).new_source)
    with pytest.raises(ValueError):
        patched["run"]("http://127.0.0.1:%d/redir-to-evil" % servers.good_port)
    assert [h for h in servers.hits if h.startswith(str(servers.evil_port))] == []


# --------------------------------------------------------------------------------------------
# a real-looking project
# --------------------------------------------------------------------------------------------

WEBHOOK = FIXTURES / "ssrf_policy" / "webhook_project"


def webhook_proposal(tmp_path: Path, needle: str, call: str, **kw: Any):
    root = tmp_path / "proj"
    if not root.exists():
        shutil.copytree(WEBHOOK, root)
    src = (root / "app.py").read_text(encoding="utf-8")
    desc = make(src, call, needle, **kw)
    return root, src, FixEngine().propose(root, desc)


def test_webhook_project_requests_call_uses_the_visible_allowlist(tmp_path):
    root, src, proposal = webhook_proposal(tmp_path, "reply = requests.get(", "requests.get")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    new = proposal.new_contents["app.py"].decode("utf-8")
    assert ('    label = "résumé"; reply = requests.get(_safe_outbound_url(target, allowed_hosts=ALLOWED_HOSTS), '
            'timeout=5, hooks={"response": _outbound_redirect_guard(allowed_hosts=ALLOWED_HOSTS)})  '
            '# fetch it (café)\n') in new
    assert new.startswith('"""Webhook relay — Überblick')
    assert apply_unified_diff(src, proposal.diff) == new
    # everything else is byte-identical: exactly one original line changed (the rest of the diff is additions)
    removed = [ln for ln in proposal.diff.splitlines() if ln.startswith("-") and not ln.startswith("---")]
    assert len(removed) == 1 and "reply = requests.get(target, timeout=5)" in removed[0]


def test_webhook_project_http_client_call(tmp_path):
    root, src, proposal = webhook_proposal(tmp_path, "http.client.HTTPSConnection(", "http.client.HTTPSConnection")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    new = proposal.new_contents["app.py"].decode("utf-8")
    assert ("conn = http.client.HTTPSConnection(_safe_outbound_url(host, allowed_hosts=ALLOWED_HOSTS, "
            "host_only=True), timeout=5)") in new
    assert "def _outbound_redirect_guard" not in new      # no redirects in http.client: no guard injected


def test_webhook_project_multiline_urlopen_call(tmp_path):
    root, src, proposal = webhook_proposal(tmp_path, "urllib.request.urlopen(", "urllib.request.urlopen")
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    new = proposal.new_contents["app.py"].decode("utf-8")
    assert ("    with _safe_urlopen(\n        url,\n        timeout=5,\n        allowed_hosts=ALLOWED_HOSTS,\n"
            "    ) as resp:\n") in new


def test_webhook_project_fixed_module_still_imports(tmp_path):
    pytest.importorskip("flask")
    root, src, proposal = webhook_proposal(tmp_path, "reply = requests.get(", "requests.get")
    assert isinstance(proposal, FixProposal)
    ns = load(proposal.new_contents["app.py"].decode("utf-8"))
    assert callable(ns["_safe_outbound_url"]) and ns["ALLOWED_HOSTS"]


# --------------------------------------------------------------------------------------------
# the real scanner's descriptors drive the operator
# --------------------------------------------------------------------------------------------

def scan_descriptors(root: Path):
    import json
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
            if d.family == "ssrf" and d.classification == "causal"]


FLASK_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "apps" / "flask"


@pytest.mark.parametrize("name,expected_call,needles", [
    ("fix_ssrf_preview", "requests.get", ["_public_http().get(url", "def _public_http():"]),
    ("fix_ssrf_allowlist", "urllib.request.urlopen", ["_safe_urlopen(url, timeout=3, allowed_hosts=ALLOWED_HOSTS)"]),
])
def test_real_scanner_findings_are_fixed(tmp_path_factory, name, expected_call, needles):
    root = tmp_path_factory.mktemp("scan") / "proj"          # not under tests/fixtures, not named test_*
    shutil.copytree(FLASK_FIXTURES / name, root)
    found = scan_descriptors(root)
    assert found, "the scanner reported no SSRF finding for %s" % name
    issue, descriptor = found[0]
    assert descriptor.sink.call == expected_call
    if getattr(issue, "semantic_json", None) is None:
        pytest.skip("this build of the Rust core does not emit semantic_json")
    proposal = FixEngine().propose(root, descriptor)
    assert isinstance(proposal, FixProposal), getattr(proposal, "reason", proposal)
    assert proposal.operator == OP
    for needle in needles:
        assert needle in proposal.diff


def test_real_scanner_private_default_is_refused(tmp_path_factory):
    root = tmp_path_factory.mktemp("scan") / "proj"
    shutil.copytree(FLASK_FIXTURES / "fix_ssrf_private", root)
    found = scan_descriptors(root)
    assert found
    result = FixEngine().propose(root, found[0][1])
    assert isinstance(result, NoSafeFix) and "private destination" in result.reason


# --------------------------------------------------------------------------------------------
# requests under the public-address policy: connections pinned to the checked address
# --------------------------------------------------------------------------------------------

def test_pinned_helper_imports_only_the_stdlib_and_the_http_stack_the_call_already_used():
    tree = ast.parse(PINNED)
    assert isinstance(tree.body[0], ast.FunctionDef) and len(tree.body) == 1
    assert "pyspector" not in PINNED.replace(op_mod.PINNED_NAME, "").replace(op_mod.HELPER_NAME, "")
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"ipaddress", "socket", "urllib", "requests", "urllib3"}, imported


def test_allowlist_policy_keeps_the_plain_requests_call():
    out = fix("import requests\n\n\ndef f(u):\n    return requests.get(u)\n", "requests.get", None,
              {"allowed_hosts": ["api.example.com"]}).new_source
    assert "_public_http" not in out and "requests.get(_safe_outbound_url(u, allowed_hosts=" in out


class _Recorder(http.server.BaseHTTPRequestHandler):
    hits: List[Tuple[str, str]] = []

    def do_GET(self):  # noqa: N802 - http.server API
        type(self).hits.append((self.path, self.headers.get("Host", "")))
        body = b"internal-secret"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def loopback_server(monkeypatch):
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy", "NO_PROXY",
                "no_proxy"):
        monkeypatch.delenv(key, raising=False)
    _Recorder.hits = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _scripted_resolver(monkeypatch, answers: Dict[str, List[str]]) -> List[str]:
    """``getaddrinfo``: each listed name answers the next address of its script (the last one repeats);
    numeric hosts resolve normally; every name lookup is recorded."""
    real = socket.getaddrinfo
    asked: List[str] = []

    def resolve(host, port, *args, **kwargs):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host in answers:
            asked.append(host)
            script = answers[host]
            ip = script.pop(0) if len(script) > 1 else script[0]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    return asked


def test_dns_rebinding_after_the_check_reaches_the_internal_server_without_pinning(monkeypatch, loopback_server):
    """The control: the previous shape (check, then requests resolves again) is defeated by rebinding."""
    _scripted_resolver(monkeypatch, {"rebind.example": ["93.184.216.34", "127.0.0.1"]})
    unpinned = load("import requests\n\n\n" + SAFE + "\n\ndef run(url):\n"
                    "    return requests.get(_safe_outbound_url(url), timeout=3).text\n")
    assert unpinned["run"]("http://rebind.example:%d/secret" % loopback_server) == "internal-secret"
    assert _Recorder.hits == [("/secret", "rebind.example:%d" % loopback_server)]


def test_dns_rebinding_after_the_check_is_refused_by_the_pinned_connection(monkeypatch, loopback_server):
    asked = _scripted_resolver(monkeypatch, {"rebind.example": ["93.184.216.34", "127.0.0.1"]})
    _original, patched = pair("requests")
    with pytest.raises(ValueError, match="non-public"):
        patched["run"]("http://rebind.example:%d/secret" % loopback_server)
    assert _Recorder.hits == [] and asked == ["rebind.example", "rebind.example"]


def test_the_pinned_connection_goes_to_the_checked_address_and_keeps_the_host_name(monkeypatch, loopback_server):
    """One lookup per connection, the socket goes to that address, the Host header keeps the name."""
    asked = _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _original, patched = pair("requests")
    # this test is about pinning, not the policy: the loopback test server counts as public here
    monkeypatch.setattr(ipaddress.IPv4Address, "is_global", property(lambda self: True))
    monkeypatch.setattr(ipaddress.IPv4Address, "is_private", property(lambda self: False))
    assert patched["run"]("http://app.example:%d/data?x=1" % loopback_server) == "internal-secret"
    assert _Recorder.hits == [("/data?x=1", "app.example:%d" % loopback_server)]
    # the URL check and the connection each resolve once; urllib3 then connects to the literal address
    assert asked == ["app.example", "app.example"]


def test_https_pinning_keeps_the_host_name_for_tls(monkeypatch):
    """The socket goes to the checked address; TLS (SNI and certificate matching) still gets the host name."""
    import urllib3.connection

    seen = []

    class Stop(Exception):
        pass

    def fake_socket(connection):                       # no network: record where the socket would go
        seen.append(("socket", type(connection).__name__, connection._dns_host))
        return socket.socket()                         # never connected; closed by urllib3

    def fake_wrap(*args, **kwargs):
        seen.append(("tls", kwargs.get("server_hostname")))
        raise Stop()

    monkeypatch.setattr(urllib3.connection.HTTPConnection, "_new_conn", fake_socket)
    monkeypatch.setattr(urllib3.connection, "_ssl_wrap_socket_and_match_hostname", fake_wrap)
    _scripted_resolver(monkeypatch, {"secure.example": ["93.184.216.34"]})
    _original, patched = pair("requests")
    with pytest.raises(Stop):
        patched["run"]("https://secure.example/x")
    assert seen == [("socket", "Https", "93.184.216.34"), ("tls", "secure.example")]


def test_a_checked_address_that_cannot_be_reached_gives_way_to_the_next(monkeypatch):
    """example.com answered two IPv6 and two IPv4 addresses and its first one timed out now and then: requests itself
    moved on to the next address, so the pinned connection must too, or normal use breaks after the fix."""
    import urllib3.connection
    from urllib3.exceptions import ConnectTimeoutError

    tried = []

    class Reached(Exception):
        pass

    def fake_socket(connection):                       # no network: the first address times out, the next answers
        tried.append(connection._dns_host)
        if len(tried) == 1:
            raise ConnectTimeoutError(connection, "Connection to example.com timed out. (connect timeout=3)")
        raise Reached()

    answers = ["2606:4700:10::ac42:93f3", "2606:4700:10::6814:179a", "104.20.23.154", "172.66.147.243"]

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))
                for ip in answers]

    monkeypatch.setattr(urllib3.connection.HTTPConnection, "_new_conn", fake_socket)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    _original, patched = pair("requests")
    with pytest.raises(Reached):
        patched["run"]("http://example.com/")
    assert tried == answers[:2]                        # the second checked address, not a failure of normal use


def test_pinned_api_keeps_the_requests_signatures_and_defaults(net):
    ns = load("import requests\n\n\n" + SAFE + "\n\n" + PINNED)
    api = ns["_public_http"]()
    net.script["https://public.example/r"] = (302, {"Location": "https://public.example/final"}, b"")
    assert api.head("https://public.example/r").status_code == 302          # head: no redirects by default
    assert api.get("https://public.example/r").status_code == 200           # get: follows
    assert api.get("https://public.example/q", params={"a": "1"}).url == "https://public.example/q?a=1"
    assert api.post("https://public.example/p", "body").request.body == "body"                    # data positional
    assert api.request("PUT", "https://public.example/u").request.method == "PUT"


# --------------------------------------------------------------------------------------------
# httpx module functions that follow redirects: a client that validates every hop, connections pinned
# --------------------------------------------------------------------------------------------

def test_httpx_client_helper_imports_only_the_stdlib_and_the_http_stack_the_call_already_used():
    tree = ast.parse(PINNED_HTTPX)
    assert isinstance(tree.body[0], ast.FunctionDef) and len(tree.body) == 1
    assert "pyspector" not in PINNED_HTTPX.replace(op_mod.PINNED_HTTPX_NAME, "").replace(op_mod.HELPER_NAME, "")
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"ipaddress", "socket", "httpx", "httpcore"}, imported


class _Redirector(http.server.BaseHTTPRequestHandler):
    """``/start`` redirects to ``target``; every other path answers ``body of <path>``."""

    hits: List[Tuple[str, str]] = []
    target = ""

    def do_GET(self):  # noqa: N802 - http.server API
        type(self).hits.append((self.path, self.headers.get("Host", "")))
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", type(self).target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = ("body of %s" % self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def redirect_server(monkeypatch):
    pytest.importorskip("httpx")
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy", "NO_PROXY",
                "no_proxy"):
        monkeypatch.delenv(key, raising=False)
    _Redirector.hits, _Redirector.target = [], ""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _loopback_counts_as_public(monkeypatch):
    """These tests are about redirects and pinning, not the address policy: the loopback test server counts as a
    public address; every other address keeps its real class."""
    for name, value in (("is_global", True), ("is_private", False), ("is_loopback", False)):
        real = getattr(ipaddress.IPv4Address, name).fget
        monkeypatch.setattr(ipaddress.IPv4Address, name, property(
            lambda self, real=real, value=value: value if str(self) == "127.0.0.1" else real(self)))


def test_httpx_redirects_to_permitted_destinations_are_still_followed(monkeypatch, redirect_server):
    _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _loopback_counts_as_public(monkeypatch)
    original, patched = pair("httpx")
    _Redirector.target = "http://app.example:%d/final" % redirect_server
    url = "http://app.example:%d/start" % redirect_server
    assert original["run"](url) == patched["run"](url) == "body of /final"
    host = "app.example:%d" % redirect_server
    assert _Redirector.hits == [("/start", host), ("/final", host)] * 2


def test_httpx_a_redirect_to_an_internal_name_is_refused_before_it_is_sent(monkeypatch, redirect_server):
    _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _loopback_counts_as_public(monkeypatch)
    original, patched = pair("httpx")
    _Redirector.target = "http://localhost:%d/secret" % redirect_server
    url = "http://app.example:%d/start" % redirect_server
    assert original["run"](url) == "body of /secret"           # the control: httpx itself follows it
    _Redirector.hits = []
    with pytest.raises(ValueError, match="local or internal name"):
        patched["run"](url)
    assert _Redirector.hits == [("/start", "app.example:%d" % redirect_server)]


def test_httpx_a_redirect_to_a_non_public_address_is_refused_before_it_is_sent(monkeypatch, redirect_server):
    _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _loopback_counts_as_public(monkeypatch)
    _original, patched = pair("httpx")
    _Redirector.target = "http://169.254.169.254/latest/meta-data/"
    with pytest.raises(ValueError, match="non-public"):
        patched["run"]("http://app.example:%d/start" % redirect_server)
    assert _Redirector.hits == [("/start", "app.example:%d" % redirect_server)]


def test_httpx_dns_rebinding_after_the_check_reaches_the_internal_server_without_pinning(monkeypatch, redirect_server):
    """The control: checking the URL and then letting httpx resolve the name again is defeated by rebinding."""
    _scripted_resolver(monkeypatch, {"rebind.example": ["93.184.216.34", "127.0.0.1"]})
    unpinned = load("import httpx\n\n\n" + SAFE + "\n\ndef run(url):\n"
                    "    return httpx.get(_safe_outbound_url(url), timeout=3).text\n")
    assert unpinned["run"]("http://rebind.example:%d/secret" % redirect_server) == "body of /secret"


def test_httpx_dns_rebinding_after_the_check_is_refused_by_the_pinned_connection(monkeypatch, redirect_server):
    asked = _scripted_resolver(monkeypatch, {"rebind.example": ["93.184.216.34", "127.0.0.1"]})
    _original, patched = pair("httpx")
    with pytest.raises(ValueError, match="non-public"):
        patched["run"]("http://rebind.example:%d/secret" % redirect_server)
    assert _Redirector.hits == [] and asked == ["rebind.example", "rebind.example"]


def test_httpx_the_pinned_connection_goes_to_the_checked_address_and_keeps_the_host_name(monkeypatch, redirect_server):
    _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _loopback_counts_as_public(monkeypatch)
    real_connect = socket.create_connection
    connected: List[str] = []

    def record(address, *args, **kwargs):
        connected.append(address[0])
        return real_connect(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", record)
    _original, patched = pair("httpx")
    assert patched["run"]("http://app.example:%d/data?x=1" % redirect_server) == "body of /data?x=1"
    assert connected == ["127.0.0.1"]
    assert _Redirector.hits == [("/data?x=1", "app.example:%d" % redirect_server)]


def test_httpx_validating_client_keeps_the_request_api(monkeypatch, redirect_server):
    _scripted_resolver(monkeypatch, {"app.example": ["127.0.0.1"]})
    _loopback_counts_as_public(monkeypatch)
    ns = load("import httpx\n\n\n" + SAFE + "\n\n" + PINNED_HTTPX)
    base = "http://app.example:%d" % redirect_server
    response = ns["_public_httpx"](timeout=3).get(base + "/q", params={"a": "1"}, headers={"X-Test": "1"})
    assert response.status_code == 200 and str(response.url) == base + "/q?a=1"
    assert response.text == "body of /q?a=1"                   # read before the client closed
    _Redirector.target = base + "/final"
    assert ns["_public_httpx"]().get(base + "/start").status_code == 302           # follows only when asked
    assert ns["_public_httpx"]().request("GET", base + "/start", follow_redirects=True).text == "body of /final"


# ---- every fetch of the destination: a session fallback is pinned too, an unguardable client refuses -------------

FALLBACK = '''import cloudscraper
import requests


def fetch_page(url):
    headers = {"User-Agent": "Mozilla/5.0"}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
    except requests.RequestException as e:
        scraper = cloudscraper.create_scraper(delay=100)
        response = scraper.get(url)
    return response.text
'''


def _function(source: str, name: str) -> str:
    return source[source.index("def %s(" % name):]


def test_a_session_fallback_fetching_the_same_url_is_pinned_in_the_same_edit():
    """After requests.get(url) the except handler fetched the same url through a
    cloudscraper.create_scraper(delay=100) session; a fix of the first call alone left that path open (reviewer:
    "cloudscraper.get(url) fallback follows redirect unchecked: BYPASS")."""
    edit = fix(FALLBACK, "requests.get")
    assert _function(edit.new_source, "fetch_page") == '''def fetch_page(url):
    headers = {"User-Agent": "Mozilla/5.0"}
    try:
        response = _public_http().get(url, headers=headers, timeout=10)
        response.raise_for_status()
    except requests.RequestException as e:
        scraper = _public_session(cloudscraper.create_scraper(delay=100))
        response = scraper.get(url)
    return response.text
'''
    assert "def _public_session(session):" in edit.new_source and "def _public_http():" in edit.new_source
    assert any("cloudscraper.create_scraper session built at line 11" in note for note in edit.notes)


def test_a_local_session_configured_only_by_headers_is_a_pinned_session():
    """An app's fallback: session = requests.Session(); session.headers.update(BROWSER_HEADERS);
    session.get(url, timeout=30, allow_redirects=True)."""
    source = ("import requests\n\nBROWSER_HEADERS = {'User-Agent': 'x'}\n\n\ndef fetch(url):\n"
              "    try:\n        return requests.get(url, timeout=30).text\n    except requests.RequestException:\n"
              "        session = requests.Session()\n        session.headers.update(BROWSER_HEADERS)\n"
              "        resp = session.get(url, timeout=30, allow_redirects=True)\n        return resp.text\n")
    out = _function(fix(source, "requests.get").new_source, "fetch")
    assert "session = _public_http()\n" in out and "session.headers.update(BROWSER_HEADERS)" in out
    # the session's own call, when it is the reported one, is fixed where the session is built
    own = _function(fix(source, "session.get").new_source, "fetch")
    assert "session = _public_http()\n" in own


def test_a_fetch_of_the_same_destination_that_cannot_be_guarded_refuses_the_fix():
    # an app's curl_cffi call, imported under an alias
    curl = FALLBACK.replace("import cloudscraper\n", "from curl_cffi import requests as curl_requests\n").replace(
        "        scraper = cloudscraper.create_scraper(delay=100)\n        response = scraper.get(url)\n",
        "        response = curl_requests.get(url, impersonate='chrome120', timeout=30)\n")
    assert "also fetched by curl_cffi.requests.get at line 11" in refusal(curl, "requests.get")
    # a session given its own adapters is configured elsewhere
    mounted = FALLBACK.replace("        response = scraper.get(url)\n",
                               "        scraper.mount('https://', object())\n        response = scraper.get(url)\n")
    assert "also fetched by cloudscraper.create_scraper at line 13" in refusal(mounted, "requests.get")
    # another name for the destination, or a lookup that is no HTTP client, changes nothing
    other = FALLBACK.replace("response = scraper.get(url)", "response = scraper.get(backup_url)").replace(
        "def fetch_page(url):", "def fetch_page(url, backup_url):")
    assert "_public_session" not in _function(fix(other, "requests.get").new_source, "fetch_page")
    cache = FALLBACK.replace("        scraper = cloudscraper.create_scraper(delay=100)\n        response = scraper.get(url)\n",
                             "        response = {}.get(url)\n")
    assert "_public_http().get(url" in fix(cache, "requests.get").new_source


def test_the_pinned_session_keeps_its_configuration_and_refuses_internal_destinations(monkeypatch, loopback_server):
    import requests as _requests

    asked = _scripted_resolver(monkeypatch, {"rebind.example": ["93.184.216.34", "127.0.0.1"],
                                             "internal.example": ["127.0.0.1"]})
    helper = load(op_mod.PINNED_SESSION_SOURCE)["_public_session"]
    session = _requests.Session()
    session.headers.update({"X-Kept": "yes"})
    pinned = helper(session)
    assert pinned is session and pinned.headers["X-Kept"] == "yes"
    with pytest.raises(ValueError, match="non-public"):
        pinned.get("http://internal.example:%d/secret" % loopback_server, timeout=3)
    with pytest.raises(ValueError, match="non-public"):                  # rebinding between check and connect
        pinned.get("http://rebind.example:%d/secret" % loopback_server, timeout=3)
    assert _Recorder.hits == [] and "rebind.example" in asked
    with pytest.raises(ValueError):
        helper(object())                                                  # only a requests session is pinned
