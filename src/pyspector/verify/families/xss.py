"""Cross-site-scripting family verifier (verifier id ``xss``, family ``xss``; rule ``PY105``).

Sinks (sink family ``markup`` and the response sinks that share its semantics): ``mark_safe`` /
``SafeString`` / ``Markup`` (request data declared safe for HTML), and calls that put request data into the
response body unescaped (``make_response`` / ``Response`` / ``HttpResponse`` / ``HTMLResponse`` /
``render_template_string`` output).  Reflected XSS (the response of the request carries the payload) and
stored XSS (the request stores the payload, a second page renders it) are both driven.

How a plan is chosen
    1. :func:`analyze_slot` statically works out WHERE the attacker value lands in the produced page: it
       symbolically evaluates the string building around the sink (concatenation, f-strings, ``%``,
       ``.format``), follows the marked value into ``render_template_string`` / ``render_template`` /
       ``Template(...).render`` calls (reading template files from the project, never executing them), and
       returns the HTML contexts of the slot (:class:`HtmlContext`: text node, RCDATA/raw text, comment,
       ``<style>``, ``<script>`` code / ``"`` / ``'`` / template literal, quoted / unquoted attribute value -
       role plain / event handler / URL / style - or tag position) plus whether the flow is reflected or
       stored (the value is put into a container that another route renders).  Failure of the analysis only
       widens the plan list; it never blocks planning.
    2. :func:`shape_order` turns the context into an ORDERED, small list of payload shapes: the most
       specific breakout, the universal polyglot, the remaining specific shapes, then fall-backs that need
       no angle brackets / no quote characters.  A recipe may prefer one family (``html`` | ``attribute``
       | ``script`` | ``universal``).
    3. ``precheck`` of the first plan performs a **context probe of the benign response**: it sends the
       negative-control request (a plain token in the same slot), locates the token in the HTML with
       :func:`probe_contexts` and, when the page shows a context other than the one the planned shape
       targets, re-targets the (not yet sent) exploit request to the shape that fits.  The re-targeted
       payload is what the stored plan and the reproduction carry.
    4. A stored flow (``flow='stored'``) sends the payload with the plan's request (the store request, the one
       the planned sink observes) and then looks at the GET pages that may render it (``params['visit']``).

Oracle (ARCHITECTURE 5.5, kind ``browser-xss``)
    The verdict REQUIRES script execution in an isolated browser (:mod:`pyspector.verify.oracle.browser`;
    ``VERIFIER.browser`` is the :class:`BrowserOracle` used - Playwright by default, ``FakeBrowser`` in unit
    tests).  The payload calls the exposed binding ``pyspector_xss("<token>")``; only that call, recorded by
    the Python side with THIS plan's fresh token, counts.  Before the browser is launched a deterministic
    PREFILTER parses the response with :mod:`html.parser` and decides whether the payload landed unescaped
    in an executable position (auto-firing event handler, inline ``<script>`` code outside any JS string,
    ``javascript:`` in an auto-loading ``src``) of a document the browser renders as HTML; a payload that
    came out escaped, inside a comment / RCDATA / text node, in a non-HTML content type or only behind a
    user-interaction event never reaches the browser and is ``not-reproduced``.  The prefilter result is
    recorded as evidence only - it can never produce ``verified``.

Invariants
    * The injected action is HARMLESS: the page calls ``pyspector_xss("<token>")`` (a binding that only exists
      in the oracle browser; elsewhere it is a ``ReferenceError``).  Payloads contain no network access, no
      DOM access, no cookie access and no navigation (the browser oracle also aborts every request outside
      the app and oracle origins).
    * Never ``verified`` without browser execution evidence.  When the browser oracle is unavailable (or
      fails) the result is ``inconclusive`` with reason ``browser-unavailable`` / ``browser-error`` /
      ``browser-unreachable``: ``evaluate`` reports ``OracleEvidence.observed=False`` (so
      ``VerificationResult.proof_errors`` can never accept it), sets ``XssEvalOutcome.inconclusive_reason``
      and - only when the prefilter says the payload landed executable AND the planned sink was observed
      with this run's canary - ``effect_observed=True`` so the engine's partial-proof path yields
      ``inconclusive`` instead of ``not-reproduced`` (an infrastructure gap is never a security result).
    * The negative control is the same slot with a benign token; its page is visited in the browser as well
      and must not execute the control token (reflected flows: nor the exploit token).
    * ``evaluate`` reports the browser's raw verdict (this plan's token executed); the engine additionally
      requires the probe observation at the planned sink to carry this run's canary, so a script that runs
      through an unrelated error page that echoes the payload is never ``verified``.
    * ``precheck`` refuses an attempt whose token is already present on a rendered page (stale evidence).
    * Browser visits are cached per (app, token, request) so the engine's polling stays cheap.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import ipaddress
import json
import os
import re
import string
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, urlsplit

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
)
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec, RequestSpec
from pyspector.verify.oracle.browser import (
    BINDING_NAME,
    BrowserOracle,
    BrowserResult,
    FakeBrowser,
    default_browser,
    payload_call,
)
from pyspector.verify.sandbox.base import HttpResult

ORACLE_KIND = "browser-xss"
LEGIT_VALUE = "hello"
BROWSER_ENV = "PYSPECTOR_XSS_BROWSER"
MAX_VISITS = 3                      # pages visited in the browser per request
MAX_RENDER_ROUTES = 3               # candidate render routes of a stored flow

REASON_UNAVAILABLE = "browser-unavailable"
REASON_ERROR = "browser-error"
REASON_UNREACHABLE = "browser-unreachable"

_MARKUP_CALLS = ("mark_safe", "markup", "safestring", "mark_for_escaping", "safetext", "safebytes", "literal")
_RESPONSE_CALLS = ("make_response", "response", "httpresponse", "htmlresponse", "streaminghttpresponse",
                   "render_template_string", "html")
_PASS_THROUGH = {"markup", "mark_safe", "safestring", "safetext", "str", "make_response", "response",
                 "httpresponse", "htmlresponse", "html", "literal", "unicode", "text_type"}
_RENDER_STRING_CALLS = {"render_template_string", "template", "from_string"}
_RENDER_FILE_CALLS = {"render_template", "render", "render_to_string", "templateresponse", "get_template",
                      "select_template", "render_to_response"}
_STORE_METHODS = {"append", "add", "extend", "insert", "put", "push", "appendleft", "setdefault", "update"}
_NEUTRALISING_FILTERS = {"forceescape", "force_escape", "striptags", "escapejs", "tojson", "json_script",
                         "urlencode", "urlize", "xmlattr"}


# ============================================================================================
# 1. HTML context scanner
# ============================================================================================

CATEGORIES = ("text", "rcdata", "comment", "style", "script-code", "script-dq", "script-sq", "script-tpl",
              "attr-dq", "attr-sq", "attr-unq", "tag")

_URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "xlink:href", "background", "cite",
              "longdesc", "manifest", "icon", "ping", "srcset", "codebase", "profile", "usemap"}
_RCDATA_TAGS = {"textarea", "title", "xmp", "noscript", "iframe", "noembed", "noframes", "plaintext"}
_NAME_END = re.compile(r"[\s/>]")


@dataclass(frozen=True)
class HtmlContext:
    """Where an injected string lands in the document."""

    category: str                    # one of CATEGORIES
    tag: str = ""                    # enclosing tag (attribute contexts, RCDATA)
    attr: str = ""                   # attribute name (attribute contexts)
    role: str = ""                   # attribute role: plain | event | url | style

    @property
    def label(self) -> str:
        parts = [self.category]
        if self.role and self.role != "plain":
            parts.append(self.role)
        if self.tag and self.category in ("rcdata", "attr-dq", "attr-sq", "attr-unq", "tag"):
            parts.append("<%s>" % self.tag)
        return ":".join(parts)

    def to_dict(self) -> Dict[str, str]:
        return {"category": self.category, "tag": self.tag, "attr": self.attr, "role": self.role, "label": self.label}


def js_state(code: str) -> str:
    """The lexical state at the end of ``code`` (JavaScript): ``'code'``, ``'dq'``, ``'sq'``, ``'tpl'``,
    ``'lc'`` (line comment) or ``'bc'`` (block comment).  Regex literals are not modelled."""
    state = "code"
    stack: List[int] = []          # brace depth of the ``${`` openings of template literals (innermost last)
    depth = 0
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == '"':
                state = "dq"
            elif c == "'":
                state = "sq"
            elif c == "`":
                state = "tpl"
            elif c == "/" and nxt == "/":
                state, i = "lc", i + 1
            elif c == "/" and nxt == "*":
                state, i = "bc", i + 1
            elif c == "{":
                depth += 1
            elif c == "}":
                if stack and depth == stack[-1]:
                    stack.pop()
                    state = "tpl"
                depth = max(depth - 1, 0)
        elif state in ("dq", "sq"):
            if c == "\\":
                i += 1
            elif (state == "dq" and c == '"') or (state == "sq" and c == "'") or c == "\n":
                state = "code"
        elif state == "tpl":
            if c == "\\":
                i += 1
            elif c == "`":
                state = "code"
            elif c == "$" and nxt == "{":
                depth += 1
                stack.append(depth)
                state, i = "code", i + 1
        elif state == "lc":
            if c == "\n":
                state = "code"
        elif state == "bc":
            if c == "*" and nxt == "/":
                state, i = "code", i + 1
        i += 1
    return state


def _attr_role(attr: str) -> str:
    name = attr.lower()
    if name.startswith("on"):
        return "event"
    if name in _URL_ATTRS:
        return "url"
    if name == "style":
        return "style"
    return "plain"


def scan_context(prefix: str) -> HtmlContext:
    """The :class:`HtmlContext` an injected value would have if it directly followed ``prefix`` (the
    document text before the slot).  A small HTML tokenizer: data, tags and attributes (quoted / unquoted),
    comments, raw-text elements (``script`` / ``style``) and RCDATA elements."""
    i, n = 0, len(prefix)
    while True:
        # -- data state
        lt = prefix.find("<", i)
        if lt < 0:
            return HtmlContext("text")
        i = lt
        if prefix.startswith("<!--", i):
            end = prefix.find("-->", i + 4)
            if end < 0:
                return HtmlContext("comment")
            i = end + 3
            continue
        if prefix.startswith("<!", i) or prefix.startswith("<?", i):
            end = prefix.find(">", i + 2)
            if end < 0:
                return HtmlContext("comment")
            i = end + 1
            continue
        closing = prefix.startswith("</", i)
        j = i + (2 if closing else 1)
        if j >= n or not prefix[j].isalpha():
            i += 1                                    # a literal "<" in text
            continue
        k = j
        while k < n and not _NAME_END.match(prefix[k]):
            k += 1
        tag = prefix[j:k].lower()
        if k >= n:
            return HtmlContext("tag", tag=tag)        # the value extends the tag name
        # -- inside a tag: attributes
        i = k
        raw_after: Optional[str] = None
        while True:
            while i < n and (prefix[i].isspace() or prefix[i] == "/"):
                i += 1
            if i >= n:
                return HtmlContext("tag", tag=tag)
            if prefix[i] == ">":
                i += 1
                if not closing and (tag in ("script", "style") or tag in _RCDATA_TAGS):
                    raw_after = tag
                break
            a0 = i
            while i < n and not prefix[i].isspace() and prefix[i] not in "=>/":
                i += 1
            attr = prefix[a0:i].lower()
            j2 = i
            while j2 < n and prefix[j2].isspace():
                j2 += 1
            if j2 >= n:
                return HtmlContext("tag", tag=tag)
            if prefix[j2] != "=":
                i = j2
                continue
            j2 += 1
            while j2 < n and prefix[j2].isspace():
                j2 += 1
            role = _attr_role(attr)
            if j2 >= n:
                return HtmlContext("attr-unq", tag=tag, attr=attr, role=role)
            q = prefix[j2]
            if q in "\"'":
                end = prefix.find(q, j2 + 1)
                if end < 0:
                    return HtmlContext("attr-dq" if q == '"' else "attr-sq", tag=tag, attr=attr, role=role)
                i = end + 1
                continue
            e = j2
            while e < n and not prefix[e].isspace() and prefix[e] != ">":
                e += 1
            if e >= n:
                return HtmlContext("attr-unq", tag=tag, attr=attr, role=role)
            i = e
        if raw_after is None:
            continue
        # -- raw text / RCDATA element content
        close = re.compile(r"</%s(?=[\s/>])" % re.escape(raw_after), re.I).search(prefix, i)
        if close is None:
            body = prefix[i:]
            if raw_after == "script":
                state = js_state(body)
                cat = {"code": "script-code", "dq": "script-dq", "sq": "script-sq", "tpl": "script-tpl",
                       "lc": "script-code", "bc": "script-code"}[state]
                return HtmlContext(cat, tag="script")
            if raw_after == "style":
                return HtmlContext("style", tag="style")
            return HtmlContext("rcdata", tag=raw_after)
        end = prefix.find(">", close.end())
        if end < 0:
            return HtmlContext("tag", tag=raw_after)
        i = end + 1


@dataclass
class ContextProbe:
    """What a benign response shows about the slot."""

    html: bool                                   # rendered as HTML (content type)
    contexts: List[HtmlContext] = field(default_factory=list)
    occurrences: int = 0


def is_html_content_type(content_type: str) -> bool:
    """True when a browser renders the body as HTML (a missing content type is sniffed as HTML)."""
    ct = (content_type or "").split(";")[0].strip().lower()
    return ct in ("", "text/html", "application/xhtml+xml")


def probe_contexts(body: str, marker: str, content_type: str = "text/html", limit: int = 6) -> ContextProbe:
    """Locate ``marker`` (a benign token) in a response and classify each occurrence's context."""
    probe = ContextProbe(html=is_html_content_type(content_type))
    if not marker:
        return probe
    start = 0
    seen: List[HtmlContext] = []
    while True:
        idx = body.find(marker, start)
        if idx < 0:
            break
        probe.occurrences += 1
        ctx = scan_context(body[:idx])
        if ctx not in seen and len(seen) < limit:
            seen.append(ctx)
        start = idx + len(marker)
    probe.contexts = seen
    return probe


# ============================================================================================
# 2. payload shapes
# ============================================================================================

def quoteless_call(token: str) -> str:
    """Same call without quote characters: ``pyspector_xss(/<token>/.source)``."""
    payload_call(token)            # validates the token
    return "%s(/%s/.source)" % (BINDING_NAME, token)


@dataclass(frozen=True)
class Shape:
    shape_id: str
    family: str                    # 'html' | 'attribute' | 'script' | 'universal'
    label: str
    template: str                  # {call} / {qcall} / {tag}

    def render(self, token: str, tag: str = "") -> str:
        return (self.template.replace("{call}", payload_call(token))
                .replace("{qcall}", quoteless_call(token))
                .replace("{tag}", tag or "textarea"))


_IMG = "<img src=x onerror={call}>"
SHAPES: Dict[str, Shape] = {s.shape_id: s for s in (
    Shape("img-onerror", "html", "text/img-onerror", _IMG),
    Shape("svg-onload", "html", "text/svg-onload", "<svg onload={call}>"),
    Shape("script-tag", "html", "text/script", "<script>{call}</script>"),
    Shape("img-noquote", "html", "text/img-noquote", "<img src=x onerror={qcall}>"),
    Shape("rcdata-close", "html", "rcdata/close", "</{tag}>" + _IMG),
    Shape("comment-close", "html", "comment/close", "-->" + _IMG),
    Shape("style-close", "html", "style/close", "</style>" + _IMG),
    Shape("script-close", "html", "script/close-element", "</script>" + _IMG),
    Shape("js-code", "script", "script/code", "0;{call};//"),
    Shape("js-dq", "script", "script/double-quote", '";{call};//'),
    Shape("js-sq", "script", "script/single-quote", "';{call};//"),
    Shape("js-tpl", "script", "script/template-literal", "${{call}}"),
    Shape("attr-dq-img", "html", "attr/double-quote-breakout", '">' + _IMG),
    Shape("attr-sq-img", "html", "attr/single-quote-breakout", "'>" + _IMG),
    Shape("attr-unq-img", "html", "attr/unquoted-breakout", ">" + _IMG),
    Shape("attr-dq-event", "attribute", "attr/double-quote-event", '" autofocus onfocus={call} x="'),
    Shape("attr-sq-event", "attribute", "attr/single-quote-event", "' autofocus onfocus={call} x='"),
    Shape("attr-unq-event", "attribute", "attr/unquoted-event", "x autofocus onfocus={call}"),
    Shape("tag-event", "attribute", "tag/event", " autofocus onfocus={call} "),
    Shape("iframe-js", "html", "attr/javascript-url", "javascript:{call}"),
    Shape("universal", "universal", "universal/polyglot",
          "\"'>--></title></textarea></style></script></noscript>" + _IMG),
)}

_SPECIFIC: Dict[str, List[str]] = {
    "text": ["img-onerror", "svg-onload", "script-tag"],
    "rcdata": ["rcdata-close"],
    "comment": ["comment-close"],
    "style": ["style-close"],
    "script-code": ["js-code", "script-close"],
    "script-dq": ["js-dq", "script-close"],
    "script-sq": ["js-sq", "script-close"],
    "script-tpl": ["js-tpl", "script-close"],
    "attr-dq": ["attr-dq-img", "attr-dq-event"],
    "attr-sq": ["attr-sq-img", "attr-sq-event"],
    "attr-unq": ["attr-unq-img", "attr-unq-event"],
    "tag": ["tag-event", "attr-unq-img"],
}
_FALLBACKS = ["js-dq", "js-sq", "attr-dq-event", "attr-sq-event", "img-noquote"]
_UNKNOWN = ["universal", "js-dq", "js-sq", "attr-dq-event", "attr-sq-event", "img-noquote", "tag-event"]
PAYLOAD_FAMILIES = ("html", "attribute", "script", "universal")


def shape_order(context: Optional[HtmlContext], prefer: Optional[str] = None) -> List[str]:
    """Ordered shape ids for ``context`` (``None`` = unknown): most specific first, the universal polyglot
    second, then the rest of the specific shapes and the no-angle-bracket / no-quote fall-backs."""
    if context is None:
        order = list(_UNKNOWN)
    else:
        specific = list(_SPECIFIC.get(context.category, []))
        if context.category.startswith("attr-") and context.role == "url" \
                and context.tag in ("iframe", "frame", "embed"):
            specific.append("iframe-js")
        order = specific[:1] + ["universal"] + specific[1:] + _FALLBACKS
    seen: List[str] = []
    for shape_id in order:
        if shape_id not in seen:
            seen.append(shape_id)
    if prefer in PAYLOAD_FAMILIES:
        seen.sort(key=lambda s: 0 if SHAPES[s].family == prefer else 1)     # stable
    return seen


# ============================================================================================
# 3. static slot analysis
# ============================================================================================

@dataclass
class SlotAnalysis:
    """Result of :func:`analyze_slot`."""

    flow: str = "unknown"                                   # reflected | stored | unknown
    contexts: List[HtmlContext] = field(default_factory=list)
    render_functions: List[str] = field(default_factory=list)   # handler names that render a stored value
    templates: List[str] = field(default_factory=list)      # template files consulted
    notes: List[str] = field(default_factory=list)

    @property
    def primary(self) -> Optional[HtmlContext]:
        return self.contexts[0] if self.contexts else None


@dataclass
class _Part:
    lit: bool
    text: str = ""
    marked: bool = False


_PCT_RE = re.compile(r"%(\([^)]*\))?[#0\- +]*(\*|\d+)?(\.(\*|\d+))?[hlL]?([a-zA-Z%])")


def _call_name(node: ast.AST) -> str:
    func = node.func if isinstance(node, ast.Call) else node
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def tainted_names(descriptor: FindingDescriptor) -> Set[str]:
    """Identifiers the descriptor says carry the attacker value."""
    names: Set[str] = set()
    src = descriptor.source
    if src is not None and src.name:
        names.add(src.name)
    for step in descriptor.trace:
        text = (step.expression or "").strip()
        if step.kind in ("param", "assign", "call-arg") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
            names.add(text)
    for spec in descriptor.required_inputs:
        if spec.role == "tainted" and spec.name:
            names.add(spec.name)
    return names


class _Evaluator:
    """Expands a string-building expression into literal / dynamic parts; ``marked`` = attacker value."""

    def __init__(self, tainted: Set[str], source_norm: str, target: Optional[ast.AST],
                 marked_names: Optional[Set[str]] = None, source_name: str = "") -> None:
        self.tainted = tainted
        self.source_norm = source_norm
        self.source_name = source_name
        self.target = target
        self.marked_names = marked_names or set()
        self.env: Dict[str, List[_Part]] = {}
        self.depth = 0

    @staticmethod
    def norm(text: str) -> str:
        return re.sub(r"\s+", "", (text or "").replace('"', "'"))

    def _is_marked(self, node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and (n.id in self.tainted or n.id in self.marked_names):
                return True
            if isinstance(n, ast.Attribute) and n.attr in self.marked_names:
                return True
        if self.source_name and any(isinstance(n, ast.Constant) and n.value == self.source_name
                                    for n in ast.walk(node)) \
                and any(isinstance(n, ast.Name) and n.id in ("request", "req", "self") for n in ast.walk(node)):
            return True                       # request.<store>.get("<source name>", default) and friends
        if self.source_norm:
            try:
                return self.source_norm in self.norm(ast.unparse(node))
            except Exception:  # pragma: no cover
                return False
        return False

    def _dyn(self, node: ast.AST) -> List[_Part]:
        return [_Part(False, "", self._is_marked(node))]

    def parts(self, node: Optional[ast.AST]) -> List[_Part]:
        if node is None:
            return []
        self.depth += 1
        try:
            if self.depth > 24:
                return self._dyn(node)
            return self._parts(node)
        finally:
            self.depth -= 1

    def _parts(self, node: ast.AST) -> List[_Part]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [_Part(True, node.value)]
        if isinstance(node, ast.JoinedStr):
            out: List[_Part] = []
            for value in node.values:
                if isinstance(value, ast.Constant):
                    out.append(_Part(True, str(value.value)))
                elif isinstance(value, ast.FormattedValue):
                    out.extend(self.parts(value.value))
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.parts(node.left) + self.parts(node.right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self._percent(node)
        if isinstance(node, ast.Name):
            if node.id in self.marked_names:
                return [_Part(False, "", True)]
            if node.id in self.env:
                return list(self.env[node.id])
            return self._dyn(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        return self._dyn(node)

    def _percent(self, node: ast.BinOp) -> List[_Part]:
        left = node.left
        if not (isinstance(left, ast.Constant) and isinstance(left.value, str)):
            return self._dyn(node)
        template: str = left.value
        right = node.right
        args: List[ast.AST] = list(right.elts) if isinstance(right, ast.Tuple) else [right]
        out: List[_Part] = []
        pos = 0
        index = 0
        for m in _PCT_RE.finditer(template):
            if m.start() > pos:
                out.append(_Part(True, template[pos:m.start()]))
            pos = m.end()
            if m.group(5) == "%":
                out.append(_Part(True, "%"))
                continue
            arg = args[index] if index < len(args) else None
            index += 1
            out.extend(self.parts(arg) if arg is not None else [_Part(False)])
        if pos < len(template):
            out.append(_Part(True, template[pos:]))
        return out

    def _call(self, node: ast.Call) -> List[_Part]:
        if node is self.target:
            return self._wrapped(node)
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Constant) \
                and isinstance(func.value.value, str) and func.attr == "format":
            return self._format(func.value.value, node)
        name = _call_name(node).lower()
        if name in _RENDER_STRING_CALLS or name in _RENDER_FILE_CALLS:
            return [_Part(False)]          # the rendered page: contexts come from the template analysis
        if name in _PASS_THROUGH:
            return self._wrapped(node)
        return self._dyn(node)

    def _wrapped(self, node: ast.Call) -> List[_Part]:
        arg: Optional[ast.AST] = node.args[0] if node.args else None
        if arg is None:
            for kw in node.keywords:
                if kw.arg in ("text", "body", "content", "data", "html", "s", "string"):
                    arg = kw.value
        return self.parts(arg) if arg is not None else self._dyn(node)

    def _format(self, template: str, node: ast.Call) -> List[_Part]:
        out: List[_Part] = []
        auto = 0
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        try:
            fields = list(string.Formatter().parse(template))
        except ValueError:
            return self._dyn(node)
        for literal, field_name, _spec, _conv in fields:
            if literal:
                out.append(_Part(True, literal))
            if field_name is None:
                continue
            base = re.split(r"[.\[]", field_name, maxsplit=1)[0]
            arg: Optional[ast.AST] = None
            if base == "":
                arg = node.args[auto] if auto < len(node.args) else None
                auto += 1
            elif base.isdigit():
                idx = int(base)
                arg = node.args[idx] if idx < len(node.args) else None
            else:
                arg = keywords.get(base)
            out.extend(self.parts(arg) if arg is not None else [_Part(False)])
        return out

    def assign(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            self.env[stmt.targets[0].id] = self.parts(stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            self.env[stmt.target.id] = self.parts(stmt.value)


def _literal_text(parts: List[_Part]) -> str:
    return "".join(p.text if p.lit else "x" for p in parts)


def _marked_prefixes(parts: List[_Part]) -> List[str]:
    """For each marked part the literal prefix (dynamic parts rendered as ``x``) before it."""
    return [_literal_text(parts[:idx]) for idx, p in enumerate(parts) if not p.lit and p.marked]


def _find_call(tree: ast.AST, descriptor: FindingDescriptor) -> Optional[ast.Call]:
    sink = descriptor.sink
    line = sink.location.line or descriptor.line_number
    last = re.sub(r"\s+", "", sink.call).rsplit(".", 1)[-1]
    cands: List[ast.Call] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            end = getattr(node, "end_lineno", node.lineno)
            if node.lineno <= line <= end and _call_name(node) == last:
                cands.append(node)
    if not cands:
        return None
    exact = [c for c in cands if c.lineno == line and (not sink.location.col or c.col_offset == sink.location.col)]
    pool = exact or [c for c in cands if c.lineno == line] or cands
    pool.sort(key=lambda c: (c.lineno, c.col_offset))
    return pool[0]


def _enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


_TAG_STRIP = re.compile(r"\{#.*?#\}|\{%.*?%\}", re.S)
_EXPR = re.compile(r"\{\{(.*?)\}\}", re.S)


def _clean_template_prefix(text: str) -> str:
    """Template text before a slot with Jinja/Django statements and comments removed and ``{{ }}``
    expressions replaced by an inert ``x``."""
    return _EXPR.sub("x", _TAG_STRIP.sub("", text))


def template_contexts(template: str, names: Set[str], value_prefix: str = "") -> List[HtmlContext]:
    """Contexts of the ``{{ name ... }}`` expressions of ``template`` whose variable is one of ``names``
    (loop variables over those names are followed).  ``value_prefix`` is literal text the value itself
    starts with.  Output neutralised by a filter (``forceescape``, ``striptags`` ...) is skipped."""
    aliases = set(names)
    for m in re.finditer(r"\{%-?\s*for\s+([A-Za-z_]\w*)\s+in\s+([A-Za-z_]\w*)", template):
        if m.group(2) in aliases:
            aliases.add(m.group(1))
    out: List[HtmlContext] = []
    for m in _EXPR.finditer(template):
        expr = m.group(1).strip()
        head = re.match(r"([A-Za-z_]\w*)", expr)
        if not head or head.group(1) not in aliases:
            continue
        filters = {f.strip().split("(")[0].strip().lower() for f in expr.split("|")[1:]}
        if filters & _NEUTRALISING_FILTERS:
            continue
        ctx = scan_context(_clean_template_prefix(template[:m.start()]) + value_prefix)
        if ctx not in out:
            out.append(ctx)
    return out


def _find_template_file(name: str, source_file: str, read: Callable[[str], Optional[str]],
                        project_root: Any) -> Tuple[Optional[str], Optional[str]]:
    """Template ``name`` read statically from the project (``(relative path, text)``)."""
    base = source_file.rsplit("/", 1)[0] if "/" in source_file else ""
    candidates = [(base + "/" if base else "") + "templates/" + name, "templates/" + name,
                  (base + "/" if base else "") + name, name]
    for rel in dict.fromkeys(candidates):
        text = read(rel)
        if text is not None:
            return rel, text
    if project_root is not None:
        try:
            root = Path(project_root).resolve()
            skip = {".git", "node_modules", "venv", ".venv", "__pycache__", "site-packages"}
            seen = 0
            for path in sorted(root.rglob(name.rsplit("/", 1)[-1])):
                parts = path.relative_to(root).parts
                if any(p in skip for p in parts):
                    continue
                rel = "/".join(parts)
                if rel.endswith(name) and "templates" in parts:
                    text = read(rel)
                    if text is not None:
                        return rel, text
                seen += 1
                if seen > 50:
                    break
        except OSError:
            pass
    return None, None


class _SlotAnalyzer:
    def __init__(self, descriptor: FindingDescriptor, source_text: str,
                 read: Callable[[str], Optional[str]], project_root: Any) -> None:
        self.descriptor = descriptor
        self.tree = parse_source(source_text)
        self.read = read
        self.project_root = project_root
        self.result = SlotAnalysis()
        src = descriptor.source
        self.source_norm = _Evaluator.norm(src.expression) if src is not None and src.expression else ""
        self.tainted = tainted_names(descriptor)

    # -- helpers ----------------------------------------------------------------------------
    def _evaluator(self, target: Optional[ast.AST], func: Optional[ast.AST],
                   marked: Optional[Set[str]] = None) -> _Evaluator:
        ev = _Evaluator(self.tainted, self.source_norm, target, marked,
                        self.descriptor.source.name or "" if self.descriptor.source is not None else "")
        for stmt in self.tree.body:                       # module-level constants (page / template strings)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                ev.assign(stmt)
        if func is not None:
            stmts = [n for n in ast.walk(func) if isinstance(n, (ast.Assign, ast.AnnAssign))]
            for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
                ev.assign(stmt)
        return ev

    @staticmethod
    def _is_render_call(node: ast.Call) -> bool:
        name = _call_name(node).lower()
        return name in _RENDER_STRING_CALLS or name in _RENDER_FILE_CALLS

    @staticmethod
    def _template_call_for(node: ast.Call) -> ast.Call:
        """For ``Template(src).render(...)`` the call that carries the template source."""
        if isinstance(node.func, ast.Attribute) and node.func.attr == "render" and isinstance(node.func.value, ast.Call):
            inner = node.func.value
            if _call_name(inner).lower() in (_RENDER_STRING_CALLS | {"get_template"}):
                return inner
        return node

    def _template_text(self, ev: _Evaluator, node: ast.Call) -> Optional[str]:
        """Source text of the template a render call uses (a string literal or a project template file)."""
        name = _call_name(node).lower()
        if name in _RENDER_STRING_CALLS:
            arg = node.args[0] if node.args else None
            if arg is None:
                for kw in node.keywords:
                    if kw.arg in ("source", "template", "template_string"):
                        arg = kw.value
            return _literal_text(ev.parts(arg)) if arg is not None else None
        if name in _RENDER_FILE_CALLS:
            file_arg = None
            for cand in node.args[:2]:
                if isinstance(cand, ast.Constant) and isinstance(cand.value, str) \
                        and re.search(r"\.[A-Za-z0-9]+$", cand.value):
                    file_arg = cand.value
                    break
            if file_arg is None:
                for kw in node.keywords:
                    if kw.arg in ("template_name", "template", "name") and isinstance(kw.value, ast.Constant) \
                            and isinstance(kw.value.value, str):
                        file_arg = kw.value.value
            if file_arg is None:
                return None
            rel, text = _find_template_file(file_arg, self.descriptor.sink.location.file or self.descriptor.file_path,
                                            self.read, self.project_root)
            if text is None:
                self.result.notes.append("template %s not found in the project" % file_arg)
                return None
            if rel and rel not in self.result.templates:
                self.result.templates.append(rel)
            return text
        return None

    @staticmethod
    def _render_variables(node: ast.Call) -> List[Tuple[str, ast.AST]]:
        """``(variable name, value expression)`` pairs a render call passes to its template."""
        pairs: List[Tuple[str, ast.AST]] = [(kw.arg, kw.value) for kw in node.keywords if kw.arg]
        for a in node.args:
            for sub in ast.walk(a):
                if isinstance(sub, ast.Dict):
                    for k, v in zip(sub.keys, sub.values):
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            pairs.append((k.value, v))
        return pairs

    def _contexts_of_render(self, ev: _Evaluator, node: ast.Call, container: Optional[str]) -> List[HtmlContext]:
        text = self._template_text(ev, self._template_call_for(node))
        if text is None:
            return []
        out: List[HtmlContext] = []
        for var, value in self._render_variables(node):
            if container is not None:
                holds = any((isinstance(n, ast.Name) and n.id == container)
                            or (isinstance(n, ast.Attribute) and n.attr == container) for n in ast.walk(value))
                prefixes = [""] if holds else []
            else:
                prefixes = _marked_prefixes(ev.parts(value))
            for value_prefix in prefixes:
                for ctx in template_contexts(text, {var}, value_prefix):
                    if ctx not in out:
                        out.append(ctx)
        return out

    # -- flows ------------------------------------------------------------------------------
    def analyze(self) -> SlotAnalysis:
        call = _find_call(self.tree, self.descriptor)
        if call is None:
            self.result.notes.append("sink call not found in the source")
            return self.result
        func = _enclosing_function(self.tree, call.lineno)
        ev = self._evaluator(call, func)
        scope = func if func is not None else self.tree
        marked_names: Set[str] = set()
        for node in ast.walk(scope):
            if isinstance(node, ast.Assign) and any(sub is call for sub in ast.walk(node.value)):
                marked_names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        direct = self._direct_usage(scope, ev)
        stored, stored_ctx, renderers = self._stored_usage(call, func, marked_names)
        if direct:
            self.result.flow, self.result.contexts = "reflected", direct
        elif stored:
            self.result.flow, self.result.contexts, self.result.render_functions = "stored", stored_ctx, renderers
        elif self._returns_marked(scope, ev):
            self.result.flow = "reflected"
        return self.result

    @staticmethod
    def _returns_marked(scope: ast.AST, ev: _Evaluator) -> bool:
        return any(isinstance(n, ast.Return) and n.value is not None and any(p.marked for p in ev.parts(n.value))
                   for n in ast.walk(scope))

    def _direct_usage(self, scope: ast.AST, ev: _Evaluator) -> List[HtmlContext]:
        out: List[HtmlContext] = []
        for node in ast.walk(scope):
            found: List[HtmlContext] = []
            if isinstance(node, ast.Return) and node.value is not None:
                found = [scan_context(prefix) for prefix in _marked_prefixes(ev.parts(node.value))]
            elif isinstance(node, ast.Call) and self._is_render_call(node):
                found = self._contexts_of_render(ev, node, None)
            for ctx in found:
                if ctx not in out:
                    out.append(ctx)
        return out

    def _stored_usage(self, call: ast.Call, func: Optional[ast.AST],
                      marked_names: Set[str]) -> Tuple[bool, List[HtmlContext], List[str]]:
        if func is None:
            return False, [], []

        def holds_marked(value: Optional[ast.AST]) -> bool:
            if value is None:
                return False
            if any(sub is call for sub in ast.walk(value)):
                return True
            return any(isinstance(n, ast.Name) and n.id in marked_names for n in ast.walk(value))

        def ident_of(base: ast.AST) -> str:
            return base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else "")

        globals_ = {n for g in ast.walk(func) if isinstance(g, ast.Global) for n in g.names}
        containers: List[str] = []
        for node in ast.walk(func):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in _STORE_METHODS and any(holds_marked(a) for a in node.args):
                containers.append(ident_of(node.func.value))
            elif isinstance(node, ast.Assign) and holds_marked(node.value):
                for t in node.targets:
                    if isinstance(t, ast.Subscript):
                        containers.append(ident_of(t.value))
                    elif isinstance(t, ast.Attribute):
                        containers.append(t.attr)
                    elif isinstance(t, ast.Name) and t.id in globals_:
                        containers.append(t.id)
        containers = [c for c in dict.fromkeys(containers) if c]
        if not containers:
            return False, [], []
        contexts: List[HtmlContext] = []
        renderers: List[str] = []
        for container in containers:
            for other in ast.walk(self.tree):
                if not isinstance(other, (ast.FunctionDef, ast.AsyncFunctionDef)) or other is func:
                    continue
                fev = self._evaluator(None, other, marked={container})
                found: List[HtmlContext] = []
                for node in ast.walk(other):
                    if isinstance(node, ast.Call) and self._is_render_call(node):
                        found.extend(self._contexts_of_render(fev, node, container))
                    elif isinstance(node, ast.Return) and node.value is not None:
                        found.extend(scan_context(p) for p in _marked_prefixes(fev.parts(node.value)))
                if found:
                    renderers.append(other.name)
                    contexts.extend(c for c in found if c not in contexts)
        return True, contexts, list(dict.fromkeys(renderers))


def analyze_slot(descriptor: FindingDescriptor, source_text: Optional[str],
                 read: Optional[Callable[[str], Optional[str]]] = None, project_root: Any = None) -> SlotAnalysis:
    """Static analysis of where the attacker value lands (see module docstring).  Never raises."""
    if not source_text:
        return SlotAnalysis(notes=["source unavailable"])
    try:
        return _SlotAnalyzer(descriptor, source_text, read or (lambda rel: None), project_root).analyze()
    except Exception as exc:  # pragma: no cover - analysis must never block planning
        return SlotAnalysis(notes=["slot analysis failed: %s: %s" % (type(exc).__name__, exc)])


# ============================================================================================
# 4. deterministic prefilter (html.parser)
# ============================================================================================

#: tag -> events that fire without user interaction.
_AUTO_EVENTS: Dict[str, Set[str]] = {
    "img": {"onerror", "onload"}, "svg": {"onload"}, "body": {"onload", "onpageshow"},
    "iframe": {"onload"}, "frame": {"onload"}, "video": {"onerror"}, "audio": {"onerror"},
    "source": {"onerror"}, "object": {"onerror", "onload"}, "embed": {"onload"}, "link": {"onerror", "onload"},
    "script": {"onerror"}, "marquee": {"onstart"},
}
_FOCUS_EVENTS = {"onfocus", "onfocusin"}
_AUTO_SRC_TAGS = {"iframe", "frame", "embed", "object"}
_JS_TYPES = {"", "text/javascript", "application/javascript", "application/x-javascript", "text/ecmascript",
             "application/ecmascript", "module", "text/jscript"}


@dataclass
class Prefilter:
    """Deterministic judgement of a response page (evidence only - never a verdict by itself)."""

    landed: bool = False
    reason: str = "absent"     # executable | absent | html-escaped | inert | non-html | interaction-required | no-response
    executable: List[str] = field(default_factory=list)
    inert: List[str] = field(default_factory=list)
    interaction: List[str] = field(default_factory=list)
    occurrences: int = 0
    content_type: str = ""
    csp: str = ""              # '' | 'blocks-inline' | 'allows-inline'

    def to_dict(self) -> Dict[str, Any]:
        return {"landed": self.landed, "reason": self.reason, "executable": list(self.executable),
                "inert": list(self.inert), "interaction": list(self.interaction),
                "occurrences": self.occurrences, "content_type": self.content_type, "csp": self.csp}

    def summary(self) -> str:
        text = self.reason
        if self.csp == "blocks-inline":
            text += " (Content-Security-Policy forbids inline script)"
        return text


def call_regex(token: str) -> "re.Pattern[str]":
    """The payload call as it must appear in the page: the binding called with ``token`` (any quoting) or
    the quote-free form."""
    return re.compile(r"%s\s*\(\s*(?:[\"'`]\s*|/)%s" % (re.escape(BINDING_NAME), re.escape(token)))


def csp_effect(policies: Sequence[str]) -> str:
    """``'blocks-inline'`` when a policy governs script and does not allow inline script, ``'allows-inline'``
    when policies exist but permit it, ``''`` without any policy."""
    verdict = ""
    for policy in policies:
        directives: Dict[str, List[str]] = {}
        for chunk in policy.split(";"):
            bits = chunk.strip().split()
            if bits:
                directives.setdefault(bits[0].lower(), [s.lower() for s in bits[1:]])
        sources = directives.get("script-src", directives.get("default-src"))
        if sources is None:
            verdict = verdict or "allows-inline"
            continue
        has_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
        if "'unsafe-inline'" in sources and not has_hash:
            verdict = verdict or "allows-inline"
        else:
            return "blocks-inline"
    return verdict


class _PageScanner(HTMLParser):
    def __init__(self, call_re: "re.Pattern[str]", token: str, depth: int = 0) -> None:
        super().__init__(convert_charrefs=True)
        self.call_re = call_re
        self.token = token
        self.depth = depth
        self.executable: List[str] = []
        self.inert: List[str] = []
        self.interaction: List[str] = []
        self.csp_meta: List[str] = []
        self._raw: Optional[str] = None
        self._script: Optional[List[str]] = None
        self._script_ok = False
        self._template = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        if self._raw is not None or self._script is not None:
            return
        if tag == "template":
            self._template += 1
            return
        if self._template:
            return
        values = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta" and values.get("http-equiv", "").lower() == "content-security-policy":
            self.csp_meta.append(values.get("content", ""))
        if tag == "script":
            self._script = []
            self._script_ok = ("src" not in values) and (values.get("type", "").strip().lower() in _JS_TYPES)
            return
        if tag in _RCDATA_TAGS:
            self._raw = tag
        self._check_attributes(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() in ("script", "template") or tag.lower() in _RCDATA_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self._script is not None:
            if tag == "script":
                self._finish_script()
            return
        if self._raw is not None:
            if tag == self._raw:
                self._raw = None
            return
        if tag == "template" and self._template:
            self._template -= 1

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)
            return
        if self._template:
            return
        if self.token in data:
            self.inert.append("raw-text <%s>" % self._raw if self._raw else "text node")

    def handle_comment(self, data: str) -> None:
        if self.token in data:
            self.inert.append("comment")

    def close(self) -> None:
        super().close()
        if self._script is not None:
            self._finish_script()

    def _finish_script(self) -> None:
        text = "".join(self._script or [])
        ok = self._script_ok
        self._script = None
        if self.token not in text:
            return
        if not ok:
            self.inert.append("script element of a non-JavaScript type or with src")
            return
        if any(js_state(text[:m.start()]) == "code" for m in self.call_re.finditer(text)):
            self.executable.append("inline <script>")
        else:
            self.inert.append("payload inside a JavaScript string/comment")

    def _check_attributes(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        names = {k.lower() for k, _ in attrs}
        for key, value in attrs:
            name = key.lower()
            value = value or ""
            if self.token not in value:
                continue
            carries = bool(self.call_re.search(value))
            if name.startswith("on"):
                focusable = (tag in ("input", "textarea", "select", "button") or (tag == "a" and "href" in names)
                             or "tabindex" in names)
                if not carries:
                    self.inert.append("attribute %s=" % name)
                elif name in _AUTO_EVENTS.get(tag, set()) \
                        or (name in _FOCUS_EVENTS and "autofocus" in names and focusable) \
                        or (name == "ontoggle" and tag == "details" and "open" in names):
                    self.executable.append("<%s %s>" % (tag, name))
                else:
                    self.interaction.append("<%s %s> (needs a user event)" % (tag, name))
            elif name in _URL_ATTRS:
                scheme = re.sub(r"[\x00-\x20]", "", value).lower()
                if carries and scheme.startswith("javascript:"):
                    if tag in _AUTO_SRC_TAGS and name in ("src", "data"):
                        self.executable.append("<%s %s=javascript:>" % (tag, name))
                    else:
                        self.interaction.append("<%s %s=javascript:> (needs navigation)" % (tag, name))
                else:
                    self.inert.append("attribute %s=" % name)
            elif name == "srcdoc" and carries and self.depth == 0:
                inner = _PageScanner(self.call_re, self.token, depth=1)
                try:
                    inner.feed(value)
                    inner.close()
                except Exception:  # pragma: no cover - malformed markup never breaks the filter
                    pass
                self.executable.extend("srcdoc/" + e for e in inner.executable)
                self.interaction.extend("srcdoc/" + e for e in inner.interaction)
            else:
                self.inert.append("attribute %s=" % name)


_ESCAPED_RE = re.compile(r"&(lt|gt|quot|#0*60|#0*62|#0*34|#0*39|#x0*3c|#x0*3e|#x0*22|#x0*27);", re.I)


def prefilter_html(body: str, token: str, content_type: str = "text/html",
                   headers: Optional[Dict[str, str]] = None) -> Prefilter:
    """Parse ``body`` with :mod:`html.parser` and decide whether the payload carrying ``token`` landed in an
    executable position of a document the browser renders as HTML."""
    result = Prefilter(content_type=(content_type or "").split(";")[0].strip().lower())
    result.occurrences = body.count(token)
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    if "attachment" in headers.get("content-disposition", "").lower():
        result.reason = "non-html"
        result.inert.append("served as an attachment")
        return result
    if not is_html_content_type(content_type):
        result.reason = "non-html"
        return result
    scanner = _PageScanner(call_regex(token), token)
    try:
        scanner.feed(body)
        scanner.close()
    except Exception as exc:  # pragma: no cover - html.parser is lenient; a crash is evidence only
        result.inert.append("parser error: %s" % type(exc).__name__)
    result.executable = scanner.executable
    result.inert = result.inert + scanner.inert
    result.interaction = scanner.interaction
    policies = [p for p in re.split(r",(?=\s*[a-z-]+\s)", headers.get("content-security-policy", "")) if p.strip()]
    result.csp = csp_effect(policies + scanner.csp_meta)
    if result.executable:
        result.landed, result.reason = True, "executable"
    elif result.interaction:
        result.reason = "interaction-required"
    elif result.occurrences == 0:
        result.reason = "absent"
    elif _ESCAPED_RE.search(body):
        result.reason = "html-escaped"
    else:
        result.reason = "inert"
    return result


# ============================================================================================
# 5. the verifier
# ============================================================================================

@dataclass
class XssEvalOutcome(EvalOutcome):
    """``EvalOutcome`` plus the infrastructure reason an engine may map to ``inconclusive`` (see module
    docstring); engines that do not know the field ignore it."""

    inconclusive_reason: Optional[str] = None


def sink_kind(call: str) -> str:
    """``'markup'`` (declared safe for HTML) or ``'response'`` (written to the response body)."""
    name = re.sub(r"\s+", "", call or "").lower()
    last = name.rsplit(".", 1)[-1]
    if last in _MARKUP_CALLS:
        return "markup"
    if last in _RESPONSE_CALLS:
        return "response"
    return "markup"


def _host_is_local(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _replace_value(spec: RequestSpec, old: str, new: str) -> Tuple[RequestSpec, int]:
    """``spec`` with every occurrence of ``old`` (raw or percent-encoded) replaced by ``new``."""
    count = [0]
    pairs = [(old, new), (quote(old, safe=""), quote(new, safe=""))]

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            for o, n in pairs:
                if o and o in value:
                    count[0] += value.count(o)
                    value = value.replace(o, n)
            return value
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return RequestSpec.from_dict(walk(spec.to_dict())), count[0]


class XssVerifier(FamilyVerifier):
    id = "xss"
    families = ("xss",)
    oracle_kinds = (ORACLE_KIND,)

    def __init__(self, browser: Optional[BrowserOracle] = None) -> None:
        self._browser = browser
        self._default_browser: Optional[BrowserOracle] = None
        self._lock = threading.Lock()
        self._visits: Dict[Tuple[str, str, str, str], BrowserResult] = {}

    # -- browser provider ---------------------------------------------------------------------
    @property
    def browser(self) -> BrowserOracle:
        if self._browser is not None:
            return self._browser
        with self._lock:
            if self._default_browser is None:
                if os.environ.get(BROWSER_ENV, "").strip().lower() in ("off", "0", "false", "disabled"):
                    self._default_browser = FakeBrowser(is_available=False, reason="disabled by %s" % BROWSER_ENV)
                else:
                    self._default_browser = default_browser()
            return self._default_browser

    @browser.setter
    def browser(self, value: Optional[BrowserOracle]) -> None:
        self._browser = value
        with self._lock:
            self._visits.clear()

    # -- planning -----------------------------------------------------------------------------
    def analysis_for(self, ctx: PlanContext) -> SlotAnalysis:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        return analyze_slot(ctx.descriptor, source, ctx.read_project_file, ctx.project_root)

    def render_routes(self, ctx: PlanContext, analysis: SlotAnalysis) -> List[RequestSpec]:
        """GET pages that may render a stored value (static: no placeholders, no required inputs)."""
        sink_file = ctx.descriptor.sink.location.file or ctx.descriptor.file_path
        health = (ctx.app.health_path or "").rstrip("/")
        scored: List[Tuple[int, int, RequestSpec]] = []
        for index, route in enumerate(ctx.app.routes):
            methods = [m.upper() for m in (route.methods or [])]
            if methods and "GET" not in methods:
                continue
            if re.search(r"[<{:*]", route.path):
                continue
            if any(p.required and p.location in ("query", "path", "header", "cookie") for p in route.params):
                continue
            if health and route.path.rstrip("/") == health:
                continue
            score = 0 if route.handler in analysis.render_functions else (1 if route.file == sink_file else 2)
            scored.append((score, index, RequestSpec(method="GET", path=route.path, encoding="query")))
        scored.sort(key=lambda t: (t[0], t[1]))
        return [s for _, _, s in scored[:MAX_RENDER_ROUTES]]

    def _flows(self, ctx: PlanContext, analysis: SlotAnalysis) -> List[Tuple[str, List[RequestSpec]]]:
        if analysis.flow == "stored":
            visits = self.render_routes(ctx, analysis)
            if not visits:
                ctx.notes.append("stored XSS: no GET route renders the stored value")
                return []
            return [("stored", visits)]
        flows: List[Tuple[str, List[RequestSpec]]] = [("reflected", [])]
        methods = [m.upper() for m in (ctx.active_route.methods or [])]
        if analysis.flow == "unknown" and methods and "GET" not in methods:
            visits = self.render_routes(ctx, analysis)
            if visits:
                flows.append(("stored", visits))
        return flows

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        analysis = self.analysis_for(ctx)
        order = shape_order(analysis.primary, ctx.recipe.payload_family)
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for flow, visits in self._flows(ctx, analysis):
            for shape_id in order:
                for variant in variants:
                    if len(plans) >= ctx.limit:
                        return plans
                    plan = self._plan(ctx, SHAPES[shape_id], variant, flow, visits, analysis, adaptive=not plans)
                    if plan is not None:
                        plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no XSS payload shape applies to this slot")
        return plans

    def _plan(self, ctx: PlanContext, shape: Shape, variant: str, flow: str, visits: List[RequestSpec],
              analysis: SlotAnalysis, adaptive: bool) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("xss").token
        control_token = factory.token("xssctl").token
        primary = analysis.primary
        value = shape.render(token, primary.tag if primary is not None and primary.category == "rcdata" else "")
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, control_token, variant)
            legit = legitimate_control(ctx, LEGIT_VALUE, variant, expect_status=self.legitimate_expect())
        except Exception as exc:       # the adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        visit_dicts = [v.to_dict() for v in visits]
        params: Dict[str, Any] = {
            "tokens": [token, control_token],
            "flow": flow,
            "payload": value,
            "shape_id": shape.shape_id,
            "context": primary.category if primary is not None else "unknown",
            "contexts": [c.to_dict() for c in analysis.contexts],
            "visit": visit_dicts,
            "adaptive": bool(adaptive and flow == "reflected" and ctx.recipe.value_encoding == "none"),
            "controls": {"negative": {"tokens": [control_token], "visit": visit_dicts}},
            "browser": {"timeout_s": 10.0, "settle_ms": 500},
        }
        oracle = OracleSpec(kind=ORACLE_KIND, params=params)
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": shape.shape_id, "family": shape.family, "label": shape.label,
                               "context": params["context"], "flow": flow,
                               "sink_kind": sink_kind(ctx.descriptor.sink.call)})

    def legitimate_expect(self) -> Optional[List[int]]:
        return None

    # -- precheck: stale evidence + context probe ----------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        if ctx.control is not None:
            return None
        params = ctx.params
        token = (params.get("tokens") or [None])[0]
        if not token:
            return None
        if params.get("flow") == "stored":
            for spec in params.get("visit") or []:
                try:
                    res = ctx.run.request(RequestSpec.from_dict(spec))
                except Exception:
                    continue
                if res.ok and token in res.text():
                    return "token %r is already present on %s before this attempt" % (token, spec.get("path"))
            return None
        if params.get("adaptive"):
            self._retarget(ctx)
        return None

    def _retarget(self, ctx: EvalContext) -> None:
        """Context probe of the benign response: re-target the exploit request to the shape that fits the
        page (best effort; any problem leaves the planned payload untouched)."""
        plan, params = ctx.plan, ctx.params
        params["adaptive"] = False                      # one probe per plan; the stored plan is frozen
        negative = next((c for c in plan.controls if c.kind == "negative"), None)
        control_token = (((params.get("controls") or {}).get("negative") or {}).get("tokens") or [None])[0]
        if negative is None or not control_token:
            return
        try:
            res = ctx.run.request(negative.request)
        except Exception:
            return
        if not res.ok:
            return
        probe = probe_contexts(res.text(), control_token, res.header("content-type") or "")
        params["probe"] = {"html": probe.html, "occurrences": probe.occurrences,
                           "contexts": [c.to_dict() for c in probe.contexts], "retargeted": False}
        if not probe.html or not probe.contexts:
            return
        observed = probe.contexts[0]
        if observed.category == params.get("context"):
            return
        shape = SHAPES[shape_order(observed)[0]]
        new_value = shape.render(params["tokens"][0], observed.tag if observed.category == "rcdata" else "")
        new_request, count = _replace_value(plan.request, str(params.get("payload") or ""), new_value)
        if not count:
            return
        plan.request = new_request
        params.update({"payload": new_value, "shape_id": shape.shape_id, "context": observed.category})
        plan.shape.update({"payload": shape.shape_id, "family": shape.family, "label": shape.label,
                           "context": observed.category})
        params["probe"]["retargeted"] = True

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        if ctx.control is None:
            return self._evaluate_exploit(ctx)
        if ctx.control.kind != "negative":
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                     detail="legitimate controls are not oracle-evaluated"))
        return self._evaluate_control(ctx)

    @staticmethod
    def _targets(ctx: EvalContext, params: Dict[str, Any], spec: RequestSpec
                 ) -> List[Tuple[RequestSpec, Optional[HttpResult]]]:
        """``(page spec, response)`` pairs to examine: the request's own response (reflected) or the render
        pages of a stored flow."""
        if (ctx.plan.oracle.params.get("flow") or "reflected") != "stored":
            return [(spec, ctx.response)]
        out: List[Tuple[RequestSpec, Optional[HttpResult]]] = []
        for raw in params.get("visit") or []:
            visit = RequestSpec.from_dict(raw)
            try:
                out.append((visit, ctx.run.request(visit)))
            except Exception:
                out.append((visit, None))
        return out

    @staticmethod
    def _prefilter(token: str, response: Optional[HttpResult]) -> Prefilter:
        if response is None or not response.ok:
            return Prefilter(reason="no-response")
        return prefilter_html(response.text(), token, response.header("content-type") or "", response.headers)

    def _visit(self, ctx: EvalContext, browser: BrowserOracle, spec: RequestSpec, tokens: Sequence[str],
               role: str) -> BrowserResult:
        key = (ctx.run.base_url, tokens[0], role, json.dumps(spec.to_dict(), sort_keys=True, default=str))
        with self._lock:
            cached = self._visits.get(key)
        if cached is not None:
            return cached
        opts = ctx.plan.oracle.params.get("browser") or {}
        result = browser.visit(spec, base_url=ctx.run.base_url, tokens=list(tokens), oracle_url=ctx.run.oracle_url,
                               timeout_s=float(opts.get("timeout_s", 10.0)), settle_ms=int(opts.get("settle_ms", 500)))
        with self._lock:
            if len(self._visits) >= 256:
                self._visits.pop(next(iter(self._visits)))
            self._visits[key] = result
        return result

    def _browser_ready(self, ctx: EvalContext) -> Tuple[Optional[BrowserOracle], str, str]:
        """``(browser, reason, detail)``; ``browser`` is ``None`` when no visit can be performed."""
        browser = self.browser
        sandbox_browser = getattr(ctx.run, "sandbox_browser", None)
        if callable(sandbox_browser) and not _host_is_local(ctx.run.base_url) \
                and not getattr(browser, "reaches_sandbox_network", False):
            browser = sandbox_browser()          # Docker: Chromium on the sandbox network, as the app sees it
        if not browser.available():
            return None, REASON_UNAVAILABLE, browser.unavailable_reason() or "browser oracle unavailable"
        if not _host_is_local(ctx.run.base_url) and not getattr(browser, "reaches_sandbox_network", False):
            return None, REASON_UNREACHABLE, ("the app is only reachable inside the sandbox network (%s) while "
                                              "the browser oracle runs on the host" % ctx.run.base_url)
        return browser, "", ""

    @staticmethod
    def _sink_data(ctx: EvalContext) -> Dict[str, Any]:
        obs = ctx.observation
        return {"observed": obs is not None, "matched_planned_sink": bool(obs and obs.matched_planned_sink),
                "carries_canary": bool(obs and obs.carries_canary)}

    def _evaluate_exploit(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params
        token = (params.get("tokens") or [None])[0]
        if not token:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no token recorded"))
        sink = self._sink_data(ctx)
        sink_bound = bool(sink["matched_planned_sink"] and sink["carries_canary"])
        data: Dict[str, Any] = {"token": token, "flow": params.get("flow") or "reflected",
                                "shape": params.get("shape_id"), "context": params.get("context"), "sink": sink}
        if params.get("probe"):
            data["context_probe"] = params["probe"]
        filtered = [(spec, self._prefilter(token, response))
                    for spec, response in self._targets(ctx, params, ctx.plan.request)]
        data["prefilter"] = [dict(pf.to_dict(), path=spec.path) for spec, pf in filtered]
        landed = [(spec, pf) for spec, pf in filtered if pf.landed]
        notes: List[str] = []
        if not landed:
            best = filtered[0][1] if filtered else Prefilter(reason="no-response")
            detail = "payload did not land in an executable position: %s" % best.summary()
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail, data=data))
        browser, reason, why = self._browser_ready(ctx)
        if browser is None:
            return self._inconclusive(reason, why, landed, sink_bound, data)
        executed: List[str] = []
        errors: List[str] = []
        for spec, pf in landed[:MAX_VISITS]:
            result = self._visit(ctx, browser, spec, [token], "exploit")
            if not result.available:
                return self._inconclusive(REASON_UNAVAILABLE, result.error or "browser unavailable", landed,
                                          sink_bound, data)
            executed.extend(result.executed)
            if result.error:
                errors.append(result.error)
            if result.observed and token in result.executed:
                data.update({"executed": list(dict.fromkeys(result.executed)), "blocked": list(result.blocked),
                             "page": spec.path})
                detail = "script carrying token %s executed in the isolated browser (%s)" % (token, pf.executable[0])
                if not sink_bound:
                    notes.append("the planned sink was not observed with this run's canary on this request")
                return EvalOutcome(True, OracleEvidence(kind=ORACLE_KIND, observed=True, detail=detail, data=data),
                                   notes)
        data["executed"] = list(dict.fromkeys(executed))
        foreign = sorted({t for t in executed if t != token})
        if foreign:
            notes.append("another token executed (not this plan's): %s" % ", ".join(foreign))
        if errors and not executed:
            return self._inconclusive(REASON_ERROR, errors[0], landed, sink_bound, data)
        why_not = "the payload landed in an executable position but no script carrying token %s ran" % token
        if landed[0][1].csp == "blocks-inline":
            why_not += " (Content-Security-Policy forbids inline script)"
        return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail=why_not, data=data), notes)

    @staticmethod
    def _inconclusive(reason: str, why: str, landed: List[Tuple[RequestSpec, Prefilter]], sink_bound: bool,
                      data: Dict[str, Any]) -> XssEvalOutcome:
        data = dict(data, reason=reason, browser_detail=why)
        detail = "%s: %s; prefilter: payload landed in an executable position (%s)" % (
            reason, why, landed[0][1].executable[0])
        return XssEvalOutcome(effect_observed=bool(sink_bound),
                              evidence=OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail, data=data),
                              notes=[reason + ": no verdict without browser execution evidence"],
                              inconclusive_reason=reason)

    def _evaluate_control(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.control_params()
        control_token = (params.get("tokens") or [None])[0]
        exploit_token = (ctx.plan.oracle.params.get("tokens") or [None])[0]
        flow = ctx.plan.oracle.params.get("flow") or "reflected"
        if not control_token:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no control token"))
        watch = [control_token] + ([exploit_token] if flow == "reflected" and exploit_token else [])
        data: Dict[str, Any] = {"token": control_token, "control": ctx.control.name if ctx.control else ""}
        browser, reason, why = self._browser_ready(ctx)
        if browser is None:
            data["reason"] = reason
            return EvalOutcome(False, OracleEvidence(
                kind=ORACLE_KIND, observed=False,
                detail="%s: the control page was not visited (%s)" % (reason, why), data=data))
        executed: List[str] = []
        for spec, response in self._targets(ctx, params, ctx.control.request)[:MAX_VISITS]:
            if response is None or not response.ok:
                continue
            executed.extend(self._visit(ctx, browser, spec, watch, "control").executed)
        hit = [t for t in executed if t in watch]
        data["executed"] = list(dict.fromkeys(executed))
        if hit:
            return EvalOutcome(True, OracleEvidence(
                kind=ORACLE_KIND, observed=True,
                detail="a script ran while the benign control page was open (token %s)" % hit[0], data=data))
        return EvalOutcome(False, OracleEvidence(
            kind=ORACLE_KIND, observed=False, detail="benign value did not execute any script", data=data))


VERIFIER = XssVerifier()


@contextmanager
def use_browser(browser: Optional[BrowserOracle]) -> Iterator[XssVerifier]:
    """Temporarily make ``browser`` the oracle of the module-level :data:`VERIFIER` (tests, embedding)."""
    previous = VERIFIER._browser
    VERIFIER.browser = browser
    try:
        yield VERIFIER
    finally:
        VERIFIER.browser = previous
