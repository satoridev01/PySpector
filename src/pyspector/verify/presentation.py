"""How a verified finding reads for a person: the evidence standard of a proof of concept.

The oracle decides whether a finding is verified; nothing here changes that verdict.  This module shapes what the
report shows so a reader can check the proof without trusting the tool:

* **the payload in words** - what the malicious value does, not only its bytes (a base64 pickle is decoded into
  the call it makes);
* **the observed effect, bound to this run** - the fresh canary file and its content, the computed value, the
  system-file lines, the oracle callback;
* **the negative control beside it** - the same request with the benign value, and what did not happen;
* **a harmless demonstration** where the sink executes code: the output of ``id`` from inside the sandbox;
* **the application's documented use of the input** - an example the app itself shows (a form placeholder or
  value, a default, a schema example, a test) replayed as a legitimate control whose response must survive a fix.

Transcripts are excerpts around the evidence: a consumer that keeps only the first part of an output (Satori keeps
the first 2000 characters) still shows the lines that prove the effect.  When the effect happens out of band - a
canary file written in the sandbox, a request received by the isolated oracle - the output starts with that record
(``effect_block``), then the HTTP exchange that caused it.

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import copy
import html
import json
import pickletools
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from pyspector.verify.models import RequestSpec

#: Characters of a transcript kept for a consumer that truncates outputs (Satori keeps 2000).
TRANSCRIPT_LIMIT = 1800
_WINDOW_BEFORE = 240
_WINDOW_AFTER = 560
_MAX_EXAMPLE = 200


# --------------------------------------------------------------------------------------------
# transcripts
# --------------------------------------------------------------------------------------------

def _split_http(stdout: str) -> Tuple[str, str]:
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in stdout:
            head, body = stdout.split(sep, 1)
            return head, body
    return "", stdout


def transcript_excerpt(stdout: str, markers: Sequence[str], limit: int = TRANSCRIPT_LIMIT) -> str:
    """``stdout`` (an HTTP transcript) cut to ``limit`` characters around the first occurrence of each marker:
    the status line and headers, then the body windows that contain the evidence, with the omitted spans marked.
    Without a marker in the body the start of the body is kept."""
    if len(stdout) <= limit:
        return stdout
    head, body = _split_http(stdout)
    if len(head) > 600:
        head = head[:600] + " [...]"
    budget = max(200, limit - len(head) - 4)
    spans: List[Tuple[int, int]] = []
    for marker in markers:
        if not marker:
            continue
        at = body.find(marker)
        if at < 0:
            continue
        spans.append((max(0, at - _WINDOW_BEFORE), min(len(body), at + len(marker) + _WINDOW_AFTER)))
    if not spans:
        spans = [(0, min(len(body), budget))]
    spans.sort()
    merged: List[Tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    parts: List[str] = []
    used = 0
    cursor = 0
    for start, end in merged:
        if used >= budget:
            break
        if start > cursor:
            parts.append("[... %d characters omitted ...]" % (start - cursor))
        piece = body[start:min(end, start + budget - used)]
        parts.append(piece)
        used += len(piece)
        cursor = start + len(piece)
    if cursor < len(body):
        parts.append("[... %d characters omitted ...]" % (len(body) - cursor))
    return head + "\r\n\r\n" + "\n".join(parts)


def markers_for(result: Any) -> List[str]:
    """What proves the effect inside a response, most specific first."""
    plan = getattr(result, "plan", None)
    params = dict(plan.oracle.params) if plan is not None else {}
    markers: List[str] = []
    for key in ("expected", "product"):
        if params.get(key) not in (None, ""):
            markers.append(str(params[key]))
    oracle = getattr(result, "oracle", None)
    for value in ((getattr(oracle, "data", None) or {}).values() if oracle is not None else []):
        if isinstance(value, str) and 0 < len(value) <= 200 and not value.startswith("/"):
            markers.append(value)
    markers.append("uid=")
    markers.extend(str(t) for t in (params.get("tokens") or [])[:1])
    return list(dict.fromkeys(m for m in markers if m))


# --------------------------------------------------------------------------------------------
# the payload in words
# --------------------------------------------------------------------------------------------

def _json_fields(body: Any) -> List[Tuple[str, str, str]]:
    """``(location, name, value)`` of a JSON body's fields; for an MCP ``tools/call`` the tool's arguments."""
    if not isinstance(body, dict):
        return []
    params = body.get("params") if body.get("method") == "tools/call" else None
    if isinstance(params, dict) and isinstance(params.get("arguments"), dict):
        where = "MCP tool `%s` argument" % params.get("name")
        return [(where, str(k), v if isinstance(v, str) else json.dumps(v)) for k, v in params["arguments"].items()]
    return [("JSON field", str(k), v if isinstance(v, str) else json.dumps(v)) for k, v in body.items()]


def tainted_slot(request: RequestSpec, tokens: Sequence[str], name: Optional[str] = None
                 ) -> Optional[Tuple[str, str, str]]:
    """``(location, name, value)`` of the request field that carries the payload: the one holding a run token,
    else the field called ``name``."""
    fields: List[Tuple[str, str, str]] = []
    for key, values in (request.query or {}).items():
        fields.extend(("query", key, str(v)) for v in values)
    for key, values in (request.form or {}).items():
        fields.extend(("form field", key, str(v)) for v in values)
    event = (request.socketio or {}).get("event") if request.socketio else None
    if event and isinstance(request.json, dict):
        label = "Socket.IO event %r field" % event
        fields.extend((label, str(k), v if isinstance(v, str) else json.dumps(v)) for k, v in request.json.items())
    elif event and request.json is not None:
        fields.append(("Socket.IO event %r data" % event, "", str(request.json)))
    else:
        fields.extend(_json_fields(request.json))
    for key, value in (request.cookies or {}).items():
        fields.append(("cookie", key, str(value)))
    if request.body:
        fields.append(("body", "", str(request.body)))
    for location, key, value in fields:
        if any(t and t in value for t in tokens):
            return location, key, value
    if name:
        for location, key, value in fields:
            if key == name:
                return location, key, value
    return fields[0] if len(fields) == 1 else None


def field_carrying(request: RequestSpec, value: str) -> Tuple[str, str]:
    """``(location, name)`` of the request field whose value is exactly ``value`` (``("request", "")`` if none)."""
    candidates: List[Tuple[str, str, str]] = []
    for key, values in (request.query or {}).items():
        candidates.extend(("query", key, str(v)) for v in values)
    for key, values in (request.form or {}).items():
        candidates.extend(("form field", key, str(v)) for v in values)
    candidates.extend(_json_fields(request.json))
    for key, carried in (request.cookies or {}).items():
        candidates.append(("cookie", key, str(carried)))
    if request.body:
        candidates.append(("body", "", str(request.body)))
    for location, key, carried in candidates:
        if carried == value:
            return location, key
    return "request", ""


def describe_pickle(value: str) -> Optional[str]:
    """The call a base64 pickle makes when it is loaded (read with :mod:`pickletools`; never unpickled)."""
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:  # noqa: BLE001 - not base64
        return None
    try:
        ops = list(pickletools.genops(raw))
    except Exception:  # noqa: BLE001 - not a pickle
        return None
    strings = [arg for _op, arg, _pos in ops if isinstance(arg, str)]
    if len(strings) >= 3 and any(op.name == "REDUCE" for op, _a, _p in ops):
        module, name, argument = strings[0], strings[1], strings[-1]
        return "%s.%s(%r)" % (module, name, argument)
    return None


def explain_payload(verifier: Any, plan: Any, descriptor: Any = None) -> str:
    """The payload in words: the family verifier's own explanation, else the field and the value it carries."""
    explain = getattr(verifier, "explain", None)
    if callable(explain):
        try:
            text = explain(plan)
        except Exception:  # noqa: BLE001 - an explanation is a courtesy
            text = None
        if text:
            return str(text)
    tokens = [str(t) for t in (plan.oracle.params.get("tokens") or [])]
    name = None
    if descriptor is not None:
        for spec in getattr(descriptor, "required_inputs", None) or []:
            if getattr(spec, "role", "") == "tainted":
                name = spec.name
    slot = tainted_slot(plan.request, tokens, name)
    if slot is None:
        return "the %s request %s carries the payload" % (plan.request.method, plan.request.path)
    location, key, value = slot
    decoded = describe_pickle(value)
    if decoded:
        return "the %s %s carries a base64 pickle that, when the server loads it, calls %s" % (
            location, ("`%s`" % key) if key else "", decoded)
    shown = value if len(value) <= 160 else value[:157] + "..."
    return "the %s %s is set to `%s`" % (location, ("`%s`" % key) if key else "", shown)


# --------------------------------------------------------------------------------------------
# the observed effect and the negative control
# --------------------------------------------------------------------------------------------

def observed_effect(result: Any, canary_text: Optional[str] = None) -> str:
    oracle = getattr(result, "oracle", None)
    plan = getattr(result, "plan", None)
    params = dict(plan.oracle.params) if plan is not None else {}
    kind = getattr(oracle, "kind", "") or ""
    if kind == "canary-file":
        path = params.get("marker_path") or "the canary file"
        if canary_text:
            return "the sandbox file %s was created by this request and contains:\n%s" % (path, canary_text.strip())
        return "the sandbox file %s was created by this request" % path
    if kind == "response-contains" and params.get("product") is not None and params.get("operands"):
        a, b = params["operands"][:2]
        return "the response contains %s, the value of %s*%s computed by the server from the request" % (
            params["product"], a, b)
    if kind == "distinctive-system":
        stdout = getattr(getattr(result, "reproduction", None), "stdout", "") or ""
        lines = [html.unescape(line.strip()) for line in stdout.splitlines() if re.search(r"^\S+:x?:\d+:\d+:", line.strip())
                 or re.search(r"\w+:x:\d+:\d+:", line)]
        target = (getattr(oracle, "data", None) or {}).get("target") or "the system file"
        if lines:
            return "the response contains lines of %s from the sandbox:\n%s" % (target, "\n".join(lines[:4]))
        return "the response contains content of %s" % target
    if kind == "backtracking-time":
        data = getattr(oracle, "data", None) or {}
        return ("the request of %s characters kept the application matching %r for %s s (a same-length input the "
                "pattern accepts was answered at once)" % (params.get("length", "?"), params.get("pattern", ""),
                                                           data.get("elapsed_s", "?")))
    if kind == "http-callback":
        tokens = params.get("tokens") or []
        return "the isolated oracle service received a request carrying %s from the application" % (
            tokens[0] if tokens else "this run's token")
    return str(getattr(oracle, "detail", "") or "")


#: Heading of the HTTP part of a PoC output that starts with an out-of-band effect record.
HTTP_SECTION = "== HTTP response to the exploit request =="
_ID_OUTPUT = re.compile(r"uid=\d+\([^)\s<]*\)(?:\s+gid=\d+\([^)\s<]*\))?(?:\s+groups=[\w(),.\-]*)?")


def id_output(text: Any) -> str:
    """The ``id`` output (``uid=... gid=... groups=...``) found in ``text`` (HTML unescaped, tags left out), or ``""``."""
    match = _ID_OUTPUT.search(html.unescape(str(text or "")))
    return match.group(0) if match else ""


def oracle_log(hits: Sequence[Dict[str, Any]], limit: int = 3) -> List[Dict[str, Any]]:
    """What the isolated oracle recorded, reduced to what a reader checks: method, path, client and user agent."""
    out: List[Dict[str, Any]] = []
    for hit in list(hits)[:limit]:
        headers = hit.get("headers") if isinstance(hit.get("headers"), dict) else {}
        path = str(hit.get("path") or "")
        if hit.get("query"):
            path += "?" + str(hit["query"])
        entry = {"method": str(hit.get("method") or "GET"), "path": path, "from": str(hit.get("remote") or "")}
        if headers.get("user-agent"):
            entry["user_agent"] = str(headers["user-agent"])[:120]
        out.append(entry)
    return out


def oracle_log_line(entry: Mapping[str, Any]) -> str:
    line = "%s %s" % (entry.get("method") or "GET", entry.get("path") or "/")
    if entry.get("from"):
        line += " from %s" % entry["from"]
    if entry.get("user_agent"):
        line += " (User-Agent: %s)" % entry["user_agent"]
    return line


def effect_block(shown: Mapping[str, Any], oracle_kind: str) -> str:
    """The out-of-band effect as the first lines of a PoC output (``""`` when the effect is in the response)."""
    if oracle_kind == "canary-file" and (shown.get("canary") or {}).get("content"):
        canary = shown["canary"]
        return "== effect in the sandbox: %s (written by the exploited process) ==\n%s\n" % (
            canary.get("path"), str(canary["content"]).strip())
    if oracle_kind == "http-callback" and shown.get("oracle_log"):
        lines = [oracle_log_line(entry) for entry in shown["oracle_log"]]
        return ("== request received by the isolated oracle (sandbox network, no internet access) ==\n%s\n"
                % "\n".join(lines))
    if oracle_kind == "served-upload" and (shown.get("served_upload") or {}).get("path"):
        served = shown["served_upload"]
        return ("== the upload served back by the application ==\nGET %s -> HTTP %s (%s): its script ran in the "
                "isolated browser with this run's token\n" % (served["path"], served.get("status"),
                                                               served.get("content_type") or "no content type"))
    return ""


def demonstration_block(shown: Mapping[str, Any]) -> str:
    """The harmless demonstration of a verified sink as the first lines of a PoC output, when the proof itself is in
    the response (a computed value): what ``id`` answered reads at a glance, where Satori keeps only the start of the
    evidence text (``""`` without a demonstration that printed one)."""
    demo = shown.get("demonstration") or {}
    uid = id_output(demo.get("output"))
    if not uid:
        return ""
    return "== demonstration: %s ==\n%s\n" % (demo.get("what") or "a follow-up request", uid)


def negative_summary(result: Any, base_url: str) -> Optional[Dict[str, str]]:
    plan = getattr(result, "plan", None)
    if plan is None:
        return None
    for control in plan.controls:
        if control.kind != "negative":
            continue
        seen = next((c for c in getattr(result, "controls", []) if c.name == control.name), None)
        detail = getattr(seen, "detail", "") if seen is not None else ""
        status = getattr(seen, "status", None) if seen is not None else None
        return {"command": control.request.curl(base_url),
                "observed": "HTTP %s; no effect (%s)" % (status, detail) if status else "no effect (%s)" % detail}
    return None


# --------------------------------------------------------------------------------------------
# the application's documented use of an input
# --------------------------------------------------------------------------------------------

_EXAMPLE_MARKER = re.compile(r"(?:^|(?<=[\s(\[]))(?:e\.\s?g\.|eg\.|ex\.|examples?:|for example|for instance|"
                             r"such as|like|try)\s*[:,]?\s*", re.I)
_TEMPLATE_CALL = re.compile(r"""(?:render_template|TemplateResponse|render(?:_to_response)?|get_template)\(\s*"""
                            r"""(?:request\s*,\s*)?(?:name\s*=\s*)?['"]([\w./-]+\.(?:html|htm|jinja2?|j2|txt))['"]""")


def _clean_example(text: str) -> Optional[str]:
    text = html.unescape(text).strip()
    m = _EXAMPLE_MARKER.search(text)
    if m:
        text = text[m.end():]
        text = re.split(r"[)\]]\s*$|\)\s|\s\(|,\s", text, maxsplit=1)[0]
    else:
        if re.search(r"\s", text) or re.match(r"(?i)^(enter|type|your|select|choose|search)\b", text):
            return None
    text = text.strip().strip("\"'`").rstrip(").]").strip()
    if not text or len(text) > _MAX_EXAMPLE or "\n" in text:
        return None
    return text


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _handler_source(root: Path, route: Any) -> Tuple[str, str, int]:
    rel = getattr(route, "file", None)
    if not rel:
        return "", "", 0
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "", rel, 0
    start = max(1, int(getattr(route, "line", None) or 1))
    end = int(getattr(route, "end_line", None) or min(len(lines), start + 80))
    return "\n".join(lines[start - 1:end]), rel, start


def _templates(root: Path, app_dir: str, names: Iterable[str]) -> List[Path]:
    base = root / app_dir if app_dir not in ("", ".") else root
    found: List[Path] = []
    for name in names:
        leaf = name.rsplit("/", 1)[-1]
        for path in sorted(base.rglob(leaf)):
            if any(part in ("node_modules", ".git", "site-packages") for part in path.parts):
                continue
            if path.as_posix().endswith(name) and path not in found:
                found.append(path)
    return found[:6]


#: A value shaped like an attack on any family: a documented use must be normal use, never a payload (an
#: intentionally vulnerable app's tests often send the exploit itself).
_ATTACK_SHAPED = re.compile(
    r"\.\.[/\\]|%2e%2e|%00|\x00|^/(?:etc|proc|sys|root|var|usr|bin|dev|boot|home)(?:/|$)|^[A-Za-z]:\\|"
    r"[;|`]|&&|\$\(|\$\{|<\s*/?\s*(?:script|iframe|img|svg)\b|\bon[a-z]+\s*=|javascript:|\{\{|\{%|#\{|"
    r"'\s*(?:or|and|union)\b|\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|--\s|/\*|\b(?:sleep|benchmark|pg_sleep)\s*\(|"
    r"__import__|__class__|\bos\.(?:system|popen)|\b(?:eval|exec|compile)\s*\(|"
    r"\b(?:file|gopher|dict|ftp|jar|php)://|169\.254\.|metadata\.google|\blocalhost\b|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]",
    re.I)
#: Test files and functions that exercise attacks rather than normal use.
_ATTACK_TEST = re.compile(r"payload|exploit|attack|malicious|inject|traversal|xss|sqli|ssrf|rce|vuln|security|"
                          r"pentest|fuzz|bypass|evil|hack", re.I)


def is_attack_shaped(value: str) -> bool:
    """Whether ``value`` looks like an attack payload rather than a normal input."""
    return bool(_ATTACK_SHAPED.search(value or ""))


def documented_examples(project_root: Path, app: Any, route: Any, name: str, location: str = ""
                        ) -> List[Tuple[str, str]]:
    """Values the application itself documents for input ``name`` of ``route``: ``(value, "path:line")``, the
    strongest evidence of normal use first.

    Read statically, nothing is executed: a value a test sends to the same route; an example in the placeholder of
    the form field (``e.g., 7*7``), the value of a field or option the page submits; an ``example=`` of the
    parameter's schema; and last a default in the handler (``request.form.get(name, "1+1")``), which is only the
    value used when the field is absent."""
    root = Path(project_root)
    tiers: Dict[str, List[Tuple[str, str]]] = {"test": [], "template": [], "schema": [], "default": []}

    def add(tier: str, value: Optional[str], source: str) -> None:
        if value and not is_attack_shaped(value) and all(value != v for found in tiers.values() for v, _s in found):
            tiers[tier].append((value, source))

    if not name or not re.match(r"^[\w.\-\[\]]{1,80}$", name):
        return []
    quoted = re.escape(name)
    source_text, rel, start = _handler_source(root, route)
    app_dir = getattr(app, "app_dir", ".") or "."
    path_literal = str(getattr(route, "path", "") or "")
    if path_literal and path_literal != "/":
        tests_root = root / app_dir if app_dir not in ("", ".") else root
        for test in sorted(tests_root.rglob("test*.py"))[:40]:
            if _ATTACK_TEST.search(test.relative_to(root).as_posix()):
                continue                                  # a test of attacks documents the exploit, not normal use
            try:
                text = test.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in re.finditer(re.escape(path_literal) + r"['\"][^\n]{0,200}", text):
                function = re.findall(r"^\s*(?:async\s+)?def\s+(\w+)", text[:m.start()], re.M)
                if function and _ATTACK_TEST.search(function[-1]):
                    continue
                window = text[m.start():m.start() + 400]
                v = re.search(r"['\"]%s['\"]\s*:\s*['\"]([^'\"\n]{1,%d})['\"]" % (quoted, _MAX_EXAMPLE), window)
                if v:
                    add("test", v.group(1), "%s:%d" % (test.relative_to(root).as_posix(), _line_of(text, m.start())))
    template_names = _TEMPLATE_CALL.findall(source_text)
    field = re.compile(r"<(input|textarea|select)\b([^>]*\bname\s*=\s*['\"]%s['\"][^>]*)>" % quoted, re.I)
    for path in _templates(root, app_dir, template_names):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        where = path.relative_to(root).as_posix()
        for m in field.finditer(text):
            tag, attrs = m.group(1).lower(), m.group(2)
            line = _line_of(text, m.start())
            placeholder = re.search(r"\bplaceholder\s*=\s*['\"]([^'\"]*)['\"]", attrs)
            if placeholder:
                add("template", _clean_example(placeholder.group(1)), "%s:%d" % (where, line))
            value = re.search(r"\bvalue\s*=\s*['\"]([^'\"]*)['\"]", attrs)
            if value and value.group(1).strip() and "{{" not in value.group(1) and "{%" not in value.group(1):
                add("template", html.unescape(value.group(1)).strip()[:_MAX_EXAMPLE], "%s:%d" % (where, line))
            if tag == "select":
                block = text[m.end():text.find("</select>", m.end())]
                option = re.search(r"<option\b[^>]*\bvalue\s*=\s*['\"]([^'\"]+)['\"]", block, re.I)
                if option and "{{" not in option.group(1):
                    add("template", option.group(1), "%s:%d" % (where, line))
    for m in re.finditer(r"\b%s\b[^=\n]*=\s*\w*\([^)]*\bexamples?\s*=\s*\[?\s*['\"]([^'\"\n]{1,%d})['\"]" % (
            quoted, _MAX_EXAMPLE), source_text):
        add("schema", m.group(1), "%s:%d" % (rel, start + _line_of(source_text, m.start()) - 1))
    for m in re.finditer(r"\.get\(\s*['\"]%s['\"]\s*,\s*['\"]([^'\"\n]{1,%d})['\"]" % (quoted, _MAX_EXAMPLE),
                         source_text):
        add("default", m.group(1), "%s:%d" % (rel, start + _line_of(source_text, m.start()) - 1))
    return tiers["test"] + tiers["template"] + tiers["schema"] + tiers["default"]


def with_input_value(request: RequestSpec, name: str, location: str, value: str) -> Optional[RequestSpec]:
    """A copy of ``request`` with input ``name`` (at ``location``) set to ``value``; ``None`` when the request does
    not carry that input where it can be replaced."""
    out = copy.deepcopy(request)
    if location in ("form", "") and out.form is not None and name in out.form:
        out.form[name] = [value]
        return out
    if location in ("query", "") and name in (out.query or {}):
        out.query[name] = [value]
        return out
    params = out.json.get("params") if isinstance(out.json, dict) and out.json.get("method") == "tools/call" else None
    if location in ("json", "") and isinstance(params, dict) and isinstance(params.get("arguments"), dict) \
            and name in params["arguments"]:
        params["arguments"][name] = value             # an argument of the MCP tool the request calls
        return out
    if location in ("json", "body", "") and isinstance(out.json, dict) and name in out.json:
        out.json[name] = value
        return out
    if location in ("cookie", "") and name in (out.cookies or {}):
        out.cookies[name] = value
        return out
    if location in ("body", "raw") and out.body is not None:
        out.body = value
        return out
    return None


# --------------------------------------------------------------------------------------------
# a public external reference for out-of-band evidence (Satori's callback collaborator)
# --------------------------------------------------------------------------------------------

#: What a published reproduction names instead of the sandbox's private oracle and application (as JSSpector's).
CALLBACK_PLACEHOLDER = "CALLBACK_HOST"
TARGET_VARIABLE = "TARGET_HOST"
TARGET_DEFAULT = '%s="${%s:-127.0.0.1}"' % (TARGET_VARIABLE, TARGET_VARIABLE)


def callback_host() -> Optional[str]:
    """The Satori callback host configured with ``PYSPECTOR_VERIFY_CALLBACK_URL`` (``https://<id>.callback.satori.ci``),
    else ``None``.  Anything else is ignored: only that fixed service is ever contacted."""
    import os

    from pyspector.verify import callbacks

    return callbacks.host_of(os.environ.get("PYSPECTOR_VERIFY_CALLBACK_URL", ""))


def relay_public_callback(hit: Dict[str, Any], token: str, host: Optional[str] = None, opener: Any = None,
                          what: str = "the hit was mirrored to") -> Optional[Dict[str, Any]]:
    """Mirror a verified oracle hit to the Satori callback ``host`` the payload named (``host`` ``None``: the one
    ``PYSPECTOR_VERIFY_CALLBACK_URL`` configures), from the verifier's machine - the sandboxed app never reaches the
    internet: ``https://<host><hit path>``, with the hit's method and user agent as the metadata Satori keeps.  The
    answer ``CANARY <token>`` confirms the registered callback recorded it.  Best effort: the isolated oracle hit
    stays the proof and a relay failure changes nothing."""
    import urllib.request

    from pyspector.verify import callbacks

    host = host if host is not None else callback_host()
    path = str(hit.get("path") or "")
    if not host or not callbacks.is_callback_host(host) or not token or token not in path or not path.startswith("/"):
        return None
    url = "https://%s%s" % (host, path)
    agent = str(hit.get("user_agent") or (hit.get("headers") or {}).get("user-agent") or "unknown")[:200]
    headers = {"User-Agent": agent, "X-Satori-Callback-Relay": "isolated-target",
               "X-Satori-Original-Method": str(hit.get("method") or "GET")[:10]}
    out: Dict[str, Any] = {"url": url, "relayed": False, "confirmed": False, "what": what}
    open_url = opener or (lambda request: urllib.request.urlopen(request, timeout=15))
    try:
        with open_url(urllib.request.Request(url, headers=headers)) as response:
            status = int(getattr(response, "status", 200))
            body = response.read(4096)
    except Exception as exc:  # noqa: BLE001
        out["error"] = type(exc).__name__
        return out
    out["relayed"] = 200 <= status < 400
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    # the service answers ``CANARY <token>`` (``SATORI_CANARY_<token>`` in its other deployment) for a registered token
    canary = re.compile(r"(?:SATORI_CANARY_|\bCANARY )%s\b" % re.escape(callbacks.callback_token(host)))
    out["confirmed"] = out["relayed"] and bool(canary.search(text))
    return out


def _private_forms(netlocs: Sequence[str], placeholder: str) -> List[Tuple[str, str]]:
    """``(private form, public form)`` pairs for each address in ``netlocs`` (``host[:port]``): the URL, its
    percent-encoded spelling and the bare address, longest first."""
    pairs: List[Tuple[str, str]] = []
    for netloc in dict.fromkeys(n for n in netlocs if n):
        encoded = netloc.replace(":", "%3A")
        pairs += [("http://" + netloc, "http://" + placeholder), ("https://" + netloc, "https://" + placeholder),
                  ("http%3A%2F%2F" + encoded, "http%3A%2F%2F" + placeholder),
                  ("http%3a%2f%2f" + encoded.replace("%3A", "%3a"), "http%3a%2f%2f" + placeholder),
                  (encoded, placeholder), (netloc, placeholder)]
        host = netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc
        if host != netloc and "." in host:        # a public name (the callback host) also appears without its port
            pairs.append((host, placeholder))
    return sorted(dict.fromkeys(pairs), key=lambda pair: len(pair[0]), reverse=True)


def public_text(text: str, target: str, oracle_netlocs: Sequence[str]) -> str:
    """``text`` of a published proof with the sandbox's private addresses replaced: the oracle (or the callback host
    the oracle answered under) by ``CALLBACK_HOST``, the application ``target`` by ``TARGET_HOST``."""
    if not isinstance(text, str) or not text:
        return text
    for old, new in _private_forms(oracle_netlocs, CALLBACK_PLACEHOLDER):
        text = text.replace(old, new)
    app = urlsplit(target).netloc if target else ""
    if app:
        port = app.rsplit(":", 1)[1] if ":" in app else ""
        public = TARGET_VARIABLE + (":" + port if port else "")
        text = text.replace(app, public).replace(app.replace(":", "%3A"), public.replace(":", "%3A"))
    return text


def _shell_replace(command: str, old: str, expanded: str) -> Tuple[str, int]:
    """Replace every ``old`` in a shell ``command`` by ``expanded`` (a string with a ``${VAR}``), quoting it for the
    context each occurrence is in (single-quoted, double-quoted or bare)."""
    out: List[str] = []
    single = double = False
    opened = -1                       # index in ``out`` of the quote that opened the current single-quoted string
    count = i = 0
    while i < len(command):
        ch = command[i]
        if ch == "#" and not single and not double and (i == 0 or command[i - 1] in " \t\n;"):
            # a comment runs to the end of its line, and a quote in it opens nothing (``# the database's
            # administrator ...`` of an Odoo reproduction left every later URL single-quoted and never expanded)
            end = command.find("\n", i)
            end = len(command) if end == -1 else end
            comment = command[i:end]
            count += comment.count(old)
            out.append(comment.replace(old, expanded))
            i = end
            continue
        if ch == "'" and not double:
            single = not single
            opened = len(out) if single else -1
        elif ch == '"' and not single:
            double = not double
        elif ch == "\\" and not single and i + 1 < len(command):
            out.append(command[i:i + 2])
            i += 2
            continue
        elif command.startswith(old, i):
            if single and opened == len(out) - 1:
                out.pop()                 # 'http://app:8000/x' -> "http://${VAR}:8000"'/x'
                out.append('"%s"\'' % expanded)
                opened = len(out) - 1
            else:
                out.append("'\"%s\"'" % expanded if single else expanded if double else '"%s"' % expanded)
            i += len(old)
            count += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), count


def public_command(command: str, target: str, oracle_netlocs: Sequence[str]) -> str:
    """A published reproduction command: the private oracle becomes ``CALLBACK_HOST``, and the application ``target``
    the ``TARGET_HOST`` shell variable (``TARGET_HOST="${TARGET_HOST:-127.0.0.1}"; curl ... "http://${TARGET_HOST}:8000"
    ...``), as JSSpector's reproductions read."""
    if not isinstance(command, str) or not command:
        return command
    for old, new in _private_forms(oracle_netlocs, CALLBACK_PLACEHOLDER):
        command = command.replace(old, new)
    parts = urlsplit(target) if target else None
    if not parts or not parts.netloc:
        return command
    port = ":%d" % parts.port if parts.port else ""
    command, count = _shell_replace(command, "%s://%s" % (parts.scheme, parts.netloc),
                                    "%s://${%s}%s" % (parts.scheme, TARGET_VARIABLE, port))
    return "%s; %s" % (TARGET_DEFAULT, command) if count else command


def public_fields(value: Any, target: str, oracle_netlocs: Sequence[str], key: str = "") -> Any:
    """``value`` (a published proof: dicts, lists, strings) with :func:`public_command` applied to its ``command`` /
    ``commands`` entries and :func:`public_text` to every other string."""
    if isinstance(value, str):
        if key in ("command", "commands"):
            return public_command(value, target, oracle_netlocs)
        return public_text(value, target, oracle_netlocs)
    if isinstance(value, list):
        return [public_fields(v, target, oracle_netlocs, key) for v in value]
    if isinstance(value, dict):
        return {k: public_fields(v, target, oracle_netlocs, str(k)) for k, v in value.items()}
    return value


__all__ = [
    "TRANSCRIPT_LIMIT", "transcript_excerpt", "markers_for", "tainted_slot", "describe_pickle", "explain_payload",
    "observed_effect", "negative_summary", "documented_examples", "with_input_value",
]
