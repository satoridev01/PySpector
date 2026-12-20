"""Issue -> :class:`~pyspector.findings.model.FindingDescriptor` enrichment and JSON v2 report fields.

Inputs are ``pyspector._rust_core.Issue`` objects (or anything with the same attributes).  When the Rust
core provides ``Issue.semantic_json`` (ARCHITECTURE 3.1) it is parsed section by section; every section
that is absent or malformed degrades independently to a fallback built from the rule catalog, the
rule's taint-sink table and the finding's ``code``/``line_number``.

Invariants:

* **Never raises** on malformed ``semantic_json`` (bad JSON, wrong types, unknown vocabulary values);
  the affected section simply falls back.
* All paths in a descriptor are POSIX and relative to the scan root.
* ``finding_id`` is line-independent (:mod:`pyspector.findings.identity`); ``fingerprint`` is the legacy
  v1 value.  Occurrence indexes are assigned per batch (:func:`descriptors_from_issues`) ordered by
  position within identical identity components.
* The v1 per-issue keys (:data:`V1_KEYS`) are never changed or removed; v2 only adds keys
  (:func:`report_fields`).

Python 3.9 compatible.
"""
from __future__ import annotations

import functools
import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

import toml

from pyspector.findings import catalog as _catalog
from pyspector.findings import identity as _identity
from pyspector.findings.model import (
    FLOW_SHAPES,
    INPUT_LOCATIONS,
    REQUEST_ENCODINGS,
    SOURCE_KINDS,
    TRACE_KINDS,
    ArgumentInfo,
    AuthContext,
    EntryContext,
    FindingDescriptor,
    InputSpec,
    Location,
    McpContext,
    OdooContext,
    OdooRouteContext,
    RouteContext,
    SinkInfo,
    SourceInfo,
    TraceStep,
    to_plain,
)

#: Exact v1 per-issue key set of ``-f json`` (``Reporter.to_json``), in emission order.
V1_KEYS: Tuple[str, ...] = (
    "rule_id", "cwe", "description", "file_path", "line_number", "code", "severity", "remediation",
)

_SOURCE_KIND_TO_LOCATION = {
    "http-query": "query",
    "http-form": "form",
    "http-json": "json",
    "http-body": "body",
    "http-header": "header",
    "http-cookie": "cookie",
    "http-path": "path",
    "http-file": "file",
    "mcp": "json",          # a tool's arguments travel as the JSON object of a tools/call request
    "socket-event": "json",
    "odoo-rpc": "json",     # a search domain travels in the JSON-RPC parameters of a model method
}
_SOURCE_KIND_TO_ENCODING = {
    "http-query": "query",
    "http-form": "form",
    "http-json": "json",
    "http-body": "body",
    "http-header": "header",
    "http-cookie": "cookie",
    "http-path": "path",
    "http-file": "multipart",
    "mcp": "json",
    "socket-event": "socketio",
    "odoo-rpc": "json",
}
_CALL_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\(")
_NOT_CALLS = frozenset((
    "if", "elif", "while", "for", "with", "assert", "return", "yield", "del", "not", "and", "or", "in",
    "is", "lambda", "else", "raise", "except", "def", "class", "import", "from", "await",
))
_CHAIN_CALL_RE = re.compile(r"[)\]]\s*\.\s*([A-Za-z_]\w*)\s*\(")
_KEYWORD_ARG_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.*)$", re.S)


# --------------------------------------------------------------------------------------------
# Small safe-parsing helpers
# --------------------------------------------------------------------------------------------

def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value != "" else None


def _as_str_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(v) for v in value if v is not None and not isinstance(v, (dict, list))]


def parse_semantic(raw: Any) -> Optional[Dict[str, Any]]:
    """Return the ``semantic_json`` object or ``None`` when absent/unparseable (never raises)."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _location(file: str, data: Dict[str, Any], prefix: str = "") -> Optional[Location]:
    line = _as_int(data.get(prefix + "line"))
    if line is None or line <= 0:
        return None
    return Location(
        file=file,
        line=line,
        col=_as_int(data.get(prefix + "col")) or 0,
        end_line=_as_int(data.get(prefix + "end_line")),
        end_col=_as_int(data.get(prefix + "end_col")),
    )


def _severity_text(issue: Any) -> str:
    return str(getattr(issue, "severity", "")).split(".")[-1]


def _fingerprint(issue: Any) -> str:
    getter = getattr(issue, "get_fingerprint", None)
    if callable(getter):
        try:
            return str(getter())
        except Exception:  # a broken duck-typed issue must not break the report
            pass
    return _identity.legacy_fingerprint(
        str(getattr(issue, "rule_id", "")), str(getattr(issue, "file_path", "")),
        int(getattr(issue, "line_number", 0) or 0), str(getattr(issue, "code", "")))


# --------------------------------------------------------------------------------------------
# Fallbacks from the rule's taint-sink table and the finding's code line
# --------------------------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def _sinks_by_rule() -> Dict[str, Tuple[Tuple[str, Optional[int]], ...]]:
    """``{rule_id: ((function_call, vulnerable_parameter_index), ...)}`` from the built-in rule files."""
    table: Dict[str, List[Tuple[str, Optional[int]]]] = {}
    for name in _catalog.RULE_FILES:
        try:
            data = toml.load(str(_catalog._RULES_DIR / name))
        except (OSError, toml.TomlDecodeError):
            continue
        for sink in data.get("taint_sink", []) or []:
            vid, call = sink.get("vulnerability_id"), sink.get("function_call")
            if vid and call:
                table.setdefault(str(vid), []).append((str(call), _as_int(sink.get("vulnerable_parameter_index"))))
    return {k: tuple(v) for k, v in table.items()}


def _calls_in(code: str) -> List[str]:
    """Call names on a code line in source order: dotted names (``os.system``) and methods called on
    an expression result (``Path(p).read_text()`` -> ``read_text``)."""
    found: List[Tuple[int, str]] = []
    for match in _CALL_RE.finditer(code or ""):
        name = "".join(match.group(1).split())
        if name.split(".")[0] not in _NOT_CALLS:
            found.append((match.start(), name))
    for match in _CHAIN_CALL_RE.finditer(code or ""):
        found.append((match.start(1), match.group(1)))
    return [name for _pos, name in sorted(found)]


def _match_sink(rule_id: str, code: str) -> Tuple[str, Optional[Tuple[str, Optional[int]]]]:
    """Pick the sink call on a code line: the call matching one of the rule's taint sinks (exact, then
    dotted-suffix, then last segment), else the first call.  Returns ``(call, sink_row_or_None)``."""
    calls = _calls_in(code)
    sinks = _sinks_by_rule().get(rule_id, ())
    for matcher in (
        lambda c, s: c == s,
        lambda c, s: c.endswith("." + s) or s.endswith("." + c),
        lambda c, s: c.split(".")[-1] == s.split(".")[-1],
    ):
        for call in calls:
            for sink in sinks:
                if matcher(call, sink[0]):
                    return call, sink
    return (calls[0] if calls else ""), None


def _split_call_args(code: str, call: str) -> Optional[List[str]]:
    """Top-level argument texts of the first ``call(...)`` on ``code`` (best effort, None on failure)."""
    lookbehind = r"(?<![\w.])" if "." in call else r"(?<!\w)"
    pattern = re.compile(lookbehind + r"\s*\.\s*".join(re.escape(p) for p in call.split(".")) + r"\s*\(")
    match = pattern.search(code or "")
    if not match:
        return None
    i, n = match.end(), len(code)
    depth, start = 0, i
    args: List[str] = []
    while i < n:
        c = code[i]
        if c in "'\"":
            i = _identity._scan_string(code, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                tail = code[start:i].strip()
                if tail or args:
                    args.append(tail)
                return args
            depth -= 1
        elif c == "," and depth == 0:
            args.append(code[start:i].strip())
            start = i + 1
        i += 1
    return None


def _fallback_argument(call: str, sink_row: Optional[Tuple[str, Optional[int]]], code: str) -> ArgumentInfo:
    if sink_row is None or not call:
        return ArgumentInfo()
    index = sink_row[1]
    if index is None:
        return ArgumentInfo(receiver=True)
    args = _split_call_args(code, call)
    expression, keyword = "", None
    if args:
        positional = [a for a in args if not _KEYWORD_ARG_RE.match(a)]
        if index < len(positional):
            expression = _identity.normalize_whitespace(positional[index])
    return ArgumentInfo(index=index, keyword=keyword, expression=expression)


# --------------------------------------------------------------------------------------------
# Section parsers (each degrades independently)
# --------------------------------------------------------------------------------------------

def _parse_source(sem: Dict[str, Any], file: str, trace: Sequence[TraceStep] = ()) -> Optional[SourceInfo]:
    """The finding's source.  The core gives its position without a file: it is the file of the trace's source step
    at that position (a flow that starts in another file than its sink's, a route's parameter that reaches a model
    method of another addon), else the finding's own."""
    src = sem.get("source")
    if not isinstance(src, dict):
        return None
    expression = _as_str(src.get("expression"))
    kind = str(src.get("kind") or "unknown").strip().lower()
    if kind not in SOURCE_KINDS:
        kind = "unknown"
    if expression is None and kind == "unknown":
        return None
    line, col = _as_int(src.get("line")), _as_int(src.get("col"))
    origin = next((step.location.file for step in trace if step.kind == "source" and step.location.line == line
                   and (col is None or step.location.col == col)), None)
    return SourceInfo(
        expression=expression or "", kind=kind, name=_as_str(src.get("name")),
        location=_location(origin or file, src),
    )


def _parse_trace(sem: Dict[str, Any], file: str, root: Optional[str]) -> List[TraceStep]:
    steps: List[TraceStep] = []
    raw = sem.get("trace")
    if not isinstance(raw, list):
        return steps
    for item in raw:
        if not isinstance(item, dict):
            continue
        step_file = _identity.normalize_path(_as_str(item.get("file")), root) or file
        loc = _location(step_file, item)
        if loc is None:
            continue
        kind = str(item.get("kind") or "assign")
        steps.append(TraceStep(
            kind=kind if kind in TRACE_KINDS else "assign",
            location=loc,
            expression=_as_str(item.get("expression")) or "",
            function=_as_str(item.get("function")),
            note=_as_str(item.get("note")),
        ))
    return steps


def _parse_function(sem: Dict[str, Any]) -> Dict[str, Any]:
    fn = _as_dict(sem.get("function"))
    name = _as_str(fn.get("name"))
    qualname = _as_str(fn.get("qualname"))
    cls = _as_str(fn.get("class"))
    if qualname is None and name:
        qualname = "%s.%s" % (cls, name) if cls else name
    return {
        "name": name, "qualname": qualname, "line": _as_int(fn.get("line")),
        "decorators": _as_str_list(fn.get("decorators")),
    }


def _parse_entry(sem: Dict[str, Any], file: str, fn: Dict[str, Any]) -> EntryContext:
    fw = _as_dict(sem.get("framework"))
    if not fw:
        return EntryContext()
    framework = _as_str(fw.get("name"))
    route: Optional[RouteContext] = None
    rt = _as_dict(fw.get("route"))
    if rt:
        decorators = list(fn["decorators"]) or ([_as_str(rt.get("decorator"))] if _as_str(rt.get("decorator")) else [])
        route = RouteContext(
            path=_as_str(rt.get("path")),
            methods=[m.upper() for m in _as_str_list(rt.get("methods"))],
            handler=_as_str(rt.get("handler")) or fn["name"],
            handler_qualname=fn["qualname"],
            module=_as_str(rt.get("module")),
            decorators=decorators,
            location=Location(file=file, line=fn["line"]) if fn["line"] else None,
        )
    au = _as_dict(fw.get("auth"))
    required = au.get("required")
    auth = AuthContext(
        required=required if isinstance(required, bool) else None,
        mechanisms=_as_str_list(au.get("mechanisms")),
        evidence=_as_str_list(au.get("evidence")),
    )
    mcp = _as_dict(fw.get("mcp"))
    odoo = _as_dict(fw.get("odoo"))
    return EntryContext(framework=framework, route=route, authentication=auth,
                        mcp=McpContext.from_dict({key: mcp[key] for key in ("server", "name", "tool", "api")
                                                  if isinstance(mcp.get(key), str)}),
                        odoo=OdooContext.from_dict({key: odoo[key] for key in ("model", "field", "method")
                                                    if isinstance(odoo.get(key), str)}),
                        odoo_route=OdooRouteContext.from_dict(_as_dict(fw.get("odoo_route"))))


def _parse_inputs(sem: Dict[str, Any], source: Optional[SourceInfo]) -> Tuple[List[InputSpec], Optional[str]]:
    inputs = _as_dict(sem.get("inputs"))
    specs: List[InputSpec] = []
    tainted_loc = _SOURCE_KIND_TO_LOCATION.get(source.kind) if source else None
    tainted_name = source.name if source else None
    seen_tainted = False
    raw = inputs.get("names")
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict) or not _as_str(item.get("name")):
            continue
        spec = InputSpec.from_dict(item)
        if spec.location not in INPUT_LOCATIONS:
            spec.location = tainted_loc if (tainted_name == spec.name and tainted_loc) else "query"
        if not isinstance(spec.required, bool):
            spec.required = None
        if tainted_name and spec.name == tainted_name and (tainted_loc is None or spec.location == tainted_loc):
            spec.role = "tainted"
            seen_tainted = True
        elif spec.role not in ("tainted", "sibling"):
            spec.role = "sibling"
        specs.append(spec)
    if tainted_name and tainted_loc and not seen_tainted:
        specs.insert(0, InputSpec(name=tainted_name, location=tainted_loc, role="tainted"))
    enc = _as_str(inputs.get("encoding"))
    return specs, (enc if enc in REQUEST_ENCODINGS else None)


# --------------------------------------------------------------------------------------------
# Descriptor construction
# --------------------------------------------------------------------------------------------

def _build(issue: Any, scan_root: Optional[str]) -> Tuple[FindingDescriptor, _identity.IdentityComponents]:
    root = str(scan_root) if scan_root else None
    rule_id = str(getattr(issue, "rule_id", "") or "")
    code = str(getattr(issue, "code", "") or "")
    line_number = int(getattr(issue, "line_number", 0) or 0)
    file_path = _identity.normalize_path(str(getattr(issue, "file_path", "") or ""), root)
    entry = _catalog.classify(rule_id)
    sem = parse_semantic(getattr(issue, "semantic_json", None)) or {}

    fn = _parse_function(sem)
    trace = _parse_trace(sem, file_path, root)
    source = _parse_source(sem, file_path, trace)
    entry_ctx = _parse_entry(sem, file_path, fn)
    inputs, sem_encoding = _parse_inputs(sem, source)

    # sink: semantic first, then fallback from the catalog/sink table/code line
    sk = _as_dict(sem.get("sink"))
    fb_call, fb_row = _match_sink(rule_id, code)
    call = _as_str(sk.get("call")) or fb_call
    sink_loc = _location(file_path, sk) or Location(file=file_path, line=line_number)
    if sk and (sk.get("arg_index") is not None or sk.get("arg_keyword") or sk.get("receiver")
               or _as_str(sk.get("arg_expression"))):
        argument = ArgumentInfo(
            index=_as_int(sk.get("arg_index")),
            keyword=_as_str(sk.get("arg_keyword")),
            expression=_as_str(sk.get("arg_expression")) or "",
            location=_location(file_path, sk, "arg_"),
            receiver=bool(sk.get("receiver", False)),
        )
    else:
        argument = _fallback_argument(call, fb_row if call == fb_call else None, code)
    sink = SinkInfo(call=call, location=sink_loc, argument=argument, function=fn["qualname"])

    flow_shape = sem.get("flow_shape")
    flow_shape = flow_shape if flow_shape in FLOW_SHAPES else "unknown"
    encoding = sem_encoding or (_SOURCE_KIND_TO_ENCODING.get(source.kind, "unknown") if source else "unknown")

    verdict = _catalog.finding_classification(
        entry, source.kind if source else None, entry_ctx.framework)

    descriptor = FindingDescriptor(
        finding_id="",
        fingerprint=_fingerprint(issue),
        rule_id=rule_id,
        family=entry.family,
        sink_family=entry.sink_family,
        classification=verdict.classification,
        classification_reason=verdict.reason or None,
        verifier=verdict.verifier,
        severity=_severity_text(issue),
        cwe=getattr(issue, "cwe", None),
        description=str(getattr(issue, "description", "") or ""),
        file_path=file_path,
        line_number=line_number,
        code=code,
        source=source,
        sink=sink,
        trace=trace,
        entry=entry_ctx,
        required_inputs=inputs,
        request_encoding=encoding,
        flow_shape=flow_shape,
    )
    selector = _identity.argument_selector(
        index=argument.index, keyword=argument.keyword, receiver=argument.receiver,
        expression=argument.expression)
    if selector == "none" and not call and entry.family != "hardcoded-secret":
        # No call/argument structure at all (config/regex findings): the canonical code line keeps two
        # such findings in one file apart without relying on line numbers.  Never for secrets, so the
        # secret text is not hashed into an identifier.
        selector = _identity.argument_selector(expression=code)
    components = _identity.make_components(
        rule_id=rule_id, family=entry.family, file=file_path, function=fn["qualname"],
        sink_call=call, argument_selector=selector,
        source_kind=source.kind if source else None,
        source_expression=source.expression if source else None,
    )
    descriptor.finding_id = components.finding_id(0)
    return descriptor, components


def descriptor_from_issue(issue: Any, scan_root: Optional[str] = None, occurrence_index: int = 0) -> FindingDescriptor:
    """Build the descriptor of one issue.  ``occurrence_index`` is 0 unless the caller has assigned it
    (use :func:`descriptors_from_issues` for a whole scan)."""
    descriptor, components = _build(issue, scan_root)
    descriptor.finding_id = components.finding_id(occurrence_index)
    return descriptor


def descriptors_from_issues(issues: Sequence[Any], scan_root: Optional[str] = None) -> List[FindingDescriptor]:
    """Descriptors for a whole scan, aligned with ``issues``, with ``occurrence_index`` assigned among
    findings that share identity components (ordered by file, then sink position)."""
    built = [_build(issue, scan_root) for issue in issues]
    entries = [
        (comp.key(), (desc.sink.location.line, desc.sink.location.col))
        for desc, comp in built
    ]
    indexes = _identity.assign_occurrence_indexes(entries)
    out: List[FindingDescriptor] = []
    for (desc, comp), idx in zip(built, indexes):
        desc.finding_id = comp.finding_id(idx)
        out.append(desc)
    return out


# --------------------------------------------------------------------------------------------
# JSON v2 report fields
# --------------------------------------------------------------------------------------------

def report_fields(descriptor: FindingDescriptor) -> Dict[str, Any]:
    """The additive per-issue keys of ARCHITECTURE 3.3 (always emitted; ``source`` may be ``null``)."""
    fields: Dict[str, Any] = {
        "finding_id": descriptor.finding_id,
        "fingerprint": descriptor.fingerprint,
        "family": descriptor.family,
        "sink_family": descriptor.sink_family,
        "classification": descriptor.classification,
    }
    if descriptor.classification_reason:
        fields["classification_reason"] = descriptor.classification_reason
    if descriptor.verifier:
        fields["verifier"] = descriptor.verifier
    fields["source"] = descriptor.source.to_dict() if descriptor.source is not None else None
    fields["sink"] = descriptor.sink.to_dict()
    fields["trace"] = [step.to_dict() for step in descriptor.trace]
    fields["entry"] = to_plain(descriptor.entry)
    fields["inputs"] = {
        "required": [spec.to_dict() for spec in descriptor.required_inputs],
        "encoding": descriptor.request_encoding,
    }
    fields["flow_shape"] = descriptor.flow_shape
    return fields


def issue_v1_dict(issue: Any) -> Dict[str, Any]:
    """The v1 per-issue JSON object exactly as ``Reporter.to_json`` emits it."""
    return {
        "rule_id": issue.rule_id,
        "cwe": getattr(issue, "cwe", None),
        "description": issue.description,
        "file_path": issue.file_path,
        "line_number": issue.line_number,
        "code": issue.code,
        "severity": _severity_text(issue),
        "remediation": issue.remediation,
    }


def issue_v2_dict(issue: Any, descriptor: FindingDescriptor) -> Dict[str, Any]:
    """v1 object plus the v2 additive keys (v1 keys keep their order and values)."""
    out = issue_v1_dict(issue)
    out.update(report_fields(descriptor))
    return out


def v1_projection(issue_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Project a v2 issue object onto the v1 key set (order preserved; absent keys omitted)."""
    return {key: issue_dict[key] for key in V1_KEYS if key in issue_dict}


def descriptor_roundtrip_ok(descriptor: FindingDescriptor) -> bool:
    """True when ``FindingDescriptor.from_dict(descriptor.to_dict())`` reproduces the descriptor."""
    return FindingDescriptor.from_dict(descriptor.to_dict()).to_dict() == descriptor.to_dict()


__all__ = [
    "V1_KEYS", "descriptor_from_issue", "descriptors_from_issues", "descriptor_roundtrip_ok",
    "issue_v1_dict", "issue_v2_dict", "parse_semantic", "report_fields", "v1_projection",
]
