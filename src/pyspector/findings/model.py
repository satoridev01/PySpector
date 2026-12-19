"""Driveable-finding data model.

A *finding descriptor* is the stable, semantically rich description of one PySpector finding that
the verification (``pyspector.verify``), fixing (``pyspector.fix``) and evolution
(``pyspector.evolve``) layers all consume.  It is built by :mod:`pyspector.findings.enrich` from the
Rust core's ``Issue.semantic_json`` plus the rule catalog, and serialised additively into the JSON v2
report (every v1 field is retained unchanged).

This module is the single source of truth for the closed vocabularies and the dataclasses; it has no
dependency on the rest of the package so every layer can import it.  Extend by adding fields with
defaults - never rename or remove one.  Syntax is Python 3.9 compatible.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = 2
FINDING_ID_PREFIX = "pys1-"

# --------------------------------------------------------------------------------------------
# Closed vocabularies
# --------------------------------------------------------------------------------------------

#: Normalised vulnerability families that have (or may gain) a deterministic verification adapter.
CAUSAL_FAMILIES = (
    "command-injection",
    "code-injection",
    "ssti",
    "deserialization",
    "dynamic-import",
    "sql-injection",
    "orm-injection",
    "path-traversal",
    "file-operation",
    "symlink",
    "cookie-file",
    "ssrf",
    "open-redirect",
    "xxe",
    "xss",
    "log-injection",
    "dynamic-attribute",
    "unsafe-format",
    "plaintext-password",
    "redos",
    "nosql-injection",
    "jwt-forgery",
    "zip-slip",
    "cross-origin-access",
    "unrestricted-upload",
    "mass-assignment",
)

#: Rule-level classification (plan section 1).
#:  causal                - has a deterministic verification adapter
#:  static-only           - cannot claim runtime exploitation without a downstream effect
#:  unsupported-framework - causal, but awaiting a framework adapter
CLASSIFICATIONS = ("causal", "static-only", "unsupported-framework")

#: Framework adapters shipped with the first complete version, the MCP (Model Context Protocol) server adapter (an MCP
#: tool's arguments come from the client that calls it) and the Odoo adapter (a model's search domain comes from the
#: signed-in user who searches over JSON-RPC).
SUPPORTED_FRAMEWORKS = ("flask", "fastapi", "django", "aiohttp", "mcp", "odoo")
#: ``starlette`` is served by the fastapi adapter, ``drf`` by the django adapter.
FRAMEWORK_ALIASES = {"starlette": "fastapi", "drf": "django", "djangorestframework": "django"}

SOURCE_KINDS = (
    "http-query",
    "http-form",
    "http-json",
    "http-body",
    "http-header",
    "http-cookie",
    "http-path",
    "http-file",
    "http-any",
    "mcp",               # an argument of an MCP tool, chosen by the client that calls the tool
    "socket-event",      # the data a client sends with a Socket.IO event (an argument of its handler)
    "odoo-rpc",          # the domain an Odoo model's search override receives, chosen by the user who searches
    "cli",
    "env",
    "file",
    "network",
    "unknown",
)
HTTP_SOURCE_KINDS = tuple(k for k in SOURCE_KINDS if k.startswith("http-"))
#: Source kinds a client of the running app controls: HTTP requests, and Socket.IO events the app serves.
DRIVEN_SOURCE_KINDS = HTTP_SOURCE_KINDS + ("socket-event",)

#: How the attacker-controlled value is carried by the request (``socketio``: an event's data, sent over the
#: Socket.IO protocol the app serves).
REQUEST_ENCODINGS = ("query", "form", "json", "multipart", "path", "header", "cookie", "body", "socketio", "unknown")

#: Flow-shape metadata used to select exploit and fix operators.
FLOW_SHAPES = (
    "direct",            # the tainted value is itself the dangerous argument
    "concat",            # "a" + tainted
    "f-string",          # f"...{tainted}..."
    "format-call",       # "...{}".format(tainted)
    "percent-format",    # "...%s" % tainted
    "join",              # " ".join([..., tainted])
    "wrapper-call",      # passes through a user function before the sink
    "container-element", # element of a list/dict handed to the sink
    "attribute",         # obj.attr of a tainted object
    "subscript",         # tainted[...]
    "unknown",
)

TRACE_KINDS = ("source", "assign", "call-arg", "param", "return", "field", "container", "sink")

INPUT_LOCATIONS = ("query", "form", "json", "path", "header", "cookie", "file", "body")


# --------------------------------------------------------------------------------------------
# Serialisation helpers
# --------------------------------------------------------------------------------------------

def to_plain(obj: Any) -> Any:
    """Recursively convert dataclasses/containers to JSON-compatible values, dropping ``None``."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        out: Dict[str, Any] = {}
        for f in dataclasses.fields(obj):
            value = getattr(obj, f.name)
            if value is None:
                continue
            out[f.name] = to_plain(value)
        return out
    if isinstance(obj, (list, tuple)):
        return [to_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): to_plain(v) for k, v in obj.items()}
    return obj


def _opt_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _opt_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    return str(value)


def _str_list(value: Any) -> List[str]:
    if not value:
        return []
    return [str(v) for v in value]


# --------------------------------------------------------------------------------------------
# Dataclasses
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Location:
    """A source span.  ``file`` is a POSIX path relative to the scan root; lines/cols are 1/0-based
    exactly like Python's ``ast`` (``col`` is a UTF-8 byte offset)."""

    file: str
    line: int
    col: int = 0
    end_line: Optional[int] = None
    end_col: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["Location"]:
        if not data:
            return None
        return cls(
            file=str(data.get("file", "")),
            line=int(data.get("line") or 0),
            col=int(data.get("col") or 0),
            end_line=_opt_int(data.get("end_line")),
            end_col=_opt_int(data.get("end_col")),
        )


@dataclass
class SourceInfo:
    """Where attacker-controlled data enters (e.g. ``request.args.get('host')``)."""

    expression: str
    kind: str = "unknown"                 # one of SOURCE_KINDS
    name: Optional[str] = None            # parameter/field name when known ("host")
    location: Optional[Location] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["SourceInfo"]:
        if not data:
            return None
        return cls(
            expression=str(data.get("expression", "")),
            kind=str(data.get("kind", "unknown")),
            name=_opt_str(data.get("name")),
            location=Location.from_dict(data.get("location")),
        )


@dataclass
class ArgumentInfo:
    """The dangerous argument of the sink call."""

    index: Optional[int] = None           # positional index, or None for keyword/receiver
    keyword: Optional[str] = None         # keyword name, when a keyword argument
    expression: str = ""                  # source text of the argument expression
    location: Optional[Location] = None
    receiver: bool = False                # True when the method receiver is the dangerous part

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "ArgumentInfo":
        data = data or {}
        return cls(
            index=_opt_int(data.get("index")),
            keyword=_opt_str(data.get("keyword")),
            expression=str(data.get("expression", "")),
            location=Location.from_dict(data.get("location")),
            receiver=bool(data.get("receiver", False)),
        )


@dataclass
class SinkInfo:
    """The exact sink call."""

    call: str                             # normalised dotted name as written: "subprocess.run"
    location: Location                    # span of the whole call expression
    argument: ArgumentInfo = field(default_factory=ArgumentInfo)
    function: Optional[str] = None        # enclosing function qualname ("View.post")

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SinkInfo":
        return cls(
            call=str(data.get("call", "")),
            location=Location.from_dict(data.get("location")) or Location(file="", line=0),
            argument=ArgumentInfo.from_dict(data.get("argument")),
            function=_opt_str(data.get("function")),
        )


@dataclass
class TraceStep:
    """One hop of the interprocedural taint trace (source first, sink last)."""

    kind: str                             # one of TRACE_KINDS
    location: Location
    expression: str = ""
    function: Optional[str] = None
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TraceStep":
        return cls(
            kind=str(data.get("kind", "assign")),
            location=Location.from_dict(data.get("location")) or Location(file="", line=0),
            expression=str(data.get("expression", "")),
            function=_opt_str(data.get("function")),
            note=_opt_str(data.get("note")),
        )


@dataclass
class InputSpec:
    """A request input the handler reads.  ``role`` is ``tainted`` for the attacker-controlled input
    that reaches the sink and ``sibling`` for other inputs the handler requires (they must be
    supplied with valid values for the request to reach the sink)."""

    name: str
    location: str = "query"               # one of INPUT_LOCATIONS
    required: Optional[bool] = None
    type_hint: Optional[str] = None
    role: str = "sibling"                 # "tainted" | "sibling"
    default: Optional[str] = None         # literal default if statically known

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InputSpec":
        return cls(
            name=str(data.get("name", "")),
            location=str(data.get("location", "query")),
            required=data.get("required"),
            type_hint=_opt_str(data.get("type_hint")),
            role=str(data.get("role", "sibling")),
            default=_opt_str(data.get("default")),
        )


@dataclass
class AuthContext:
    required: Optional[bool] = None       # None = unknown
    mechanisms: List[str] = field(default_factory=list)   # e.g. ["login_required", "Depends(get_current_user)"]
    evidence: List[str] = field(default_factory=list)     # decorator/dependency source texts

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "AuthContext":
        data = data or {}
        return cls(
            required=data.get("required"),
            mechanisms=_str_list(data.get("mechanisms")),
            evidence=_str_list(data.get("evidence")),
        )


@dataclass
class RouteContext:
    path: Optional[str] = None            # "/users/<int:uid>" as written in the framework syntax
    methods: List[str] = field(default_factory=list)      # ["GET", "POST"]; empty = unknown
    handler: Optional[str] = None         # function name
    handler_qualname: Optional[str] = None
    module: Optional[str] = None          # dotted module of the handler when derivable
    decorators: List[str] = field(default_factory=list)
    location: Optional[Location] = None   # handler definition span

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["RouteContext"]:
        if not data:
            return None
        return cls(
            path=_opt_str(data.get("path")),
            methods=[str(m).upper() for m in (data.get("methods") or [])],
            handler=_opt_str(data.get("handler")),
            handler_qualname=_opt_str(data.get("handler_qualname")),
            module=_opt_str(data.get("module")),
            decorators=_str_list(data.get("decorators")),
            location=Location.from_dict(data.get("location")),
        )


@dataclass
class McpContext:
    """The MCP tool a finding is in: the server object it is registered on and the tool's name."""

    server: str                           # the server object as the module names it ("mcp")
    name: Optional[str] = None            # the name the server is created with (FastMCP("notes") -> "notes")
    tool: Optional[str] = None            # None: the low-level server's call_tool handler, which serves every tool
    api: str = "fastmcp"                  # "fastmcp" (@mcp.tool()) | "lowlevel" (@server.call_tool())

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["McpContext"]:
        if not data or not data.get("server"):
            return None
        return cls(
            server=str(data.get("server")),
            name=_opt_str(data.get("name")),
            tool=_opt_str(data.get("tool")),
            api=str(data.get("api") or "fastmcp"),
        )


@dataclass
class OdooContext:
    """The Odoo model method a finding's search domain arrives in: the model, and the many2one field the method's
    ``map_conditions`` callback compares (when it has one)."""

    model: Optional[str] = None           # its ``_name``, else the model it extends (``_inherit``)
    field: Optional[str] = None           # ``cond.field_expr != 'current_terms_id'`` -> "current_terms_id"
    method: str = "_search"

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["OdooContext"]:
        if not data or not (data.get("model") or data.get("field")):
            return None
        return cls(model=_opt_str(data.get("model")), field=_opt_str(data.get("field")),
                   method=str(data.get("method") or "_search"))


@dataclass
class OdooRouteContext:
    """The Odoo controller route a finding's handler serves (``@http.route``), as its decorator declares it."""

    route_type: str = "http"              # ``type``: "http" (query and form parameters) or "jsonrpc" (a call's params)
    auth: str = "user"                    # ``auth``: "user" (a signed-in user), "public", "none" or "bearer"
    csrf: Optional[bool] = None           # ``csrf=False``: a POST needs no CSRF token; None when unset
    paths: List[str] = field(default_factory=list)
    kwarg: Optional[str] = None           # the handler's ``**kw``, which holds the parameters it does not name

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["OdooRouteContext"]:
        if not isinstance(data, dict) or not (data.get("route_type") or data.get("type")):
            return None
        csrf = data.get("csrf")
        paths = data.get("paths")
        return cls(route_type=str(data.get("route_type") or data.get("type")), auth=str(data.get("auth") or "user"),
                   csrf=csrf if isinstance(csrf, bool) else None,
                   paths=[str(p) for p in paths if isinstance(p, str)] if isinstance(paths, list) else [],
                   kwarg=_opt_str(data.get("kwarg")))


@dataclass
class EntryContext:
    framework: Optional[str] = None       # "flask" | "fastapi" | "django" | "aiohttp" | "mcp" | "odoo" | other | None
    route: Optional[RouteContext] = None
    authentication: AuthContext = field(default_factory=AuthContext)
    mcp: Optional[McpContext] = None      # the MCP tool, when the entry is one (framework "mcp")
    odoo: Optional[OdooContext] = None    # the Odoo model method, when the entry is one (framework "odoo")
    odoo_route: Optional[OdooRouteContext] = None   # the Odoo controller route, when the entry is one

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "EntryContext":
        data = data or {}
        return cls(
            framework=_opt_str(data.get("framework")),
            route=RouteContext.from_dict(data.get("route")),
            authentication=AuthContext.from_dict(data.get("authentication")),
            mcp=McpContext.from_dict(data.get("mcp")),
            odoo=OdooContext.from_dict(data.get("odoo")),
            odoo_route=OdooRouteContext.from_dict(data.get("odoo_route")),
        )


@dataclass
class FindingDescriptor:
    """Stable, semantically rich description of one finding.  All v1 report fields are mirrored
    (``rule_id``, ``cwe``, ``description``, ``file_path``, ``line_number``, ``code``, ``severity``)
    so a descriptor is self-contained."""

    # identity
    finding_id: str                       # stable, line-independent semantic ID ("pys1-<16 hex>")
    fingerprint: str                      # PySpector v1 fingerprint (rule|file|line|code sha1)
    rule_id: str
    # normalised semantics
    family: str                           # normalised vulnerability family (CAUSAL_FAMILIES for causal)
    sink_family: str                      # normalised sink family ("os-system", "subprocess", ...)
    classification: str                   # one of CLASSIFICATIONS
    sink: SinkInfo
    classification_reason: Optional[str] = None
    verifier: Optional[str] = None        # family verifier id for causal findings
    # v1 mirror
    severity: str = ""
    cwe: Optional[str] = None
    description: str = ""
    file_path: str = ""                   # POSIX, relative to the scan root
    line_number: int = 0
    code: str = ""
    # flow
    source: Optional[SourceInfo] = None
    trace: List[TraceStep] = field(default_factory=list)
    entry: EntryContext = field(default_factory=EntryContext)
    required_inputs: List[InputSpec] = field(default_factory=list)
    request_encoding: str = "unknown"     # one of REQUEST_ENCODINGS
    flow_shape: str = "unknown"           # one of FLOW_SHAPES

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FindingDescriptor":
        return cls(
            finding_id=str(data.get("finding_id", "")),
            fingerprint=str(data.get("fingerprint", "")),
            rule_id=str(data.get("rule_id", "")),
            family=str(data.get("family", "")),
            sink_family=str(data.get("sink_family", "")),
            classification=str(data.get("classification", "static-only")),
            classification_reason=_opt_str(data.get("classification_reason")),
            verifier=_opt_str(data.get("verifier")),
            severity=str(data.get("severity", "")),
            cwe=_opt_str(data.get("cwe")),
            description=str(data.get("description", "")),
            file_path=str(data.get("file_path", "")),
            line_number=int(data.get("line_number") or 0),
            code=str(data.get("code", "")),
            source=SourceInfo.from_dict(data.get("source")),
            sink=SinkInfo.from_dict(data.get("sink") or {}),
            trace=[TraceStep.from_dict(t) for t in (data.get("trace") or [])],
            entry=EntryContext.from_dict(data.get("entry")),
            required_inputs=[InputSpec.from_dict(i) for i in (data.get("required_inputs") or [])],
            request_encoding=str(data.get("request_encoding", "unknown")),
            flow_shape=str(data.get("flow_shape", "unknown")),
        )

    # Convenience ------------------------------------------------------------------------
    @property
    def is_request_driven(self) -> bool:
        """True when attacker-controlled data arrives over HTTP (or a Socket.IO event the app serves)."""
        return self.source is not None and self.source.kind in DRIVEN_SOURCE_KINDS

    @property
    def normalized_framework(self) -> Optional[str]:
        fw = (self.entry.framework or "").lower() or None
        return FRAMEWORK_ALIASES.get(fw, fw) if fw else None
