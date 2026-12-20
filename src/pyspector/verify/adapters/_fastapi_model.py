"""Data model and symbol helpers shared by the FastAPI/Starlette adapter modules.

Contents: the per-module symbol table (:class:`ModuleScan`), application/router objects
(:class:`AsgiObj`), raw route registrations, dependency references and :func:`framework_symbol`,
which decides *statically* whether an expression names a FastAPI/Starlette class or helper by
following the module's import statements (a function called ``Query`` that is not imported from
``fastapi`` is not a ``Query`` marker).

Invariants: pure data and pure functions; nothing here imports or executes repository code; every
function is total on malformed ASTs.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C

#: Top-level distributions whose imports mark an ASGI project handled by this adapter.
FRAMEWORK_TOPS = ("fastapi", "starlette")
#: Other web frameworks; their presence without fastapi/starlette imports means "not this adapter".
OTHER_FRAMEWORKS = ("flask", "django", "aiohttp", "tornado", "bottle", "sanic", "quart", "falcon", "pyramid",
                    "cherrypy", "web2py", "litestar", "rest_framework")

#: Application classes -> the library whose handler conventions they use.
APP_SYMBOLS = {"FastAPI": "fastapi", "Starlette": "starlette"}
#: Router classes (``APIRouter`` from fastapi, ``Router`` from starlette).
ROUTER_SYMBOLS = {"APIRouter": "fastapi", "Router": "starlette"}
#: Parameter markers used in handler signatures.
PARAM_MARKERS = ("Query", "Path", "Header", "Cookie", "Body", "Form", "File", "Depends", "Security")
#: Security scheme classes: a dependency on an instance of one of them is an authentication requirement.
SECURITY_SYMBOLS = ("OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "HTTPBearer", "HTTPBasic",
                    "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie", "OpenIdConnect", "SecurityBase")
#: Classes whose instances are request/response plumbing, never request inputs.
SPECIAL_SYMBOLS = ("Request", "HTTPConnection", "Response", "BackgroundTasks", "WebSocket", "SecurityScopes",
                   "StreamingResponse", "JSONResponse", "HTMLResponse", "FileResponse", "RedirectResponse")
REQUEST_SYMBOLS = ("Request", "HTTPConnection")
HTTP_VERBS = ("get", "post", "put", "delete", "patch", "head", "options", "trace")
FACTORY_NAME = re.compile(r"^(?:create|make|build|get|new|init|setup)_?(?:fastapi_|starlette_)?(?:app|application|server)$"
                          r"|^(?:app|application)_factory$", re.I)

ObjKey = Tuple[str, str, str]          # (project-relative file, scope qualname or "", variable name)


def scope_chain(scope: str) -> List[str]:
    """``"a.b"`` -> ``["a.b", "a", ""]`` (innermost scope first)."""
    chain: List[str] = []
    cur = scope
    while cur:
        chain.append(cur)
        cur = cur.rsplit(".", 1)[0] if "." in cur else ""
    chain.append("")
    return chain


@dataclass
class ClassData:
    file: str
    path: Path
    node: ast.ClassDef
    qualname: str
    bases: List[str]


@dataclass
class DepRef:
    """A reference to a dependency: ``node`` is a ``Depends(...)``/``Security(...)`` call or a bare callable."""

    mod: "ModuleScan"
    scope: str
    node: ast.expr
    origin: str = ""
    annotation: Optional[ast.expr] = None     # type annotation of the parameter (``x: Cls = Depends()``)


@dataclass
class AsgiObj:
    key: ObjKey
    kind: str                           # app | router | param
    name: str
    line: int = 0
    framework: str = "fastapi"          # fastapi | starlette
    prefix: str = ""                    # APIRouter(prefix=...)
    prefix_unknown: bool = False
    deps: List[DepRef] = field(default_factory=list)
    openapi_url: Optional[str] = "/openapi.json"   # None: disabled; "": not statically known
    synthetic: bool = False             # a Mount(routes=[...]) table


@dataclass
class Event:
    kind: str                           # decorated | call | table
    node: ast.AST
    scope: str
    loops: Dict[str, List[ast.expr]] = field(default_factory=dict)
    func: Optional[C.FuncInfo] = None
    owner: Optional[ObjKey] = None      # table events: the object whose route table this is
    routes: Optional[ast.expr] = None   # table events: the expression holding the route list


@dataclass
class ModuleScan:
    path: Path
    rel: str
    tree: ast.Module
    source: str
    imports: Dict[str, C.ImportRef]
    scope_imports: Dict[str, Dict[str, C.ImportRef]] = field(default_factory=dict)
    funcs: Dict[str, C.FuncInfo] = field(default_factory=dict)
    classes: Dict[str, ClassData] = field(default_factory=dict)
    symbols: Dict[Tuple[str, str], AsgiObj] = field(default_factory=dict)
    top: Dict[str, Tuple[str, Any]] = field(default_factory=dict)        # name -> (kind, data)
    params: Dict[str, Set[str]] = field(default_factory=dict)            # func qualname -> parameter names
    events: List[Event] = field(default_factory=list)
    factory_calls: List[Tuple[str, ast.expr, int]] = field(default_factory=list)
    subclasses: Dict[str, str] = field(default_factory=dict)             # local class -> framework symbol
    star: Set[str] = field(default_factory=set)                          # names from ``from fastapi import *``
    processed: bool = False


@dataclass
class RawRoute:
    owner: ObjKey
    path: str
    methods: List[str]
    module: ModuleScan
    func: C.FuncInfo
    line: int                           # registration line
    style: str = "fastapi"              # fastapi (typed signature) | starlette (Request object)
    via: str = "decorator"              # decorator | add_api_route | add_route | table | endpoint-class
    class_name: Optional[str] = None
    decorators: List[str] = field(default_factory=list)         # non-routing decorator texts
    deps: List[DepRef] = field(default_factory=list)            # decorator-level ``dependencies=[...]``
    name: Optional[str] = None


@dataclass
class Registration:
    parent: ObjKey
    child: ObjKey
    prefix: str
    line: int
    file: str
    kind: str = "include"               # include | mount
    prefix_unknown: bool = False
    deps: List[DepRef] = field(default_factory=list)


@dataclass
class Guard:
    owner: ObjKey                       # always app-wide for the application object it is attached to
    evidence: str
    is_auth: bool


@dataclass
class EntryCandidate:
    module: ModuleScan
    attr: str
    factory: bool
    app_key: Optional[ObjKey]
    origin: str                         # object | factory | factory-call
    score: float = 0.0
    factory_func: Optional[C.FuncInfo] = None
    explicit: bool = False              # named by a project-native start command / uvicorn.run call


@dataclass
class HandlerInfo:
    """What the analysis of one handler (plus dependencies and helpers) learned."""

    inputs: List[InputSpec] = field(default_factory=list)
    aliases: Dict[str, str] = field(default_factory=dict)        # "location:python name" -> wire name
    uses_json: bool = False
    uses_form: bool = False
    uses_files: bool = False
    uses_raw_body: bool = False
    body_template: Any = None                                    # benign JSON body (None = no JSON body)
    has_body_template: bool = False
    body_scalar: Optional[str] = None                            # name of a lone non-embedded scalar body param
    body_required: bool = True                                   # False when every body parameter is optional
    model_params: Dict[str, List[str]] = field(default_factory=dict)   # python param -> json leaf paths
    model_attrs: Dict[str, str] = field(default_factory=dict)          # "param.field.sub" -> json path
    choices: Dict[str, str] = field(default_factory=dict)
    path_types: Dict[str, str] = field(default_factory=dict)     # path param -> converter-like type
    restricted_path: Dict[str, List[str]] = field(default_factory=dict)  # enum/Literal path params
    reachable: List[Tuple[str, str, int, int, int]] = field(default_factory=list)
    auth_evidence: List[str] = field(default_factory=list)
    auth_optional: List[str] = field(default_factory=list)
    dependency_texts: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def framework_symbol(mod: ModuleScan, scope: str, expr: Optional[ast.AST]) -> Optional[str]:
    """The FastAPI/Starlette name ``expr`` denotes (``"FastAPI"``, ``"Query"``, ``"OAuth2PasswordBearer"``,
    ``"Route"`` ...), or ``None`` when it is not imported from ``fastapi``/``starlette``.

    Handles ``from fastapi import X``, ``from fastapi import X as Y``, ``import fastapi`` /
    ``import fastapi as fa`` attribute access (``fastapi.security.HTTPBearer``), ``from fastapi import
    *`` and local subclasses (``class MyApp(FastAPI)`` -> ``"FastAPI"``)."""
    dotted = C.dotted_name(expr) if expr is not None else None
    if not dotted:
        return None
    parts = dotted.split(".")
    head = parts[0]
    if len(parts) == 1 and head in mod.subclasses:
        return mod.subclasses[head]
    ref: Optional[C.ImportRef] = None
    for sc in scope_chain(scope):
        table = mod.scope_imports.get(sc) if sc else mod.imports
        if table and head in table:
            ref = table[head]
            break
    if ref is None:
        return head if len(parts) == 1 and head in mod.star else None
    if ref.module.split(".")[0] not in FRAMEWORK_TOPS:
        return None
    if ref.is_module:
        return parts[-1] if len(parts) > 1 else None
    if len(parts) == 1:
        return ref.name
    return parts[-1]


def source_text(mod: ModuleScan, node: ast.AST) -> str:
    """Single-line source text of ``node`` (whitespace collapsed)."""
    return re.sub(r"\s+", " ", C.node_source(mod.source, node)).strip()


def all_args(node: Any) -> List[ast.arg]:
    """Every parameter of a function node (positional-only, regular, keyword-only, ``*a``, ``**k``)."""
    a = node.args
    out = list(getattr(a, "posonlyargs", [])) + list(a.args) + list(a.kwonlyargs)
    if a.vararg:
        out.append(a.vararg)
    if a.kwarg:
        out.append(a.kwarg)
    return out


def args_with_defaults(node: Any) -> List[Tuple[ast.arg, Optional[ast.expr]]]:
    """``(parameter, default expression or None)`` for the positional and keyword-only parameters."""
    a = node.args
    positional = list(getattr(a, "posonlyargs", [])) + list(a.args)
    defaults: List[Optional[ast.expr]] = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    out: List[Tuple[ast.arg, Optional[ast.expr]]] = list(zip(positional, defaults))
    for arg, default in zip(a.kwonlyargs, a.kw_defaults):
        out.append((arg, default))
    return out


def is_ellipsis(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is Ellipsis
