"""Static model of an aiohttp server project (symbol tables, route registration, handler analysis).

This module is the engine behind :mod:`pyspector.verify.adapters.aiohttp`.  Everything is **purely
static**: files are parsed with :mod:`ast`; nothing is imported, executed or evaluated on the host.

What is understood
------------------
* application objects: ``web.Application(...)`` (also ``aiohttp.web.Application``, ``from aiohttp.web
  import Application``, subclasses), factories (sync or ``async def`` functions returning an
  application), module-level ``app = create_app()``, ``self.app = web.Application()`` inside classes,
  applications passed to functions (``setup_routes(app)``, ``setup_routes(app.router)``);
* route tables: ``web.RouteTableDef()`` with ``@routes.get/post/put/patch/delete/head/options/route/
  view`` decorators, registered with ``app.add_routes(routes)`` / ``app.router.add_routes(routes)``
  (the same table in several applications);
* imperative registration: ``app.router.add_get/add_post/.../add_route/add_view/add_resource`` (also
  ``resource.add_route``), ``app.add_routes([web.get(..), web.post(..), web.route(..), web.view(..)])``
  with literal lists, concatenations, module-level list variables and functions returning lists;
* class based views (``web.View`` subclasses, one route entry per HTTP-method handler), bound-method
  handlers (``self.index``, ``handlers.index``), ``functools.partial`` handlers;
* sub-applications: ``add_subapp(prefix, sub)`` (nested, across files, factory calls such as
  ``add_subapp("/api", build_api())``), ``for`` loops over literal lists/tuples of registrations;
* dynamic resources ``{name}`` and ``{name:regex}``;
* handler inputs: ``request.query`` / ``rel_url.query``, ``await request.post()``, ``await
  request.json()``, ``await request.text()/read()``, ``request.match_info``, ``request.headers``,
  ``request.cookies``, the multipart reader; ``.get('x', default)`` (optional) versus ``['x']``
  (required), aliases (``data = await request.json()``), nested JSON keys, helper functions that
  receive the request, ``self.request`` in views;
* authentication hints: decorators (``login_required`` & friends), ``aiohttp_security`` calls
  (``check_authorized``, ``check_permission``, ``authorized_userid``), ``raise HTTPUnauthorized``
  guards in the handler, middlewares registered on the application / sub-application.

Invariants
----------
* no repository code is executed; unresolvable constructs degrade to "not discovered", never raise;
* every path in the result is POSIX and project-relative; results are deterministic (sorted);
* the same project always yields the same route table.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters.base import RouteSpec

HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
#: Methods a ``"*"`` (any method) route is expanded to (HEAD/OPTIONS never carry the exploit).
ANY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_VERB_SET = frozenset(HTTP_VERBS)
_ROUTEDEF_FUNCS = frozenset(HTTP_VERBS) | {"route", "view", "static"}
_ADD_ATTRS = frozenset({"add_get", "add_post", "add_put", "add_patch", "add_delete", "add_head", "add_options",
                        "add_route", "add_view", "add_routes", "add_subapp", "add_static"})
_WEB_MODULES = frozenset({"aiohttp.web", "aiohttp.web_app", "aiohttp.web_routedef", "aiohttp.web_urldispatcher",
                          "aiohttp.web_middlewares", "aiohttp.web_runner", "aiohttp.web_request",
                          "aiohttp.web_response", "aiohttp.web_exceptions"})
#: Bare names a ``from aiohttp.web import *`` makes available that matter to discovery.
_WEB_STAR_NAMES = frozenset({"Application", "RouteTableDef", "View", "middleware", "run_app", "Request"}
                            | set(_ROUTEDEF_FUNCS))
_NEG_STATUS = (401, 403)
_AUTH_WORD = re.compile(r"(login|auth|jwt|token|admin|permission|role|apikey|api_key|oauth|scope|session|user|"
                        r"identity|bearer|basic)", re.I)
_AUTH_GUARD_WORD = re.compile(r"(required|require|requires|protected|needed|only|accepted|restrict|verify|"
                              r"authenticated|authorized|check|has_)", re.I)
_AUTH_EXCLUDE = re.compile(r"(optional|exempt|cache|limit|csrf|route|expose|rate|cors|error|json|compress|"
                           r"(^|_)(log|logger|logging)(_|$))", re.I)
_HTTP_OK_CLASSES = frozenset({"HTTPOk", "HTTPCreated", "HTTPAccepted", "HTTPNoContent", "HTTPNonAuthoritativeInformation",
                              "HTTPResetContent", "HTTPPartialContent", "HTTPMultipleChoices", "HTTPMovedPermanently",
                              "HTTPFound", "HTTPSeeOther", "HTTPNotModified", "HTTPUseProxy", "HTTPTemporaryRedirect",
                              "HTTPPermanentRedirect", "HTTPException", "HTTPSuccessful", "HTTPRedirection"})
FACTORY_NAME = re.compile(r"^(?:create|make|build|get|new|init|setup)_?(?:aiohttp_)?(?:web_)?(?:app|application)$|"
                          r"^(?:app|application)_factory$|^init_func$|^init$|^my_web_app$", re.I)
_MAX_LOOP = 32


def is_auth_decorator(dotted: str) -> bool:
    """Does a (non-routing) decorator name look like an authentication/authorisation guard?"""
    last = dotted.split(".")[-1]
    if _AUTH_EXCLUDE.search(last):
        return False
    if last in ("login_required", "jwt_required", "protected", "authenticated", "auth_required", "token_required",
                "admin_required", "roles_required", "permission_required", "permissions_required", "has_permission",
                "has_role", "requires_auth", "require_auth", "login_required_api", "check_authorized"):
        return True
    return bool(_AUTH_WORD.search(last) and _AUTH_GUARD_WORD.search(last))


def _scope_chain(scope: str) -> List[str]:
    chain: List[str] = []
    cur = scope
    while cur:
        chain.append(cur)
        cur = cur.rsplit(".", 1)[0] if "." in cur else ""
    chain.append("")
    return chain


def looks_aiohttp_relevant(text: str) -> bool:
    """Cheap pre-filter: can this source text register aiohttp routes / build applications?"""
    if "aiohttp" in text:
        return True
    return bool(re.search(r"\.router\.add_|\.add_routes\(|\.add_subapp\(|RouteTableDef|\.add_route\(", text))


# --------------------------------------------------------------------------------------------
# data classes
# --------------------------------------------------------------------------------------------

ObjKey = Tuple[str, str, str]          # (project-relative file, scope qualname or "", variable name)


@dataclass
class AioObj:
    key: ObjKey
    kind: str                           # app | routes | param | resource
    name: str
    line: int = 0
    res_path: Optional[str] = None      # resource: its path template
    res_recv: Optional[Tuple[Any, str, ast.expr]] = None   # resource: (module, scope, receiver expression)


@dataclass
class ClassData:
    file: str
    path: Path
    node: ast.ClassDef
    qualname: str
    bases: List[str]


@dataclass
class _Event:
    kind: str                           # decorated | class | call | middlewares
    node: ast.AST
    scope: str
    func: Optional[C.FuncInfo] = None
    cls: Optional[ClassData] = None
    owner: Optional[ObjKey] = None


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
    symbols: Dict[Tuple[str, str], AioObj] = field(default_factory=dict)
    top: Dict[str, Tuple[str, Any]] = field(default_factory=dict)
    params: Dict[str, Set[str]] = field(default_factory=dict)
    events: List[_Event] = field(default_factory=list)
    call_assigns: Dict[Tuple[str, str], Tuple[ast.expr, int]] = field(default_factory=dict)
    sym_aliases: Dict[Tuple[str, str], Tuple[ast.expr, str]] = field(default_factory=dict)
    factory_calls: List[Tuple[str, ast.expr, int]] = field(default_factory=list)
    run_apps: List[Tuple[str, ast.Call]] = field(default_factory=list)
    web_star: bool = False
    processed: bool = False
    has_aio_import: bool = False


@dataclass
class HandlerInfo:
    inputs: List[InputSpec] = field(default_factory=list)
    uses_json: bool = False
    uses_form: bool = False
    uses_files: bool = False
    uses_raw_body: bool = False
    uses_multipart: bool = False
    reachable: List[Tuple[str, str, int, int, int]] = field(default_factory=list)   # file, qualname, line, end, depth
    choices: Dict[str, str] = field(default_factory=dict)
    whole_containers: List[str] = field(default_factory=list)       # containers read as a whole (query/form/...)


@dataclass
class RawRoute:
    owner: ObjKey
    rule: str
    methods: List[str]
    module: ModuleScan
    func: C.FuncInfo
    line: int
    endpoint: Optional[str] = None
    decorators: List[str] = field(default_factory=list)
    class_name: Optional[str] = None
    via: str = "decorator"              # decorator | add_route | add_routes | add_view | resource | table
    any_method: bool = False


@dataclass
class Registration:
    parent: ObjKey
    child: ObjKey
    prefix: Optional[str]               # sub-application prefix (None for route tables)
    line: int
    file: str
    prefix_unknown: bool = False
    kind: str = "subapp"                # subapp | table


@dataclass
class Guard:
    owner: ObjKey
    evidence: str
    is_auth: bool
    conditional: bool = False


@dataclass
class Mount:
    prefix: str
    registered: bool
    root: ObjKey
    unknown: bool
    chain: Tuple[ObjKey, ...]


@dataclass
class EntryCandidate:
    module: ModuleScan
    attr: str                           # attribute / function name; "" runs the module as ``__main__``
    factory: bool
    app_key: Optional[ObjKey]
    origin: str                         # object | factory | factory-call | capture
    score: float = 0.0
    factory_mod: Optional[ModuleScan] = None
    factory_func: Optional[C.FuncInfo] = None
    run_app: bool = False


class _Subst(ast.NodeTransformer):
    """Replace loop variables by the (copied) element expression of one literal iteration."""

    def __init__(self, bindings: Dict[str, ast.expr]) -> None:
        self.bindings = bindings

    def visit_Name(self, node: ast.Name) -> ast.AST:  # noqa: N802 - ast API
        if isinstance(node.ctx, ast.Load) and node.id in self.bindings:
            return copy.deepcopy(self.bindings[node.id])
        return node


def _all_args(node: Any) -> List[ast.arg]:
    a = node.args
    out = list(getattr(a, "posonlyargs", [])) + list(a.args) + list(a.kwonlyargs)
    if a.vararg:
        out.append(a.vararg)
    if a.kwarg:
        out.append(a.kwarg)
    return out


def _positional_args(node: Any) -> List[ast.arg]:
    a = node.args
    return list(getattr(a, "posonlyargs", [])) + list(a.args)


def _text(mod: ModuleScan, node: ast.AST) -> str:
    return re.sub(r"\s+", " ", C.node_source(mod.source, node)).strip()


# --------------------------------------------------------------------------------------------
# the project model
# --------------------------------------------------------------------------------------------

class AiohttpProject:
    """Static model of one aiohttp application directory (see module docstring)."""

    MAX_FILES = 8000
    MAX_EVENTS = 20000

    def __init__(self, project_root: Path, app_dir: str = ".") -> None:
        self.root = Path(project_root).resolve()
        self.app_dir = app_dir
        self.base = C.safe_join(self.root, app_dir) or self.root
        self.index = C.ModuleIndex(self.root, app_dir)
        self.consts = C.ProjectConsts(self.index)
        self.modules: Dict[str, ModuleScan] = {}
        self.objects: Dict[ObjKey, AioObj] = {}
        self.aliases: Dict[ObjKey, ObjKey] = {}
        self.raw_routes: List[RawRoute] = []
        self.registrations: List[Registration] = []
        self.guards: List[Guard] = []
        self.route_counts: Dict[ObjKey, int] = {}
        self.unresolved_paths = 0
        self._resolving = 0
        self._run_targets: Optional[Set[Tuple[str, str]]] = None
        self.csrf = False
        self._handler_cache: Dict[Tuple[str, str], HandlerInfo] = {}
        self._pending: List[ModuleScan] = []
        self._returned_cache: Dict[Tuple[str, str], List[ObjKey]] = {}
        self.files = [p for p in C.iter_python_files(self.base, limit=self.MAX_FILES)]

    # -- module loading ------------------------------------------------------------------------
    def module(self, path: Path) -> Optional[ModuleScan]:
        key = str(Path(path).resolve())
        if key in self.modules:
            return self.modules[key]
        resolved = Path(key)
        try:
            resolved.relative_to(self.root)
        except ValueError:
            return None
        tree = C.parse_python(resolved)
        source = C.read_text(resolved)
        if tree is None or source is None:
            return None
        rel = C.rel_posix(resolved, self.root)
        mod = ModuleScan(path=resolved, rel=rel, tree=tree, source=source, imports=self.index.module_imports(resolved))
        self.modules[key] = mod
        self._scan_symbols(mod)
        self._pending.append(mod)
        return mod

    def load_all(self) -> None:
        for path in self.files:
            text = C.read_text(path)
            if text is not None and looks_aiohttp_relevant(text):
                self.module(path)
        while self._pending:
            self._process_events(self._pending.pop(0))

    # -- canonical aiohttp names -------------------------------------------------------------------
    def _lookup_import(self, mod: ModuleScan, scope: str, head: str) -> Optional[C.ImportRef]:
        for sc in _scope_chain(scope):
            table = mod.scope_imports.get(sc) if sc else mod.imports
            if table and head in table:
                return table[head]
        return None

    def web_attr(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST]) -> Optional[str]:
        """``"Application"`` for ``web.Application`` / ``aiohttp.web.Application`` / ``Application``
        (imported from aiohttp.web); ``None`` when ``expr`` is not an ``aiohttp.web`` attribute."""
        dotted = C.dotted_name(expr) if expr is not None else None
        if not dotted:
            return None
        head, _, rest = dotted.partition(".")
        ref = self._lookup_import(mod, scope, head)
        if ref is None:
            return dotted if mod.web_star and "." not in dotted and dotted in _WEB_STAR_NAMES else None
        if ref.is_module:
            full = ref.module + ("." + rest if rest else "")
        else:
            full = ref.module + "." + (ref.name or "") + ("." + rest if rest else "")
        if full.split(".")[0] != "aiohttp":
            return None
        prefix, _, last = full.rpartition(".")
        if prefix in _WEB_MODULES:
            return last
        return None

    def _is_abstract_view(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST]) -> bool:
        dotted = C.dotted_name(expr) if expr is not None else None
        if not dotted:
            return False
        head, _, rest = dotted.partition(".")
        ref = self._lookup_import(mod, scope, head)
        if ref is None:
            return False
        full = (ref.module + ("." + rest if rest else "")) if ref.is_module else \
            ref.module + "." + (ref.name or "") + ("." + rest if rest else "")
        return full in ("aiohttp.abc.AbstractView", "aiohttp.web_urldispatcher.View")

    # -- phase 1: symbols ----------------------------------------------------------------------
    def _scan_symbols(self, mod: ModuleScan) -> None:
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                if any(a.name.split(".")[0] == "aiohttp" for a in node.names):
                    mod.has_aio_import = True
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module \
                    and node.module.split(".")[0] == "aiohttp":
                mod.has_aio_import = True
                if node.module in _WEB_MODULES and any(a.name == "*" for a in node.names):
                    mod.web_star = True
        for fi in C.iter_functions(mod.tree):
            mod.funcs[fi.qualname] = fi
            mod.params[fi.qualname] = {a.arg for a in _all_args(fi.node)}

        def collect_classes(body: Sequence[ast.stmt], prefix: str) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    qual = prefix + node.name
                    bases = [C.dotted_name(b) or "" for b in node.bases]
                    mod.classes[qual] = ClassData(file=mod.rel, path=mod.path, node=node, qualname=qual, bases=bases)
                    collect_classes(node.body, qual + ".")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    collect_classes(node.body, prefix + node.name + ".")
                elif isinstance(node, (ast.If, ast.Try, ast.With)):
                    for attr in ("body", "orelse", "finalbody"):
                        collect_classes(getattr(node, attr, []) or [], prefix)
        collect_classes(mod.tree.body, "")
        for name, fi in mod.funcs.items():
            if "." not in name:
                mod.top[name] = ("func", fi)
        for name, cd in mod.classes.items():
            if "." not in name:
                mod.top[name] = ("class", cd)
        self._walk(mod, mod.tree.body, "", {})
        for (scope, name), obj in mod.symbols.items():
            if scope == "":
                mod.top[name] = ("obj", obj.key)

    def _class_kind(self, mod: ModuleScan, cd: ClassData, wanted: str, _depth: int = 0) -> bool:
        """Does ``cd`` derive (transitively) from ``Application`` / ``View``?"""
        for base_node in cd.node.bases:
            attr = self.web_attr(mod, "", base_node)
            if attr == wanted:
                return True
            if wanted == "View" and self._is_abstract_view(mod, "", base_node):
                return True
        if _depth < 5:
            for base_node in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(mod, "", base_node):
                    if kind == "class" and data is not cd and self._class_kind(bmod, data, wanted, _depth + 1):
                        return True
        return False

    def _callee_kind(self, mod: ModuleScan, scope: str, func: ast.expr) -> Optional[str]:
        """``"app"`` for an ``Application`` constructor call, ``"routes"`` for ``RouteTableDef()``."""
        attr = self.web_attr(mod, scope, func)
        if attr == "Application":
            return "app"
        if attr == "RouteTableDef":
            return "routes"
        if attr is None and C.dotted_name(func):
            for cmod, kind, data in self.resolve_symbols(mod, scope, func):
                if kind == "class":
                    if self._class_kind(cmod, data, "Application"):
                        return "app"
                    if self._class_kind(cmod, data, "RouteTableDef"):
                        return "routes"
        return None

    def _define(self, mod: ModuleScan, scope: str, name: str, kind: str, line: int) -> AioObj:
        key: ObjKey = (mod.rel, scope, name)
        obj = AioObj(key=key, kind=kind, name=name, line=line)
        mod.symbols[(scope, name)] = obj
        self.objects[key] = obj
        return obj

    def _target(self, mod: ModuleScan, scope: str, target: ast.expr) -> Optional[Tuple[str, str]]:
        if isinstance(target, ast.Name):
            return (scope, target.id)
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
            for sc in _scope_chain(scope):
                fi = mod.funcs.get(sc) if sc else None
                if fi is not None and fi.class_name:
                    return (sc.rsplit(".", 1)[0] if "." in sc else "", "self." + target.attr)
        return None

    def _walk(self, mod: ModuleScan, body: Sequence[ast.stmt], scope: str, bindings: Dict[str, ast.expr]) -> None:
        for node in body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if value is not None:
                    self._assign(mod, scope, node, targets, value, bindings)
                    self._stmt_calls(mod, node, scope, bindings)
            elif isinstance(node, (ast.Expr, ast.Return, ast.AugAssign)):
                self._stmt_calls(mod, node, scope, bindings)
                if isinstance(node, ast.AugAssign):
                    self._aug_assign(mod, scope, node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = (scope + "." if scope else "") + node.name
                mod.events.append(_Event("decorated", node, scope, func=mod.funcs.get(qual)))
                inner = self.index.imports_in(mod.path, node.body)
                if inner:
                    mod.scope_imports.setdefault(qual, {}).update(inner)
                self._walk(mod, node.body, qual, {})
            elif isinstance(node, ast.ClassDef):
                qual = (scope + "." if scope else "") + node.name
                mod.events.append(_Event("class", node, scope, cls=mod.classes.get(qual)))
                self._walk(mod, node.body, qual, bindings)
            elif isinstance(node, ast.For):
                elements = self._literal_iter(mod, node.iter)
                if elements is not None and len(elements) <= _MAX_LOOP and len(bindings) < 8:
                    for element in elements:
                        new = dict(bindings)
                        if self._bind_target(node.target, element, new):
                            self._walk(mod, node.body, scope, new)
                else:
                    self._walk(mod, node.body, scope, bindings)
                self._walk(mod, node.orelse, scope, bindings)
            elif isinstance(node, (ast.If, ast.While, ast.With, ast.AsyncWith, ast.AsyncFor, ast.Try)):
                for attr in ("body", "orelse", "finalbody"):
                    self._walk(mod, getattr(node, attr, []) or [], scope, bindings)
                for handler in getattr(node, "handlers", []) or []:
                    self._walk(mod, handler.body, scope, bindings)

    def _literal_iter(self, mod: ModuleScan, node: ast.expr) -> Optional[List[ast.expr]]:
        if isinstance(node, (ast.List, ast.Tuple)):
            return list(node.elts)
        if isinstance(node, ast.Name):
            value = C.module_level_assignments(mod.tree).get(node.id)
            if isinstance(value, (ast.List, ast.Tuple)):
                return list(value.elts)
        return None

    @staticmethod
    def _bind_target(target: ast.expr, element: ast.expr, out: Dict[str, ast.expr]) -> bool:
        if isinstance(target, ast.Name):
            out[target.id] = element
            return True
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(element, (ast.Tuple, ast.List)) \
                and len(target.elts) == len(element.elts):
            return all(AiohttpProject._bind_target(t, e, out) for t, e in zip(target.elts, element.elts))
        return False

    def _assign(self, mod: ModuleScan, scope: str, stmt: ast.stmt, targets: Sequence[ast.expr], value: ast.expr,
                bindings: Dict[str, ast.expr]) -> None:
        inner = value.value if isinstance(value, ast.Await) else value
        if bindings:
            inner = _Subst(bindings).visit(copy.deepcopy(inner))
        for t in targets:
            where = self._target(mod, scope, t)
            if where is None:
                continue
            sym_scope, name = where
            if isinstance(inner, ast.Call):
                kind = self._callee_kind(mod, scope, inner.func)
                if kind:
                    obj = self._define(mod, sym_scope, name, kind, stmt.lineno)
                    if kind == "app":
                        for kw in inner.keywords:
                            if kw.arg == "middlewares":
                                mod.events.append(_Event("middlewares", kw.value, scope, owner=obj.key))
                    continue
                if isinstance(inner.func, ast.Attribute) and inner.func.attr == "add_resource":
                    path = self.consts.evaluator(mod.path).eval_str(C.call_arg(inner, 0, "path"))
                    obj = self._define(mod, sym_scope, name, "resource", stmt.lineno)
                    obj.res_path = path
                    obj.res_recv = (mod, scope, inner.func.value)
                    continue
                if C.dotted_name(inner.func):
                    mod.call_assigns[(sym_scope, name)] = (inner.func, stmt.lineno)
                    if sym_scope == "" and isinstance(t, ast.Name):
                        mod.factory_calls.append((name, inner.func, stmt.lineno))
            elif isinstance(inner, (ast.Name, ast.Attribute)) and C.dotted_name(inner):
                mod.sym_aliases[(sym_scope, name)] = (inner, scope)

    def _aug_assign(self, mod: ModuleScan, scope: str, node: ast.AugAssign) -> None:
        """``app.middlewares += [mw]`` registers middlewares."""
        target = node.target
        if isinstance(target, ast.Attribute) and target.attr == "middlewares" and isinstance(node.op, ast.Add):
            mod.events.append(_Event("call", ast.Call(func=ast.Attribute(value=target, attr="extend", ctx=ast.Load()),
                                                      args=[node.value], keywords=[]), scope))
            ast.copy_location(mod.events[-1].node, node)
            ast.fix_missing_locations(mod.events[-1].node)

    def _stmt_calls(self, mod: ModuleScan, stmt: ast.stmt, scope: str, bindings: Dict[str, ast.expr]) -> None:
        for sub in ast.walk(stmt):
            if not isinstance(sub, ast.Call) or len(mod.events) >= self.MAX_EVENTS:
                continue
            call: ast.Call = sub
            if self.web_attr(mod, scope, call.func) == "run_app":
                mod.run_apps.append((scope, call))
            if bindings:
                call = _Subst(bindings).visit(copy.deepcopy(call))
            mod.events.append(_Event("call", call, scope))

    # -- symbol resolution ---------------------------------------------------------------------
    def lookup_top(self, path: Optional[Path], name: str, depth: int = 0) -> Optional[Tuple[ModuleScan, str, Any]]:
        """A top-level name of the module at ``path`` (following re-exporting imports)."""
        if path is None or depth > 6:
            return None
        m = self.module(path)
        if m is None:
            return None
        if name in m.top:
            kind, data = m.top[name]
            return (m, kind, data)
        if (("", name)) in m.sym_aliases and depth < 6:
            expr, sc = m.sym_aliases[("", name)]
            found = self.resolve_symbols(m, sc, expr, _depth=depth + 1)
            if found:
                return found[0]
        ref = m.imports.get(name)
        if ref is None:
            return None
        if ref.is_module:
            return (m, "module", ref.file) if ref.file is not None else None
        if ref.name and ref.file is not None:
            return self.lookup_top(ref.file, ref.name, depth + 1)
        return None

    def _param_obj(self, mod: ModuleScan, func_qual: str, name: str) -> ObjKey:
        key: ObjKey = (mod.rel, func_qual, name)
        if key not in self.objects:
            fi = mod.funcs.get(func_qual)
            self.objects[key] = AioObj(key=key, kind="param", name=name, line=fi.line if fi else 0)
        return key

    def returned_apps(self, mod: ModuleScan, fi: C.FuncInfo, _depth: int = 0) -> List[ObjKey]:
        """Application objects a function returns (``return app`` / ``return await other()``)."""
        cache_key = (mod.rel, fi.qualname)
        if cache_key in self._returned_cache:
            return self._returned_cache[cache_key]
        self._returned_cache[cache_key] = []
        out: List[ObjKey] = []
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            value = node.value.value if isinstance(node.value, ast.Await) else node.value
            if isinstance(value, ast.Name):
                for _m, kind, data in self.resolve_symbols(mod, fi.qualname, value):
                    if kind == "obj" and self.objects.get(data) is not None and self.objects[data].kind in ("app", "param") \
                            and data not in out:
                        out.append(data)
            elif isinstance(value, ast.Call) and _depth < 4:
                for fmod, kind, data in self.resolve_symbols(mod, fi.qualname, value.func):
                    if kind == "func":
                        for key in self.returned_apps(fmod, data, _depth + 1):
                            if key not in out:
                                out.append(key)
        self._returned_cache[cache_key] = out
        return out

    def resolve_symbols(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST], _depth: int = 0
                        ) -> List[Tuple[ModuleScan, str, Any]]:
        """What ``expr`` (a name, attribute chain or factory call) denotes: ``(module, kind, data)`` with
        kind ``obj`` (ObjKey), ``func`` (FuncInfo), ``class`` (ClassData) or ``module`` (Path)."""
        if expr is None or _depth > 5 or self._resolving > 24:
            return []
        self._resolving += 1
        try:
            return self._resolve(mod, scope, expr, _depth)
        finally:
            self._resolving -= 1

    def _resolve(self, mod: ModuleScan, scope: str, expr: ast.AST, _depth: int
                 ) -> List[Tuple[ModuleScan, str, Any]]:
        if isinstance(expr, ast.Await):
            expr = expr.value
        if isinstance(expr, ast.Call):
            out: List[Tuple[ModuleScan, str, Any]] = []
            for fmod, kind, data in self.resolve_symbols(mod, scope, expr.func, _depth + 1):
                if kind == "func":
                    out.extend((fmod, "obj", key) for key in self.returned_apps(fmod, data))
            return out
        dotted = C.dotted_name(expr)
        if not dotted:
            return []
        found = self._resolve_dotted(mod, scope, dotted.split("."), _depth)
        if not found and dotted.endswith(".router"):
            found = [r for r in self._resolve_dotted(mod, scope, dotted.split(".")[:-1], _depth) if r[1] == "obj"]
        return found

    def _resolve_dotted(self, mod: ModuleScan, scope: str, parts: List[str], depth: int
                        ) -> List[Tuple[ModuleScan, str, Any]]:
        # an alias of itself (``node = node.parent`` in a loop) resolves through here alone, past resolve_symbols'
        # bound: one project's discovery raised RecursionError for 21 findings
        if depth > 5 or not parts:
            return []
        head = parts[0]
        if head == "self":
            return self._resolve_self(mod, scope, parts[1:], depth)
        for sc in _scope_chain(scope):
            if sc and head in mod.params.get(sc, set()) and sc in mod.funcs and (sc, head) not in mod.symbols \
                    and (sc, head) not in mod.sym_aliases and (sc, head) not in mod.call_assigns:
                if len(parts) == 1:
                    return [(mod, "obj", self._param_obj(mod, sc, head))]
                return []
            if (sc, head) in mod.symbols:
                return [(mod, "obj", mod.symbols[(sc, head)].key)] if len(parts) == 1 else []
            if (sc, head) in mod.sym_aliases:
                expr, from_scope = mod.sym_aliases[(sc, head)]
                if len(parts) == 1:
                    return self.resolve_symbols(mod, from_scope, expr, depth + 1)
                base = C.dotted_name(expr)
                return self._resolve_dotted(mod, from_scope, base.split(".") + parts[1:], depth + 1) if base else []
            if (sc, head) in mod.call_assigns:
                callee, _line = mod.call_assigns[(sc, head)]
                return self._via_call_assign(mod, sc, callee, parts[1:], depth)
            nested = (sc + "." if sc else "") + head
            if nested in mod.funcs and len(parts) == 1:
                return [(mod, "func", mod.funcs[nested])]
            if sc == "" and head in mod.top:
                kind, data = mod.top[head]
                return self._attr_of(mod, kind, data, parts[1:])
            table = mod.scope_imports.get(sc) if sc else mod.imports
            if table and head in table:
                return self._via_import(mod, table[head], parts)
        return []

    def _via_call_assign(self, mod: ModuleScan, scope: str, callee: ast.expr, rest: List[str], depth: int
                         ) -> List[Tuple[ModuleScan, str, Any]]:
        """``x = factory()`` / ``x = Handlers()``: ``x`` is the returned application or a class instance."""
        targets = self.resolve_symbols(mod, scope, callee, depth + 1)
        if not rest:
            out: List[Tuple[ModuleScan, str, Any]] = []
            for fmod, kind, data in targets:
                if kind == "func":
                    out.extend((fmod, "obj", key) for key in self.returned_apps(fmod, data))
            return out
        for cmod, kind, data in targets:
            if kind == "class":
                return self._attr_of(cmod, "class", data, rest)
        return []

    def _resolve_self(self, mod: ModuleScan, scope: str, rest: List[str], depth: int
                      ) -> List[Tuple[ModuleScan, str, Any]]:
        class_qual: Optional[str] = None
        for sc in _scope_chain(scope):
            fi = mod.funcs.get(sc) if sc else None
            if fi is not None and fi.class_name:
                class_qual = sc.rsplit(".", 1)[0] if "." in sc else ""
                break
        if not class_qual or not rest:
            return []
        cd = mod.classes.get(class_qual)
        name = rest[0]
        if (class_qual, "self." + name) in mod.symbols:
            return [(mod, "obj", mod.symbols[(class_qual, "self." + name)].key)] if len(rest) == 1 else []
        if (class_qual, "self." + name) in mod.sym_aliases:
            expr, from_scope = mod.sym_aliases[(class_qual, "self." + name)]
            return self.resolve_symbols(mod, from_scope, expr, depth + 1) if len(rest) == 1 else []
        if (class_qual, "self." + name) in mod.call_assigns:
            callee, _line = mod.call_assigns[(class_qual, "self." + name)]
            return self._via_call_assign(mod, class_qual, callee, rest[1:], depth)
        if cd is not None and len(rest) == 1:
            mapped = self.class_method_map(mod, cd).get(name)
            if mapped is not None:
                return [(mapped[0], "func", mapped[1])]
        return []

    def _attr_of(self, mod: ModuleScan, kind: str, data: Any, rest: List[str]) -> List[Tuple[ModuleScan, str, Any]]:
        if not rest:
            return [(mod, kind, data)]
        if kind == "class" and len(rest) == 1:
            mapped = self.class_method_map(mod, data).get(rest[0])
            if mapped is not None:
                return [(mapped[0], "func", mapped[1])]
            sym = mod.symbols.get((data.qualname, "self." + rest[0]))
            if sym is not None:
                return [(mod, "obj", sym.key)]
            alias = mod.sym_aliases.get((data.qualname, "self." + rest[0]))
            if alias is not None:
                return self.resolve_symbols(mod, alias[1], alias[0])
        if kind == "module" and isinstance(data, Path):
            target = self.lookup_top(data, rest[0])
            if target is not None:
                return self._attr_of(target[0], target[1], target[2], rest[1:])
        if kind == "obj" and rest == ["router"]:
            return [(mod, kind, data)]
        return []

    def _via_import(self, mod: ModuleScan, ref: C.ImportRef, parts: List[str]) -> List[Tuple[ModuleScan, str, Any]]:
        resolved = self.index.resolve_dotted({parts[0]: ref}, ".".join(parts))
        if resolved is None:
            return []
        file, attr = resolved
        if file is None:
            return []
        if attr is None:
            return [(mod, "module", file)]
        names = attr.split(".")
        target = self.lookup_top(file, names[0])
        if target is None:
            return []
        return self._attr_of(target[0], target[1], target[2], names[1:])

    def owners(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST]) -> List[ObjKey]:
        keys: List[ObjKey] = []
        for _m, kind, data in self.resolve_symbols(mod, scope, expr):
            if kind == "obj" and data not in keys:
                keys.append(data)
        return keys

    def canon(self, key: ObjKey) -> ObjKey:
        seen: Set[ObjKey] = set()
        while key in self.aliases and key not in seen:
            seen.add(key)
            key = self.aliases[key]
        return key

    # -- phase 2: events -----------------------------------------------------------------------
    def _process_events(self, mod: ModuleScan) -> None:
        if mod.processed:
            return
        mod.processed = True
        for ev in list(mod.events):
            if ev.kind == "decorated":
                self._process_decorated(mod, ev)
            elif ev.kind == "class":
                self._process_class(mod, ev)
            elif ev.kind == "middlewares":
                self._process_middlewares(mod, ev.scope, ev.node, ev.owner)  # type: ignore[arg-type]
            else:
                self._process_call(mod, ev)

    def _const(self, mod: ModuleScan) -> C.SafeEval:
        return self.consts.evaluator(mod.path)

    @staticmethod
    def _method_value(value: Any) -> List[str]:
        if value == "*":
            return list(ANY_METHODS)
        return [str(value).upper()] if isinstance(value, str) and value else []

    def _process_decorated(self, mod: ModuleScan, ev: _Event) -> None:
        node: Any = ev.node
        fi = ev.func
        if fi is None:
            return
        routes: List[Tuple[List[ObjKey], str, List[str], bool, Optional[str], int]] = []
        other: List[str] = []
        auth_decorators: List[str] = []
        for dec in node.decorator_list:
            dotted, call = C.decorator_parts(dec)
            handled = False
            if call is not None and isinstance(call.func, ast.Attribute) and call.func.attr in _ROUTEDEF_FUNCS \
                    and call.func.attr not in ("view", "static"):
                owners = self.owners(mod, ev.scope, call.func.value)
                owners = [o for o in owners if self.objects[o].kind in ("routes", "app", "param")]
                if owners:
                    handled = True
                    attr = call.func.attr
                    if attr == "route":
                        methods = self._method_value(self._const(mod).eval(C.call_arg(call, 0, "method")))
                        path_node = C.call_arg(call, 1, "path")
                    else:
                        methods = [attr.upper()]
                        path_node = C.call_arg(call, 0, "path")
                    rule = self._const(mod).eval_str(path_node) if path_node is not None else None
                    name_node = C.call_arg(call, None, "name")
                    endpoint = self._const(mod).eval_str(name_node) if name_node is not None else None
                    if rule is None or not methods:
                        self.unresolved_paths += 1
                    else:
                        routes.append((owners, rule, methods, self._const(mod).eval(C.call_arg(call, 0, "method")) == "*"
                                       if attr == "route" else False, endpoint, getattr(dec, "lineno", node.lineno)))
            if not handled:
                if self.web_attr(mod, ev.scope, dec if call is None else call.func) == "middleware":
                    continue
                text = _text(mod, dec)
                other.append(text)
                if dotted and is_auth_decorator(dotted):
                    auth_decorators.append(text)
        decos = other + [d for d in auth_decorators if d not in other]
        for owners, rule, methods, any_method, endpoint, _line in routes:
            for owner in owners:
                self.raw_routes.append(RawRoute(owner=owner, rule=rule, methods=methods, module=mod, func=fi,
                                                line=node.lineno, endpoint=endpoint, decorators=decos,
                                                via="decorator", any_method=any_method))

    def _process_class(self, mod: ModuleScan, ev: _Event) -> None:
        """``@routes.view('/p')`` on a class-based view."""
        cd = ev.cls
        if cd is None:
            return
        for dec in cd.node.decorator_list:
            _dotted, call = C.decorator_parts(dec)
            if call is None or not isinstance(call.func, ast.Attribute) or call.func.attr != "view":
                continue
            owners = [o for o in self.owners(mod, ev.scope, call.func.value)
                      if self.objects[o].kind in ("routes", "app", "param")]
            rule = self._const(mod).eval_str(C.call_arg(call, 0, "path"))
            if not owners:
                continue
            if rule is None:
                self.unresolved_paths += 1
                continue
            name_node = C.call_arg(call, None, "name")
            endpoint = self._const(mod).eval_str(name_node) if name_node is not None else None
            self._register_class(mod, cd, owners, rule, None, endpoint, call.lineno, "decorator")

    def _register_class(self, mod: ModuleScan, cd: ClassData, owners: List[ObjKey], rule: str,
                        restrict: Optional[Sequence[str]], endpoint: Optional[str], line: int, via: str) -> None:
        for hmod, fi, method in self.class_handlers(mod, cd, restrict):
            for owner in owners:
                self.raw_routes.append(RawRoute(owner=owner, rule=rule, methods=[method], module=hmod, func=fi,
                                                line=line, endpoint=endpoint, class_name=cd.node.name,
                                                decorators=self._class_decorators(mod, cd), via=via))

    def _class_decorators(self, mod: ModuleScan, cd: ClassData) -> List[str]:
        return [_text(mod, d) for d in cd.node.decorator_list
                if is_auth_decorator(C.dotted_name(d.func if isinstance(d, ast.Call) else d) or "")]

    def _process_middlewares(self, mod: ModuleScan, scope: str, expr: ast.AST, owner: Optional[ObjKey]) -> None:
        if owner is None:
            return
        elements: List[ast.expr] = []
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            elements = list(expr.elts)
        else:
            elements = [expr]  # type: ignore[list-item]
        for el in elements:
            self._add_guard(mod, scope, el, [owner])

    def _add_guard(self, mod: ModuleScan, scope: str, el: ast.expr, owners: Sequence[ObjKey]) -> None:
        evidence: Optional[str] = None
        conditional = False
        name = ""
        target = el.func if isinstance(el, ast.Call) else el
        dotted = C.dotted_name(target) or ""
        name = dotted.split(".")[-1]
        resolved = [r for r in self.resolve_symbols(mod, scope, target) if r[1] == "func"]
        for fmod, _kind, fi in resolved:
            found, cond = self.middleware_auth_evidence(fmod, fi)
            if found:
                evidence, conditional = found, cond
                break
        if evidence is None and name and _AUTH_WORD.search(name) and not _AUTH_EXCLUDE.search(name):
            evidence = "middleware-name:%s" % name
        if evidence is None:
            return
        for owner in owners:
            self.guards.append(Guard(owner=owner, evidence=evidence, is_auth=True, conditional=conditional))

    def middleware_auth_evidence(self, mod: ModuleScan, fi: C.FuncInfo) -> Tuple[Optional[str], bool]:
        """``(evidence, conditional)`` for a middleware (or middleware factory) that rejects
        unauthenticated requests with 401/403; ``conditional`` when it also inspects the request path."""
        denies = identity = by_path = False
        for n in ast.walk(fi.node):
            if isinstance(n, ast.Call):
                fn = (C.dotted_name(n.func) or "").split(".")[-1]
                if fn in ("HTTPUnauthorized", "HTTPForbidden"):
                    denies = True
                for kw in n.keywords:
                    if kw.arg == "status" and isinstance(kw.value, ast.Constant) and kw.value.value in _NEG_STATUS:
                        denies = True
                if fn in ("check_authorized", "check_permission"):
                    denies = identity = True
                if fn in ("authorized_userid", "get_session", "permits", "identify", "decode"):
                    identity = True
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() in (
                    "authorization", "x-api-key", "x-auth-token", "token", "api_key", "apikey", "session"):
                identity = True
            elif isinstance(n, ast.Attribute):
                d = C.dotted_name(n) or ""
                if d.endswith((".path", ".rel_url", ".path_qs", ".raw_path")) and d.split(".")[0] in ("request", "req"):
                    by_path = True
                if d.endswith((".cookies", ".headers")):
                    identity = True
        if denies and (identity or _AUTH_WORD.search(fi.name)):
            return "middleware:%s" % fi.qualname, by_path
        return None, False

    def _process_call(self, mod: ModuleScan, ev: _Event) -> None:
        call: ast.Call = ev.node  # type: ignore[assignment]
        func = call.func
        scope = ev.scope
        if isinstance(func, ast.Attribute):
            attr = func.attr
            if attr == "add_subapp":
                self._call_add_subapp(mod, scope, call)
                return
            if attr == "add_routes":
                self._call_add_routes(mod, scope, call)
                return
            if attr in ("add_get", "add_post", "add_put", "add_patch", "add_delete", "add_head", "add_options",
                        "add_route", "add_view"):
                self._call_add_route(mod, scope, call, attr)
                return
            if attr in ("append", "insert", "extend") and isinstance(func.value, ast.Attribute) \
                    and func.value.attr == "middlewares":
                owners = self.owners(mod, scope, func.value.value)
                items = call.args[1:] if attr == "insert" else call.args[:1]
                for item in items:
                    if attr == "extend" and isinstance(item, (ast.List, ast.Tuple)):
                        for el in item.elts:
                            self._add_guard(mod, scope, el, owners)
                    else:
                        self._add_guard(mod, scope, item, owners)
                return
        # ``res.add_route("GET", handler)`` on a resource is covered by ``_call_add_route``
        if isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in _ROUTEDEF_FUNCS \
                and func.func.attr not in ("view", "static") and call.args:
            owners = [o for o in self.owners(mod, scope, func.func.value)
                      if self.objects[o].kind in ("routes", "app", "param")]
            if owners:
                attr = func.func.attr
                if attr == "route":
                    methods = self._method_value(self._const(mod).eval(C.call_arg(func, 0, "method")))
                    path_node = C.call_arg(func, 1, "path")
                else:
                    methods = [attr.upper()]
                    path_node = C.call_arg(func, 0, "path")
                self._register(mod, scope, owners, methods, path_node, call.args[0], call.lineno, "decorator", False)

    # -- registration helpers --------------------------------------------------------------------
    def _call_add_subapp(self, mod: ModuleScan, scope: str, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        owners = self.owners(mod, scope, call.func.value)
        prefix_node = C.call_arg(call, 0, "prefix")
        child_node = C.call_arg(call, 1, "subapp")
        children = self.owners(mod, scope, child_node) if child_node is not None else []
        prefix: Optional[str] = None
        unknown = False
        if prefix_node is not None:
            value = self._const(mod).eval(prefix_node)
            if isinstance(value, str):
                prefix = value.rstrip("/")
            else:
                unknown = True
        for owner in owners:
            for child in children:
                if owner != child:
                    self.registrations.append(Registration(parent=owner, child=child, prefix=prefix or "",
                                                           line=call.lineno, file=mod.rel,
                                                           prefix_unknown=unknown or not prefix))

    def _call_add_routes(self, mod: ModuleScan, scope: str, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        owners = self.owners(mod, scope, call.func.value)
        if not owners or not call.args:
            return
        defs, tables = self._route_defs(mod, scope, call.args[0], 0)
        for tmod, tscope, tkey in tables:
            for owner in owners:
                if owner != tkey:
                    self.registrations.append(Registration(parent=owner, child=tkey, prefix=None,
                                                           line=call.lineno, file=mod.rel, kind="table"))
        for dmod, dscope, dcall in defs:
            self._register_routedef(dmod, dscope, owners, dcall, "add_routes")

    def _route_defs(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST], depth: int
                    ) -> Tuple[List[Tuple[ModuleScan, str, ast.Call]], List[Tuple[ModuleScan, str, ObjKey]]]:
        """Route definitions (``web.get(...)`` calls) and route tables an ``add_routes`` argument denotes."""
        defs: List[Tuple[ModuleScan, str, ast.Call]] = []
        tables: List[Tuple[ModuleScan, str, ObjKey]] = []
        if expr is None or depth > 5:
            return defs, tables
        if isinstance(expr, ast.Starred):
            return self._route_defs(mod, scope, expr.value, depth + 1)
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for el in expr.elts:
                d, t = self._route_defs(mod, scope, el, depth + 1)
                defs.extend(d)
                tables.extend(t)
            return defs, tables
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            for side in (expr.left, expr.right):
                d, t = self._route_defs(mod, scope, side, depth + 1)
                defs.extend(d)
                tables.extend(t)
            return defs, tables
        if isinstance(expr, ast.Call):
            attr = self.web_attr(mod, scope, expr.func)
            if attr in _ROUTEDEF_FUNCS:
                defs.append((mod, scope, expr))
                return defs, tables
            for fmod, kind, data in self.resolve_symbols(mod, scope, expr.func):
                if kind == "func":
                    for node in ast.walk(data.node):
                        if isinstance(node, ast.Return) and node.value is not None:
                            d, t = self._route_defs(fmod, data.qualname, node.value, depth + 1)
                            defs.extend(d)
                            tables.extend(t)
            return defs, tables
        if isinstance(expr, (ast.Name, ast.Attribute)):
            found = self.resolve_symbols(mod, scope, expr)
            for fmod, kind, data in found:
                if kind == "obj" and self.objects[data].kind == "routes":
                    tables.append((fmod, scope, data))
            if found:
                return defs, tables
            dotted = C.dotted_name(expr) or ""
            parts = dotted.split(".")
            if len(parts) == 1:
                for sc in _scope_chain(scope):
                    assigned = self._assigned_value(mod, sc, parts[0])
                    if assigned is not None:
                        return self._route_defs(assigned[0], sc if assigned[0] is mod else "", assigned[1], depth + 1)
            else:
                for tmod, kind, data in self.resolve_symbols(mod, scope, ast.Name(id=parts[0], ctx=ast.Load())):
                    if kind == "module" and isinstance(data, Path):
                        target = self.module(data)
                        if target is not None:
                            value = C.module_level_assignments(target.tree).get(parts[1])
                            if value is not None:
                                return self._route_defs(target, "", value, depth + 1)
        return defs, tables

    def _assigned_value(self, mod: ModuleScan, scope: str, name: str) -> Optional[Tuple[ModuleScan, ast.expr]]:
        """``(defining module, value)`` of a single assignment of ``name`` in function ``scope`` (or at
        module level, following ``from m import NAME``)."""
        if not scope:
            value = C.module_level_assignments(mod.tree).get(name)
            if value is not None:
                return mod, value  # type: ignore[return-value]
            ref = mod.imports.get(name)
            if ref is not None and ref.file is not None and ref.name and not ref.is_module:
                other = self.module(ref.file)
                if other is not None:
                    found = C.module_level_assignments(other.tree).get(ref.name)
                    if found is not None:
                        return other, found  # type: ignore[return-value]
            return None
        fi = mod.funcs.get(scope)
        if fi is None:
            return None
        found_nodes: List[ast.expr] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and node.targets[0].id == name:
                found_nodes.append(node.value)
        return (mod, found_nodes[0]) if len(found_nodes) == 1 else None

    def _register_routedef(self, mod: ModuleScan, scope: str, owners: List[ObjKey], call: ast.Call, via: str) -> None:
        attr = self.web_attr(mod, scope, call.func)
        if attr is None or attr == "static":
            return
        if attr == "route":
            method_node, path_node, handler_node = C.call_arg(call, 0, "method"), C.call_arg(call, 1, "path"), \
                C.call_arg(call, 2, "handler")
            methods = self._method_value(self._const(mod).eval(method_node))
            any_method = self._const(mod).eval(method_node) == "*"
        elif attr == "view":
            path_node, handler_node = C.call_arg(call, 0, "path"), C.call_arg(call, 1, "handler")
            methods, any_method = [], True
        else:
            path_node, handler_node = C.call_arg(call, 0, "path"), C.call_arg(call, 1, "handler")
            methods, any_method = [attr.upper()], False
        self._register(mod, scope, owners, methods, path_node, handler_node, call.lineno, via, any_method,
                       C.call_arg(call, None, "name"))

    def _register(self, mod: ModuleScan, scope: str, owners: List[ObjKey], methods: List[str],
                  path_node: Optional[ast.AST], handler_node: Optional[ast.AST], line: int, via: str,
                  any_method: bool, name_node: Optional[ast.AST] = None, path_override: Optional[str] = None) -> None:
        if handler_node is None:
            return
        rule = path_override if path_override is not None else (
            self._const(mod).eval_str(path_node) if path_node is not None else None)
        if rule is None:
            self.unresolved_paths += 1
            return
        endpoint = self._const(mod).eval_str(name_node) if name_node is not None else None
        # functools.partial(handler, ...) -> handler
        if isinstance(handler_node, ast.Call) and (C.dotted_name(handler_node.func) or "").split(".")[-1] == "partial" \
                and handler_node.args:
            handler_node = handler_node.args[0]
        restrict = None if any_method or not methods else methods
        for hmod, kind, data in self.resolve_symbols(mod, scope, handler_node):
            if kind == "func":
                decos = [_text(hmod, d) for d in data.node.decorator_list
                         if is_auth_decorator(C.dotted_name(d.func if isinstance(d, ast.Call) else d) or "")]
                for owner in owners:
                    self.raw_routes.append(RawRoute(
                        owner=owner, rule=rule, methods=list(methods or ANY_METHODS), module=hmod, func=data,
                        line=line, endpoint=endpoint, decorators=decos, class_name=data.class_name, via=via,
                        any_method=any_method))
            elif kind == "class":
                self._register_class(hmod, data, owners, rule, restrict, endpoint, line, via)

    def _call_add_route(self, mod: ModuleScan, scope: str, call: ast.Call, attr: str) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        receivers = self.resolve_symbols(mod, scope, call.func.value)
        resource_objs = [self.objects[k] for _m, kind, k in receivers if kind == "obj" and self.objects[k].kind == "resource"]
        owners = [k for _m, kind, k in receivers if kind == "obj" and self.objects[k].kind in ("app", "param", "routes")]
        if resource_objs:
            # res.add_route("GET", handler) on a resource created by add_resource(path)
            for res in resource_objs:
                if res.res_recv is None:
                    continue
                rmod, rscope, recv = res.res_recv
                res_owners = [o for o in self.owners(rmod, rscope, recv)
                              if self.objects[o].kind in ("app", "param")]
                if res.res_path is None:
                    self.unresolved_paths += 1
                    continue
                if attr == "add_route":
                    method_value = self._const(mod).eval(C.call_arg(call, 0, "method"))
                    methods = self._method_value(method_value)
                    handler = C.call_arg(call, 1, "handler")
                    any_method = method_value == "*"
                elif attr == "add_view":
                    methods, any_method, handler = [], True, C.call_arg(call, 0, "handler")
                else:
                    methods, any_method, handler = [attr[4:].upper()], False, C.call_arg(call, 0, "handler")
                self._register(mod, scope, res_owners, methods, None, handler, call.lineno, "resource", any_method,
                               None, path_override=res.res_path)
            return
        if not owners:
            return
        name_node = C.call_arg(call, None, "name")
        if attr == "add_route":
            method_value = self._const(mod).eval(C.call_arg(call, 0, "method"))
            self._register(mod, scope, owners, self._method_value(method_value), C.call_arg(call, 1, "path"),
                           C.call_arg(call, 2, "handler"), call.lineno, "add_route", method_value == "*", name_node)
        elif attr == "add_view":
            self._register(mod, scope, owners, [], C.call_arg(call, 0, "path"), C.call_arg(call, 1, "handler"),
                           call.lineno, "add_view", True, name_node)
        else:
            self._register(mod, scope, owners, [attr[4:].upper()], C.call_arg(call, 0, "path"),
                           C.call_arg(call, 1, "handler"), call.lineno, "add_route", False, name_node)

    # -- class-based views ---------------------------------------------------------------------
    def class_method_map(self, cmod: ModuleScan, cd: ClassData, _depth: int = 0
                         ) -> Dict[str, Tuple[ModuleScan, C.FuncInfo]]:
        out: Dict[str, Tuple[ModuleScan, C.FuncInfo]] = {}
        if _depth < 5:
            for base in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        out.update(self.class_method_map(bmod, data, _depth + 1))
        for stmt in cd.node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fi = cmod.funcs.get(cd.qualname + "." + stmt.name)
                if fi is not None:
                    out[stmt.name] = (cmod, fi)
        return out

    def class_handlers(self, cmod: ModuleScan, cd: ClassData, restrict: Optional[Sequence[str]]
                       ) -> List[Tuple[ModuleScan, C.FuncInfo, str]]:
        """``(module, function, METHOD)`` per HTTP handler of a view class (``get``/``post``/...)."""
        methods_map = self.class_method_map(cmod, cd)
        wanted = [m.upper() for m in restrict] if restrict else None
        out: List[Tuple[ModuleScan, C.FuncInfo, str]] = []
        for name in HTTP_VERBS:
            if name in methods_map and (wanted is None or name.upper() in wanted):
                hmod, fi = methods_map[name]
                out.append((hmod, fi, name.upper()))
        return out

    # -- applications passed as function arguments -------------------------------------------------
    def bind_param_calls(self) -> None:
        """``setup_routes(app)`` / ``Server(app)``: bind the callee's parameter object to the object passed."""
        used_params: Dict[Tuple[str, str], Set[str]] = {}
        for key, obj in self.objects.items():
            if obj.kind == "param":
                used_params.setdefault((key[0], key[1]), set()).add(key[2])
        # parameters stored as ``self.app = app`` are only reachable through ``__init__`` bindings
        for mod in list(self.modules.values()):
            for (_sc, _name), (expr, from_scope) in list(mod.sym_aliases.items()):
                if isinstance(expr, ast.Name) and from_scope in mod.funcs and expr.id in mod.params.get(from_scope, set()):
                    used_params.setdefault((mod.rel, from_scope), set()).add(expr.id)
        if not used_params:
            return
        for _round in range(3):
            before = len(self.modules)
            for mod in list(self.modules.values()):
                for ev in mod.events:
                    if ev.kind != "call":
                        continue
                    call: ast.Call = ev.node  # type: ignore[assignment]
                    if not isinstance(call.func, (ast.Name, ast.Attribute)):
                        continue
                    for tmod, kind, data in self.resolve_symbols(mod, ev.scope, call.func):
                        if kind == "class":
                            init = tmod.funcs.get(data.qualname + ".__init__")
                            if init is None:
                                continue
                            data = init
                        elif kind != "func":
                            continue
                        names = used_params.get((tmod.rel, data.qualname))
                        if not names:
                            continue
                        arg_names = [a.arg for a in _all_args(data.node)]
                        if data.class_name and arg_names and arg_names[0] in ("self", "cls"):
                            arg_names = arg_names[1:]
                        pairs: List[Tuple[str, ast.expr]] = []
                        for i, arg in enumerate(call.args):
                            if i < len(arg_names) and not isinstance(arg, ast.Starred):
                                pairs.append((arg_names[i], arg))
                        for kw in call.keywords:
                            if kw.arg:
                                pairs.append((kw.arg, kw.value))
                        for pname, value in pairs:
                            if pname not in names:
                                continue
                            target = (tmod.rel, data.qualname, pname)
                            for owner in self.owners(mod, ev.scope, value):
                                if owner != target:
                                    self.aliases.setdefault(target, owner)
            while self._pending:
                self._process_events(self._pending.pop(0))
            if len(self.modules) == before:
                break

    # -- handler analysis ----------------------------------------------------------------------
    def _called_functions(self, mod: ModuleScan, fi: C.FuncInfo, req_exprs: Set[str]
                          ) -> List[Tuple[ModuleScan, C.FuncInfo, List[str]]]:
        out: List[Tuple[ModuleScan, C.FuncInfo, List[str]]] = []
        seen: Set[Tuple[str, str]] = set()
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Call):
                continue
            targets: List[Tuple[ModuleScan, str, Any]] = []
            func = node.func
            if isinstance(func, (ast.Name, ast.Attribute)):
                targets = self.resolve_symbols(mod, fi.qualname, func)
            for tmod, kind, data in targets:
                if kind == "class":
                    data = tmod.funcs.get(data.qualname + ".__init__")
                    kind = "func" if data is not None else ""
                if kind != "func":
                    continue
                key = (tmod.rel, data.qualname)
                if key in seen or data.node is fi.node:
                    continue
                seen.add(key)
                params = [a.arg for a in _positional_args(data.node)]
                if data.class_name and params and params[0] in ("self", "cls"):
                    params = params[1:]
                bound: List[str] = []
                for i, arg in enumerate(node.args):
                    if i < len(params) and (C.dotted_name(arg) or "") in req_exprs:
                        bound.append(params[i])
                for kw in node.keywords:
                    if kw.arg and (C.dotted_name(kw.value) or "") in req_exprs:
                        bound.append(kw.arg)
                out.append((tmod, data, bound))
        return out

    def _request_exprs(self, fi: C.FuncInfo, bound: Sequence[str], depth: int) -> Set[str]:
        """Dotted expressions that denote the request object inside ``fi``."""
        out: Set[str] = set(bound)
        params = [a for a in _positional_args(fi.node)]
        names = [a.arg for a in params]
        if fi.class_name and names and names[0] in ("self", "cls"):
            out.add(names[0] + ".request")
            names = names[1:]
            params = params[1:]
        if depth == 0 and names:
            out.add(names[0])
        for a in params:
            ann = C.dotted_name(a.annotation) if a.annotation is not None else None
            if ann and ann.split(".")[-1] == "Request":
                out.add(a.arg)
            if a.arg in ("request", "req"):
                out.add(a.arg)
        return out

    def analyze_handler(self, mod: ModuleScan, fi: C.FuncInfo) -> HandlerInfo:
        """Request inputs, body kind and reachable helper functions of a handler (cached)."""
        cache_key = (mod.rel, fi.qualname)
        if cache_key in self._handler_cache:
            return self._handler_cache[cache_key]
        info = HandlerInfo()
        self._handler_cache[cache_key] = info
        queue: List[Tuple[ModuleScan, C.FuncInfo, int, List[str]]] = [(mod, fi, 0, [])]
        seen: Set[Tuple[str, str]] = {(mod.rel, fi.qualname)}
        while queue and len(info.reachable) < 40:
            cmod, cfi, depth, bound = queue.pop(0)
            info.reachable.append((cmod.rel, cfi.qualname, cfi.line, cfi.end_line, depth))
            reqs = self._request_exprs(cfi, bound, depth)
            if depth <= 2:
                self._extract_inputs(cmod, cfi, info, reqs)
            if depth < 3:
                for tmod, tfi, tbound in self._called_functions(cmod, cfi, reqs):
                    key = (tmod.rel, tfi.qualname)
                    if key not in seen:
                        seen.add(key)
                        queue.append((tmod, tfi, depth + 1, tbound))
        self._finish_inputs(info)
        return info

    @staticmethod
    def _finish_inputs(info: HandlerInfo) -> None:
        merged: Dict[Tuple[str, str], InputSpec] = {}
        for spec in info.inputs:
            key = (spec.location, spec.name)
            cur = merged.get(key)
            if cur is None:
                merged[key] = spec
                continue
            if spec.required:
                cur.required = True
            if cur.type_hint is None:
                cur.type_hint = spec.type_hint
            if cur.default is None and spec.default is not None:
                cur.default = spec.default
        names_json = [s.name for (loc, _n), s in merged.items() if loc == "json"]
        out: List[InputSpec] = []
        for (loc, name), spec in merged.items():
            if loc == "json" and any(other.startswith(name + "/") for other in names_json):
                continue
            out.append(spec)
        info.inputs = out

    _REQ_ATTRS = {"query": "query", "rel_url.query": "query", "url.query": "query", "match_info": "path",
                  "headers": "header", "cookies": "cookie"}
    _BODY_CALLS = {"post": "form", "json": "json", "text": "raw", "read": "raw", "multipart": "multipart",
                   "content.read": "raw", "content.readany": "raw", "content.readline": "raw",
                   "content.readexactly": "raw", "content.readchunk": "raw"}

    def _req_suffix(self, dotted: Optional[str], req_exprs: Set[str]) -> Optional[str]:
        if not dotted:
            return None
        for req in req_exprs:
            if dotted.startswith(req + "."):
                return dotted[len(req) + 1:]
        return None

    def _classify(self, expr: ast.AST, req: Set[str], aliases: Dict[str, Tuple[str, str]], ev: C.SafeEval
                  ) -> Optional[Tuple[str, str]]:
        """``(location, json prefix)`` of an expression that evaluates to a request container."""
        if isinstance(expr, ast.Await):
            return self._classify(expr.value, req, aliases, ev)
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
            return self._classify(expr.values[0], req, aliases, ev)
        if isinstance(expr, ast.IfExp):
            return self._classify(expr.body, req, aliases, ev)
        if isinstance(expr, (ast.Attribute, ast.Name)):
            d = C.dotted_name(expr)
            if d:
                suffix = self._req_suffix(d, req)
                if suffix in self._REQ_ATTRS:
                    return (self._REQ_ATTRS[suffix], "")
                if d in aliases:
                    return aliases[d]
            return None
        if isinstance(expr, ast.Call):
            fd = C.dotted_name(expr.func) or ""
            suffix = self._req_suffix(fd, req)
            if suffix in self._BODY_CALLS:
                return (self._BODY_CALLS[suffix], "")
            if isinstance(expr.func, ast.Attribute):
                if expr.func.attr in ("copy", "to_dict"):
                    return self._classify(expr.func.value, req, aliases, ev)
                if expr.func.attr in ("get", "getone") and expr.args:
                    base = self._classify(expr.func.value, req, aliases, ev)
                    key = ev.eval_str(expr.args[0])
                    if base and base[0] == "json" and key is not None:
                        return ("json", base[1] + key + "/")
            last = fd.split(".")[-1]
            if last in ("dict", "MultiDict", "MultiDictProxy", "CIMultiDict") and expr.args:
                return self._classify(expr.args[0], req, aliases, ev)
            if fd in ("json.loads", "loads", "orjson.loads", "ujson.loads", "simplejson.loads") and expr.args:
                base = self._classify(expr.args[0], req, aliases, ev)
                if base and base[0] == "raw":
                    return ("json", "")
            if last in ("parse_qs", "parse_qsl") and expr.args:
                base = self._classify(expr.args[0], req, aliases, ev)
                if base and base[0] == "raw":
                    return ("form", "")
            return None
        if isinstance(expr, ast.Subscript):
            base = self._classify(expr.value, req, aliases, ev)
            key = ev.eval_str(C.subscript_slice(expr))
            if base and base[0] == "json" and key is not None:
                return ("json", base[1] + key + "/")
            return None
        return None

    def _extract_inputs(self, mod: ModuleScan, fi: C.FuncInfo, info: HandlerInfo, req: Set[str]) -> None:
        if not req:
            return
        ev = self.consts.evaluator(mod.path)
        parents = C.parent_map(fi.node)
        aliases: Dict[str, Tuple[str, str]] = {}
        req = set(req)
        assigns: List[Tuple[str, ast.AST]] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], (ast.Name, ast.Attribute)):
                name = C.dotted_name(node.targets[0])
                if name:
                    assigns.append((name, node.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                assigns.append((node.target.id, node.value))
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigns.append((node.target.id, node.value))
        # the request object itself assigned to another name (``req = self.request``)
        for name, value in assigns:
            if (C.dotted_name(value) or "") in req and "." not in name:
                req.add(name)
        # 1. whole-container usage
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Attribute):
                suffix = self._req_suffix(C.dotted_name(node), req)
                if suffix is None:
                    continue
                if suffix == "json":
                    info.uses_json = True
                elif suffix == "post":
                    info.uses_form = True
                elif suffix == "multipart":
                    info.uses_multipart = True
                elif suffix in ("text", "read") or suffix == "content" or suffix.startswith("content."):
                    info.uses_raw_body = True
                elif suffix in ("query_string", "rel_url.query_string"):
                    if "query" not in info.whole_containers:
                        info.whole_containers.append("query")
        # 2. aliases (a few rounds so chains resolve)
        for _ in range(3):
            changed = False
            for name, value in assigns:
                if name in aliases:
                    continue
                cls = self._classify(value, req, aliases, ev)
                if cls is not None:
                    aliases[name] = cls
                    changed = True
            if not changed:
                break

        def hint_for(node: ast.AST) -> Optional[str]:
            parent = parents.get(id(node))
            if isinstance(parent, ast.Call) and node in parent.args:
                fn = (C.dotted_name(parent.func) or "").split(".")[-1]
                if fn in ("int", "float", "bool"):
                    return fn
                if fn == "UUID":
                    return "uuid"
                if fn == "Decimal":
                    return "float"
            return None

        pending: List[Tuple[str, str, bool, Optional[str], Optional[str], ast.AST]] = []

        def add(loc: str, name: str, required: bool, hint: Optional[str], default: Optional[str], node: ast.AST) -> None:
            if name and loc in ("query", "form", "json", "header", "cookie", "path"):
                pending.append((loc, name, required, hint, default, node))

        # 3. accesses
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Subscript) and isinstance(getattr(node, "ctx", None), ast.Load):
                base = self._classify(node.value, req, aliases, ev)
                key = ev.eval_str(C.subscript_slice(node))
                if base and key is not None:
                    add(base[0], (base[1] + key) if base[0] == "json" else key, True, hint_for(node), None, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("get", "getone", "getall", "pop") \
                    and (node.args or any(k.arg in ("key", "name") for k in node.keywords)):
                base = self._classify(node.func.value, req, aliases, ev)
                if not base:
                    continue
                key_node = node.args[0] if node.args else next(k.value for k in node.keywords if k.arg in ("key", "name"))
                key = ev.eval_str(key_node)
                if key is None:
                    continue
                default_node = node.args[1] if len(node.args) > 1 else next(
                    (k.value for k in node.keywords if k.arg == "default"), None)
                default: Optional[str] = None
                if default_node is not None:
                    dv = ev.eval(default_node)
                    default = "" if dv is C.UNKNOWN else ("" if dv is None else str(dv))
                    if isinstance(dv, (dict, list)):
                        default = json.dumps(dv)
                # ``getone('x')`` without default raises KeyError: required
                required = node.func.attr == "getone" and default_node is None
                hint = hint_for(node)
                name = (base[1] + key) if base[0] == "json" else key
                add(base[0], name, required, hint if hint in ("int", "float", "bool", "uuid", "str") else None,
                    default, node)
            elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)) \
                    and len(node.comparators) == 1:
                base = self._classify(node.comparators[0], req, aliases, ev)
                key = ev.eval_str(node.left)
                if base and key is not None and base[0] in ("query", "form", "header", "cookie"):
                    add(base[0], key, False, None, "", node)
        # 4. multipart reader: part names from ``part.name == 'x'`` comparisons
        if info.uses_multipart:
            self._multipart_inputs(fi, info, ev)
        pending.sort(key=lambda item: (getattr(item[5], "lineno", 0), getattr(item[5], "col_offset", 0)))
        # 5. file fields of ``await request.post()`` (``data['f'].file`` / ``f = data.get('f'); f.filename``)
        file_vars: Set[str] = set()
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Attribute) and node.attr in ("file", "filename", "content_type") \
                    and isinstance(node.value, ast.Name):
                file_vars.add(node.value.id)
        accessed: List[Tuple[ast.AST, str]] = []
        for loc, name, required, hint, default, node in pending:
            is_file = False
            if loc == "form":
                parent = parents.get(id(node))
                if isinstance(parent, ast.Attribute) and parent.attr in ("file", "filename", "content_type"):
                    is_file = True
                else:
                    top = node
                    while isinstance(parents.get(id(top)), (ast.BoolOp, ast.IfExp, ast.Await)):
                        top = parents[id(top)]
                    holder = parents.get(id(top))
                    if isinstance(holder, ast.Assign) and len(holder.targets) == 1 \
                            and isinstance(holder.targets[0], ast.Name) and holder.targets[0].id in file_vars:
                        is_file = True
            if loc == "form":
                info.uses_form = True
            if is_file:
                info.uses_files = True
                info.inputs.append(InputSpec(name=name, location="file", required=required, type_hint=hint,
                                             role="sibling", default=default))
            else:
                info.inputs.append(InputSpec(name=name, location=loc, required=required, type_hint=hint,
                                             role="sibling", default=default))
            accessed.append((node, name))
        self._literal_choices(fi, accessed, parents, info)

    def _multipart_inputs(self, fi: C.FuncInfo, info: HandlerInfo, ev: C.SafeEval) -> None:
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
                continue
            cmp = node.test
            if len(cmp.ops) != 1 or len(cmp.comparators) != 1 or not isinstance(cmp.ops[0], (ast.Eq, ast.In)):
                continue
            left = cmp.left
            if not (isinstance(left, ast.Attribute) and left.attr == "name"):
                continue
            right = cmp.comparators[0]
            names: List[str] = []
            if isinstance(right, ast.Constant) and isinstance(right.value, str):
                names = [right.value]
            elif isinstance(right, (ast.Tuple, ast.List, ast.Set)):
                names = [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            holder = C.dotted_name(left.value) or ""
            is_file = any(isinstance(n, ast.Attribute) and n.attr in ("filename", "file") and (C.dotted_name(n.value) or "") == holder
                          for stmt in node.body for n in ast.walk(stmt))
            for name in names:
                info.inputs.append(InputSpec(name=name, location="file" if is_file else "form", required=False,
                                             role="sibling", default=None))
                if is_file:
                    info.uses_files = True

    @staticmethod
    def _denies(stmts: Sequence[ast.stmt]) -> bool:
        """Does a block reject the request (raise / return an error status)?"""
        for st in stmts[:2]:
            if isinstance(st, ast.Raise):
                return True
            if isinstance(st, ast.Return):
                val = st.value
                if isinstance(val, ast.Call):
                    fn = (C.dotted_name(val.func) or "").split(".")[-1]
                    if fn.startswith("HTTP") and fn not in _HTTP_OK_CLASSES:
                        return True
                    for k in val.keywords:
                        if k.arg == "status" and isinstance(k.value, ast.Constant) and isinstance(k.value.value, int) \
                                and k.value.value >= 400:
                            return True
                if isinstance(val, ast.Tuple) and val.elts and isinstance(val.elts[-1], ast.Constant) \
                        and isinstance(val.elts[-1].value, int) and val.elts[-1].value >= 400:
                    return True
        return False

    def _literal_choices(self, fi: C.FuncInfo, accessed: Sequence[Tuple[ast.AST, str]],
                         parents: Dict[int, ast.AST], info: HandlerInfo) -> None:
        """Literals that a sibling input must equal for the request to pass the handler's own
        validation: ``if kind != "scan": raise HTTPBadRequest`` -> ``kind="scan"`` (allowlist guards only)."""
        wrappers = ("lower", "upper", "strip", "int", "str", "float")

        def unwrap(node: ast.AST) -> ast.AST:
            cur = node
            while True:
                parent = parents.get(id(cur))
                if isinstance(parent, (ast.BoolOp, ast.Await)) or (isinstance(parent, ast.IfExp) and cur is not parent.test):
                    cur = parent
                    continue
                if isinstance(parent, ast.Call) and cur in parent.args \
                        and (C.dotted_name(parent.func) or "").split(".")[-1] in wrappers:
                    cur = parent
                    continue
                if isinstance(parent, ast.Attribute) and parent.value is cur and parent.attr in wrappers:
                    grand = parents.get(id(parent))
                    if isinstance(grand, ast.Call) and grand.func is parent:
                        cur = grand
                        continue
                return cur

        var_names: Dict[str, str] = {}
        inline: Dict[int, str] = {}
        for node, name in accessed:
            top = unwrap(node)
            parent = parents.get(id(top))
            if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
                var_names[parent.targets[0].id] = name
            elif isinstance(parent, ast.Compare):
                inline[id(parent)] = name
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
                continue
            left, right, op = node.left, node.comparators[0], node.ops[0]
            name = None
            if isinstance(left, ast.Name) and left.id in var_names:
                name = var_names[left.id]
            elif id(node) in inline:
                name = inline[id(node)]
            if name is None:
                continue
            literals: List[str] = []
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                literals = [right.value]
            elif isinstance(op, (ast.In, ast.NotIn)) and isinstance(right, (ast.List, ast.Tuple, ast.Set)):
                literals = [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if not literals:
                continue
            parent = parents.get(id(node))
            if not isinstance(parent, ast.If) or parent.test is not node:
                continue
            allow_guard = isinstance(op, (ast.NotEq, ast.NotIn)) and self._denies(parent.body)
            allow_branch = isinstance(op, (ast.Eq, ast.In)) and not self._denies(parent.body)
            if allow_guard or allow_branch:
                info.choices.setdefault(name, literals[0])

    # -- authentication evidence in handler bodies -------------------------------------------------
    def body_auth_evidence(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[str]:
        """Evidence that a handler body rejects unauthenticated requests: ``aiohttp_security`` calls
        (``check_authorized`` / ``check_permission``) or a 401/403 rejection combined with an identity
        lookup (headers/cookies/session/user)."""
        denies = False
        identity = False
        for n in ast.walk(fi.node):
            if isinstance(n, ast.Call):
                fn = (C.dotted_name(n.func) or "").split(".")[-1]
                if fn in ("check_authorized", "check_permission"):
                    return "body-check:%s" % fn
                if fn in ("HTTPUnauthorized", "HTTPForbidden"):
                    denies = True
                for kw in n.keywords:
                    if kw.arg == "status" and isinstance(kw.value, ast.Constant) and kw.value.value in _NEG_STATUS:
                        denies = True
                if fn in ("authorized_userid", "get_session", "verify_jwt", "decode_token", "identify", "is_anonymous"):
                    identity = True
                if fn == "redirect" or fn.startswith("HTTPFound") or fn == "HTTPFound":
                    text = C.node_source(mod.source, n).lower()
                    if "login" in text or "signin" in text:
                        denies = True
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() in (
                    "authorization", "x-api-key", "x-auth-token", "token", "api_key", "apikey"):
                identity = True
            elif isinstance(n, ast.Attribute):
                d = C.dotted_name(n) or ""
                if d.endswith(".cookies") or d.endswith(".headers") or d.endswith(".user"):
                    identity = True
            elif isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and len(n.value.elts) >= 2:
                last = n.value.elts[-1]
                if isinstance(last, ast.Constant) and last.value in _NEG_STATUS:
                    denies = True
        if denies and identity:
            return "body-check:%s" % fi.qualname
        return None

    # -- expansion into mounts and route specs --------------------------------------------------------
    @staticmethod
    def join_path(prefix: str, rule: str) -> str:
        path = (prefix or "") + (rule or "")
        if not path:
            return "/"
        return path if path.startswith("/") else "/" + path

    def prefixes_for(self, key: ObjKey, _stack: Tuple[ObjKey, ...] = ()) -> List[Mount]:
        """Every way the application / route table ``key`` is mounted: prefix, registered flag, root app, chain."""
        key = self.canon(key)
        obj = self.objects.get(key)
        if obj is None or key in _stack:
            return []
        regs = [r for r in self.registrations if self.canon(r.child) == key]
        if not regs:
            return [Mount("", obj.kind != "routes", key, False, (key,) if obj.kind != "routes" else ())]
        out: List[Mount] = []
        for r in regs:
            for pm in self.prefixes_for(self.canon(r.parent), _stack + (key,)):
                prefix = pm.prefix if r.kind == "table" else pm.prefix + (r.prefix or "")
                chain = pm.chain if r.kind == "table" else (key,) + pm.chain
                item = Mount(prefix, pm.registered, pm.root, r.prefix_unknown and r.kind != "table" or pm.unknown, chain)
                if item not in out:
                    out.append(item)
            if len(out) > 16:
                break
        return out

    def build_routes(self, auth_libs_present: bool = True) -> List[Any]:
        """Expand raw registrations into :class:`RouteSpec` entries (sub-application prefixes applied)."""
        self.route_counts = {}
        out: List[RouteSpec] = []
        seen: Set[Tuple[str, Tuple[str, ...], str, str]] = set()
        for rr in self.raw_routes:
            owner = self.canon(rr.owner)
            mounts = self.prefixes_for(owner)
            if not mounts:
                continue
            handler = self.analyze_handler(rr.module, rr.func)
            for mount in mounts:
                path = self.join_path(mount.prefix, rr.rule)
                methods = [m for m in dict.fromkeys(rr.methods)]
                key = (path, tuple(methods), rr.module.rel, rr.func.qualname)
                if key in seen:
                    continue
                seen.add(key)
                params: List[InputSpec] = []
                converters: Dict[str, str] = {}
                handler_hints = {i.name: i.type_hint for i in handler.inputs if i.location == "path" and i.type_hint}
                for pp in C.parse_path_params(path, "aiohttp"):
                    converters[pp.name] = pp.converter
                    hint = self.converter_hint(pp.converter)
                    if hint == "str" and handler_hints.get(pp.name) in ("int", "float", "uuid"):
                        hint = handler_hints[pp.name]       # ``int(request.match_info["id"])``
                    params.append(InputSpec(name=pp.name, location="path", required=True, type_hint=hint))
                path_names = {p.name for p in params}
                for spec in handler.inputs:
                    if spec.location == "path":
                        if spec.name in path_names:
                            continue
                        continue                      # match_info names that are not in the template cannot be set
                    params.append(InputSpec(name=spec.name, location=spec.location, required=spec.required,
                                            type_hint=spec.type_hint, role=spec.role, default=spec.default))
                locs = {p.location for p in params}
                if handler.uses_json or "json" in locs:
                    body_kind = "json"
                elif handler.uses_files or handler.uses_multipart or "file" in locs:
                    body_kind = "multipart"
                elif handler.uses_form or "form" in locs:
                    body_kind = "form"
                elif handler.uses_raw_body:
                    body_kind = "raw"
                else:
                    body_kind = "none"
                evidence, conditional = self._auth_evidence(rr, mount, handler)
                if evidence:
                    auth: Optional[bool] = True
                elif conditional:
                    auth = None
                elif not auth_libs_present and not rr.decorators:
                    auth = False
                else:
                    auth = None
                endpoint = rr.endpoint or rr.func.name
                helpers = [[f, q, l, e, d] for (f, q, l, e, d) in handler.reachable if d > 0]
                extras: Dict[str, Any] = {
                    "rule": rr.rule, "endpoint": endpoint, "registered": mount.registered, "via": rr.via,
                    "path_converters": converters, "auth_evidence": evidence, "decorators": list(rr.decorators),
                    "root_app": mount.root[2], "root_scope": mount.root[1], "root_file": mount.root[0],
                    "helpers": helpers, "registration_line": rr.line, "prefix": mount.prefix,
                    "any_method": rr.any_method,
                }
                if conditional:
                    extras["auth_conditional"] = conditional
                if handler.choices:
                    extras["choices"] = dict(handler.choices)
                if rr.class_name:
                    extras["class"] = rr.class_name
                if mount.unknown:
                    extras["prefix_unknown"] = True
                self.route_counts[mount.root] = self.route_counts.get(mount.root, 0) + 1
                out.append(RouteSpec(
                    path=path, methods=methods, handler=rr.func.name, handler_qualname=rr.func.qualname,
                    file=rr.module.rel, line=rr.func.line, end_line=rr.func.end_line,
                    module=self.index.module_name(rr.module.path), params=params, body_kind=body_kind,
                    auth_required=auth, extras=extras))
        out.sort(key=lambda r: (r.file or "", r.line or 0, r.path, r.methods))
        return out

    @staticmethod
    def converter_hint(converter: str) -> str:
        """Type hint of a path converter: digits-only regex -> ``int``, everything else ``str``."""
        if converter.startswith("regex:"):
            pat = converter[6:]
            if re.fullmatch(r"(\\d|\[0-9\])[+*]?(\{[\d,]+\})?", pat):
                return "int"
        return "str"

    def _auth_evidence(self, rr: RawRoute, mount: Mount, handler: HandlerInfo) -> Tuple[List[str], List[str]]:
        evidence: List[str] = []
        conditional: List[str] = []
        for text in rr.decorators:
            name = re.match(r"@?\s*([A-Za-z_][\w.]*)", text)
            if name and is_auth_decorator(name.group(1)) and text not in evidence:
                evidence.append(text)
        chain = set(mount.chain)
        for g in self.guards:
            if not g.is_auth or self.canon(g.owner) not in chain:
                continue
            (conditional if g.conditional else evidence).append(g.evidence)
        body = self.body_auth_evidence(rr.module, rr.func)
        if body and body not in evidence:
            evidence.append(body)
        return evidence, conditional

    # -- application entry points ------------------------------------------------------------------
    def entry_candidates(self, targets: Sequence[Tuple[str, Optional[str]]]) -> List[EntryCandidate]:
        cands: List[EntryCandidate] = []
        in_app = {str(p.resolve()) for p in self.files}
        for mod in sorted(self.modules.values(), key=lambda m: m.rel):
            if str(mod.path) not in in_app:
                continue
            run_targets = self._run_app_targets()
            for name, (kind, data) in sorted(mod.top.items()):
                if kind == "obj" and self.objects[data].kind == "app":
                    cands.append(EntryCandidate(mod, name, False, data, "object", run_app=(mod.rel, name) in run_targets))
                elif kind == "func":
                    fi: C.FuncInfo = data
                    keys = self.returned_apps(mod, fi)
                    key = keys[0] if keys else None
                    if key is not None or FACTORY_NAME.match(name):
                        cands.append(EntryCandidate(mod, name, True, key, "factory",
                                                    run_app=(mod.rel, name) in run_targets))
                    else:
                        local = self._local_app(mod, fi)
                        if local is not None and self._calls_run_app(mod, fi):
                            cands.append(EntryCandidate(mod, name, True, local, "capture", run_app=True))
            for (sc, name), (alias_expr, _from) in sorted(mod.sym_aliases.items()):
                if sc != "" or name in mod.top:
                    continue
                for _m, kind, data in self.resolve_symbols(mod, "", ast.Name(id=name, ctx=ast.Load())):
                    if kind == "obj" and self.objects[data].kind == "app":
                        cands.append(EntryCandidate(mod, name, False, data, "object",
                                                    run_app=(mod.rel, name) in run_targets))
            for name, callee, _line in mod.factory_calls:
                for tmod, kind, data in self.resolve_symbols(mod, "", callee):
                    if kind == "func":
                        keys = self.returned_apps(tmod, data)
                        if keys or FACTORY_NAME.match(data.name):
                            cands.append(EntryCandidate(mod, name, False, keys[0] if keys else None, "factory-call",
                                                        factory_mod=tmod, factory_func=data))
            if any(scope == "" for scope, _call in mod.run_apps):
                keys = [k for k in self._module_apps(mod)]
                cands.append(EntryCandidate(mod, "", False, keys[0] if keys else None, "capture", run_app=True))
        for c in cands:
            c.score = self._score_entry(c, targets)
        cands.sort(key=lambda c: (-c.score, c.module.rel, c.attr))
        return cands

    def _module_apps(self, mod: ModuleScan) -> List[ObjKey]:
        return [o.key for (sc, _n), o in sorted(mod.symbols.items()) if o.kind == "app"]

    def _local_app(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[ObjKey]:
        for (scope, _name), sym in sorted(mod.symbols.items()):
            if scope == fi.qualname and sym.kind == "app":
                return sym.key
        return None

    def _calls_run_app(self, mod: ModuleScan, fi: C.FuncInfo) -> bool:
        return any(scope == fi.qualname or scope.startswith(fi.qualname + ".") for scope, _c in mod.run_apps)

    def _run_app_targets(self) -> Set[Tuple[str, str]]:
        """``(module rel, top-level name)`` of every application object / factory handed to ``web.run_app``."""
        if self._run_targets is not None:
            return self._run_targets
        out: Set[Tuple[str, str]] = set()
        for mod in list(self.modules.values()):
            for scope, call in mod.run_apps:
                target = call.args[0] if call.args else C.call_arg(call, None, "app")
                if isinstance(target, ast.Await):
                    target = target.value
                if isinstance(target, ast.Name):
                    for _m, kind, data in self.resolve_symbols(mod, scope, target):
                        if kind == "obj":
                            out.add((data[0], data[2]) if data[1] == "" else (mod.rel, target.id))
                elif isinstance(target, ast.Call):
                    for fmod, kind, data in self.resolve_symbols(mod, scope, target.func):
                        if kind == "func" and "." not in data.qualname:
                            out.add((fmod.rel, data.name))
        self._run_targets = out
        return out

    def _score_entry(self, c: EntryCandidate, targets: Sequence[Tuple[str, Optional[str]]]) -> float:
        score = 0.0
        modname = self.index.module_name(c.module.path) or ""
        for tmod, tattr in targets:
            if tmod == modname and (tattr is None or tattr == c.attr):
                score += 100
        count = 0
        if c.app_key is not None:
            if c.origin == "object":
                count = self.route_counts.get(c.app_key, 0)
            else:
                count = sum(v for k, v in self.route_counts.items() if k[0] == c.app_key[0] and k[1] == c.app_key[1])
        score += min(count, 50) + (10 if count else 0)
        if c.run_app:
            score += 12
        base = Path(c.module.rel).name
        order = ("app.py", "main.py", "server.py", "application.py", "run.py", "__main__.py", "wsgi.py", "__init__.py")
        if base in order:
            score += 8 - order.index(base)
        score += 3.0 / (1 + c.module.rel.count("/"))
        if c.origin == "factory-call":
            score += 2
        if c.origin == "capture":
            score -= 25          # last resort: runs repository ``__main__`` code with run_app intercepted
        return score
