"""Flask adapter: static discovery of Flask applications and request construction for them.

Discovery (``discover``) is **purely static**: files are parsed with :mod:`ast`, nothing is imported
or executed on the host.  The adapter understands

* application objects (``app = Flask(__name__)``), factories (``create_app()`` / ``make_app()``, any
  function that builds and returns a ``Flask(...)``) and module-level ``app = create_app()``;
* blueprints with ``url_prefix`` (own and at registration, defined in one module and registered in
  another, nested blueprints, the same blueprint registered twice), ``register_blueprint`` inside
  factories and in ``for`` loops over blueprint tuples;
* route registration: ``@app.route`` / ``@bp.route`` (``methods=``), ``@app.get/post/put/delete/patch``,
  ``app.add_url_rule``, ``app.route(...)(fn)``, ``flask.views.View`` / ``MethodView`` classes via
  ``as_view`` (one route entry per HTTP-method handler), functions that receive the app as a
  parameter (``register_routes(app)``);
* path converters (``<int:id>``, ``<string:s>``, ``<path:p>``, ``<uuid:u>``, ``<any(a,b):x>``);
* handler inputs: ``request.args/form/values/json/get_json()/files/headers/cookies/view_args``,
  ``.get('x', default)`` (optional) versus ``['x']`` (required), aliases such as
  ``data = request.get_json()``, nested JSON keys and helper functions called by the handler;
* authentication hints: ``login_required`` & friends, ``flask_login``/``jwt_required``/class
  ``decorators``, ``before_request`` guards.

Launch planning prefers the project's own start command (Procfile / Dockerfile / compose / Makefile
with ``gunicorn`` or ``flask run``) when its port can be controlled, and *always* provides a generated
launcher (``pyspector_launch.py``) that imports the app object or factory and serves it with
``werkzeug.serving.run_simple(host='0.0.0.0', port=<port>, threaded=True, use_reloader=False,
use_debugger=False)``, so hard-coded ``app.run(port=...)`` and ``__main__`` guards never matter.

Invariants: no repository code is executed by this module; every path in the result is POSIX and
project-relative; ``build_request`` is deterministic; all failures to understand a construct degrade
to "not discovered" rather than raising.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._socketio import is_socket_route, socket_request, socket_routes
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
_SHORTCUTS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}
_ROUTE_ATTRS = {"route"} | set(_SHORTCUTS)
_CALL_EVENT_ATTRS = frozenset({"register_blueprint", "add_url_rule", "route", "before_request",
                               "before_app_request"} | set(_SHORTCUTS))
_BEFORE_ATTRS = {"before_request": False, "before_app_request": True, "before_app_first_request": True}
LAUNCHER_NAME = "pyspector_launch.py"
FACTORY_NAME = re.compile(r"^(?:create|make|build|get|new)_?(?:flask_)?(?:app|application)$|^(?:app|application)_factory$", re.I)

#: Other web frameworks; their presence without Flask imports means "not a Flask project".
_OTHER_FRAMEWORKS = ("django", "fastapi", "starlette", "aiohttp", "tornado", "bottle", "sanic", "quart", "falcon",
                     "pyramid", "cherrypy", "web2py", "litestar")

_AUTH_WORD = re.compile(r"(login|auth|jwt|token|admin|permission|role|apikey|api_key|oauth|scope|session|user)", re.I)
_AUTH_GUARD_WORD = re.compile(r"(required|require|requires|protected|needed|only|accepted|restrict|verify|authenticated|"
                              r"authorized|check)", re.I)
_AUTH_EXCLUDE = re.compile(r"(optional|exempt|cache|limit|csrf|route|expose|rate)", re.I)
_AUTH_LIBS = ("flask-login", "flask-jwt-extended", "flask-jwt", "flask-httpauth", "flask-security", "flask-security-too",
              "flask-principal", "flask-user", "flask-praetorian", "flask-appbuilder", "authlib", "flask-oidc",
              "flask-simplelogin", "flask-restx", "flask-restful", "flask-jwt-simple", "flask-bcrypt")
_NEG_STATUS = (401, 403)


def is_auth_decorator(dotted: str) -> bool:
    """Does a (non-routing) decorator name look like an authentication/authorisation guard?"""
    last = dotted.split(".")[-1]
    if _AUTH_EXCLUDE.search(last):
        return False
    if last in ("login_required", "jwt_required", "fresh_jwt_required", "protected", "authenticated",
                "auth_required", "token_required", "admin_required", "roles_required", "roles_accepted",
                "permission_required", "permissions_required", "verify_jwt_in_request", "verify_jwt"):
        return True
    return bool(_AUTH_WORD.search(last) and _AUTH_GUARD_WORD.search(last))


# --------------------------------------------------------------------------------------------
# Phase 1: per-module symbol tables
# --------------------------------------------------------------------------------------------

ObjKey = Tuple[str, str, str]          # (project-relative file, scope qualname or "", variable name)


@dataclass
class FlaskObj:
    key: ObjKey
    kind: str                           # app | blueprint | param
    name: str
    line: int = 0
    bp_name: Optional[str] = None
    url_prefix: Optional[str] = None    # blueprint's own url_prefix (None when unset / not constant)
    prefix_unknown: bool = False


@dataclass
class ClassData:
    file: str
    path: Path
    node: ast.ClassDef
    qualname: str
    bases: List[str]


@dataclass
class _Event:
    kind: str                           # decorated | call
    node: ast.AST
    scope: str
    loops: Dict[str, List[ast.expr]] = field(default_factory=dict)
    func: Optional[C.FuncInfo] = None


@dataclass
class ModuleScan:
    path: Path
    rel: str
    tree: ast.Module
    source: str
    imports: Dict[str, C.ImportRef]
    scope_imports: Dict[str, Dict[str, C.ImportRef]] = field(default_factory=dict)
    funcs: Dict[str, C.FuncInfo] = field(default_factory=dict)          # qualname -> info
    classes: Dict[str, ClassData] = field(default_factory=dict)         # qualname -> data
    symbols: Dict[Tuple[str, str], FlaskObj] = field(default_factory=dict)
    top: Dict[str, Tuple[str, Any]] = field(default_factory=dict)       # name -> (kind, data)
    params: Dict[str, Set[str]] = field(default_factory=dict)           # func qualname -> param names
    events: List[_Event] = field(default_factory=list)
    factory_calls: List[Tuple[str, ast.expr, int]] = field(default_factory=list)   # (assigned name, callee, line)
    flask_subclasses: Set[str] = field(default_factory=set)
    flask_star: bool = False                                             # ``from flask import *``
    processed: bool = False
    has_flask_import: bool = False


def _scope_chain(scope: str) -> List[str]:
    chain: List[str] = []
    cur = scope
    while cur:
        chain.append(cur)
        cur = cur.rsplit(".", 1)[0] if "." in cur else ""
    chain.append("")
    return chain


# --------------------------------------------------------------------------------------------
# Handler analysis results
# --------------------------------------------------------------------------------------------

@dataclass
class HandlerInfo:
    inputs: List[InputSpec] = field(default_factory=list)
    uses_json: bool = False
    uses_form: bool = False
    uses_files: bool = False
    uses_raw_body: bool = False
    values_names: List[str] = field(default_factory=list)
    reachable: List[Tuple[str, str, int, int, int]] = field(default_factory=list)   # file, qualname, line, end_line, depth
    choices: Dict[str, str] = field(default_factory=dict)   # input name -> literal the handler compares it against
    auth_evidence: List[str] = field(default_factory=list)


@dataclass
class RawRoute:
    owner: ObjKey
    rule: str
    methods: List[str]
    module: ModuleScan
    func: C.FuncInfo
    line: int                           # registration line
    endpoint: Optional[str] = None
    decorators: List[str] = field(default_factory=list)       # non-routing decorators of the handler
    class_name: Optional[str] = None
    class_decorators: List[str] = field(default_factory=list)
    via: str = "decorator"              # decorator | add_url_rule | as_view | call
    unresolved_rule: bool = False


@dataclass
class Registration:
    parent: ObjKey
    child: ObjKey
    url_prefix: Optional[str]
    line: int
    file: str
    prefix_unknown: bool = False


@dataclass
class Guard:
    owner: ObjKey
    app_wide: bool                      # before_app_request: applies to the whole app
    evidence: str
    is_auth: bool


# --------------------------------------------------------------------------------------------
# The project model
# --------------------------------------------------------------------------------------------

class FlaskProject:
    """Static model of one Flask application directory (see module docstring)."""

    MAX_FILES = 8000

    def __init__(self, project_root: Path, app_dir: str = ".") -> None:
        self.root = Path(project_root).resolve()
        self.app_dir = app_dir
        self.base = C.safe_join(self.root, app_dir) or self.root
        self.index = C.ModuleIndex(self.root, app_dir)
        self.consts = C.ProjectConsts(self.index)
        self.modules: Dict[str, ModuleScan] = {}
        self.objects: Dict[ObjKey, FlaskObj] = {}
        self.aliases: Dict[ObjKey, ObjKey] = {}
        self.raw_routes: List[RawRoute] = []
        self.registrations: List[Registration] = []
        self.guards: List[Guard] = []
        self.csrf = False
        self.route_counts: Dict[ObjKey, int] = {}
        self._handler_cache: Dict[Tuple[str, str], HandlerInfo] = {}
        self._pending: List[ModuleScan] = []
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
        mod = ModuleScan(path=resolved, rel=rel, tree=tree, source=source,
                         imports=self.index.module_imports(resolved))
        self.modules[key] = mod
        self._scan_symbols(mod)
        self._pending.append(mod)
        return mod

    def load_all(self) -> None:
        for path in self.files:
            text = C.read_text(path)
            if text is not None and C.looks_flask_relevant(text):
                self.module(path)
        while self._pending:
            mod = self._pending.pop(0)
            self._process_events(mod)

    # -- phase 1 -------------------------------------------------------------------------------
    def _is_flask_callable(self, mod: ModuleScan, scope: str, func: ast.expr, wanted: str) -> bool:
        dotted = C.dotted_name(func)
        if not dotted:
            return False
        last = dotted.split(".")[-1]
        head = dotted.split(".")[0]
        if wanted == "Flask" and last in mod.flask_subclasses and dotted == last:
            return True
        ref = None
        for sc in _scope_chain(scope):
            ref = mod.scope_imports.get(sc, {}).get(head) if sc else mod.imports.get(head)
            if ref is not None:
                break
        if ref is None:
            return mod.flask_star and dotted == wanted
        top = ref.module.split(".")[0]
        if ref.is_module:
            return top == "flask" and last == wanted and "." in dotted or (top == "flask" and dotted.endswith("." + wanted))
        return top == "flask" and ref.name == wanted and dotted == head

    def _scan_symbols(self, mod: ModuleScan) -> None:
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                if any(a.name.split(".")[0] == "flask" for a in node.names):
                    mod.has_flask_import = True
            elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "flask" and node.level == 0:
                mod.has_flask_import = True
                if any(a.name == "*" for a in node.names):
                    mod.flask_star = True
        for fi in C.iter_functions(mod.tree):
            mod.funcs[fi.qualname] = fi
            mod.params[fi.qualname] = {a.arg for a in self._all_args(fi.node)}
        # classes (module and nested), flask subclasses
        def collect_classes(body: Sequence[ast.stmt], prefix: str) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    qual = prefix + node.name
                    bases = [C.dotted_name(b) or "" for b in node.bases]
                    mod.classes[qual] = ClassData(file=mod.rel, path=mod.path, node=node, qualname=qual, bases=bases)
                    collect_classes(node.body, qual + ".")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    collect_classes(node.body, prefix + node.name + ".")
        collect_classes(mod.tree.body, "")
        for qual, cd in mod.classes.items():
            if qual == cd.node.name and any(self._is_flask_callable(mod, "", b, "Flask")
                                            for b in cd.node.bases):
                mod.flask_subclasses.add(cd.node.name)
        self._walk(mod, mod.tree.body, "", {})
        for name, fi in mod.funcs.items():
            if "." not in name:
                mod.top[name] = ("func", fi)
        for name, cd in mod.classes.items():
            if "." not in name:
                mod.top[name] = ("class", cd)
        for (scope, name), obj in mod.symbols.items():
            if scope == "":
                mod.top[name] = ("obj", obj.key)

    @staticmethod
    def _all_args(node: Any) -> List[ast.arg]:
        a = node.args
        out = list(getattr(a, "posonlyargs", [])) + list(a.args) + list(a.kwonlyargs)
        if a.vararg:
            out.append(a.vararg)
        if a.kwarg:
            out.append(a.kwarg)
        return out

    def _define(self, mod: ModuleScan, scope: str, name: str, kind: str, call: ast.Call, line: int) -> None:
        key: ObjKey = (mod.rel, scope, name)
        obj = FlaskObj(key=key, kind=kind, name=name, line=line)
        if kind == "blueprint":
            ev = self.consts.evaluator(mod.path)
            bname = C.call_arg(call, 0, "name")
            obj.bp_name = ev.eval_str(bname) if bname is not None else None
            prefix_node = C.call_arg(call, None, "url_prefix")
            if prefix_node is not None:
                value = ev.eval(prefix_node)
                if isinstance(value, str):
                    obj.url_prefix = value
                elif value is None:
                    obj.url_prefix = None
                else:
                    obj.prefix_unknown = True
        mod.symbols[(scope, name)] = obj
        self.objects[key] = obj

    def _walk(self, mod: ModuleScan, body: Sequence[ast.stmt], scope: str, loops: Dict[str, List[ast.expr]]) -> None:
        for node in body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(value, ast.Call):
                    kind = None
                    if self._is_flask_callable(mod, scope, value.func, "Flask"):
                        kind = "app"
                    elif self._is_flask_callable(mod, scope, value.func, "Blueprint"):
                        kind = "blueprint"
                    for t in targets:
                        if isinstance(t, ast.Name):
                            if kind:
                                self._define(mod, scope, t.id, kind, value, node.lineno)
                            elif scope == "" and C.dotted_name(value.func):
                                mod.factory_calls.append((t.id, value.func, node.lineno))
                            if kind is None and "CSRFProtect" in (C.dotted_name(value.func) or ""):
                                self.csrf = True
                    self._maybe_event(mod, node, value, scope, loops)
                elif value is not None:
                    pass
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                self._maybe_event(mod, node, node.value, scope, loops)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = (scope + "." if scope else "") + node.name
                # routes/guards are processed after all symbols exist
                mod.events.append(_Event("decorated", node, scope, dict(loops), mod.funcs.get(qual)))
                inner = self.index.imports_in(mod.path, node.body)
                if inner:
                    mod.scope_imports.setdefault(qual, {}).update(inner)
                self._walk(mod, node.body, qual, {})
            elif isinstance(node, ast.ClassDef):
                qual = (scope + "." if scope else "") + node.name
                self._walk(mod, node.body, qual, loops)
            elif isinstance(node, ast.For):
                new_loops = dict(loops)
                if isinstance(node.target, ast.Name) and isinstance(node.iter, (ast.Tuple, ast.List)):
                    new_loops[node.target.id] = list(node.iter.elts)
                self._walk(mod, node.body, scope, new_loops)
                self._walk(mod, node.orelse, scope, loops)
            elif isinstance(node, (ast.If, ast.While, ast.With, ast.AsyncWith, ast.Try)):
                for attr in ("body", "orelse", "finalbody"):
                    self._walk(mod, getattr(node, attr, []) or [], scope, loops)
                for handler in getattr(node, "handlers", []) or []:
                    self._walk(mod, handler.body, scope, loops)
            # other statements are irrelevant here

    def _maybe_event(self, mod: ModuleScan, stmt: ast.stmt, call: ast.Call, scope: str, loops: Dict[str, List[ast.expr]]) -> None:
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in _CALL_EVENT_ATTRS:
            mod.events.append(_Event("call", call, scope, dict(loops)))
        elif isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in _ROUTE_ATTRS:
            mod.events.append(_Event("call", call, scope, dict(loops)))      # app.route('/x')(handler)
        elif isinstance(func, (ast.Name, ast.Attribute)):
            mod.events.append(_Event("call", call, scope, dict(loops)))      # possible register_routes(app)

    # -- symbol resolution ---------------------------------------------------------------------
    def _lookup_import(self, mod: ModuleScan, scope: str, head: str) -> Optional[C.ImportRef]:
        for sc in _scope_chain(scope):
            table = mod.scope_imports.get(sc) if sc else mod.imports
            if table and head in table:
                return table[head]
        return None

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
            self.objects[key] = FlaskObj(key=key, kind="param", name=name, line=fi.line if fi else 0)
        return key

    def resolve_symbols(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST],
                        loops: Optional[Dict[str, List[ast.expr]]] = None, _depth: int = 0
                        ) -> List[Tuple[ModuleScan, str, Any]]:
        """What ``expr`` (a name or attribute chain) denotes: a list of ``(module, kind, data)`` with
        kind ``obj`` (ObjKey), ``func`` (FuncInfo), ``class`` (ClassData) or ``module`` (Path)."""
        if expr is None or _depth > 4:
            return []
        if isinstance(expr, ast.Name) and loops and expr.id in loops:
            out: List[Tuple[ModuleScan, str, Any]] = []
            for elt in loops[expr.id]:
                out.extend(self.resolve_symbols(mod, scope, elt, None, _depth + 1))
            return out
        dotted = C.dotted_name(expr)
        if not dotted:
            return []
        parts = dotted.split(".")
        head = parts[0]
        for sc in _scope_chain(scope):
            if sc and head in mod.params.get(sc, set()) and sc in mod.funcs and \
                    (sc, head) not in mod.symbols:
                if len(parts) == 1:
                    return [(mod, "obj", self._param_obj(mod, sc, head))]
                return []
            if (sc, head) in mod.symbols:
                return [(mod, "obj", mod.symbols[(sc, head)].key)] if len(parts) == 1 else []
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

    def _attr_of(self, mod: ModuleScan, kind: str, data: Any, rest: List[str]) -> List[Tuple[ModuleScan, str, Any]]:
        if not rest:
            return [(mod, kind, data)]
        if kind == "class" and len(rest) == 1:
            fi = mod.funcs.get(data.qualname + "." + rest[0])
            if fi is not None:
                return [(mod, "func", fi)]
        if kind == "module" and isinstance(data, Path):
            target = self.lookup_top(data, rest[0])
            if target is not None:
                return self._attr_of(target[0], target[1], target[2], rest[1:])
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

    def owners(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST],
               loops: Optional[Dict[str, List[ast.expr]]] = None) -> List[ObjKey]:
        keys: List[ObjKey] = []
        for _m, kind, data in self.resolve_symbols(mod, scope, expr, loops):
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
        for ev in mod.events:
            if ev.kind == "decorated":
                self._process_decorated(mod, ev)
            else:
                self._process_call(mod, ev)

    def _methods_of(self, mod: ModuleScan, call: Optional[ast.Call], default: Sequence[str] = ("GET",)) -> List[str]:
        if call is None:
            return list(default)
        node = C.call_arg(call, None, "methods")
        if node is None:
            return list(default)
        value = self.consts.evaluator(mod.path).eval(node)
        methods = [m.upper() for m in C.literal_str_list(value)]
        return methods or list(default)

    def _rule_of(self, mod: ModuleScan, call: Optional[ast.Call], index: int = 0) -> Optional[str]:
        if call is None:
            return None
        node = C.call_arg(call, index, "rule")
        return self.consts.evaluator(mod.path).eval_str(node) if node is not None else None

    def _process_decorated(self, mod: ModuleScan, ev: _Event) -> None:
        node: Any = ev.node
        fi = ev.func
        if fi is None:
            return
        routes: List[Tuple[List[ObjKey], str, List[str], Optional[str], int]] = []
        guards: List[Tuple[List[ObjKey], bool]] = []
        other: List[str] = []
        auth_decorators: List[str] = []
        for dec in node.decorator_list:
            dotted, call = C.decorator_parts(dec)
            recv_expr = None
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                recv_expr = dec.func.value
            elif isinstance(dec, ast.Attribute):
                recv_expr = dec.value
            attr = dotted.rsplit(".", 1)[1] if dotted and "." in dotted else None
            handled = False
            if recv_expr is not None and attr is not None and (attr in _ROUTE_ATTRS or attr in _BEFORE_ATTRS):
                owners = self.owners(mod, ev.scope, recv_expr, ev.loops)
                if owners:
                    handled = True
                    if attr in _ROUTE_ATTRS:
                        rule = self._rule_of(mod, call)
                        if rule is None:
                            continue
                        methods = [_SHORTCUTS[attr]] if attr in _SHORTCUTS else self._methods_of(mod, call)
                        endpoint_node = C.call_arg(call, None, "endpoint") if call is not None else None
                        endpoint = self.consts.evaluator(mod.path).eval_str(endpoint_node) if endpoint_node is not None else None
                        routes.append((owners, rule, methods, endpoint, getattr(dec, "lineno", node.lineno)))
                    else:
                        guards.append((owners, _BEFORE_ATTRS[attr]))
            if not handled:
                text = re.sub(r"\s+", " ", C.node_source(mod.source, dec)).strip()
                other.append(text)
                if dotted and is_auth_decorator(dotted):
                    auth_decorators.append(text)
        for owners, app_wide in guards:
            evidence = self._guard_evidence(mod, fi)
            for owner in owners:
                self.guards.append(Guard(owner=owner, app_wide=app_wide, evidence=evidence or "",
                                         is_auth=bool(evidence)))
        for owners, rule, methods, endpoint, _line in routes:
            for owner in owners:
                self.raw_routes.append(RawRoute(owner=owner, rule=rule, methods=methods, module=mod, func=fi,
                                                line=node.lineno, endpoint=endpoint,
                                                decorators=other + [d for d in auth_decorators if d not in other],
                                                via="decorator"))

    def _guard_evidence(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[str]:
        return self.body_auth_evidence(mod, fi)

    def body_auth_evidence(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[str]:
        """Evidence that a function body rejects unauthenticated requests (``abort(401)``, a 401/403
        response or a redirect to a login view) combined with an identity lookup."""
        denies = False
        identity = False
        for n in ast.walk(fi.node):
            if isinstance(n, ast.Call):
                fn = C.dotted_name(n.func) or ""
                if fn.split(".")[-1] == "abort" and n.args and isinstance(n.args[0], ast.Constant) \
                        and n.args[0].value in _NEG_STATUS:
                    denies = True
                if fn.split(".")[-1] == "redirect":
                    text = C.node_source(mod.source, n).lower()
                    if "login" in text or "signin" in text or "auth" in text:
                        denies = True
                if fn.split(".")[-1] in ("verify_jwt_in_request", "verify_jwt", "decode_token"):
                    identity = denies = True
            elif isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and len(n.value.elts) >= 2:
                last = n.value.elts[-1]
                if isinstance(last, ast.Constant) and last.value in _NEG_STATUS:
                    denies = True
            elif isinstance(n, ast.Attribute):
                d = C.dotted_name(n) or ""
                if d.startswith(("current_user", "g.user", "flask_login.current_user")) or d in ("session",) \
                        or d.startswith("session."):
                    identity = True
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() in (
                    "authorization", "x-api-key", "x-auth-token", "token", "api_key", "apikey"):
                identity = True
            elif isinstance(n, ast.Name) and n.id in ("current_user", "session"):
                identity = True
        if denies and identity:
            return "body-check:%s" % fi.qualname
        return None

    def _process_call(self, mod: ModuleScan, ev: _Event) -> None:
        call: ast.Call = ev.node  # type: ignore[assignment]
        func = call.func
        scope = ev.scope
        ev_const = self.consts.evaluator(mod.path)
        if isinstance(func, ast.Attribute) and func.attr == "register_blueprint":
            owners = self.owners(mod, scope, func.value, ev.loops)
            child_expr = C.call_arg(call, 0, "blueprint")
            children = self.owners(mod, scope, child_expr, ev.loops)
            prefix_node = C.call_arg(call, None, "url_prefix")
            prefix: Optional[str] = None
            unknown = False
            if prefix_node is not None:
                value = ev_const.eval(prefix_node)
                if isinstance(value, str):
                    prefix = value
                elif value is not None:
                    unknown = True
            for owner in owners:
                for child in children:
                    if owner != child:
                        self.registrations.append(Registration(parent=owner, child=child, url_prefix=prefix,
                                                               line=call.lineno, file=mod.rel, prefix_unknown=unknown))
            return
        if isinstance(func, ast.Attribute) and func.attr == "add_url_rule":
            owners = self.owners(mod, scope, func.value, ev.loops)
            if not owners:
                return
            rule = self._rule_of(mod, call)
            if rule is None:
                return
            endpoint_node = C.call_arg(call, 1, "endpoint")
            endpoint = ev_const.eval_str(endpoint_node) if endpoint_node is not None else None
            view_node = C.call_arg(call, 2, "view_func")
            if view_node is None and endpoint_node is not None and not isinstance(endpoint_node, ast.Constant):
                view_node = endpoint_node
            explicit = C.call_arg(call, None, "methods") is not None
            methods = self._methods_of(mod, call)
            self._register_view(mod, scope, owners, rule, view_node, methods, explicit, endpoint, call.lineno, ev.loops)
            return
        if isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in _ROUTE_ATTRS:
            owners = self.owners(mod, scope, func.func.value, ev.loops)
            if owners and call.args:
                rule = self._rule_of(mod, func)
                if rule is None:
                    return
                attr = func.func.attr
                methods = [_SHORTCUTS[attr]] if attr in _SHORTCUTS else self._methods_of(mod, func)
                self._register_view(mod, scope, owners, rule, call.args[0], methods, True, None, call.lineno, ev.loops)
            return
        if isinstance(func, ast.Attribute) and func.attr in ("before_request", "before_app_request"):
            owners = self.owners(mod, scope, func.value, ev.loops)
            if owners and call.args:
                for _m, kind, data in self.resolve_symbols(mod, scope, call.args[0], ev.loops):
                    if kind == "func":
                        evidence = self.body_auth_evidence(_m, data)
                        for owner in owners:
                            self.guards.append(Guard(owner=owner, app_wide=_BEFORE_ATTRS[func.attr],
                                                     evidence=evidence or "", is_auth=bool(evidence)))
            return

    def _register_view(self, mod: ModuleScan, scope: str, owners: List[ObjKey], rule: str, view_node: Optional[ast.AST],
                       methods: List[str], explicit_methods: bool, endpoint: Optional[str], line: int,
                       loops: Dict[str, List[ast.expr]]) -> None:
        if view_node is None:
            return
        if isinstance(view_node, ast.Call) and isinstance(view_node.func, ast.Attribute) \
                and view_node.func.attr == "as_view":
            for cmod, kind, data in self.resolve_symbols(mod, scope, view_node.func.value, loops):
                if kind != "class":
                    continue
                for vh_mod, fi, vmethods, cls_name, cls_decos in self.class_handlers(cmod, data, None if not explicit_methods else methods):
                    for owner in owners:
                        self.raw_routes.append(RawRoute(owner=owner, rule=rule, methods=vmethods, module=vh_mod,
                                                        func=fi, line=line, endpoint=endpoint, class_name=cls_name,
                                                        decorators=list(cls_decos), class_decorators=list(cls_decos),
                                                        via="as_view"))
            return
        for fmod, kind, data in self.resolve_symbols(mod, scope, view_node, loops):
            if kind != "func":
                continue
            decos: List[str] = []
            for dec in data.node.decorator_list:
                dotted, _call = C.decorator_parts(dec)
                if dotted and is_auth_decorator(dotted):
                    decos.append(re.sub(r"\s+", " ", C.node_source(fmod.source, dec)).strip())
            for owner in owners:
                self.raw_routes.append(RawRoute(owner=owner, rule=rule, methods=list(methods), module=fmod, func=data,
                                                line=line, endpoint=endpoint, decorators=decos, via="add_url_rule"))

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

    def _is_method_view(self, cmod: ModuleScan, cd: ClassData, _depth: int = 0) -> Optional[bool]:
        """True for MethodView subclasses, False for plain View subclasses, None when unknown."""
        for base in cd.bases:
            last = base.split(".")[-1]
            if last == "MethodView":
                return True
            if last == "View":
                return False
        if _depth < 5:
            for base in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        r = self._is_method_view(bmod, data, _depth + 1)
                        if r is not None:
                            return r
        return None

    def _class_attr(self, cmod: ModuleScan, cd: ClassData, name: str, _depth: int = 0) -> Optional[ast.expr]:
        for stmt in cd.node.body:
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                return stmt.value
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                return stmt.value
        if _depth < 5:
            for base in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        found = self._class_attr(bmod, data, name, _depth + 1)
                        if found is not None:
                            return found
        return None

    def class_handlers(self, cmod: ModuleScan, cd: ClassData, restrict: Optional[Sequence[str]]
                       ) -> List[Tuple[ModuleScan, C.FuncInfo, List[str], str, List[str]]]:
        """``(module, function, methods, class name, decorator texts)`` per HTTP handler of a view class."""
        methods_map = self.class_method_map(cmod, cd)
        deco_node = self._class_attr(cmod, cd, "decorators")
        deco_texts: List[str] = []
        if isinstance(deco_node, (ast.List, ast.Tuple)):
            for elt in deco_node.elts:
                deco_texts.append(re.sub(r"\s+", " ", C.node_source(cmod.source, elt)).strip())
        is_mv = self._is_method_view(cmod, cd)
        http_names = [m for m in ("get", "post", "put", "delete", "patch", "head", "options") if m in methods_map]
        out: List[Tuple[ModuleScan, C.FuncInfo, List[str], str, List[str]]] = []
        if is_mv or (is_mv is None and http_names):
            for name in http_names:
                if restrict and name.upper() not in [m.upper() for m in restrict]:
                    continue
                hmod, fi = methods_map[name]
                out.append((hmod, fi, [name.upper()], cd.node.name, deco_texts))
            return out
        if "dispatch_request" in methods_map:
            hmod, fi = methods_map["dispatch_request"]
            methods_node = self._class_attr(cmod, cd, "methods")
            value = self.consts.evaluator(cmod.path).eval(methods_node) if methods_node is not None else C.UNKNOWN
            methods = [m.upper() for m in C.literal_str_list(value)] or ["GET"]
            if restrict:
                methods = [m for m in methods if m in [r.upper() for r in restrict]] or methods
            out.append((hmod, fi, methods, cd.node.name, deco_texts))
        return out

    # -- app/blueprint objects passed as function arguments --------------------------------------
    def bind_param_calls(self) -> None:
        """``register_routes(app)``: bind the callee's parameter object to the object passed in."""
        used_params: Dict[Tuple[str, str], Set[str]] = {}
        for key, obj in self.objects.items():
            if obj.kind == "param":
                used_params.setdefault((key[0], key[1]), set()).add(key[2])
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
                    for tmod, kind, data in self.resolve_symbols(mod, ev.scope, call.func, ev.loops):
                        if kind != "func":
                            continue
                        names = used_params.get((tmod.rel, data.qualname))
                        if not names:
                            continue
                        arg_names = [a.arg for a in self._all_args(data.node)]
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
                            for owner in self.owners(mod, ev.scope, value, ev.loops):
                                if owner != target:
                                    self.aliases.setdefault(target, owner)
            while self._pending:
                self._process_events(self._pending.pop(0))
            if len(self.modules) == before:
                break

    # -- handler analysis ----------------------------------------------------------------------
    def request_names(self, mod: ModuleScan) -> Set[str]:
        names = {"request"}
        for local, ref in mod.imports.items():
            if ref.module.split(".")[0] == "flask" and ref.name == "request":
                names.add(local)
        return names

    def _called_functions(self, mod: ModuleScan, fi: C.FuncInfo) -> List[Tuple[ModuleScan, C.FuncInfo]]:
        out: List[Tuple[ModuleScan, C.FuncInfo]] = []
        seen: Set[Tuple[str, str]] = set()
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Call):
                continue
            targets: List[Tuple[ModuleScan, str, Any]] = []
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in ("self", "cls") \
                    and fi.class_name:
                cls_qual = fi.qualname.rsplit(".", 1)[0]
                target = mod.funcs.get(cls_qual + "." + func.attr)
                if target is not None:
                    targets.append((mod, "func", target))
            elif isinstance(func, (ast.Name, ast.Attribute)):
                targets = self.resolve_symbols(mod, fi.qualname, func)
            for tmod, kind, data in targets:
                if kind == "func":
                    key = (tmod.rel, data.qualname)
                    if key not in seen and data.node is not fi.node:
                        seen.add(key)
                        out.append((tmod, data))
        return out

    def analyze_handler(self, mod: ModuleScan, fi: C.FuncInfo) -> HandlerInfo:
        """Request inputs, body kind and reachable helper functions of a handler (cached)."""
        cache_key = (mod.rel, fi.qualname)
        if cache_key in self._handler_cache:
            return self._handler_cache[cache_key]
        info = HandlerInfo()
        self._handler_cache[cache_key] = info
        queue: List[Tuple[ModuleScan, C.FuncInfo, int]] = [(mod, fi, 0)]
        seen: Set[Tuple[str, str]] = {(mod.rel, fi.qualname)}
        while queue and len(info.reachable) < 40:
            cmod, cfi, depth = queue.pop(0)
            info.reachable.append((cmod.rel, cfi.qualname, cfi.line, cfi.end_line, depth))
            if depth <= 2:
                self._extract_inputs(cmod, cfi, info)
            if depth < 3:
                for tmod, tfi in self._called_functions(cmod, cfi):
                    key = (tmod.rel, tfi.qualname)
                    if key not in seen:
                        seen.add(key)
                        queue.append((tmod, tfi, depth + 1))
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
                continue                                    # intermediate object of a nested key
            out.append(spec)
        # required wins over optional only when both seen; a ``.get`` after ``[]`` stays required
        info.inputs = out

    _REQ_ATTRS = {"args": "query", "form": "form", "values": "values", "headers": "header", "cookies": "cookie",
                  "files": "file", "view_args": "path", "json": "json"}

    def _classify(self, expr: ast.AST, req: Set[str], aliases: Dict[str, Tuple[str, str]],
                  ev: C.SafeEval) -> Optional[Tuple[str, str]]:
        """``(location, json prefix)`` of an expression that evaluates to a request container."""
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
            return self._classify(expr.values[0], req, aliases, ev)
        if isinstance(expr, (ast.Attribute, ast.Name)):
            d = C.dotted_name(expr)
            if d:
                parts = d.split(".")
                if parts[0] == "flask" and len(parts) > 1:
                    parts = parts[1:]
                if len(parts) == 2 and parts[0] in req and parts[1] in self._REQ_ATTRS:
                    return (self._REQ_ATTRS[parts[1]], "")
                if len(parts) == 1 and parts[0] in aliases:
                    return aliases[parts[0]]
            return None
        if isinstance(expr, ast.Call):
            fd = C.dotted_name(expr.func) or ""
            parts = fd.split(".")
            if parts[0] == "flask" and len(parts) > 1:
                parts = parts[1:]
            if len(parts) == 2 and parts[0] in req and parts[1] == "get_json":
                return ("json", "")
            if isinstance(expr.func, ast.Attribute):
                if expr.func.attr == "to_dict":
                    return self._classify(expr.func.value, req, aliases, ev)
                if expr.func.attr == "get" and expr.args:
                    base = self._classify(expr.func.value, req, aliases, ev)
                    key = ev.eval_str(expr.args[0])
                    if base and base[0] == "json" and key is not None:
                        return ("json", base[1] + key + "/")
                if expr.func.attr == "copy":
                    return self._classify(expr.func.value, req, aliases, ev)
            if fd in ("dict", "MultiDict", "ImmutableMultiDict") and expr.args:
                return self._classify(expr.args[0], req, aliases, ev)
            if fd in ("json.loads", "loads", "orjson.loads", "ujson.loads") and expr.args:
                arg = expr.args[0]
                d2 = C.dotted_name(arg) or (C.dotted_name(arg.func) if isinstance(arg, ast.Call) else "") or ""
                p2 = d2.split(".")
                if len(p2) == 2 and p2[0] in req and p2[1] in ("data", "get_data", "stream"):
                    return ("json", "")
            return None
        if isinstance(expr, ast.Subscript):
            base = self._classify(expr.value, req, aliases, ev)
            key = ev.eval_str(C.subscript_slice(expr))
            if base and base[0] == "json" and key is not None:
                return ("json", base[1] + key + "/")
            return None
        return None

    def _extract_inputs(self, mod: ModuleScan, fi: C.FuncInfo, info: HandlerInfo) -> None:
        req = self.request_names(mod)
        ev = self.consts.evaluator(mod.path)
        parents = C.parent_map(fi.node)
        aliases: Dict[str, Tuple[str, str]] = {}
        # 1. flag whole-container usage
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Attribute):
                d = C.dotted_name(node) or ""
                p = d.split(".")
                if p[0] == "flask" and len(p) > 1:
                    p = p[1:]
                if len(p) >= 2 and p[0] in req:
                    attr = p[1]
                    if attr in ("json", "get_json"):
                        info.uses_json = True
                    elif attr == "form":
                        info.uses_form = True
                    elif attr == "values":
                        info.uses_form = True
                    elif attr == "files":
                        info.uses_files = True
                    elif attr in ("data", "get_data", "stream"):
                        info.uses_raw_body = True
        # 2. aliases (a few rounds so chains resolve: data = request.get_json(); user = data['user'])
        assigns: List[Tuple[str, ast.AST]] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assigns.append((node.targets[0].id, node.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                assigns.append((node.target.id, node.value))
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigns.append((node.target.id, node.value))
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
                if fn in ("UUID",):
                    return "uuid"
                if fn in ("Decimal",):
                    return "float"
            return None

        accessed: List[Tuple[ast.AST, str]] = []

        def add(loc: str, name: str, required: bool, hint: Optional[str], default: Optional[str],
                node: Optional[ast.AST] = None) -> None:
            if not name:
                return
            if node is not None:
                accessed.append((node, name))
            locs = ["query"] if loc == "values" else [loc]
            for l in locs:
                if loc == "values" and name not in info.values_names:
                    info.values_names.append(name)
                info.inputs.append(InputSpec(name=name, location=l, required=required, type_hint=hint,
                                             role="sibling", default=default))

        # 3. accesses
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Subscript) and isinstance(getattr(node, "ctx", None), ast.Load):
                base = self._classify(node.value, req, aliases, ev)
                key = ev.eval_str(C.subscript_slice(node))
                if base and key is not None:
                    add(base[0], (base[1] + key) if base[0] == "json" else key, True, hint_for(node), None, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("get", "getlist", "pop", "getone") \
                    and (node.args or any(k.arg == "key" for k in node.keywords)):
                base = self._classify(node.func.value, req, aliases, ev)
                if not base:
                    continue
                key_node = node.args[0] if node.args else next(k.value for k in node.keywords if k.arg == "key")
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
                type_kw = next((k.value for k in node.keywords if k.arg == "type"), None)
                hint = ((C.dotted_name(type_kw) or "").split(".")[-1] or None) if type_kw is not None else hint_for(node)
                name = (base[1] + key) if base[0] == "json" else key
                add(base[0], name, False, hint if hint in ("int", "float", "bool", "uuid", "str") else None, default, node)
        self._literal_choices(fi, accessed, parents, info)

    @staticmethod
    def _denies(stmts: Sequence[ast.stmt]) -> bool:
        """Does a block reject the request (raise / abort / return an error status)?"""
        for st in stmts[:2]:
            if isinstance(st, ast.Raise):
                return True
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) \
                    and (C.dotted_name(st.value.func) or "").split(".")[-1] == "abort":
                return True
            if isinstance(st, ast.Return):
                val = st.value
                if isinstance(val, ast.Tuple) and val.elts and isinstance(val.elts[-1], ast.Constant) \
                        and isinstance(val.elts[-1].value, int) and val.elts[-1].value >= 400:
                    return True
                if isinstance(val, ast.Call) and any(
                        isinstance(k.value, ast.Constant) and k.arg == "status" and isinstance(k.value.value, int)
                        and k.value.value >= 400 for k in val.keywords):
                    return True
        return False

    def _literal_choices(self, fi: C.FuncInfo, accessed: Sequence[Tuple[ast.AST, str]],
                         parents: Dict[int, ast.AST], info: HandlerInfo) -> None:
        """Literals that a sibling input must equal for the request to pass the handler's own
        validation: ``if kind != "scan": return error`` -> ``kind="scan"`` (allowlist guards only)."""
        wrappers = ("lower", "upper", "strip", "int", "str", "float")

        def unwrap(node: ast.AST) -> ast.AST:
            cur = node
            while True:
                parent = parents.get(id(cur))
                if isinstance(parent, ast.BoolOp) or (isinstance(parent, ast.IfExp) and cur is not parent.test):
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

    # -- expansion into route specs --------------------------------------------------------------
    @staticmethod
    def combine_prefix(parent: Optional[str], child: Optional[str]) -> Optional[str]:
        """Flask's nested-blueprint prefix rule."""
        if parent is not None and child is not None:
            return parent.rstrip("/") + "/" + child.lstrip("/")
        if child is not None:
            return child
        return parent

    @staticmethod
    def join_rule(prefix: Optional[str], rule: str) -> str:
        """Flask's ``BlueprintSetupState.add_url_rule`` path joining."""
        if prefix is not None:
            path = "/".join((prefix.rstrip("/"), rule.lstrip("/"))) if rule else prefix
        else:
            path = rule
        return path if path.startswith("/") else "/" + path

    def prefixes_for(self, key: ObjKey, _stack: Tuple[ObjKey, ...] = ()) -> List[Tuple[Optional[str], bool, ObjKey, bool]]:
        """``(state prefix, registered, root app key, prefix_unknown)`` for every way ``key`` is mounted."""
        key = self.canon(key)
        obj = self.objects.get(key)
        if obj is None or key in _stack:
            return []
        if obj.kind in ("app", "param"):
            return [(None, True, key, False)]
        regs = [r for r in self.registrations if self.canon(r.child) == key]
        if not regs:
            return [(obj.url_prefix, False, key, obj.prefix_unknown)]
        out: List[Tuple[Optional[str], bool, ObjKey, bool]] = []
        for r in regs:
            own = r.url_prefix if r.url_prefix is not None else obj.url_prefix
            unknown = r.prefix_unknown or (r.url_prefix is None and obj.prefix_unknown)
            for pprefix, preg, app, punk in self.prefixes_for(self.canon(r.parent), _stack + (key,)):
                item = (self.combine_prefix(pprefix, own), preg, app, unknown or punk)
                if item not in out:
                    out.append(item)
            if len(out) > 16:
                break
        return out

    def build_routes(self, auth_libs_present: bool = True) -> List[RouteSpec]:
        """Expand raw registrations into :class:`RouteSpec` entries (blueprint prefixes applied)."""
        self.route_counts = {}
        out: List[RouteSpec] = []
        seen: Set[Tuple[str, Tuple[str, ...], str, str]] = set()
        for rr in self.raw_routes:
            owner = self.canon(rr.owner)
            mounts = self.prefixes_for(owner)
            if not mounts:
                continue
            handler = self.analyze_handler(rr.module, rr.func)
            owner_obj = self.objects.get(owner)
            for prefix, registered, app_key, unknown in mounts:
                path = self.join_rule(prefix, rr.rule)
                methods = [m for m in dict.fromkeys(rr.methods)]
                key = (path, tuple(methods), rr.module.rel, rr.func.qualname)
                if key in seen:
                    continue
                seen.add(key)
                params: List[InputSpec] = []
                converters: Dict[str, str] = {}
                for pp in C.parse_path_params(path, "flask"):
                    converters[pp.name] = pp.converter
                    hint = {"string": "str", "default": "str"}.get(pp.converter, pp.converter)
                    hint = "str" if hint.startswith("any(") else hint
                    params.append(InputSpec(name=pp.name, location="path", required=True, type_hint=hint))
                path_names = {p.name for p in params}
                for spec in handler.inputs:
                    if spec.location == "path" and spec.name in path_names:
                        continue
                    params.append(InputSpec(name=spec.name, location=spec.location, required=spec.required,
                                            type_hint=spec.type_hint, role=spec.role, default=spec.default))
                locs = {p.location for p in params}
                if handler.uses_json or "json" in locs:
                    body_kind = "json"
                elif handler.uses_files or "file" in locs:
                    body_kind = "multipart"
                elif handler.uses_form or "form" in locs:
                    body_kind = "form"
                elif handler.uses_raw_body:
                    body_kind = "raw"
                else:
                    body_kind = "none"
                evidence = self._auth_evidence(rr, owner, app_key, handler)
                if evidence:
                    auth: Optional[bool] = True
                elif not auth_libs_present and not any(g.is_auth for g in self.guards) and not rr.decorators:
                    auth = False
                else:
                    auth = None
                bp_name = owner_obj.bp_name if owner_obj is not None and owner_obj.kind == "blueprint" else None
                endpoint = rr.endpoint or rr.func.name
                if bp_name:
                    endpoint = bp_name + "." + endpoint
                helpers = [[f, q, l, e, d] for (f, q, l, e, d) in handler.reachable if d > 0]
                extras: Dict[str, Any] = {
                    "rule": rr.rule, "endpoint": endpoint, "blueprint": bp_name, "registered": registered,
                    "via": rr.via, "path_converters": converters, "auth_evidence": evidence,
                    "decorators": list(rr.decorators), "values_names": list(handler.values_names),
                    "root_app": app_key[2], "root_scope": app_key[1], "root_file": app_key[0],
                    "helpers": helpers, "registration_line": rr.line,
                }
                if handler.choices:
                    extras["choices"] = dict(handler.choices)
                if rr.class_name:
                    extras["class"] = rr.class_name
                if unknown:
                    extras["prefix_unknown"] = True
                self.route_counts[app_key] = self.route_counts.get(app_key, 0) + 1
                out.append(RouteSpec(
                    path=path, methods=methods, handler=rr.func.name, handler_qualname=rr.func.qualname,
                    file=rr.module.rel, line=rr.func.line, end_line=rr.func.end_line,
                    module=self.index.module_name(rr.module.path), params=params, body_kind=body_kind,
                    auth_required=auth, extras=extras))
        out.sort(key=lambda r: (r.file or "", r.line or 0, r.path, r.methods))
        return out

    def _auth_evidence(self, rr: RawRoute, owner: ObjKey, app_key: ObjKey, handler: HandlerInfo) -> List[str]:
        evidence: List[str] = []
        for text in rr.decorators:
            name = re.match(r"@?\s*([A-Za-z_][\w.]*)", text)
            if name and is_auth_decorator(name.group(1)):
                evidence.append(text)
        for dec in rr.class_decorators:
            name = re.match(r"([A-Za-z_][\w.]*)", dec)
            if name and is_auth_decorator(name.group(1)) and dec not in evidence:
                evidence.append(dec)
        for g in self.guards:
            if not g.is_auth:
                continue
            go = self.canon(g.owner)
            gobj = self.objects.get(go)
            applies = False
            if g.app_wide:
                if gobj is not None and gobj.kind in ("app", "param"):
                    applies = go == app_key
                elif gobj is not None:
                    applies = any(m[2] == app_key for m in self.prefixes_for(go))
            else:
                applies = go == owner
            if applies:
                evidence.append("before_request:" + g.evidence)
        body = self.body_auth_evidence(rr.module, rr.func)
        if body and body not in evidence:
            evidence.append(body)
        return evidence

    # -- application entry points ------------------------------------------------------------------
    def entry_candidates(self, targets: Sequence[Tuple[str, Optional[str]]]) -> List["EntryCandidate"]:
        cands: List[EntryCandidate] = []
        in_app = {str(p.resolve()) for p in self.files}
        for mod in sorted(self.modules.values(), key=lambda m: m.rel):
            if str(mod.path) not in in_app:
                continue
            script_only = C.script_only_names(mod.tree)        # bound in ``__main__`` only: not importable
            for name, (kind, data) in sorted(mod.top.items()):
                if name in script_only:
                    continue
                if kind == "obj" and self.objects[data].kind == "app":
                    cands.append(EntryCandidate(mod, name, False, data, "object"))
                elif kind == "func":
                    fi: C.FuncInfo = data
                    key = self._factory_app(mod, fi)
                    if key is not None or FACTORY_NAME.match(name):
                        cands.append(EntryCandidate(mod, name, True, key, "factory"))
            for name, callee, _line in mod.factory_calls:
                if name in script_only:
                    continue
                for tmod, kind, data in self.resolve_symbols(mod, "", callee):
                    if kind == "func" and (self._factory_app(tmod, data) is not None or FACTORY_NAME.match(data.name)):
                        cands.append(EntryCandidate(mod, name, False, self._factory_app(tmod, data), "factory-call",
                                                    factory_mod=tmod, factory_func=data))
        for c in cands:
            c.score = self._score_entry(c, targets)
        cands.sort(key=lambda c: (-c.score, c.module.rel, c.attr))
        return cands

    def _factory_app(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[ObjKey]:
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                sym = mod.symbols.get((fi.qualname, node.value.id))
                if sym is not None and sym.kind == "app":
                    return sym.key
        for (scope, _name), sym in mod.symbols.items():
            if scope == fi.qualname and sym.kind == "app":
                return sym.key
        return None

    def _score_entry(self, c: "EntryCandidate", targets: Sequence[Tuple[str, Optional[str]]]) -> float:
        score = 0.0
        modname = self.index.module_name(c.module.path) or ""
        for tmod, tattr in targets:
            if tmod == modname and (tattr is None or tattr == c.attr):
                score += 100
            elif tmod == modname.split(".")[0] and (tattr is None or tattr == c.attr) and modname.endswith("__init__"):
                score += 100
        count = 0
        if c.app_key is not None:
            if c.origin == "object":
                count = self.route_counts.get(c.app_key, 0)
            else:
                count = sum(v for k, v in self.route_counts.items() if k[0] == c.app_key[0] and k[1] == c.app_key[1])
        score += min(count, 50) + (10 if count else 0)
        base = Path(c.module.rel).name
        order = ("wsgi.py", "app.py", "application.py", "main.py", "run.py", "server.py", "__init__.py", "manage.py")
        if base in order:
            score += 8 - order.index(base)
        score += 3.0 / (1 + c.module.rel.count("/"))
        if c.origin == "factory-call":
            score += 2
        return score


@dataclass
class EntryCandidate:
    module: ModuleScan
    attr: str
    factory: bool
    app_key: Optional[ObjKey]
    origin: str                                   # object | factory | factory-call
    score: float = 0.0
    factory_mod: Optional[ModuleScan] = None
    factory_func: Optional[C.FuncInfo] = None


# --------------------------------------------------------------------------------------------
# Launch planning
# --------------------------------------------------------------------------------------------

_LAUNCHER_TEMPLATE = '''\
"""Generated by PySpector: serve the Flask application with werkzeug.

The repository's own ``__main__`` guard and any hard-coded ``app.run(port=...)`` never execute: the
module is imported by name and its application object (or factory) is served on the port given as
``argv[1]`` / ``$PORT``.
"""
import importlib
import importlib.util
import inspect
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = __MODULE__
MODULE_FILE = __MODULE_FILE__
ATTRIBUTE = __ATTRIBUTE__
FACTORY = __FACTORY__
SYS_PATH = __SYS_PATH__


def _port():
    for arg in sys.argv[1:]:
        if arg.isdigit():
            return int(arg)
    for var in ("PORT", "PYSPECTOR_PORT"):
        value = os.environ.get(var, "")
        if value.isdigit():
            return int(value)
    return 8000


_NO_VALUE = object()


def _annotated_args(factory, required):
    """Arguments built from the parameters' annotations (``create_app(settings: Settings)`` -> ``Settings()``,
    which reads its values from the environment), or ``None`` when a parameter is not annotated with a class.  When a
    declared class cannot be built, what its constructor raised is raised: the app's own error, which a start remedy
    can act on (a missing setting), where a conventional config name would only fail on the wrong type."""
    args = []
    for param in required:
        kind = param.annotation
        if kind is param.empty:
            return None                   # not annotated: a conventional config name may be what it takes
        if isinstance(kind, str):
            try:
                kind = eval(kind, dict(getattr(factory, "__globals__", {})))  # noqa: S307 - the app's own annotation
            except Exception:  # noqa: BLE001 - imported only for type checking: a class of that name in the package
                top = (getattr(factory, "__module__", "") or "").split(".")[0]
                found = [getattr(m, kind.split(".")[-1], None) for n, m in list(sys.modules.items())
                         if top and (n == top or n.startswith(top + ".")) and m is not None]
                found = [c for c in found if inspect.isclass(c)]
                if not found:
                    return None
                kind = found[0]
        if not inspect.isclass(kind) or kind in (str, int, float, bool, bytes, dict, list, tuple, object) \
                or getattr(kind, "__module__", None) == "typing":     # typing.Any is a class since Python 3.11
            return None
        built, error = _NO_VALUE, None
        for maker in [kind] + [getattr(kind, n, None) for n in ("resolve", "from_env", "from_environ", "load",
                                                                  "default", "defaults", "create", "get")]:
            if not callable(maker):
                continue
            try:
                built = maker()
                break
            except Exception as exc:  # noqa: BLE001 - this constructor needs arguments: try the next one
                error = error or exc
                continue
        if built is _NO_VALUE:
            raise error if error is not None else TypeError("%s cannot be built" % kind.__name__)
        args.append(built)
    return args


def _call_factory(factory):
    try:
        return factory()
    except TypeError as first:
        required = [p for p in inspect.signature(factory).parameters.values()
                    if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        if not required:
            raise
        built = _annotated_args(factory, required)
        if built is not None:
            return factory(*built)       # the objects its annotations declare: its own error, if any, stands
        last = first
        for value in ("development", "default", "production", "testing"):
            try:
                return factory(*([value] + [None] * (len(required) - 1)))
            except Exception as inner:  # noqa: BLE001 - try the next conventional config name
                last = inner
        raise last


def _init_schema(app, module):
    """The project's own schema initialisation, set by a start remedy when the app answered that a table of its own
    does not exist (``PYSPECTOR_INIT_DB=<module>:<function>``; an empty module is the app's): called once, in the
    app's context when it has one.  A failure is reported and the server still starts."""
    spec = os.environ.get("PYSPECTOR_INIT_DB", "")
    if not spec:
        return
    name, _, func_name = spec.partition(":")
    try:
        owner = module if not name or name == getattr(module, "__name__", None) else importlib.import_module(name)
        func = getattr(owner, func_name)
        context = getattr(app, "app_context", None)
        if callable(context):
            with context():
                func()
        else:
            func()
        sys.stderr.write("pyspector-launch: ran %s\\n" % spec)
    except Exception as exc:  # noqa: BLE001 - the server starts all the same and answers what it can
        sys.stderr.write("pyspector-launch: %s failed: %s: %s\\n" % (spec, type(exc).__name__, exc))


def _load():
    for rel in reversed(SYS_PATH):
        path = os.path.normpath(os.path.join(HERE, rel))
        if path not in sys.path:
            sys.path.insert(0, path)
    os.chdir(HERE)
    if MODULE:
        module = importlib.import_module(MODULE)
    else:
        spec = importlib.util.spec_from_file_location("pyspector_target", os.path.join(HERE, MODULE_FILE))
        module = importlib.util.module_from_spec(spec)
        sys.modules["pyspector_target"] = module
        spec.loader.exec_module(module)
    target = getattr(module, ATTRIBUTE)
    app = _call_factory(target) if FACTORY else target
    if isinstance(app, (tuple, list)):
        # a factory that hands its app back with companions - (app, socketio), (app, scheduler)
        app = next((a for a in app if hasattr(a, "wsgi_app")), None) or next((a for a in app if callable(a)), app)
    if not callable(app):
        raise SystemExit("pyspector launcher: %r is not a WSGI application" % (ATTRIBUTE,))
    try:
        app.debug = False
    except Exception:  # noqa: BLE001 - plain WSGI callables have no debug flag
        pass
    _init_schema(app, module)
    return app


def main():
    app = _load()
    from werkzeug.serving import run_simple
    port = _port()
    sys.stdout.write("pyspector-launch: serving on port %d\\n" % port)
    sys.stdout.flush()
    run_simple(__import__("os").environ.get("PYSPECTOR_BIND_HOST", "0.0.0.0"), port, app, threaded=True, use_reloader=False, use_debugger=False)


if __name__ == "__main__":
    main()
'''


def render_launcher(module: Optional[str], module_file: str, attribute: str, factory: bool,
                    sys_path: Sequence[str]) -> str:
    """The text of the generated launcher script (see :data:`_LAUNCHER_TEMPLATE`)."""
    def literal(value: Any) -> str:
        """A Python literal for ``value`` (``None``/bool/str/list of str); strings via JSON escapes."""
        if value is None or isinstance(value, bool):
            return repr(value)
        if isinstance(value, (list, tuple)):
            return "[" + ", ".join(literal(v) for v in value) + "]"
        return json.dumps(str(value))

    text = _LAUNCHER_TEMPLATE
    for token, value in (("__MODULE_FILE__", module_file), ("__MODULE__", module), ("__ATTRIBUTE__", attribute),
                         ("__FACTORY__", bool(factory)), ("__SYS_PATH__", list(sys_path))):
        text = text.replace(token, literal(value))
    return text


def _flask_app_value(value: str) -> Tuple[Optional[str], Optional[str]]:
    """``FLASK_APP`` value -> ``(module, attribute)``."""
    value = value.strip().strip("\"'")
    if not value:
        return None, None
    module, _, attr = value.partition(":")
    module = module[:-3] if module.endswith(".py") else module
    module = module.replace("/", ".").strip(".")
    attr = attr.strip().rstrip("()") or ""
    return module or None, attr or None


def _gunicorn_target(argv: Sequence[str]) -> Optional[Tuple[str, str]]:
    flags_with_value = {"-b", "--bind", "-w", "--workers", "-k", "--worker-class", "-c", "--config", "--chdir", "-t",
                        "--timeout", "--threads", "--log-level", "--access-logfile", "--error-logfile", "-p", "--pid",
                        "--worker-connections", "--max-requests", "--keep-alive", "-u", "--user", "-g", "--group",
                        "--forwarded-allow-ips", "--graceful-timeout", "-n", "--name", "--env", "-e"}
    skip = False
    for tok in argv[1:]:
        if skip:
            skip = False
            continue
        if tok in flags_with_value:
            skip = True
            continue
        if tok.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z_][\w.]*):([A-Za-z_][\w.]*(?:\(.*\))?)$", tok.strip("\"'"))
        if m:
            return m.group(1), m.group(2)
    return None


@dataclass
class NativeLaunch:
    source: str
    kind: str
    command: List[str]
    env: Dict[str, str]
    extra_install: List[List[str]] = field(default_factory=list)


class FlaskAdapter(FrameworkAdapter):
    """Flask (static discovery, generated or project-native launch, native request strategies)."""

    name = "flask"

    # -- detection -----------------------------------------------------------------------------
    @staticmethod
    def _scan_file(path: Path) -> Tuple[bool, bool, Set[str]]:
        """``(imports flask, creates Flask()/Blueprint()/routes, other frameworks imported)`` of one file,
        decided on the AST (strings and comments never count); unparsable files yield nothing."""
        text = C.read_text(path)
        if text is None:
            return False, False, set()
        lowered = text.lower()
        if "flask" not in lowered and not any(fw in lowered for fw in _OTHER_FRAMEWORKS):
            return False, False, set()
        tree = C.parse_python(path)
        if tree is None:
            return False, False, set()
        imports_flask = creates = False
        others: Set[str] = set()
        for node in ast.walk(tree):
            names: List[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top == "flask":
                    imports_flask = True
                elif top in _OTHER_FRAMEWORKS:
                    others.add(top)
            if isinstance(node, ast.Call):
                fn = C.dotted_name(node.func) or ""
                if fn.split(".")[-1] in ("Flask", "Blueprint") and imports_flask:
                    creates = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    dotted, _call = C.decorator_parts(dec)
                    if dotted and "." in dotted and dotted.rsplit(".", 1)[1] in _ROUTE_ATTRS:
                        creates = True
        return imports_flask, creates, others

    def detect_all(self, project_root: Path) -> List[Detection]:
        root = Path(project_root).resolve()
        files = C.iter_python_files(root)
        by_dir: Dict[str, Dict[str, Any]] = {}
        other_fw_dirs: Dict[str, Set[str]] = {}
        dir_cache: Dict[str, str] = {}
        for path in files:
            rel = C.rel_posix(path, root)
            parent = posixpath.dirname(rel)
            if parent not in dir_cache:
                dir_cache[parent] = C.find_app_root(root, rel)
            app_dir = dir_cache[parent]
            imports_flask, creates_app, others = self._scan_file(path)
            if imports_flask:
                info = by_dir.setdefault(app_dir, {"files": [], "app": 0})
                info["files"].append(rel)
                if creates_app:
                    info["app"] += 1
            for fw in others:
                other_fw_dirs.setdefault(app_dir, set()).add(fw)
        found: List[Detection] = []
        dep_cache: Dict[str, C.DependencyInfo] = {}

        def deps_for(app_dir: str) -> C.DependencyInfo:
            if app_dir not in dep_cache:
                dep_cache[app_dir] = C.collect_dependencies(root, app_dir)
            return dep_cache[app_dir]

        for app_dir, info in sorted(by_dir.items()):
            deps = deps_for(app_dir)
            evidence = ["import flask in %s" % ", ".join(sorted(info["files"])[:3])]
            confidence = 0.85 if info["app"] else 0.55
            if info["app"]:
                evidence.append("Flask()/Blueprint()/route decorators in %d file(s)" % info["app"])
            if deps.has("flask"):
                confidence = min(1.0, confidence + 0.1)
                evidence.append("flask in dependencies (%s)" % ", ".join(deps.sources[:2]))
            found.append(Detection(adapter=self.name, confidence=round(confidence, 3), evidence=evidence, app_dir=app_dir))
        # dependency-only evidence: a marker directory declaring flask without competing frameworks
        candidate_dirs = {"."} | set(dir_cache.values())
        for app_dir in sorted(candidate_dirs):
            if app_dir in by_dir:
                continue
            deps = deps_for(app_dir)
            if deps.has("flask") and not other_fw_dirs.get(app_dir) and not any(
                    deps.has(fw) for fw in ("django", "fastapi", "starlette", "aiohttp", "tornado", "sanic")):
                found.append(Detection(adapter=self.name, confidence=0.4,
                                       evidence=["flask in dependencies (%s)" % ", ".join(deps.sources[:2])],
                                       app_dir=app_dir))
        return sorted(found, key=lambda d: (-d.confidence, d.app_dir.count("/"), d.app_dir))

    def detect(self, project_root: Path) -> Optional[Detection]:
        found = self.detect_all(project_root)
        return found[0] if found else None

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        app_dir = detection.app_dir if detection.app_dir else "."
        proj = FlaskProject(root, app_dir)
        deps = C.collect_dependencies(root, app_dir)
        notes: List[str] = []
        try:
            proj.load_all()
            proj.bind_param_calls()
            routes = proj.build_routes(auth_libs_present=any(deps.has(x) for x in _AUTH_LIBS))
        except RecursionError:      # pathologically nested source: degrade, never crash the engine
            routes = []
            proj.route_counts = {}
            notes.append("analysis-aborted: expression nesting too deep")
        if proj.csrf or deps.has("flask-wtf") and any("CSRFProtect" in (C.read_text(p) or "") for p in proj.files):
            notes.append("csrf-protection: CSRFProtect is enabled; form/json POST attempts may be rejected")
        if not routes:
            notes.append("no-routes-discovered")
        if any(r.extras.get("prefix_unknown") for r in routes):
            notes.append("blueprint-prefix-not-constant: some route paths may be incomplete")
        if any(not r.extras.get("registered", True) for r in routes):
            notes.append("unregistered-blueprint: some blueprints are never registered with an app statically")
        python_version = C.detect_python_version(root, app_dir, deps)
        databases = C.detect_databases(root, app_dir, deps, proj.files)
        health = C.pick_health_path([(r.path, r.methods, r.handler_qualname) for r in routes])
        hints = C.collect_launch_hints(root, app_dir)
        flaskenv = self._flaskenv(root, app_dir)
        targets = self._native_targets(hints, flaskenv)
        candidates = proj.entry_candidates(targets)
        wanted = getattr(detection, "entry", None)
        entry = next((c for c in candidates if C.entry_id(c) == wanted), None) if wanted else None
        if entry is None:
            entry = candidates[0] if candidates else None
        entries: Dict[str, str] = {}
        for candidate in candidates:
            if candidate.app_key is not None:
                entries.setdefault(C.root_id(candidate.app_key), C.entry_id(candidate))
        entrypoint = None
        if entry is not None:
            modname = proj.index.module_name(entry.module.path)
            entrypoint = "%s:%s%s" % (modname or entry.module.rel, entry.attr, "()" if entry.factory else "")
        elif not routes:
            notes.append("no-application-object-found")
        if entry is not None and entry.app_key is not None:
            entry_key = entry.app_key
            unserved = 0
            for r in routes:
                key = (r.extras.get("root_file"), r.extras.get("root_scope"), r.extras.get("root_app"))
                r.extras["served"] = key == entry_key
                unserved += 0 if r.extras["served"] else 1
            if unserved:
                notes.append("routes-not-served-by-entrypoint: %d route(s) belong to another application object" % unserved)
        # Socket.IO event handlers: Flask-SocketIO serves them through the Flask application it wraps
        sockets = socket_routes(root, proj.files)
        if sockets:
            routes.extend(sockets)
            notes.append("socketio-events: %d event handler(s)" % len(sockets))
        launch, alts, launch_notes = self._plan_launch(root, app_dir, proj, deps, hints, flaskenv, entry, python_version,
                                                       health, databases, native_ok=not wanted)
        notes.extend(launch_notes)
        for db in databases:
            if db.external:
                notes.append("external-database: %s (%s)" % (db.kind, db.detail or ""))
        return AppModel(framework=self.name, project_root=str(root), app_dir=app_dir, routes=routes, launch=launch,
                        health_path=health, databases=databases, python_version=python_version,
                        entrypoint=entrypoint, notes=notes, alt_launches=alts,
                        unlaunchable=self._unlaunchable(root, app_dir, launch, alts),
                        entry=C.entry_id(entry) if entry is not None else None, entries=entries)

    @staticmethod
    def _unlaunchable(root: Path, app_dir: str, launch: LaunchSpec, alts: Sequence[LaunchSpec]) -> Optional[str]:
        """Why the app cannot start: the plan is the last resort ``flask run`` (no application object found
        statically, no command the project declares) and nothing tells it where the app is - no ``FLASK_APP`` in its
        environment or the project's ``.env``/``.flaskenv``, no ``app`` or ``wsgi`` module in its directory - so it
        answers ``Could not locate a Flask application``."""
        if alts or list(launch.command[:4]) != ["python", "-m", "flask", "run"] or launch.env.get("FLASK_APP"):
            return None
        base = C.safe_join(root, app_dir) or root
        if any((base / name).exists() for name in ("app.py", "wsgi.py", "app", "wsgi")):
            return None
        for directory in (base, root):
            for name in (".env", ".flaskenv"):
                if "FLASK_APP" in (C.read_text(directory / name) or ""):
                    return None
        return ("no application object found statically, no command the project declares serves it, and `flask run` "
                "finds no FLASK_APP and no app or wsgi module in %s" % (app_dir or "."))

    @staticmethod
    def _flaskenv(root: Path, app_dir: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for d in ((C.safe_join(root, app_dir) or root), root):
            text = C.read_text(d / ".flaskenv")
            if text:
                for k, v in C.parse_dotenv(text).items():
                    out.setdefault(k, v)
        return out

    @staticmethod
    def _native_targets(hints: Sequence[C.LaunchHint], flaskenv: Dict[str, str]) -> List[Tuple[str, Optional[str]]]:
        targets: List[Tuple[str, Optional[str]]] = []
        for h in hints:
            kind = C.command_kind(h.argv) if h.argv else "other"
            if kind == "gunicorn":
                t = _gunicorn_target(h.argv if posixpath.basename(h.argv[0]).startswith("gunicorn") else h.argv[2:])
                if t:
                    targets.append((t[0], t[1].rstrip("()")))
            fa = h.env.get("FLASK_APP")
            if fa:
                mod, attr = _flask_app_value(fa)
                if mod:
                    targets.append((mod, attr))
        fa = flaskenv.get("FLASK_APP")
        if fa:
            mod, attr = _flask_app_value(fa)
            if mod:
                targets.append((mod, attr))
        return targets

    def _native_launch(self, root: Path, app_dir: str, index: C.ModuleIndex, hints: Sequence[C.LaunchHint],
                       flaskenv: Dict[str, str], entry: Optional[EntryCandidate], deps: C.DependencyInfo
                       ) -> Optional[NativeLaunch]:
        ordered = sorted(hints, key=lambda h: 0 if h.directory == app_dir else 1)
        for h in ordered:
            if not h.argv or h.kind not in ("web", "docker", "compose", "make"):
                continue
            if h.directory != app_dir and app_dir != ".":
                continue
            kind = C.command_kind(h.argv)
            env = {k: v for k, v in h.env.items() if not C.is_secret_name(k)
                   and not k.startswith("FLASK_RUN_") and k not in ("FLASK_DEBUG", "FLASK_ENV", "PORT")}
            if kind == "gunicorn":
                argv = list(h.argv)
                head = 0 if posixpath.basename(argv[0]).startswith("gunicorn") else 3
                if head == 3 and len(argv) < 3:
                    continue
                if any(a in ("-D", "--daemon", "--chdir") or a.startswith("--chdir=") for a in argv):
                    continue
                argv = [a for a in argv if a not in ("--reload", "--check-config")]
                cfg_ok = True
                for i, a in enumerate(argv):
                    cfg = argv[i + 1] if a in ("-c", "--config") and i + 1 < len(argv) else (
                        a.split("=", 1)[1] if a.startswith("--config=") else None)
                    if cfg is not None and not cfg.startswith("python:"):
                        if C.safe_join(root, posixpath.join(app_dir, cfg)) is None or \
                                not (C.safe_join(root, posixpath.join(app_dir, cfg)) or root).is_file():
                            cfg_ok = False
                if not cfg_ok:
                    continue
                target = _gunicorn_target(argv[head:])
                if target is not None and index.file_for_module(target[0]) is None:
                    continue
                if target is None and not any(a in ("-c", "--config") or a.startswith("--config=") for a in argv):
                    continue
                argv = C.rewrite_bind_host(argv)
                has_bind = False
                for i, a in enumerate(argv):
                    if a in ("-b", "--bind") and i + 1 < len(argv):
                        argv[i + 1] = re.sub(r":(\d+|\{port\})$", ":{port}", argv[i + 1])
                        has_bind = True
                    elif a.startswith("--bind="):
                        argv[i] = "--bind=" + re.sub(r":(\d+|\{port\})$", ":{port}", a.split("=", 1)[1])
                        has_bind = True
                if has_bind and any("unix:" in a for a in argv):
                    continue
                if not has_bind:
                    argv += ["-b", "0.0.0.0:" + C.PORT_TOKEN]
                extra = [] if deps.has("gunicorn") else [["pip", "install", "gunicorn"]]
                env.setdefault("PYTHONUNBUFFERED", "1")
                return NativeLaunch(source=h.source, kind="gunicorn", command=argv, env=env, extra_install=extra)
            if kind == "flask":
                argv = list(h.argv)
                start = 0 if posixpath.basename(argv[0]) == "flask" else 3
                rest = argv[start + 1:]
                app_value: Optional[str] = None
                cleaned: List[str] = []
                i = 0
                while i < len(rest):
                    a = rest[i]
                    if a in ("--app", "-A") and i + 1 < len(rest):
                        app_value = rest[i + 1]
                        i += 2
                        continue
                    if a.startswith("--app="):
                        app_value = a.split("=", 1)[1]
                        i += 1
                        continue
                    cleaned.append(a)
                    i += 1
                if not cleaned or cleaned[0] != "run":
                    continue
                run_args: List[str] = []
                i = 1
                while i < len(cleaned):
                    a = cleaned[i]
                    if a in ("--host", "-h", "--port", "-p", "--cert", "--key", "--extra-files"):
                        i += 2
                        continue
                    if a.startswith(("--host=", "--port=", "--cert=", "--key=")) or a in (
                            "--debug", "--no-debug", "--reload", "--no-reload", "--debugger", "--no-debugger",
                            "--with-threads", "--without-threads"):
                        i += 1
                        continue
                    run_args.append(a)
                    i += 1
                flask_app = app_value or env.get("FLASK_APP") or flaskenv.get("FLASK_APP")
                if not flask_app and entry is not None:
                    flask_app = self._flask_app_for(index, entry)
                if not flask_app:
                    continue
                env["FLASK_APP"] = flask_app
                env.setdefault("PYTHONUNBUFFERED", "1")
                command = ["python", "-m", "flask", "run", "--host", "0.0.0.0", "--port", C.PORT_TOKEN,
                           "--no-reload", "--no-debugger"] + run_args
                return NativeLaunch(source=h.source, kind="flask", command=command, env=env)
        return None

    @staticmethod
    def _flask_app_for(index: C.ModuleIndex, entry: EntryCandidate) -> str:
        modname = index.module_name(entry.module.path) or ""
        if entry.attr in ("app", "application", "create_app", "make_app"):
            return modname
        return "%s:%s" % (modname, entry.attr + ("()" if entry.factory else ""))

    def _plan_launch(self, root: Path, app_dir: str, proj: FlaskProject, deps: C.DependencyInfo,
                     hints: Sequence[C.LaunchHint], flaskenv: Dict[str, str], entry: Optional[EntryCandidate],
                     python_version: Optional[str], health: str, databases: Sequence[Any], native_ok: bool = True
                     ) -> Tuple[LaunchSpec, List[LaunchSpec], List[str]]:
        notes: List[str] = []
        prefix = "" if app_dir in ("", ".") else app_dir.rstrip("/") + "/"
        env: Dict[str, str] = {"FLASK_DEBUG": "0", "PYTHONUNBUFFERED": "1"}
        for k, v in sorted(flaskenv.items()):
            if k.startswith("FLASK_RUN_") or k in ("FLASK_DEBUG", "FLASK_ENV") or C.is_secret_name(k):
                continue
            env.setdefault(k, v)
        env.update(C.required_secret_env(proj.files))
        extra_files: Dict[str, str] = {}
        install: List[List[str]] = []
        requirements = list(deps.requirement_files)
        flask_listed = deps.has("flask")
        if not requirements:
            if deps.requirements:
                name = prefix + "pyspector_requirements.txt"
                extra_files[name] = C.synthesize_requirements(deps, extra=[] if flask_listed else ["flask"])
                requirements = [name]
                flask_listed = True
            else:
                install.append(["pip", "install", "flask"])
        elif not flask_listed:
            install.append(["pip", "install", "flask"])
        writable, seeded = self._runtime_dirs(proj, root, app_dir, databases)
        common = dict(env=env, workdir=app_dir if app_dir else ".", port=8000, health_path=health, health_timeout_s=60,
                      python_version=python_version, requirements_files=requirements, writable_dirs=writable,
                      seeded_dirs=seeded)
        generated: Optional[LaunchSpec] = None
        if entry is not None:
            if entry.origin == "factory-call":
                attr, factory = entry.attr, False
            else:
                attr, factory = entry.attr, entry.factory
            base = C.safe_join(root, app_dir) or root
            modname, rel_paths = C.launcher_import(proj.index, entry.module.path, base)
            file_rel = posixpath.relpath(entry.module.rel, app_dir) if app_dir not in ("", ".") else entry.module.rel
            text = render_launcher(modname, file_rel, attr, factory, rel_paths)
            extra = dict(extra_files)
            extra[prefix + LAUNCHER_NAME] = text
            generated = LaunchSpec(command=["python", LAUNCHER_NAME, C.PORT_TOKEN], install_commands=list(install),
                                   extra_files=extra, **common)
        # the project's own command serves its main application object, not the one a finding's route needs
        native = self._native_launch(root, app_dir, proj.index, hints, flaskenv, entry, deps) if native_ok else None
        if native is not None:
            nenv = dict(env)
            nenv.update(native.env)
            primary = LaunchSpec(command=native.command, install_commands=list(install) + [list(c) for c in native.extra_install],
                                 extra_files=dict(extra_files), **{**common, "env": nenv})
            notes.append("launch: project-native %s command from %s" % (native.kind, native.source))
            return primary, ([generated] if generated is not None else []), notes
        if generated is not None:
            notes.append("launch: generated werkzeug launcher (%s)" % (LAUNCHER_NAME,))
            return generated, [], notes
        fallback_env = dict(env)
        fa = flaskenv.get("FLASK_APP")
        if fa:
            fallback_env["FLASK_APP"] = fa
        notes.append("launch: no application object found statically; falling back to `flask run` autodetection")
        spec = LaunchSpec(command=["python", "-m", "flask", "run", "--host", "0.0.0.0", "--port", C.PORT_TOKEN,
                                   "--no-reload", "--no-debugger"], install_commands=list(install),
                          extra_files=dict(extra_files), **{**common, "env": fallback_env})
        return spec, [], notes

    def _runtime_dirs(self, proj: FlaskProject, root: Path, app_dir: str,
                      databases: Sequence[Any]) -> Tuple[List[str], List[str]]:
        """Directories the app writes at runtime (see :func:`common.runtime_dirs`)."""
        found: List[str] = ["instance"]
        for mod in proj.modules.values():
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Assign):
                    keys: List[str] = []
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            keys.append(t.id)
                        elif isinstance(t, ast.Subscript):
                            k = proj.consts.evaluator(mod.path).eval_str(C.subscript_slice(t))
                            if k:
                                keys.append(k)
                    if any(re.search(r"(UPLOAD|MEDIA_ROOT|DATA_DIR|STORAGE)", k, re.I) for k in keys):
                        v = proj.consts.evaluator(mod.path).eval_str(node.value)
                        if v:
                            found.append(v)
        return C.runtime_dirs(root, app_dir, found, databases)

    # -- route resolution ------------------------------------------------------------------------
    @staticmethod
    def _norm_route_path(path: Optional[str]) -> str:
        p = (path or "").strip()
        if len(p) > 1:
            p = p.rstrip("/")
        return re.sub(r"<(?:[^<>:]*:)?([^<>]+)>", r"<\1>", p)

    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route whose handler contains the finding (or, failing that, whose helper function does).

        Score: containment of ``file:line`` in the handler span 100 (+20 when the enclosing function
        name matches), in a helper called by the handler 50 minus 5 per call depth; ties are broken by
        agreement with the descriptor's own ``entry.route`` (path +30, methods +10), registered
        blueprints +5, routes served by the chosen entry point +8 (-8 when served by another app
        object), then shortest path.  Without containment, an ``entry.route`` handler or path
        match is accepted (score 20)."""
        routes = app.routes
        if not routes:
            return None
        file_path = descriptor.file_path or (descriptor.sink.location.file if descriptor.sink else "")
        line = (descriptor.sink.location.line if descriptor.sink and descriptor.sink.location.line else 0) \
            or descriptor.line_number
        func = (descriptor.sink.function if descriptor.sink else None) or ""
        func_last = func.split(".")[-1] if func else ""
        entry_route = descriptor.entry.route if descriptor.entry else None
        entry_path = self._norm_route_path(entry_route.path) if entry_route and entry_route.path else ""
        scored: List[Tuple[float, RouteSpec]] = []
        for r in routes:
            score = 0.0
            if r.file and file_path and C.paths_match(r.file, file_path) and r.line and line \
                    and r.line <= line <= (r.end_line or r.line):
                score = 100.0
                if func and (r.handler_qualname == func or r.handler == func_last):
                    score += 20
            else:
                best = 0.0
                for helper in r.extras.get("helpers", []):
                    hf, _hq, hl, he, depth = helper
                    if file_path and line and C.paths_match(hf, file_path) and hl <= line <= he:
                        best = max(best, 50.0 - 5 * depth)
                score = best
            if score == 0 and entry_route is not None:
                handler_match = bool(entry_route.handler and r.handler == entry_route.handler and (
                    not entry_route.location or C.paths_match(r.file, entry_route.location.file)))
                path_match = bool(entry_path and self._norm_route_path(r.path) == entry_path)
                if handler_match or path_match:
                    score = 20.0
            if score <= 0:
                continue
            if entry_path:
                rp = self._norm_route_path(r.path)
                if rp == entry_path:
                    score += 30
                elif rp.endswith(entry_path):
                    score += 20
            if entry_route is not None and entry_route.methods and set(entry_route.methods) & set(r.methods):
                score += 10
            if r.extras.get("registered", True):
                score += 5
            if r.extras.get("served") is True:
                score += 8
            elif r.extras.get("served") is False:
                score -= 8
            scored.append((score, r))
        if not scored:
            return None
        scored.sort(key=lambda sr: (-sr[0], len(sr[1].path), sr[1].path, sr[1].methods))
        return scored[0][1]

    # -- request strategies ------------------------------------------------------------------------
    @staticmethod
    def _source_name(descriptor: FindingDescriptor) -> Optional[str]:
        src = descriptor.source
        if src is None:
            for spec in descriptor.required_inputs:
                if spec.role == "tainted":
                    return spec.name
            return None
        if src.name:
            return src.name
        m = re.search(r"\[\s*['\"]([^'\"]+)['\"]\s*\]|\.(?:get|getlist|pop)\(\s*['\"]([^'\"]+)['\"]", src.expression or "")
        if m:
            return m.group(1) or m.group(2)
        for spec in descriptor.required_inputs:
            if spec.role == "tainted":
                return spec.name
        return None

    def _tainted_name(self, route: RouteSpec, descriptor: FindingDescriptor, variant: str) -> str:
        want_loc = {"multipart": "form", "body": "body"}.get(variant, variant)
        name = self._source_name(descriptor)
        if name:
            if route.input(name) is not None:
                return name
            for p in route.params:
                if p.location == "json" and p.name.split("/")[-1] == name:
                    return p.name
            return name
        converters = route.extras.get("path_converters") or {}
        if variant == "path":
            for p in route.params:
                if p.location == "path" and C.path_param_accepts_text(
                        C.PathParam(p.name, converters.get(p.name, p.type_hint or "str"))):
                    return p.name
        for p in route.params:
            if p.location == want_loc or (variant == "multipart" and p.location in ("form", "file")):
                return p.name
        return "input"

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        """Ordered strategies: the one matching the finding's source kind first, then the other
        locations from which the handler reads the same input, filtered to what the route can take
        (body variants need POST/PUT/PATCH/DELETE; ``path`` needs a text-accepting converter)."""
        if is_socket_route(route):
            return ["socketio"]
        kind = descriptor.source.kind if descriptor.source else None
        name = self._source_name(descriptor)
        body_method = any(m in C.BODY_METHODS for m in route.methods) or not route.methods
        read_locs: List[str] = []
        if name:
            for p in route.params:
                if p.name == name or (p.location == "json" and p.name.split("/")[-1] == name):
                    read_locs.append(p.location)
            if name in route.extras.get("values_names", []):
                read_locs.extend(["query", "form"])
        loc_to_variant = {"query": "query", "form": "form", "json": "json", "header": "header", "cookie": "cookie",
                          "path": "path", "file": "multipart", "body": "body"}
        primary: List[str] = []
        if kind == "http-query":
            primary = ["query"]
        elif kind == "http-form":
            primary = ["multipart", "form"] if route.body_kind == "multipart" else ["form"]
        elif kind == "http-json":
            primary = ["json"]
        elif kind == "http-path":
            primary = ["path"]
        elif kind == "http-header":
            primary = ["header"]
        elif kind == "http-cookie":
            primary = ["cookie"]
        elif kind == "http-file":
            primary = ["multipart"]
        elif kind == "http-body":
            primary = ["json"] if route.body_kind == "json" else ["form"] if route.body_kind in ("form", "multipart") else ["body"]
        elif kind == "http-any":
            primary = ["query", "form"]
        ordered = list(primary)
        for loc in read_locs:
            v = loc_to_variant.get(loc)
            if v and v not in ordered:
                ordered.append(v)
        if not ordered:
            ordered = ["query"]
            if route.body_kind == "json":
                ordered.append("json")
            elif route.body_kind in ("form", "multipart"):
                ordered.append("form")
            elif route.body_kind == "raw":
                ordered.append("body")
            if any(p.location == "path" for p in route.params):
                ordered.append("path")
        converters = route.extras.get("path_converters") or {}
        out: List[str] = []
        for v in ordered:
            if v in ("form", "json", "multipart", "body") and not body_method:
                continue
            if v == "path":
                target = name if name and route.input(name, "path") is not None else None
                params = [p for p in route.params if p.location == "path" and (target is None or p.name == target)]
                if not any(C.path_param_accepts_text(C.PathParam(p.name, converters.get(p.name, p.type_hint or "str")))
                           for p in params):
                    continue
            if v not in out:
                out.append(v)
        return out

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """Carry ``value`` in the tainted input via ``variant``; siblings get benign values.

        See :func:`pyspector.verify.adapters.common.assemble_request`; a Socket.IO event route gets its event
        (:func:`pyspector.verify.adapters._socketio.socket_request`)."""
        if variant == "socketio" and is_socket_route(route):
            return socket_request(route, descriptor, value)
        if variant not in ("query", "form", "json", "path", "header", "cookie", "multipart", "body"):
            raise ValueError("unknown request variant %r" % (variant,))
        name = self._tainted_name(route, descriptor, variant)
        inputs: List[InputSpec] = list(route.params)
        known = {(p.name, p.location) for p in inputs}
        for extra in descriptor.required_inputs:
            if extra.role != "tainted" and (extra.name, extra.location) not in known:
                inputs.append(extra)
        expr = (descriptor.source.expression if descriptor.source else "") or ""
        return C.assemble_request(route, tainted_name=name, variant=variant, value=value, path_syntax="flask",
                                  inputs=inputs, tainted_is_filename="filename" in expr.lower())


ADAPTER = FlaskAdapter()
