"""Static project model of one FastAPI/Starlette application directory.

:class:`FastAPIProject` parses the Python files of an application directory with :mod:`ast` (nothing is
imported or executed) and reconstructs what the framework would serve:

* application objects (``FastAPI()``, ``Starlette()``, subclasses of them), routers (``APIRouter(prefix=...,
  dependencies=[...])``, ``Router(routes=[...])``), factories (``create_app()``, ``get_application()``,
  functions that build and return an application) and module-level ``app = create_app()``;
* route registration: ``@app.get/post/put/delete/patch/head/options`` and ``api_route`` (+ router
  equivalents), ``add_api_route``, ``add_route``, legacy ``@app.route``, call-form ``app.get(path)(fn)``,
  Starlette route tables (``Route``/``APIRoute``/``Mount`` lists, also held in variables defined in other
  modules), ``HTTPEndpoint`` classes (one route per HTTP-method handler);
* composition across files: ``include_router(router, prefix=..., dependencies=[...])`` (FastAPI's literal
  prefix concatenation ``parent prefix + include prefix + router prefix + path``), nested routers,
  ``mount`` / ``Mount`` of sub-applications and route tables (Starlette mounts strip a trailing ``/``),
  routers passed to functions (``register_routes(app)``), the same router included twice, loops over
  router tuples, prefixes given as constants imported from other modules, ``settings.API_PREFIX`` style
  pydantic settings defaults and f-strings of those;
* authentication hints: dependencies of the route, its router, ``include_router`` and the application,
  security schemes, ``@requires(...)``-style decorators and ``@app.middleware("http")`` guards.

Invariants: no repository code is imported or executed; every path in the result is POSIX and project
relative; understanding failures degrade to "not discovered" instead of raising; output order is
deterministic.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._fastapi_handler import HandlerAnalyzer, is_auth_decorator
from pyspector.verify.adapters._fastapi_model import (
    APP_SYMBOLS,
    FACTORY_NAME,
    HTTP_VERBS,
    PARAM_MARKERS,
    ROUTER_SYMBOLS,
    AsgiObj,
    ClassData,
    DepRef,
    EntryCandidate,
    Event,
    Guard,
    HandlerInfo,
    ModuleScan,
    ObjKey,
    RawRoute,
    Registration,
    all_args,
    framework_symbol,
    scope_chain,
    source_text,
)
from pyspector.verify.adapters.base import RouteSpec

UNKNOWN = C.UNKNOWN
_STAR_NAMES = (set(APP_SYMBOLS) | set(ROUTER_SYMBOLS) | set(PARAM_MARKERS)
               | {"UploadFile", "Request", "Response", "BackgroundTasks", "HTTPException", "WebSocket", "Route",
                  "Mount", "APIRoute", "StaticFiles", "JSONResponse"})
_CALL_ATTRS = frozenset({"include_router", "add_api_route", "add_route", "mount", "add_middleware", "route",
                         "api_route", "add_api_websocket_route"} | set(HTTP_VERBS))
_ENDPOINT_METHODS = tuple(v.upper() for v in HTTP_VERBS)
_MIDDLEWARE_NOTES = {"HTTPSRedirectMiddleware": "https-redirect-middleware: plain-HTTP requests are redirected",
                     "TrustedHostMiddleware": "trusted-host-middleware: requests to unlisted hosts are rejected"}


@dataclass
class MountPoint:
    """One way a router/app's own routes are reachable: literal path prefix, whether it is registered
    with a root application, that root, and the dependencies accumulated along the chain."""

    prefix: str
    registered: bool
    root: ObjKey
    unknown: bool
    deps: List[DepRef] = field(default_factory=list)


class FastAPIProject:
    """Static model of one application directory (see module docstring)."""

    MAX_FILES = 8000

    def __init__(self, project_root: Path, app_dir: str = ".") -> None:
        self.root = Path(project_root).resolve()
        self.app_dir = app_dir
        self.base = C.safe_join(self.root, app_dir) or self.root
        self.index = C.ModuleIndex(self.root, app_dir)
        self.consts = C.ProjectConsts(self.index)
        self.modules: Dict[str, ModuleScan] = {}
        self.objects: Dict[ObjKey, AsgiObj] = {}
        self.aliases: Dict[ObjKey, ObjKey] = {}
        self.raw_routes: List[RawRoute] = []
        self.registrations: List[Registration] = []
        self.guards: List[Guard] = []
        self.notes: List[str] = []
        self.route_counts: Dict[ObjKey, int] = {}
        self.uvicorn_targets: List[Tuple[str, str, bool]] = []      # (module, attribute, factory)
        self.uses_multipart = False
        self.static_dirs: List[Tuple[str, str]] = []                # (file, directory literal) of StaticFiles(...)
        self._pending: List[ModuleScan] = []
        self.files = [p for p in C.iter_python_files(self.base, limit=self.MAX_FILES)]
        self.analyzer = HandlerAnalyzer(self)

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

    @staticmethod
    def looks_relevant(text: str) -> bool:
        low = text.lower()
        return any(token in low for token in ("fastapi", "starlette", "uvicorn", "apirouter", "include_router"))

    def load_all(self) -> None:
        for path in self.files:
            text = C.read_text(path)
            if text is not None and self.looks_relevant(text):
                self.module(path)
        while self._pending:
            self._process_events(self._pending.pop(0))

    # -- phase 1: symbols ------------------------------------------------------------------------
    def _scan_symbols(self, mod: ModuleScan) -> None:
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                if any(a.name.split(".")[0] in ("fastapi", "starlette") for a in node.names):
                    mod.has_import = True
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0 \
                    and node.module.split(".")[0] in ("fastapi", "starlette"):
                mod.has_import = True
                if any(a.name == "*" for a in node.names):
                    mod.star |= _STAR_NAMES
        for fi in C.iter_functions(mod.tree):
            mod.funcs[fi.qualname] = fi
            mod.params[fi.qualname] = {a.arg for a in all_args(fi.node)}

        def collect(body: Sequence[ast.stmt], prefix: str) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    qual = prefix + node.name
                    mod.classes[qual] = ClassData(file=mod.rel, path=mod.path, node=node, qualname=qual,
                                                  bases=[C.dotted_name(b) or "" for b in node.bases])
                    collect(node.body, qual + ".")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    collect(node.body, prefix + node.name + ".")

        collect(mod.tree.body, "")
        for _ in range(3):                                      # subclasses of subclasses
            changed = False
            for qual, cd in mod.classes.items():
                if "." in qual or qual in mod.subclasses:
                    continue
                for base in cd.node.bases:
                    sym = framework_symbol(mod, "", base)
                    if sym in APP_SYMBOLS or sym in ROUTER_SYMBOLS:
                        mod.subclasses[qual] = str(sym)
                        changed = True
                        break
            if not changed:
                break
        self._walk(mod, mod.tree.body, "", {})
        for name, fi in mod.funcs.items():
            if "." not in name:
                mod.top[name] = ("func", fi)
        for name, cd in mod.classes.items():
            if "." not in name:
                mod.top[name] = ("class", cd)
        for name, node in C.module_level_assignments(mod.tree).items():
            mod.top.setdefault(name, ("value", node))
        for (scope, name), obj in mod.symbols.items():
            if scope == "":
                mod.top[name] = ("obj", obj.key)

    def _creation_kind(self, mod: ModuleScan, scope: str, call: ast.Call) -> Optional[Tuple[str, str, str]]:
        """``(kind, framework, symbol)`` when ``call`` constructs an application/router."""
        sym = framework_symbol(mod, scope, call.func)
        if sym in APP_SYMBOLS:
            return ("app", APP_SYMBOLS[str(sym)], str(sym))
        if sym in ROUTER_SYMBOLS:
            return ("router", ROUTER_SYMBOLS[str(sym)], str(sym))
        if sym is None and isinstance(call.func, ast.Name) and call.func.id in mod.subclasses:
            sub = mod.subclasses[call.func.id]
            if sub in APP_SYMBOLS:
                return ("app", APP_SYMBOLS[sub], sub)
            return ("router", ROUTER_SYMBOLS[sub], sub)
        return None

    def _define(self, mod: ModuleScan, scope: str, name: str, created: Tuple[str, str, str], call: ast.Call,
                line: int, synthetic: bool = False) -> AsgiObj:
        kind, framework, symbol = created
        key: ObjKey = (mod.rel, scope, name)
        obj = AsgiObj(key=key, kind=kind, name=name, line=line, framework=framework, synthetic=synthetic)
        prefix_node = C.call_arg(call, None, "prefix")
        if prefix_node is not None:
            value = self.const(mod, prefix_node)
            if isinstance(value, str):
                obj.prefix = value
            elif value is not None:
                obj.prefix_unknown = True
        deps_node = C.call_arg(call, None, "dependencies")
        if isinstance(deps_node, (ast.List, ast.Tuple)):
            obj.deps = [DepRef(mod=mod, scope=scope, node=e, origin=kind) for e in deps_node.elts]
        if kind == "app" and framework == "fastapi":
            url_node = C.call_arg(call, None, "openapi_url")
            if url_node is not None:
                url = self.const(mod, url_node)
                obj.openapi_url = url if isinstance(url, str) and url.startswith("/") else (
                    None if url is None else "")
        mod.symbols[(scope, name)] = obj
        self.objects[key] = obj
        routes_node = C.call_arg(call, None, "routes")
        if routes_node is None and symbol == "Router" and call.args:
            routes_node = call.args[0]
        if routes_node is not None:
            mod.events.append(Event("table", call, scope, owner=key, routes=routes_node))
        return obj

    def _walk(self, mod: ModuleScan, body: Sequence[ast.stmt], scope: str, loops: Dict[str, List[ast.expr]]) -> None:
        for node in body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(value, ast.Call):
                    created = self._creation_kind(mod, scope, value)
                    for t in targets:
                        if isinstance(t, ast.Name):
                            if created:
                                self._define(mod, scope, t.id, created, value, node.lineno)
                            elif scope == "" and C.dotted_name(value.func):
                                mod.factory_calls.append((t.id, value.func, node.lineno))
                    self._maybe_event(mod, value, scope, loops)
            elif isinstance(node, ast.Expr):
                inner = node.value.value if isinstance(node.value, ast.Await) else node.value
                if isinstance(inner, ast.Call):
                    self._maybe_event(mod, inner, scope, loops)
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
                created = self._creation_kind(mod, scope, node.value)
                if created:
                    self._define(mod, scope, "__returned_app__", created, node.value, node.lineno)
                else:
                    self._maybe_event(mod, node.value, scope, loops)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = (scope + "." if scope else "") + node.name
                mod.events.append(Event("decorated", node, scope, dict(loops), mod.funcs.get(qual)))
                inner_imports = self.index.imports_in(mod.path, node.body)
                if inner_imports:
                    mod.scope_imports.setdefault(qual, {}).update(inner_imports)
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

    def _maybe_event(self, mod: ModuleScan, call: ast.Call, scope: str, loops: Dict[str, List[ast.expr]]) -> None:
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in _CALL_ATTRS:
            mod.events.append(Event("call", call, scope, dict(loops)))
        elif isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in _CALL_ATTRS:
            mod.events.append(Event("call", call, scope, dict(loops)))        # app.get('/x')(handler)
        elif isinstance(func, (ast.Name, ast.Attribute)):
            mod.events.append(Event("call", call, scope, dict(loops)))        # register_routes(app), uvicorn.run(...)

    # -- constants ---------------------------------------------------------------------------------
    def const(self, mod: ModuleScan, node: Optional[ast.AST], _depth: int = 0) -> Any:
        """Constant value of ``node``: :class:`SafeEval` first, then ``settings.X`` defaults of
        project settings classes and f-strings / concatenations of those; ``UNKNOWN`` otherwise."""
        if node is None:
            return UNKNOWN
        value = self.consts.evaluator(mod.path).eval(node)
        if value is not UNKNOWN or _depth > 3:
            return value
        if isinstance(node, ast.Attribute):
            return self._attr_const(mod, node, _depth)
        if isinstance(node, ast.JoinedStr):
            parts: List[str] = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.append(str(part.value))
                elif isinstance(part, ast.FormattedValue):
                    inner = self.const(mod, part.value, _depth + 1)
                    if inner is UNKNOWN:
                        return UNKNOWN
                    parts.append(str(inner))
                else:
                    return UNKNOWN
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.const(mod, node.left, _depth + 1), self.const(mod, node.right, _depth + 1)
            if isinstance(left, str) and isinstance(right, str):
                return left + right
        return UNKNOWN

    def _attr_const(self, mod: ModuleScan, node: ast.Attribute, depth: int) -> Any:
        """``settings.API_V1_STR``: ``settings = Settings()`` -> the class-level default of ``API_V1_STR``."""
        if not isinstance(node.value, ast.Name):
            return UNKNOWN
        for tmod, kind, data in self.resolve_symbols(mod, "", node.value):
            if kind == "value" and isinstance(data, ast.Call):
                for cmod, ckind, cdata in self.resolve_symbols(tmod, "", data.func):
                    if ckind == "class":
                        found = self._class_default(cmod, cdata, node.attr, 0)
                        if found is not None:
                            return self.const(found[0], found[1], depth + 1)
            elif kind == "class":
                found = self._class_default(tmod, data, node.attr, 0)
                if found is not None:
                    return self.const(found[0], found[1], depth + 1)
        return UNKNOWN

    def _class_default(self, cmod: ModuleScan, cd: ClassData, name: str, depth: int
                       ) -> Optional[Tuple[ModuleScan, ast.AST]]:
        for stmt in cd.node.body:
            value: Optional[ast.AST] = None
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                value = stmt.value
            if value is None:
                continue
            if isinstance(value, ast.Call) and (C.dotted_name(value.func) or "").split(".")[-1] in ("Field", "field"):
                inner = C.call_arg(value, 0, "default")
                if inner is None:
                    return None
                value = inner
            return (cmod, value)
        if depth < 4:
            for base in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        found = self._class_default(bmod, data, name, depth + 1)
                        if found is not None:
                            return found
        return None

    # -- symbol resolution ---------------------------------------------------------------------------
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
            self.objects[key] = AsgiObj(key=key, kind="param", name=name, line=fi.line if fi else 0)
        return key

    def resolve_symbols(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST],
                        loops: Optional[Dict[str, List[ast.expr]]] = None, _depth: int = 0
                        ) -> List[Tuple[ModuleScan, str, Any]]:
        """What ``expr`` (a name or attribute chain) denotes: ``(module, kind, data)`` with kind ``obj``
        (:data:`ObjKey`), ``func`` (FuncInfo), ``class`` (ClassData), ``module`` (Path) or ``value`` (the
        module-level assigned expression)."""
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
        for sc in scope_chain(scope):
            if sc and head in mod.params.get(sc, set()) and sc in mod.funcs and (sc, head) not in mod.symbols:
                return [(mod, "obj", self._param_obj(mod, sc, head))] if len(parts) == 1 else []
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
        """Application/router objects ``expr`` denotes (``app.router`` is the application itself)."""
        keys: List[ObjKey] = []
        for _m, kind, data in self.resolve_symbols(mod, scope, expr, loops):
            if kind == "obj" and data not in keys:
                keys.append(data)
        if not keys and isinstance(expr, ast.Attribute) and expr.attr == "router":
            return self.owners(mod, scope, expr.value, loops)
        return keys

    def canon(self, key: ObjKey) -> ObjKey:
        seen: Set[ObjKey] = set()
        while key in self.aliases and key not in seen:
            seen.add(key)
            key = self.aliases[key]
        return key

    # -- phase 2: events -----------------------------------------------------------------------------
    def _process_events(self, mod: ModuleScan) -> None:
        if mod.processed:
            return
        mod.processed = True
        for ev in list(mod.events):
            if ev.kind == "decorated":
                self._process_decorated(mod, ev)
            elif ev.kind == "table":
                self._process_table(mod, ev)
            else:
                self._process_call(mod, ev)

    def _path_of(self, mod: ModuleScan, call: Optional[ast.Call], index: int = 0, keyword: str = "path") -> Optional[str]:
        if call is None:
            return None
        node = C.call_arg(call, index, keyword)
        value = self.const(mod, node) if node is not None else UNKNOWN
        return value if isinstance(value, str) else None

    def _methods_of(self, mod: ModuleScan, call: Optional[ast.Call], default: Sequence[str]) -> List[str]:
        if call is None:
            return list(default)
        node = C.call_arg(call, None, "methods")
        if node is None:
            return list(default)
        methods = [m.upper() for m in C.literal_str_list(self.consts.evaluator(mod.path).eval(node))]
        return list(dict.fromkeys(methods)) or list(default)

    def _deps_of(self, mod: ModuleScan, scope: str, call: Optional[ast.Call], origin: str) -> List[DepRef]:
        if call is None:
            return []
        node = C.call_arg(call, None, "dependencies")
        if isinstance(node, (ast.List, ast.Tuple)):
            return [DepRef(mod=mod, scope=scope, node=e, origin=origin) for e in node.elts]
        return []

    def _process_decorated(self, mod: ModuleScan, ev: Event) -> None:
        node: Any = ev.node
        fi = ev.func
        if fi is None:
            return
        routes: List[Tuple[List[ObjKey], str, List[str], str, List[DepRef]]] = []
        other: List[str] = []
        auth_decorators: List[str] = []
        guards: List[List[ObjKey]] = []
        for dec in node.decorator_list:
            dotted, call = C.decorator_parts(dec)
            recv = dec.func.value if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) else (
                dec.value if isinstance(dec, ast.Attribute) else None)
            attr = dotted.rsplit(".", 1)[1] if dotted and "." in dotted else None
            handled = False
            if recv is not None and attr is not None and (attr in HTTP_VERBS or attr in ("api_route", "route", "middleware")):
                owners = self.owners(mod, ev.scope, recv, ev.loops)
                if owners:
                    handled = True
                    if attr == "middleware":
                        guards.append(owners)
                    else:
                        path = self._path_of(mod, call)
                        if path is None:
                            continue
                        if attr in HTTP_VERBS:
                            methods, style = [attr.upper()], "fastapi"
                        elif attr == "api_route":
                            methods, style = self._methods_of(mod, call, ["GET"]), "fastapi"
                        else:
                            methods, style = self._methods_of(mod, call, ["GET"]), "starlette"
                        routes.append((owners, path, methods, style, self._deps_of(mod, ev.scope, call, "decorator")))
            if not handled:
                text = source_text(mod, dec)
                other.append(text)
                if dotted and is_auth_decorator(dotted):
                    auth_decorators.append(text)
        if guards:
            evidence = self.analyzer.body_auth_evidence(mod, fi)
            for owners in guards:
                for owner in owners:
                    self.guards.append(Guard(owner=owner, evidence=evidence or "", is_auth=bool(evidence)))
        for owners, path, methods, style, deps in routes:
            for owner in owners:
                self.raw_routes.append(RawRoute(owner=owner, path=path, methods=list(methods), module=mod, func=fi,
                                                line=node.lineno, style=style, via="decorator",
                                                decorators=other + [d for d in auth_decorators if d not in other],
                                                deps=list(deps), name=fi.name))

    def _endpoint_targets(self, mod: ModuleScan, scope: str, node: Optional[ast.AST],
                          loops: Optional[Dict[str, List[ast.expr]]] = None) -> List[Tuple[ModuleScan, str, Any]]:
        if node is None:
            return []
        return [t for t in self.resolve_symbols(mod, scope, node, loops) if t[1] in ("func", "class")]

    def _register_endpoint(self, mod: ModuleScan, scope: str, owners: List[ObjKey], path: str, methods: List[str],
                           explicit_methods: bool, endpoint: Optional[ast.AST], style: str, via: str, line: int,
                           deps: List[DepRef], loops: Optional[Dict[str, List[ast.expr]]]) -> None:
        for emod, kind, data in self._endpoint_targets(mod, scope, endpoint, loops):
            if kind == "func":
                decos = [source_text(emod, d) for d in data.node.decorator_list
                         if is_auth_decorator(C.decorator_parts(d)[0] or "")]
                for owner in owners:
                    self.raw_routes.append(RawRoute(owner=owner, path=path, methods=list(methods), module=emod,
                                                    func=data, line=line, style=style, via=via, decorators=decos,
                                                    deps=list(deps), name=data.name))
                continue
            for hmod, fi, hmethods, cls_name, cls_decos in self.class_handlers(emod, data):
                use = [m for m in hmethods if m in methods] if explicit_methods else hmethods
                if not use:
                    continue
                for owner in owners:
                    self.raw_routes.append(RawRoute(owner=owner, path=path, methods=use, module=hmod, func=fi,
                                                    line=line, style="starlette", via="endpoint-class",
                                                    class_name=cls_name, decorators=list(cls_decos),
                                                    deps=list(deps), name=fi.name))

    def class_handlers(self, cmod: ModuleScan, cd: ClassData, _depth: int = 0
                       ) -> List[Tuple[ModuleScan, C.FuncInfo, List[str], str, List[str]]]:
        """``(module, function, [METHOD], class name, decorator texts)`` per HTTP handler of an endpoint class."""
        found: Dict[str, Tuple[ModuleScan, C.FuncInfo]] = {}
        if _depth < 5:
            for base in cd.node.bases:
                for bmod, kind, data in self.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        for _m, fi, ms, _c, _d in self.class_handlers(bmod, data, _depth + 1):
                            found[ms[0]] = (_m, fi)
        for stmt in cd.node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.upper() in _ENDPOINT_METHODS:
                fi = cmod.funcs.get(cd.qualname + "." + stmt.name)
                if fi is not None:
                    found[stmt.name.upper()] = (cmod, fi)
        decos = [source_text(cmod, d) for d in cd.node.decorator_list]
        out: List[Tuple[ModuleScan, C.FuncInfo, List[str], str, List[str]]] = []
        for method in _ENDPOINT_METHODS:
            if method in found:
                hmod, fi = found[method]
                methods = [method] + (["HEAD"] if method == "GET" else [])
                out.append((hmod, fi, methods, cd.node.name, decos))
        return out

    def _process_call(self, mod: ModuleScan, ev: Event) -> None:
        call: ast.Call = ev.node  # type: ignore[assignment]
        func = call.func
        scope = ev.scope
        if isinstance(func, ast.Attribute):
            attr = func.attr
            if attr == "include_router":
                owners = self.owners(mod, scope, func.value, ev.loops)
                child_expr = C.call_arg(call, 0, "router")
                children = self.owners(mod, scope, child_expr, ev.loops)
                prefix, unknown = self._prefix_kw(mod, call)
                deps = self._deps_of(mod, scope, call, "include_router")
                for owner in owners:
                    for child in children:
                        if owner != child:
                            self.registrations.append(Registration(parent=owner, child=child, prefix=prefix,
                                                                   line=call.lineno, file=mod.rel, kind="include",
                                                                   prefix_unknown=unknown, deps=deps))
                return
            if attr == "mount":
                owners = self.owners(mod, scope, func.value, ev.loops)
                path = self._path_of(mod, call)
                child_expr = C.call_arg(call, 1, "app")
                if owners and path is not None and child_expr is not None:
                    self._register_mount(mod, scope, owners, path, child_expr, call.lineno, ev.loops)
                return
            if attr in ("add_api_route", "add_route"):
                owners = self.owners(mod, scope, func.value, ev.loops)
                path = self._path_of(mod, call)
                if owners and path is not None:
                    endpoint = C.call_arg(call, 1, "endpoint" if attr == "add_api_route" else "route")
                    if endpoint is None:
                        endpoint = C.call_arg(call, None, "route") or C.call_arg(call, None, "endpoint")
                    explicit = C.call_arg(call, None, "methods") is not None
                    if attr == "add_api_route":
                        methods, style = self._methods_of(mod, call, ["GET"]), "fastapi"
                    else:
                        methods = self._methods_of(mod, call, ["GET"])
                        if "GET" in methods and "HEAD" not in methods:
                            methods = methods + ["HEAD"]
                        style = "starlette"
                    self._register_endpoint(mod, scope, owners, path, methods, explicit, endpoint, style, attr,
                                            call.lineno, self._deps_of(mod, scope, call, attr), ev.loops)
                return
            if attr == "add_middleware":
                owners = self.owners(mod, scope, func.value, ev.loops)
                if owners and call.args:
                    self._register_middleware(mod, scope, owners, call.args[0], ev.loops)
                return
            if attr == "run" and (C.dotted_name(func) or "") == "uvicorn.run":
                self._note_uvicorn_run(mod, call)
                return
        if isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in _CALL_ATTRS:
            owners = self.owners(mod, scope, func.func.value, ev.loops)
            attr = func.func.attr
            if owners and call.args and (attr in HTTP_VERBS or attr in ("api_route", "route")):
                path = self._path_of(mod, func)
                if path is None:
                    return
                if attr in HTTP_VERBS:
                    methods, style = [attr.upper()], "fastapi"
                elif attr == "api_route":
                    methods, style = self._methods_of(mod, func, ["GET"]), "fastapi"
                else:
                    methods, style = self._methods_of(mod, func, ["GET"]), "starlette"
                self._register_endpoint(mod, scope, owners, path, methods, True, call.args[0], style, "decorator",
                                        call.lineno, self._deps_of(mod, scope, func, "decorator"), ev.loops)
            return

    def _prefix_kw(self, mod: ModuleScan, call: ast.Call) -> Tuple[str, bool]:
        node = C.call_arg(call, None, "prefix")
        if node is None:
            return "", False
        value = self.const(mod, node)
        if isinstance(value, str):
            return value, False
        return "", value is not None

    def _register_mount(self, mod: ModuleScan, scope: str, owners: List[ObjKey], path: str, child_expr: ast.AST,
                        line: int, loops: Optional[Dict[str, List[ast.expr]]]) -> None:
        sym = framework_symbol(mod, scope, child_expr.func) if isinstance(child_expr, ast.Call) else None
        if sym == "StaticFiles":
            self._note_static(mod, scope, child_expr)  # type: ignore[arg-type]
            return
        for child in self.owners(mod, scope, child_expr, loops):
            for owner in owners:
                if owner != child:
                    self.registrations.append(Registration(parent=owner, child=child, prefix=path.rstrip("/"),
                                                           line=line, file=mod.rel, kind="mount"))

    def _note_static(self, mod: ModuleScan, scope: str, call: ast.Call) -> None:
        node = C.call_arg(call, 0, "directory")
        value = self.const(mod, node) if node is not None else UNKNOWN
        check = C.call_arg(call, None, "check_dir")
        if isinstance(value, str) and not (isinstance(check, ast.Constant) and check.value is False):
            self.static_dirs.append((mod.rel, value))

    def _register_middleware(self, mod: ModuleScan, scope: str, owners: List[ObjKey], cls_expr: ast.AST,
                             loops: Optional[Dict[str, List[ast.expr]]]) -> None:
        sym = framework_symbol(mod, scope, cls_expr)
        if sym in _MIDDLEWARE_NOTES and _MIDDLEWARE_NOTES[sym] not in self.notes:
            self.notes.append(_MIDDLEWARE_NOTES[sym])
        for cmod, kind, data in self.resolve_symbols(mod, scope, cls_expr, loops):
            if kind != "class":
                continue
            fi = cmod.funcs.get(data.qualname + ".dispatch")
            if fi is None:
                continue
            evidence = self.analyzer.body_auth_evidence(cmod, fi)
            for owner in owners:
                self.guards.append(Guard(owner=owner, evidence=evidence or "", is_auth=bool(evidence)))

    def _note_uvicorn_run(self, mod: ModuleScan, call: ast.Call) -> None:
        target = C.call_arg(call, 0, "app")
        factory = C.call_arg(call, None, "factory")
        is_factory = isinstance(factory, ast.Constant) and factory.value is True
        modname = self.index.module_name(mod.path) or ""
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            m, _, attr = target.value.partition(":")
            if m and attr:
                self.uvicorn_targets.append((m, attr.rstrip("()"), is_factory or attr.endswith("()")))
        elif isinstance(target, ast.Name) and modname:
            self.uvicorn_targets.append((modname, target.id, False))

    # -- route tables ---------------------------------------------------------------------------------
    def _table_items(self, mod: ModuleScan, scope: str, expr: Optional[ast.AST], depth: int = 0
                     ) -> List[Tuple[ModuleScan, str, ast.expr]]:
        """The element expressions of a route-list expression (lists/tuples, ``+``, ``*splat``, names)."""
        if expr is None or depth > 5:
            return []
        if isinstance(expr, (ast.List, ast.Tuple)):
            out: List[Tuple[ModuleScan, str, ast.expr]] = []
            for elt in expr.elts:
                if isinstance(elt, ast.Starred):
                    out.extend(self._table_items(mod, scope, elt.value, depth + 1))
                else:
                    out.append((mod, scope, elt))
            return out
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return self._table_items(mod, scope, expr.left, depth + 1) + self._table_items(mod, scope, expr.right, depth + 1)
        if isinstance(expr, (ast.Name, ast.Attribute)):
            out = []
            for tmod, kind, data in self.resolve_symbols(mod, scope, expr):
                if kind == "value" and isinstance(data, ast.AST):
                    out.extend(self._table_items(tmod, "", data, depth + 1))
            return out
        return []

    def _process_table(self, mod: ModuleScan, ev: Event) -> None:
        if ev.owner is None:
            return
        self._table(mod, ev.scope, ev.owner, ev.routes)

    def _table(self, mod: ModuleScan, scope: str, owner: ObjKey, routes: Optional[ast.AST]) -> None:
        for emod, escope, item in self._table_items(mod, scope, routes):
            if not isinstance(item, ast.Call):
                continue
            sym = framework_symbol(emod, escope, item.func)
            if sym in ("Route", "APIRoute"):
                path = self._path_of(emod, item)
                if path is None:
                    continue
                endpoint = C.call_arg(item, 1, "endpoint")
                explicit = C.call_arg(item, None, "methods") is not None
                methods = self._methods_of(emod, item, ["GET"])
                if sym == "Route" and "GET" in methods and "HEAD" not in methods:
                    methods = methods + ["HEAD"]
                style = "starlette" if sym == "Route" else "fastapi"
                self._register_endpoint(emod, escope, [owner], path, methods, explicit, endpoint, style, "table",
                                        item.lineno, self._deps_of(emod, escope, item, "route"), None)
            elif sym == "Mount":
                path = self._path_of(emod, item)
                if path is None:
                    continue
                routes_node = C.call_arg(item, None, "routes")
                child_expr = C.call_arg(item, 1, "app")
                if routes_node is not None:
                    key: ObjKey = (emod.rel, escope, "<mount:%d:%d>" % (item.lineno, item.col_offset))
                    obj = AsgiObj(key=key, kind="router", name="<mount>", line=item.lineno, framework="starlette",
                                  synthetic=True)
                    self.objects[key] = obj
                    self.registrations.append(Registration(parent=owner, child=key, prefix=path.rstrip("/"),
                                                           line=item.lineno, file=emod.rel, kind="mount"))
                    self._table(emod, escope, key, routes_node)
                elif child_expr is not None:
                    self._register_mount(emod, escope, [owner], path, child_expr, item.lineno, None)

    # -- app/router objects passed as function arguments --------------------------------------------------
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
                        arg_names = [a.arg for a in all_args(data.node)]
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

    # -- expansion into route specs -----------------------------------------------------------------------
    def mounts_for(self, key: ObjKey, _stack: Tuple[ObjKey, ...] = ()) -> List[MountPoint]:
        """Every way the routes defined on ``key`` are reachable (see :class:`MountPoint`)."""
        key = self.canon(key)
        obj = self.objects.get(key)
        if obj is None or key in _stack:
            return []
        regs = [r for r in self.registrations if self.canon(r.child) == key]
        own_deps = list(obj.deps)
        if obj.kind == "param" or (obj.kind == "app" and not regs):
            return [MountPoint("", True, key, False, own_deps)]
        if not regs:
            return [MountPoint(obj.prefix, False, key, obj.prefix_unknown, own_deps)]
        out: List[MountPoint] = []
        seen: Set[Tuple[str, ObjKey]] = set()
        for r in regs:
            for pm in self.mounts_for(self.canon(r.parent), _stack + (key,)):
                point = MountPoint(pm.prefix + r.prefix + obj.prefix, pm.registered, pm.root,
                                   pm.unknown or r.prefix_unknown or obj.prefix_unknown,
                                   pm.deps + r.deps + own_deps)
                if (point.prefix, point.root) not in seen:
                    seen.add((point.prefix, point.root))
                    out.append(point)
            if len(out) > 16:
                break
        return out

    def ancestors(self, key: ObjKey) -> Set[ObjKey]:
        """``key`` and every object that (transitively) includes/mounts it."""
        found: Set[ObjKey] = set()
        stack = [self.canon(key)]
        while stack:
            cur = stack.pop()
            if cur in found:
                continue
            found.add(cur)
            for r in self.registrations:
                if self.canon(r.child) == cur:
                    stack.append(self.canon(r.parent))
        return found

    def build_routes(self, auth_libs_present: bool = True) -> List[RouteSpec]:
        """Expand raw registrations into :class:`RouteSpec` entries (all prefixes applied)."""
        self.route_counts = {}
        out: List[RouteSpec] = []
        seen: Set[Tuple[str, Tuple[str, ...], str, str]] = set()
        for rr in self.raw_routes:
            owner = self.canon(rr.owner)
            mounts = self.mounts_for(owner)
            if not mounts:
                continue
            for mp in mounts:
                path = mp.prefix + rr.path
                methods = list(dict.fromkeys(rr.methods))
                key = (path, tuple(methods), rr.module.rel, rr.func.qualname)
                if key in seen:
                    continue
                seen.add(key)
                path_names = [p.name for p in C.parse_path_params(path, "starlette")]
                handler = self.analyzer.analyze(rr.module, rr.func, rr.style, path_names,
                                                skip_first=bool(rr.func.class_name), extra_deps=list(rr.deps) + list(mp.deps))
                out.append(self._route_spec(rr, mp, path, methods, path_names, handler, auth_libs_present))
        out.sort(key=lambda r: (r.file or "", r.line or 0, r.path, r.methods))
        return out

    def _route_spec(self, rr: RawRoute, mp: MountPoint, path: str, methods: List[str], path_names: List[str],
                    handler: HandlerInfo, auth_libs_present: bool) -> RouteSpec:
        params: List[InputSpec] = []
        converters: Dict[str, str] = {}
        by_name = {s.name: s for s in handler.inputs if s.location == "path"}
        for pp in C.parse_path_params(path, "starlette"):
            conv = pp.converter
            typed = handler.path_types.get(pp.name)
            if typed and conv in ("str", ""):
                conv = typed
            converters[pp.name] = conv
            declared = by_name.get(pp.name)
            hint = typed or ("path" if conv == "path" else conv)
            if hint.startswith("any(") or hint in ("", "str"):
                hint = "str"
            params.append(InputSpec(name=pp.name, location="path", required=True,
                                    type_hint=declared.type_hint if declared and declared.type_hint not in (None, "str")
                                    else hint))
        declared_path = {p.name for p in params}
        for spec in handler.inputs:
            if spec.location == "path" and spec.name in declared_path:
                continue
            params.append(InputSpec(name=spec.name, location=spec.location, required=spec.required,
                                    type_hint=spec.type_hint, role=spec.role, default=spec.default))
        locs = {p.location for p in params}
        if handler.has_body_template or handler.uses_json or "json" in locs:
            body_kind = "json"
        elif handler.uses_files or "file" in locs:
            body_kind = "multipart"
        elif handler.uses_form or "form" in locs:
            body_kind = "form"
        elif handler.uses_raw_body:
            body_kind = "raw"
        else:
            body_kind = "none"
        evidence = self._auth_evidence(rr, mp, handler)
        has_deps = bool(handler.dependency_texts) or bool(handler.auth_optional)
        if evidence:
            auth: Optional[bool] = True
        elif not auth_libs_present and not has_deps and not rr.decorators:
            auth = False
        else:
            auth = None
        helpers = [[f, q, l, e, d] for (f, q, l, e, d) in handler.reachable if d > 0]
        extras: Dict[str, Any] = {
            "rule": rr.path, "via": rr.via, "style": rr.style, "path_converters": converters,
            "path_restricted": dict(handler.restricted_path), "auth_evidence": evidence,
            "auth_optional": list(handler.auth_optional), "decorators": list(rr.decorators),
            "dependencies": list(dict.fromkeys(handler.dependency_texts)), "param_aliases": dict(handler.aliases),
            "registered": mp.registered, "root_app": mp.root[2], "root_scope": mp.root[1], "root_file": mp.root[0],
            "helpers": helpers, "registration_line": rr.line,
        }
        if handler.has_body_template:
            extras["body_template"] = handler.body_template
            extras["body_required"] = handler.body_required
            if handler.body_scalar is not None:
                extras["body_scalar"] = handler.body_scalar
        if handler.model_params:
            extras["model_params"] = {k: list(v) for k, v in handler.model_params.items()}
            extras["model_attrs"] = dict(handler.model_attrs)
        if handler.choices:
            extras["choices"] = dict(handler.choices)
        if rr.class_name:
            extras["class"] = rr.class_name
        if mp.unknown:
            extras["prefix_unknown"] = True
        self.route_counts[mp.root] = self.route_counts.get(mp.root, 0) + 1
        return RouteSpec(path=path, methods=methods, handler=rr.func.name, handler_qualname=rr.func.qualname,
                         file=rr.module.rel, line=rr.func.line, end_line=rr.func.end_line,
                         module=self.index.module_name(rr.module.path), params=params, body_kind=body_kind,
                         auth_required=auth, extras=extras)

    def _auth_evidence(self, rr: RawRoute, mp: MountPoint, handler: HandlerInfo) -> List[str]:
        evidence: List[str] = list(dict.fromkeys(handler.auth_evidence))
        for text in rr.decorators:
            name = re.match(r"@?\s*([A-Za-z_][\w.]*)", text)
            if name and is_auth_decorator(name.group(1)) and text not in evidence:
                evidence.append(text)
        ancestors = self.ancestors(rr.owner)
        for g in self.guards:
            if g.is_auth and self.canon(g.owner) in ancestors:
                evidence.append("middleware:" + g.evidence)
        return evidence

    # -- application entry points ------------------------------------------------------------------------
    def entry_candidates(self, targets: Sequence[Tuple[str, Optional[str]]]) -> List[EntryCandidate]:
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
            c.explicit = c.score >= 100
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
        base = Path(c.module.rel).name
        order = ("main.py", "app.py", "application.py", "asgi.py", "server.py", "run.py", "api.py", "__init__.py")
        if base in order:
            score += 8 - order.index(base)
        score += 3.0 / (1 + c.module.rel.count("/"))
        if c.origin == "factory-call":
            score += 2
        return score
