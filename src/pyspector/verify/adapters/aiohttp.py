"""aiohttp adapter: static discovery of aiohttp servers and request construction for them.

Discovery (``discover``) is **purely static**: files are parsed with :mod:`ast`, nothing is imported or
executed on the host.  The heavy lifting lives in :mod:`pyspector.verify.adapters._aiohttp_project`
(application objects and factories, route tables, ``app.router.add_*`` / ``add_routes`` / class based
views, nested ``add_subapp`` prefixes across files, dynamic resources, handler input extraction,
authentication hints) and :mod:`pyspector.verify.adapters._aiohttp_launch` (generated launcher,
project-native commands).

Detection requires *server* evidence: a file that imports ``aiohttp.web`` (``from aiohttp import web``,
``import aiohttp.web``, ``from aiohttp.web import ...``).  A project that only uses ``aiohttp`` as an HTTP
*client* (``aiohttp.ClientSession``) is not an aiohttp application; other web frameworks never match.

Launch planning prefers the project's own start command when the sandbox controls its port
(``gunicorn mod:app --worker-class aiohttp.GunicornWebWorker``, ``python -m aiohttp.web -P {port}
mod:factory``) and *always* provides the generated launcher (``pyspector_launch.py``): it imports the
application object / (async) factory and serves it with ``aiohttp.web.AppRunner`` + ``TCPSite`` on
``0.0.0.0:{port}`` so hard-coded ``web.run_app(app, port=...)`` guards never matter.  A project whose
application only exists inside ``main()`` is launched in *capture* mode (``run_app`` is intercepted).

Invariants: no repository code is executed by this module; every path in the result is POSIX and
project-relative; ``build_request`` is deterministic; failures to understand a construct degrade to "not
discovered" rather than raising.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._aiohttp_launch import (
    LAUNCHER_NAME,
    NativeLaunch,
    native_launch,
    native_targets,
    render_launcher,
)
from pyspector.verify.adapters._aiohttp_project import (
    ANY_METHODS,
    AiohttpProject,
    EntryCandidate,
    is_auth_decorator,
)
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

_OTHER_FRAMEWORKS = ("django", "fastapi", "starlette", "flask", "tornado", "bottle", "sanic", "quart", "falcon",
                     "pyramid", "cherrypy", "web2py", "litestar")
_AUTH_LIBS = ("aiohttp-security", "aiohttp-session", "aiohttp-jwt", "aiohttp-login", "aiohttp-basicauth",
              "aiohttp-oauthlib", "aiohttp-cors", "aiohttp-remotes", "authlib", "pyjwt", "python-jose",
              "aiohttp-session-redis", "aiohttp-auth", "aiohttp-middlewares")
_SERVER_CALLS = frozenset({"Application", "RouteTableDef", "run_app", "AppRunner", "ServerRunner", "TCPSite"})
_ROUTE_ATTRS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "route", "view"})
_REG_ATTRS = frozenset({"add_get", "add_post", "add_put", "add_patch", "add_delete", "add_route", "add_routes",
                        "add_subapp", "add_view", "add_resource"})
_PROBE_TEXT = "a;b c"


def _path_accepts_text(converter: str) -> bool:
    """Can an arbitrary shell-ish string (``a;b c``) travel in a path parameter with this converter?
    Regex converters are tested against a probe; digit-only and typed converters never accept text."""
    if converter.startswith("regex:"):
        pattern = converter[6:]
        try:
            return re.fullmatch(pattern, _PROBE_TEXT) is not None
        except re.error:
            return False
    return C.path_param_accepts_text(C.PathParam("", converter))


class AiohttpAdapter(FrameworkAdapter):
    """aiohttp (static discovery, generated or project-native launch, native request strategies)."""

    name = "aiohttp"

    # -- detection -----------------------------------------------------------------------------
    @staticmethod
    def _scan_file(path: Path) -> Tuple[bool, bool, Set[str]]:
        """``(imports aiohttp.web, builds an application / registers routes, other frameworks imported)``
        of one file, decided on the AST (strings and comments never count)."""
        text = C.read_text(path)
        if text is None:
            return False, False, set()
        lowered = text.lower()
        if "aiohttp" not in lowered and not any(fw in lowered for fw in _OTHER_FRAMEWORKS):
            return False, False, set()
        tree = C.parse_python(path)
        if tree is None:
            return False, False, set()
        imports_web = False
        creates = False
        others: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if alias.name == "aiohttp.web" or alias.name.startswith("aiohttp.web_"):
                        imports_web = True
                    elif top in _OTHER_FRAMEWORKS:
                        others.add(top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top == "aiohttp":
                    if node.module == "aiohttp" and any(a.name == "web" for a in node.names):
                        imports_web = True
                    elif node.module == "aiohttp.web" or node.module.startswith("aiohttp.web_"):
                        imports_web = True
                elif top in _OTHER_FRAMEWORKS:
                    others.add(top)
        if not imports_web:
            # ``import aiohttp`` plus ``aiohttp.web.Application()`` attribute use
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    dotted = C.dotted_name(node.func) or ""
                    if dotted.startswith("aiohttp.web."):
                        imports_web = True
                        break
        if not imports_web:
            return False, False, others
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = (C.dotted_name(node.func) or "").split(".")[-1]
                if fn in _SERVER_CALLS:
                    creates = True
                elif isinstance(node.func, ast.Attribute) and node.func.attr in _REG_ATTRS:
                    creates = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in node.decorator_list:
                    dotted, _call = C.decorator_parts(dec)
                    if dotted and "." in dotted and dotted.rsplit(".", 1)[1] in _ROUTE_ATTRS:
                        creates = True
                    if dotted and dotted.split(".")[-1] == "middleware":
                        creates = True
            if isinstance(node, ast.ClassDef):
                if any((C.dotted_name(b) or "").split(".")[-1] in ("View", "AbstractView") for b in node.bases):
                    creates = True
        return True, creates, others

    @staticmethod
    def _hint_mentions_aiohttp(hints: Sequence[C.LaunchHint]) -> bool:
        for h in hints:
            text = " ".join(h.argv)
            if "aiohttp.web" in text or "GunicornWebWorker" in text or "aiohttp.worker" in text:
                return True
        return False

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
            imports_web, creates_app, others = self._scan_file(path)
            if imports_web:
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
            evidence = ["import aiohttp.web in %s" % ", ".join(sorted(info["files"])[:3])]
            confidence = 0.85 if info["app"] else 0.55
            if info["app"]:
                evidence.append("web.Application()/RouteTableDef()/route registration in %d file(s)" % info["app"])
            if deps.has("aiohttp"):
                confidence = min(1.0, confidence + 0.1)
                evidence.append("aiohttp in dependencies (%s)" % ", ".join(deps.sources[:2]))
            found.append(Detection(adapter=self.name, confidence=round(confidence, 3), evidence=evidence,
                                   app_dir=app_dir))
        # hint-only evidence: a Procfile/Dockerfile that starts the project with the aiohttp worker/CLI
        for app_dir in sorted({"."} | set(dir_cache.values())):
            if app_dir in by_dir or other_fw_dirs.get(app_dir):
                continue
            deps = deps_for(app_dir)
            if deps.has("aiohttp") and not any(deps.has(fw) for fw in _OTHER_FRAMEWORKS) \
                    and self._hint_mentions_aiohttp(C.collect_launch_hints(root, app_dir)):
                found.append(Detection(adapter=self.name, confidence=0.4,
                                       evidence=["aiohttp start command in project launch configuration"],
                                       app_dir=app_dir))
        return sorted(found, key=lambda d: (-d.confidence, d.app_dir.count("/"), d.app_dir))

    def detect(self, project_root: Path) -> Optional[Detection]:
        found = self.detect_all(project_root)
        return found[0] if found else None

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        app_dir = detection.app_dir if detection.app_dir else "."
        proj = AiohttpProject(root, app_dir)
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
        if not routes:
            notes.append("no-routes-discovered")
        if proj.unresolved_paths:
            notes.append("route-path-not-constant: %d registration(s) skipped" % proj.unresolved_paths)
        if any(r.extras.get("prefix_unknown") for r in routes):
            notes.append("subapp-prefix-not-constant: some route paths may be incomplete")
        if any(not r.extras.get("registered", True) for r in routes):
            notes.append("unregistered-routes: some route tables/applications are never registered statically")
        python_version = C.detect_python_version(root, app_dir, deps)
        databases = C.detect_databases(root, app_dir, deps, proj.files)
        health = C.pick_health_path([(r.path, r.methods, r.handler_qualname) for r in routes])
        hints = C.collect_launch_hints(root, app_dir)
        candidates = proj.entry_candidates(native_targets(hints))
        entry = candidates[0] if candidates else None
        entrypoint = None
        if entry is not None:
            modname = proj.index.module_name(entry.module.path)
            if entry.origin == "capture":
                entrypoint = "%s:%s" % (modname or entry.module.rel, entry.attr + "()" if entry.attr else "__main__")
            else:
                entrypoint = "%s:%s%s" % (modname or entry.module.rel, entry.attr, "()" if entry.factory else "")
        elif not routes:
            notes.append("no-application-object-found")
        if entry is not None and entry.app_key is not None:
            entry_key = entry.app_key
            unserved = 0
            for r in routes:
                key = (r.extras.get("root_file"), r.extras.get("root_scope"), r.extras.get("root_app"))
                if entry.origin == "object":
                    served = key == entry_key
                else:
                    served = (key[0], key[1]) == (entry_key[0], entry_key[1])
                r.extras["served"] = served
                unserved += 0 if served else 1
            if unserved:
                notes.append("routes-not-served-by-entrypoint: %d route(s) belong to another application object"
                             % unserved)
        launch, alts, launch_notes = self._plan_launch(root, app_dir, proj, deps, hints, entry, candidates,
                                                       python_version, health, databases)
        notes.extend(launch_notes)
        for db in databases:
            if db.external:
                notes.append("external-database: %s (%s)" % (db.kind, db.detail or ""))
        return AppModel(framework=self.name, project_root=str(root), app_dir=app_dir, routes=routes, launch=launch,
                        health_path=health, databases=databases, python_version=python_version,
                        entrypoint=entrypoint, notes=notes, alt_launches=alts)

    def _launcher_spec(self, root: Path, app_dir: str, proj: AiohttpProject, entry: EntryCandidate,
                       common: Dict[str, Any], install: List[List[str]], extra_files: Dict[str, str]) -> LaunchSpec:
        prefix = "" if app_dir in ("", ".") else app_dir.rstrip("/") + "/"
        if entry.origin == "capture":
            mode = "capture"
        elif entry.origin == "factory":
            mode = "factory"
        else:
            mode = "object"
        base = C.safe_join(root, app_dir) or root
        modname, rel_paths = C.launcher_import(proj.index, entry.module.path, base)
        file_rel = posixpath.relpath(entry.module.rel, app_dir) if app_dir not in ("", ".") else entry.module.rel
        text = render_launcher(modname, file_rel, entry.attr, mode, rel_paths)
        extra = dict(extra_files)
        extra[prefix + LAUNCHER_NAME] = text
        return LaunchSpec(command=["python", LAUNCHER_NAME, C.PORT_TOKEN], install_commands=list(install),
                          extra_files=extra, **common)

    def _plan_launch(self, root: Path, app_dir: str, proj: AiohttpProject, deps: C.DependencyInfo,
                     hints: Sequence[C.LaunchHint], entry: Optional[EntryCandidate],
                     candidates: Sequence[EntryCandidate], python_version: Optional[str], health: str,
                     databases: Sequence[Any]) -> Tuple[LaunchSpec, List[LaunchSpec], List[str]]:
        notes: List[str] = []
        prefix = "" if app_dir in ("", ".") else app_dir.rstrip("/") + "/"
        env: Dict[str, str] = {"PYTHONUNBUFFERED": "1"}
        env.update(C.required_secret_env(proj.files))
        extra_files: Dict[str, str] = {}
        install: List[List[str]] = []
        requirements = list(deps.requirement_files)
        listed = deps.has("aiohttp")
        if not requirements:
            if deps.requirements:
                name = prefix + "pyspector_requirements.txt"
                extra_files[name] = C.synthesize_requirements(deps, extra=[] if listed else ["aiohttp"])
                requirements = [name]
            else:
                install.append(["pip", "install", "aiohttp"])
        elif not listed:
            install.append(["pip", "install", "aiohttp"])
        writable, seeded = self._runtime_dirs(proj, root, app_dir, databases)
        common = dict(env=env, workdir=app_dir if app_dir else ".", port=8000, health_path=health,
                      health_timeout_s=60, python_version=python_version, requirements_files=requirements,
                      writable_dirs=writable, seeded_dirs=seeded)
        generated: Optional[LaunchSpec] = None
        alts: List[LaunchSpec] = []
        if entry is not None:
            generated = self._launcher_spec(root, app_dir, proj, entry, common, install, extra_files)
            capture = next((c for c in candidates if c.origin == "capture" and c is not entry), None)
            if capture is not None:
                alts.append(self._launcher_spec(root, app_dir, proj, capture, common, install, extra_files))
        native = native_launch(root, app_dir, proj.index, hints, deps)
        if native is not None:
            nenv = dict(env)
            nenv.update(native.env)
            primary = LaunchSpec(command=native.command,
                                 install_commands=list(install) + [list(c) for c in native.extra_install],
                                 extra_files=dict(extra_files), **{**common, "env": nenv})
            notes.append("launch: project-native %s command from %s" % (native.kind, native.source))
            return primary, ([generated] if generated is not None else []) + alts, notes
        if generated is not None:
            notes.append("launch: generated aiohttp launcher (%s, %s)" % (LAUNCHER_NAME, entry.origin if entry else "-"))
            return generated, alts, notes
        notes.append("launch: no application object found statically; `python -m aiohttp.web` cannot be used without a target")
        spec = LaunchSpec(command=["python", "-c", "raise SystemExit('pyspector: no aiohttp application found')"],
                          install_commands=list(install), extra_files=dict(extra_files), **common)
        return spec, [], notes

    def _runtime_dirs(self, proj: AiohttpProject, root: Path, app_dir: str,
                      databases: Sequence[Any]) -> Tuple[List[str], List[str]]:
        """Directories the app writes at runtime (see :func:`common.runtime_dirs`)."""
        found: List[str] = []
        for path in proj.files:
            tree = C.parse_python(path)
            if tree is None:
                continue
            ev = proj.consts.evaluator(path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    keys = [t.id for t in node.targets if isinstance(t, ast.Name)]
                    if any(re.search(r"(UPLOAD|MEDIA_ROOT|DATA_DIR|STORAGE)", k, re.I) for k in keys):
                        v = ev.eval_str(node.value)
                        if v:
                            found.append(v)
        return C.runtime_dirs(root, app_dir, found, databases)

    # -- route resolution ------------------------------------------------------------------------
    @staticmethod
    def _norm_route_path(path: Optional[str]) -> str:
        p = (path or "").strip()
        if len(p) > 1:
            p = p.rstrip("/")
        return re.sub(r"\{([^{}:]+)(?::(?:[^{}]|\{[^{}]*\})*)?\}", r"{\1}", p)

    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route whose handler contains the finding (or, failing that, whose helper function does).

        Score: containment of ``file:line`` in the handler span 100 (+20 when the enclosing function
        name matches), in a helper called by the handler 50 minus 5 per call depth; ties are broken by
        agreement with the descriptor's own ``entry.route`` (path +30, methods +10), registered
        routes +5, routes served by the chosen entry point +8 (-8 when served by another application
        object), then shortest path.  Without containment, an ``entry.route`` handler or path match is
        accepted (score 20)."""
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
        m = re.search(r"\[\s*['\"]([^'\"]+)['\"]\s*\]|\.(?:get|getone|getall|pop)\(\s*['\"]([^'\"]+)['\"]",
                      src.expression or "")
        if m:
            return m.group(1) or m.group(2)
        for spec in descriptor.required_inputs:
            if spec.role == "tainted":
                return spec.name
        return None

    @staticmethod
    def _converter(route: RouteSpec, name: str, type_hint: Optional[str]) -> str:
        conv = (route.extras.get("path_converters") or {}).get(name) or "str"
        if conv == "str" and type_hint in ("int", "float", "uuid"):
            return type_hint                    # the handler converts it (``int(request.match_info[..])``)
        return conv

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
        if variant == "path":
            for p in route.params:
                if p.location == "path" and _path_accepts_text(self._converter(route, p.name, p.type_hint)):
                    return p.name
        for p in route.params:
            if p.location == want_loc or (variant == "multipart" and p.location in ("form", "file")):
                return p.name
        return "input"

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        """Ordered strategies: the one matching the finding's source kind first, then the other
        locations from which the handler reads the same input, filtered to what the route can take
        (body variants need POST/PUT/PATCH/DELETE; ``path`` needs a parameter whose pattern admits text)."""
        kind = descriptor.source.kind if descriptor.source else None
        name = self._source_name(descriptor)
        body_method = any(m in C.BODY_METHODS for m in route.methods) or not route.methods
        read_locs: List[str] = []
        if name:
            for p in route.params:
                if p.name == name or (p.location == "json" and p.name.split("/")[-1] == name):
                    read_locs.append(p.location)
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
            primary = ["json"] if route.body_kind == "json" else ["form"] if route.body_kind in ("form", "multipart") \
                else ["body"]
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
        out: List[str] = []
        for v in ordered:
            if v in ("form", "json", "multipart", "body") and not body_method:
                continue
            if v == "path":
                target = name if name and route.input(name, "path") is not None else None
                params = [p for p in route.params if p.location == "path" and (target is None or p.name == target)]
                if not any(_path_accepts_text(self._converter(route, p.name, p.type_hint)) for p in params):
                    continue
            if v not in out:
                out.append(v)
        return out

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """Carry ``value`` in the tainted input via ``variant``; siblings get benign values.

        See :func:`pyspector.verify.adapters.common.assemble_request`."""
        if variant not in ("query", "form", "json", "path", "header", "cookie", "multipart", "body"):
            raise ValueError("unknown request variant %r" % (variant,))
        name = self._tainted_name(route, descriptor, variant)
        choices = route.extras.get("choices") or {}
        inputs: List[InputSpec] = [
            InputSpec(name=p.name, location=p.location, required=True, type_hint=p.type_hint, role=p.role,
                      default=p.default) if p.name in choices and p.name != name and p.role != "tainted" else p
            for p in route.params]        # an allow-listed sibling must be sent even when the handler has a default
        known = {(p.name, p.location) for p in inputs}
        for extra in descriptor.required_inputs:
            if extra.role != "tainted" and (extra.name, extra.location) not in known:
                inputs.append(extra)
        expr = (descriptor.source.expression if descriptor.source else "") or ""
        return C.assemble_request(route, tainted_name=name, variant=variant, value=value, path_syntax="aiohttp",
                                  inputs=inputs, tainted_is_filename="filename" in expr.lower())


ADAPTER = AiohttpAdapter()

__all__ = ["ADAPTER", "AiohttpAdapter", "ANY_METHODS", "LAUNCHER_NAME", "NativeLaunch", "is_auth_decorator",
           "render_launcher"]
