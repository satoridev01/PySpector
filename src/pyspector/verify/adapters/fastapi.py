"""FastAPI / Starlette adapter: static discovery of ASGI applications and request construction for them.

Discovery (``discover``) is **purely static**: files are parsed with :mod:`ast`, nothing is imported or
executed on the host.  The adapter understands

* application objects (``app = FastAPI()``, ``Starlette(routes=[...])``, subclasses of both), factories
  (``create_app()`` / ``get_application()``, any function that builds and returns an application),
  module-level ``app = create_app()`` and ``uvicorn.run("module:app")`` entry-point hints;
* routers and composition across files: ``APIRouter(prefix=..., dependencies=[...])``,
  ``include_router(router, prefix=...)`` (FastAPI's literal prefix concatenation), nested routers,
  ``mount`` / ``Mount``, Starlette ``Route``/``Mount`` tables (also held in variables of other modules),
  ``HTTPEndpoint`` classes, routers passed to ``register_routes(app)`` functions;
* route registration: ``@app.get/post/put/delete/patch/head/options``, ``api_route``, ``add_api_route``,
  ``add_route``, legacy ``@app.route``;
* path parameters (``{id}``, ``{id:int}``, ``{path:path}``) typed through handler annotations;
* handler inputs: ``Query/Path/Header/Cookie/Body/Form/File`` markers (also in ``Annotated``), plain
  defaults, Pydantic request models (required/optional fields, aliases, nested models, lists -> a benign
  JSON template), ``Body(embed=True)``, ``UploadFile``, ``Depends(...)`` dependencies whose own parameters
  are inputs, and ``Request`` object reads (``await request.json()``, ``request.query_params``,
  ``await request.form()``...), sync and async handlers;
* authentication hints: ``OAuth2PasswordBearer``/``HTTPBearer``/``APIKeyHeader`` schemes (unless
  ``auto_error=False``), ``Depends(get_current_user)``, ``Security(...)``, router/app-level
  ``dependencies=[...]``, ``@requires(...)``, ``@app.middleware("http")`` guards.

Launch planning prefers the project's own ``uvicorn``/``gunicorn -k uvicorn...`` command when its port can
be controlled and *always* provides a generated launcher (``pyspector_launch.py``) that imports the
application object or factory and serves it with ``uvicorn.run(app, host='0.0.0.0', port=<port>)``, so
``__main__`` guards, hard-coded ports and ``--reload`` never matter.  The health path is a declared health
route, else the app's OpenAPI document (``/openapi.json`` unless customised or disabled), else ``/``.

Invariants: no repository code is executed by this module; every path in the result is POSIX and
project-relative; ``build_request`` is deterministic; failures to understand a construct degrade to "not
discovered" rather than raising.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import copy
import posixpath
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._fastapi_launch import (
    LAUNCHER_NAME,
    PROGRAM_LAUNCHER_NAME,
    NativeLaunch,
    fastapi_cli_target,
    parse_gunicorn_asgi,
    parse_uvicorn,
    render_launcher,
    render_program_launcher,
)
from pyspector.verify.adapters._fastapi_model import FRAMEWORK_TOPS, OTHER_FRAMEWORKS, EntryCandidate
from pyspector.verify.adapters._fastapi_project import FastAPIProject
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

__all__ = ["ADAPTER", "FastAPIAdapter", "FastAPIProject", "LAUNCHER_NAME", "render_launcher"]

_CREATE_NAMES = frozenset({"FastAPI", "Starlette", "APIRouter", "Router", "Route", "Mount", "APIRoute"})
_ROUTE_ATTRS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "api_route", "route",
                          "add_api_route", "add_route", "include_router"})
_AUTH_LIBS = ("fastapi-users", "fastapi-jwt-auth", "fastapi-jwt", "fastapi-login", "fastapi-azure-auth",
              "fastapi-keycloak", "fastapi-sso", "fastapi-cloudauth", "fastapi-security", "fastapi-auth0",
              "authlib", "python-jose", "pyjwt", "passlib", "starlette-login", "starlette-authlib",
              "fastapi-sessions", "fastapi-permissions", "fastapi-oidc", "fief-client", "clerk-backend-api")
_BODY_VARIANTS = ("form", "json", "multipart", "body")
_LOC_TO_VARIANT = {"query": "query", "form": "form", "json": "json", "header": "header", "cookie": "cookie",
                   "path": "path", "file": "multipart", "body": "body"}


def _location_variants(route: RouteSpec, loc: str) -> List[str]:
    """Request strategies that can carry an input declared at ``loc``: a form field travels urlencoded or
    multipart (multipart first when the route also takes files, which FastAPI only accepts multipart)."""
    if loc == "form":
        return ["multipart", "form"] if route.body_kind == "multipart" else ["form", "multipart"]
    variant = _LOC_TO_VARIANT.get(loc)
    return [variant] if variant else []


def _required_parameters(entry: EntryCandidate) -> bool:
    """Whether the factory ``entry`` names takes a parameter without a default (positional or keyword-only)."""
    info = entry.factory_func or entry.module.funcs.get(entry.attr)
    node = getattr(info, "node", None)
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    args = node.args
    positional = list(getattr(args, "posonlyargs", [])) + list(args.args)
    return len(positional) > len(args.defaults) or any(d is None for d in args.kw_defaults)


class FastAPIAdapter(FrameworkAdapter):
    """FastAPI/Starlette (static discovery, generated or project-native launch, native request strategies)."""

    name = "fastapi"

    # -- detection -----------------------------------------------------------------------------
    @staticmethod
    def _scan_file(path: Path) -> Tuple[bool, bool, Set[str]]:
        """``(imports fastapi/starlette, creates app/router/routes, other frameworks imported)`` of one file,
        decided on the AST (strings and comments never count); unparsable files yield nothing."""
        text = C.read_text(path)
        if text is None:
            return False, False, set()
        lowered = text.lower()
        if not any(t in lowered for t in FRAMEWORK_TOPS) and not any(fw in lowered for fw in OTHER_FRAMEWORKS):
            return False, False, set()
        tree = C.parse_python(path)
        if tree is None:
            return False, False, set()
        imports_fw = creates = False
        others: Set[str] = set()
        for node in ast.walk(tree):
            names: List[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top in FRAMEWORK_TOPS:
                    imports_fw = True
                elif top in OTHER_FRAMEWORKS:
                    others.add(top)
            if isinstance(node, ast.Call) and imports_fw:
                fn = C.dotted_name(node.func) or ""
                if fn.split(".")[-1] in _CREATE_NAMES:
                    creates = True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and imports_fw:
                for dec in node.decorator_list:
                    dotted, _call = C.decorator_parts(dec)
                    if dotted and "." in dotted and dotted.rsplit(".", 1)[1] in _ROUTE_ATTRS:
                        creates = True
        return imports_fw, creates, others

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
            imports_fw, creates_app, others = self._scan_file(path)
            if imports_fw:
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
            evidence = ["import fastapi/starlette in %s" % ", ".join(sorted(info["files"])[:3])]
            confidence = 0.85 if info["app"] else 0.55
            if info["app"]:
                evidence.append("FastAPI()/Starlette()/APIRouter()/route decorators in %d file(s)" % info["app"])
            if deps.has("fastapi", "starlette"):
                confidence = min(1.0, confidence + 0.1)
                evidence.append("fastapi/starlette in dependencies (%s)" % ", ".join(deps.sources[:2]))
            found.append(Detection(adapter=self.name, confidence=round(confidence, 3), evidence=evidence, app_dir=app_dir))
        candidate_dirs = {"."} | set(dir_cache.values())
        for app_dir in sorted(candidate_dirs):
            if app_dir in by_dir:
                continue
            deps = deps_for(app_dir)
            if deps.has("fastapi", "starlette") and not other_fw_dirs.get(app_dir) and not any(
                    deps.has(fw) for fw in ("django", "flask", "aiohttp", "tornado", "sanic", "bottle", "falcon")):
                found.append(Detection(adapter=self.name, confidence=0.4,
                                       evidence=["fastapi/starlette in dependencies (%s)" % ", ".join(deps.sources[:2])],
                                       app_dir=app_dir))
        return sorted(found, key=lambda d: (-d.confidence, d.app_dir.count("/"), d.app_dir))

    def detect(self, project_root: Path) -> Optional[Detection]:
        found = self.detect_all(project_root)
        return found[0] if found else None

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        app_dir = detection.app_dir if detection.app_dir else "."
        proj = FastAPIProject(root, app_dir)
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
        notes.extend(n for n in proj.notes if n not in notes)
        if not routes:
            notes.append("no-routes-discovered")
        if any(r.extras.get("prefix_unknown") for r in routes):
            notes.append("router-prefix-not-constant: some route paths may be incomplete")
        if any(not r.extras.get("registered", True) for r in routes):
            notes.append("unregistered-router: some routers are never included in an app statically")
        python_version = C.detect_python_version(root, app_dir, deps)
        databases = C.detect_databases(root, app_dir, deps, proj.files)
        hints = C.collect_launch_hints(root, app_dir)
        targets = self._native_targets(hints, proj)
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
        health = self._health_path(proj, routes, entry)
        launch, alts, launch_notes = self._plan_launch(root, app_dir, proj, deps, hints, entry, python_version, health,
                                                       databases, routes, native_ok=not wanted)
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
        """Why the app cannot start: the plan is the last resort ``uvicorn main:app`` (no application object found
        statically, no command the project declares) and its directory has no ``main`` module for it - uvicorn
        answers ``Could not import module "main"`` (29 repositories of run43-30d in two days, a build each)."""
        if alts or list(launch.command[:4]) != ["python", "-m", "uvicorn", "main:app"]:
            return None
        base = C.safe_join(root, app_dir) or root
        if (base / "main.py").is_file() or (base / "main").is_dir():
            return None
        return ("no application object found statically, no command the project declares serves it, and %s has no "
                "main module for `uvicorn main:app`" % (app_dir or "."))

    @staticmethod
    def _health_path(proj: FastAPIProject, routes: Sequence[RouteSpec], entry: Optional[EntryCandidate]) -> str:
        """A declared health route, else the OpenAPI document the (FastAPI) app serves, else ``/``."""
        declared = C.pick_health_path([
            (r.path, r.methods, r.handler_qualname) for r in routes
            if r.extras.get("served", True) is not False
            and not any(p.required and p.location != "path" for p in r.params)])
        if declared != "/":
            return declared
        if entry is not None and entry.app_key is not None:
            obj = proj.objects.get(entry.app_key)
            if obj is not None and obj.framework == "fastapi" and obj.openapi_url:
                return obj.openapi_url
        return "/"

    @staticmethod
    def _native_targets(hints: Sequence[C.LaunchHint], proj: FastAPIProject) -> List[Tuple[str, Optional[str]]]:
        targets: List[Tuple[str, Optional[str]]] = []
        for h in hints:
            if not h.argv:
                continue
            uv = parse_uvicorn(h.argv)
            if uv is not None:
                targets.append((uv[0], uv[1]))
            gu = parse_gunicorn_asgi(h.argv)
            if gu is not None:
                targets.append((gu[0], gu[1]))
            cli = fastapi_cli_target(h.argv)
            if cli:
                modname = cli[:-3] if cli.endswith(".py") else cli
                targets.append((modname.replace("/", ".").strip("."), None))
        for module, attr, _factory in proj.uvicorn_targets:
            targets.append((module, attr))
        return targets

    # -- launch planning ------------------------------------------------------------------------
    def _native_launch(self, root: Path, app_dir: str, index: C.ModuleIndex, hints: Sequence[C.LaunchHint],
                       deps: C.DependencyInfo) -> Optional[NativeLaunch]:
        ordered = sorted(hints, key=lambda h: 0 if h.directory == app_dir else 1)
        for h in ordered:
            if not h.argv or h.kind not in ("web", "docker", "compose", "make"):
                continue
            if h.directory != app_dir and app_dir != ".":
                continue
            env = {k: v for k, v in h.env.items() if not C.is_secret_name(k) and k not in ("PORT", "UVICORN_PORT")}
            env.setdefault("PYTHONUNBUFFERED", "1")
            uv = parse_uvicorn(h.argv)
            if uv is not None:
                module, attr, factory, flags = uv
                if index.file_for_module(module) is None or any(
                        f in flags for f in ("--uds", "--fd", "--app-dir", "--ssl-keyfile", "--ssl-certfile", "--env-file")):
                    continue
                command = ["python", "-m", "uvicorn", "%s:%s" % (module, attr)]
                if factory:
                    command.append("--factory")
                command += ["--host", "0.0.0.0", "--port", C.PORT_TOKEN]
                for flag in ("--lifespan", "--interface", "--root-path"):
                    if flags.get(flag):
                        command += [flag, str(flags[flag])]
                extra = [] if deps.has("uvicorn") else [["pip", "install", "uvicorn"]]
                return NativeLaunch(source=h.source, kind="uvicorn", command=command, env=env, extra_install=extra,
                                    target=(module, attr), factory=factory)
            gu = parse_gunicorn_asgi(h.argv)
            if gu is not None:
                module, attr, worker, flags = gu
                if index.file_for_module(module) is None or any(f in flags for f in ("--chdir", "-D", "--daemon", "-c", "--config")):
                    continue
                command = ["python", "-m", "gunicorn", "%s:%s" % (module, attr), "-k", worker, "-w", "1",
                           "-b", "0.0.0.0:" + C.PORT_TOKEN]
                extra = []
                if not deps.has("gunicorn"):
                    extra.append(["pip", "install", "gunicorn"])
                if not deps.has("uvicorn"):
                    extra.append(["pip", "install", "uvicorn"])
                return NativeLaunch(source=h.source, kind="gunicorn", command=command, env=env, extra_install=extra,
                                    target=(module, attr))
        return None

    @staticmethod
    def _declared_program(root: Path, app_dir: str, base: Path, index: C.ModuleIndex,
                          hints: Sequence[C.LaunchHint]) -> Optional[Tuple[str, str, List[str], str]]:
        """The program the project declares to start itself with - the command of its Dockerfile, Procfile,
        compose file or Makefile, when it runs one of the project's modules (``python -m pkg``), files
        (``python serve.py``) or console scripts (``pkg serve``) - as ``(kind, target, argv, source)`` for
        :func:`render_program_launcher`."""
        scripts = C.console_scripts(base, root)
        for h in sorted(hints, key=lambda h: 0 if h.directory == app_dir else 1):
            if not h.argv or h.kind not in ("web", "docker", "compose", "make"):
                continue
            if h.directory != app_dir and app_dir != ".":
                continue
            argv = C.strip_init(h.argv)
            kind = C.command_kind(argv)
            if kind in ("python-module", "python-script"):
                rest = list(argv[1:])
                while rest and rest[0].startswith("-") and rest[0] != "-m":
                    rest.pop(0)
                if kind == "python-module":
                    module = rest[1]
                    if index.file_for_module(module) or index.file_for_module(module + ".__main__"):
                        return "module", module, [module] + rest[2:], h.source
                else:
                    script = C.safe_join(base, rest[0])
                    if script is not None and script.is_file():
                        return "path", posixpath.normpath(rest[0]), list(rest), h.source
                continue
            name = posixpath.basename(argv[0])
            if name in scripts:
                return "function", scripts[name], [name] + list(argv[1:]), h.source
        return None

    def _needed_packages(self, proj: FastAPIProject, deps: C.DependencyInfo, routes: Sequence[RouteSpec]) -> List[str]:
        """Packages the launch needs that the project does not list (framework server, form parsing)."""
        uses_fastapi = any(o.framework == "fastapi" for o in proj.objects.values() if o.kind == "app") or any(
            r.extras.get("style") == "fastapi" for r in routes)
        needed: List[str] = []
        standard = False
        fa = deps.get("fastapi")
        if fa is not None and any(e in ("standard", "all") for e in fa.extras):
            standard = True
        if uses_fastapi:
            if not deps.has("fastapi"):
                needed.append("fastapi")
        elif not deps.has("starlette", "fastapi"):
            needed.append("starlette")
        if not deps.has("uvicorn") and not standard:
            needed.append("uvicorn")
        wants_forms = any(r.body_kind in ("form", "multipart") for r in routes)
        if wants_forms and not deps.has("python-multipart", "multipart") and not standard:
            needed.append("python-multipart")
        return needed

    def _plan_launch(self, root: Path, app_dir: str, proj: FastAPIProject, deps: C.DependencyInfo,
                     hints: Sequence[C.LaunchHint], entry: Optional[EntryCandidate], python_version: Optional[str],
                     health: str, databases: Sequence[Any], routes: Sequence[RouteSpec], native_ok: bool = True
                     ) -> Tuple[LaunchSpec, List[LaunchSpec], List[str]]:
        notes: List[str] = []
        prefix = "" if app_dir in ("", ".") else app_dir.rstrip("/") + "/"
        env: Dict[str, str] = {"PYTHONUNBUFFERED": "1"}
        env.update(C.required_secret_env(proj.files))
        extra_files: Dict[str, str] = {}
        install: List[List[str]] = []
        needed = self._needed_packages(proj, deps, routes)
        requirements = list(deps.requirement_files)
        if not requirements:
            if deps.requirements:
                name = prefix + "pyspector_requirements.txt"
                extra_files[name] = C.synthesize_requirements(deps, extra=needed)
                requirements = [name]
            elif needed:
                install.append(["pip", "install"] + needed)
        elif needed:
            install.append(["pip", "install"] + needed)
        base = C.safe_join(root, app_dir) or root
        for _file, directory in proj.static_dirs:                 # StaticFiles(directory=...) fails when missing
            rel = directory.replace("\\", "/").strip()
            if not rel or rel.startswith("/") or ".." in rel.split("/"):
                continue
            target = C.safe_join(base, rel)
            if target is not None and not target.exists():
                extra_files[posixpath.normpath(posixpath.join(prefix, rel, ".pyspector_keep"))] = ""
        writable, seeded = self._runtime_dirs(proj, root, app_dir, databases)
        common = dict(env=env, workdir=app_dir if app_dir else ".", port=8000, health_path=health, health_timeout_s=60,
                      python_version=python_version, requirements_files=requirements, writable_dirs=writable,
                      seeded_dirs=seeded)
        generated: Optional[LaunchSpec] = None
        program: List[LaunchSpec] = []
        if entry is not None:
            attr, factory = entry.attr, (False if entry.origin == "factory-call" else entry.factory)
            modname, rel_paths = C.launcher_import(proj.index, entry.module.path, base)
            file_rel = posixpath.relpath(entry.module.rel, app_dir) if app_dir not in ("", ".") else entry.module.rel
            text = render_launcher(modname, file_rel, attr, factory, rel_paths)
            extra = dict(extra_files)
            extra[prefix + LAUNCHER_NAME] = text
            generated = LaunchSpec(command=["python", LAUNCHER_NAME, C.PORT_TOKEN], install_commands=list(install),
                                   extra_files=extra, **common)
            # a factory that takes what only the project's own program builds (``create_app(ctx: AppContext)``,
            # ``AppContext(settings, engine, ...)``) cannot be called by the generated launcher: the program the
            # project declares then starts the app (142 repositories of run43-30d in four days)
            declared = (self._declared_program(root, app_dir, base, proj.index, hints)
                        if native_ok and factory and _required_parameters(entry) else None)
            if declared is not None:
                kind, target, argv, source = declared
                extra = dict(extra_files)
                extra[prefix + PROGRAM_LAUNCHER_NAME] = render_program_launcher(kind, target, argv, rel_paths)
                program.append(LaunchSpec(command=["python", PROGRAM_LAUNCHER_NAME, C.PORT_TOKEN],
                                          install_commands=list(install), extra_files=extra, **common))
                notes.append("launch: %s() needs arguments its program builds; then the program %s declares (%s)"
                             % (attr, source, " ".join(argv)))
        # the project's own command serves its main application object, not the one a finding's route needs
        native = self._native_launch(root, app_dir, proj.index, hints, deps) if native_ok else None
        if native is not None:
            nenv = dict(env)
            nenv.update(native.env)
            primary = LaunchSpec(command=native.command,
                                 install_commands=list(install) + [list(c) for c in native.extra_install],
                                 extra_files=dict(extra_files), **{**common, "env": nenv})
            notes.append("launch: project-native %s command from %s" % (native.kind, native.source))
            return primary, ([generated] if generated is not None else []) + program, notes
        if generated is not None:
            notes.append("launch: generated uvicorn launcher (%s)" % (LAUNCHER_NAME,))
            return generated, program, notes
        notes.append("launch: no application object found statically; no launchable entry point")
        spec = LaunchSpec(command=["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", C.PORT_TOKEN],
                          install_commands=list(install) + ([["pip", "install", "uvicorn"]] if not deps.has("uvicorn") else []),
                          extra_files=dict(extra_files), **common)
        return spec, [], notes

    def _runtime_dirs(self, proj: FastAPIProject, root: Path, app_dir: str,
                      databases: Sequence[Any]) -> Tuple[List[str], List[str]]:
        """Directories the app writes at runtime (see :func:`common.runtime_dirs`)."""
        found: List[str] = []
        for mod in proj.modules.values():
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Assign):
                    keys = [t.id for t in node.targets if isinstance(t, ast.Name)]
                    if any(re.search(r"(UPLOAD|MEDIA_ROOT|DATA_DIR|STORAGE)", k, re.I) for k in keys):
                        v = proj.consts.evaluator(mod.path).eval_str(node.value)
                        if v:
                            found.append(v)
        return C.runtime_dirs(root, app_dir, found, databases)

    # -- route resolution ----------------------------------------------------------------------------
    @staticmethod
    def _norm_route_path(path: Optional[str]) -> str:
        p = (path or "").strip()
        if len(p) > 1:
            p = p.rstrip("/")
        p = re.sub(r"\{([A-Za-z_]\w*)(?::[^{}]*)?\}", r"{\1}", p)
        return re.sub(r"<(?:[^<>:]*:)?([^<>]+)>", r"{\1}", p)

    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route whose handler contains the finding (or, failing that, whose dependency/helper does).

        Score: containment of ``file:line`` in the handler span 100 (+20 when the enclosing function name
        matches), in a dependency/helper called by the handler 50 minus 5 per call depth; ties are broken
        by agreement with the descriptor's own ``entry.route`` (path +30 / suffix +20, methods +10),
        registered routers +5, routes served by the chosen entry point +8 (-8 when served by another app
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

    # -- request strategies ---------------------------------------------------------------------------
    _REF = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)")

    @classmethod
    def _candidates(cls, descriptor: FindingDescriptor, route: RouteSpec) -> List[str]:
        """Names under which the tainted input may be known, best first: field paths of attribute sources
        on request-model parameters (``item.cmd`` -> ``cmd``), the source name, subscript / ``.get`` keys,
        declared tainted inputs; a bare request-model parameter name expands to the model fields the sink
        expression uses (else its first text field)."""
        out: List[str] = []

        def add(name: Optional[str]) -> None:
            if name and name not in out:
                out.append(name)

        attrs: Dict[str, str] = route.extras.get("model_attrs") or {}
        model_params: Dict[str, List[str]] = route.extras.get("model_params") or {}
        src = descriptor.source
        expr = (src.expression if src is not None else "") or ""
        sink_texts = [expr]
        if descriptor.sink is not None:
            sink_texts.append(descriptor.sink.argument.expression or "")
        sink_texts.append(descriptor.code or "")
        for ref in cls._REF.findall(expr):
            if ref in attrs:
                add(attrs[ref])
        base: List[str] = []
        if src is not None and src.name:
            base.append(src.name)
            for sep in (".", "/"):
                if sep in src.name:
                    base.append(src.name.split(sep)[-1])
                    base.append("/".join(src.name.replace(".", "/").split("/")[1:]))
        for m in re.finditer(r"\[\s*['\"]([^'\"]+)['\"]\s*\]|\.(?:get|getlist|pop|getone)\(\s*['\"]([^'\"]+)['\"]", expr):
            base.append(m.group(1) or m.group(2))
        chain = re.match(r"^\s*(?:await\s+)?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*$", expr)
        if chain:
            parts = chain.group(1).split(".")
            base.extend(["/".join(parts), "/".join(parts[1:]), parts[-1]])
        for spec in descriptor.required_inputs:
            if spec.role == "tainted":
                base.append(spec.name)
        for name in base:
            if name in model_params:                      # a whole request model: pick the fields the sink uses
                for text in sink_texts:
                    for ref in cls._REF.findall(text):
                        if ref.startswith(name + ".") and ref in attrs:
                            add(attrs[ref])
                leaves = model_params[name]
                for leaf in leaves:
                    spec = route.input(leaf, "json")
                    if spec is not None and spec.type_hint in (None, "str"):
                        add(leaf)
                        break
            add(name)
        return out

    @staticmethod
    def _resolve_name(route: RouteSpec, cand: str, want_loc: str) -> Optional[str]:
        """The route input a candidate name denotes (wire name), preferring location ``want_loc``."""
        aliases: Dict[str, str] = route.extras.get("param_aliases") or {}
        for p in route.params:
            if p.name == cand and p.location == want_loc:
                return p.name
        wire = aliases.get("%s:%s" % (want_loc, cand))
        if wire and route.input(wire) is not None:
            return wire
        if want_loc == "json":
            for p in route.params:
                if p.location == "json" and p.name.split("/")[-1] == cand:
                    return p.name
        if route.input(cand) is not None:
            return cand
        for key, wire in aliases.items():
            if key.split(":", 1)[1] == cand and route.input(wire) is not None:
                return wire
        for p in route.params:
            if p.location == "json" and p.name.split("/")[-1] == cand:
                return p.name
        return None

    def _tainted_name(self, route: RouteSpec, descriptor: FindingDescriptor, variant: str) -> str:
        want_loc = {"multipart": "form", "body": "body"}.get(variant, variant)
        cands = self._candidates(descriptor, route)
        for cand in cands:
            found = self._resolve_name(route, cand, want_loc)
            if found is not None:
                return found
        converters = route.extras.get("path_converters") or {}
        restricted = route.extras.get("path_restricted") or {}
        if variant == "path":
            for p in route.params:
                if p.location == "path" and p.name not in restricted and C.path_param_accepts_text(
                        C.PathParam(p.name, converters.get(p.name, p.type_hint or "str"))):
                    return p.name
        for p in route.params:
            if p.location == want_loc or (variant == "multipart" and p.location in ("form", "file")):
                return p.name
        if cands:
            return cands[0]
        return "input"

    @staticmethod
    def _path_ok(route: RouteSpec, name: Optional[str]) -> bool:
        converters = route.extras.get("path_converters") or {}
        restricted = route.extras.get("path_restricted") or {}
        target = name if name and route.input(name, "path") is not None else None
        params = [p for p in route.params if p.location == "path" and (target is None or p.name == target)
                  and p.name not in restricted]
        return any(C.path_param_accepts_text(C.PathParam(p.name, converters.get(p.name, p.type_hint or "str")))
                   for p in params)

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        """Ordered strategies.  Where the handler actually declares the tainted input comes first (the
        scanner labels request-model fields ``http-query``), then the finding's own source kind, then
        defaults from the route's shape.  Filtered to what the route can take: body variants need a
        body-capable method or a declared body; ``path`` needs a text-accepting, unrestricted parameter."""
        kind = descriptor.source.kind if descriptor.source else None
        cands = self._candidates(descriptor, route)
        name: Optional[str] = None
        known: List[str] = []
        for cand in cands:
            for p in route.params:
                if p.name == cand or (p.location == "json" and p.name.split("/")[-1] == cand):
                    for v in _location_variants(route, p.location):
                        if v not in known:
                            known.append(v)
                    name = name or p.name
            for key, wire in (route.extras.get("param_aliases") or {}).items():
                if key.split(":", 1)[1] == cand and route.input(wire) is not None:
                    for v in _location_variants(route, key.split(":", 1)[0]):
                        if v not in known:
                            known.append(v)
                    name = name or wire
        declared_body = bool(route.extras.get("body_template") is not None or any(
            p.location in ("json", "form", "file") for p in route.params) or route.body_kind in ("raw",))
        body_method = any(m in C.BODY_METHODS for m in route.methods) or not route.methods or declared_body
        primary: List[str] = []
        if kind == "http-query":
            primary = ["query"]
        elif kind == "http-form":
            primary = _location_variants(route, "form")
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
            # the finding does not say where the input comes from: a route that declares a JSON body (a request model)
            # takes it there, and answers a form body with 422 before the handler runs (135 attempts of 64
            # repositories of run43-30d in fifteen hours, where the sink's helper names the input otherwise)
            primary = ["json", "query"] if route.body_kind == "json" else ["query", "form"]
        if known:
            ordered = [v for v in primary if v in known] + [v for v in known if v not in primary] \
                + [v for v in primary if v not in known]
        elif primary:
            ordered = list(primary)
        else:
            ordered = self._default_variants(route)
        out: List[str] = []
        for v in ordered:
            if v in _BODY_VARIANTS and not body_method:
                continue
            if v == "path" and not self._path_ok(route, name):
                continue
            if v == "multipart" and route.extras.get("body_template") is not None:
                continue
            if v not in out:
                out.append(v)
        return out

    def _default_variants(self, route: RouteSpec) -> List[str]:
        """Strategies for a finding that names no input: where the route's own inputs live (a text path
        parameter first when the route takes nothing else); ``query`` when the route declares nothing."""
        ordered: List[str] = []
        text_path = self._path_ok(route, None)
        if text_path and not any(p.location != "path" for p in route.params):
            ordered.append("path")
        for p in route.params:
            variants = _location_variants(route, p.location)
            if variants and variants[0] not in ordered:
                ordered.append(variants[0])
        extra = {"json": "json", "form": "form", "multipart": "form", "raw": "body"}.get(route.body_kind or "")
        if extra and extra not in ordered:
            ordered.append(extra)
        if not ordered:
            ordered.append("query")
        return ordered

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """Carry ``value`` in the tainted input via ``variant``; siblings get benign values.

        See :func:`pyspector.verify.adapters.common.assemble_request`; JSON bodies of routes that take a
        Pydantic model / ``Body(...)`` come from the route's benign JSON template (nested models, lists,
        constraints) with the tainted value placed at its field path."""
        if variant not in ("query", "form", "json", "path", "header", "cookie", "multipart", "body"):
            raise ValueError("unknown request variant %r" % (variant,))
        name = self._tainted_name(route, descriptor, variant)
        inputs: List[InputSpec] = list(route.params)
        known = {(p.name, p.location) for p in inputs}
        for extra in descriptor.required_inputs:
            if extra.role != "tainted" and (extra.name, extra.location) not in known:
                inputs.append(extra)
        expr = (descriptor.source.expression if descriptor.source else "") or ""
        spec = C.assemble_request(route, tainted_name=name, variant=variant, value=value, path_syntax="starlette",
                                  inputs=inputs, tainted_is_filename="filename" in expr.lower())
        self._apply_json_template(route, name, variant, value, spec)
        return spec

    @staticmethod
    def _apply_json_template(route: RouteSpec, name: str, variant: str, value: str, spec: RequestSpec) -> None:
        extras = route.extras
        if "body_template" not in extras:
            return
        template = copy.deepcopy(extras["body_template"])
        scalar = extras.get("body_scalar")
        if variant == "json":
            if scalar is not None and name == scalar:
                spec.json = value
            else:
                if not isinstance(template, dict):
                    template = {}
                cur = template
                parts = [p for p in name.split("/") if p]
                for part in parts[:-1]:
                    nxt = cur.get(part)
                    if not isinstance(nxt, dict):
                        nxt = {}
                        cur[part] = nxt
                    cur = nxt
                cur[parts[-1] if parts else name] = value
                spec.json = template
        elif variant in ("query", "path", "header", "cookie") and extras.get("body_required", True):
            spec.json = template
        else:
            return
        spec.body = None
        spec.form = None
        spec.files = None
        spec.headers.setdefault("Content-Type", "application/json")


ADAPTER = FastAPIAdapter()
