"""Odoo adapter: an Odoo source tree served by the official image of the series it declares, and the search domain a
model's ``_search`` override receives driven over the web client's JSON-RPC.

A finding in an Odoo model (``framework`` ``odoo``, see ``sem::odoo`` of the Rust core) sits in an addon of the scanned
tree.  The sandbox runs that tree as Odoo itself runs a source checkout:

* detection: ``odoo/release.py`` and ``odoo-bin`` at the scan root;
* runtime: Odoo's official image of the series ``odoo/release.py`` declares (``version_info``), which ships the
  series' dependencies (``adapters.environment``: nothing is inferred or installed); the tree's own ``odoo-bin`` runs
  with its addons paths (``addons``, ``odoo/addons``), the core and the addons the install needs copied in (the addon,
  the addons it depends on and those Odoo installs with them, ``auto_install``) with the Python files of every other
  addon (a new database lists them all, and addons import each other's modules), and the image's own Odoo hidden
  (``IMAGE_ODOO``): the server runs the tree's code only;
* database: the PostgreSQL service of the sandbox (``verify.services``), as the official image connects to it (host
  ``db``, role ``odoo``);
* start: a new database with the addon that holds the finding installed (``-i <addon> --stop-after-init``), then the
  server on the sandbox network (``/web/health`` answers once it serves).

Each addon is an entry of the tree (``Detection.entry``): findings of one addon share one sandbox.

A repository of addons (no Odoo source tree: directories at its root that hold an addon each, ``__manifest__.py`` and
``__init__.py``) runs on the official image's own Odoo (``odoo``) with the repository as an addons path beside the
image's addons: the series is the one its manifests' ``version`` declares (``19.0.1.2.2`` -> ``19.0``, Odoo's own
convention: a version of four or five numbers starts with its series), the database gets the addon that holds the
finding installed with what it depends on (the image's addons and the repository's), and nothing of the image is
hidden.  Its controller routes (``@http.route``) are served as Odoo serves them: an ``http`` route takes its
arguments from the query and the form, a ``jsonrpc`` route from the ``params`` of a JSON-RPC call; a route whose
``auth`` needs a signed-in user (``user``, ``bearer``) is called by an internal user with nothing but the base user
group, whom the database's administrator creates.  A flow that starts in a function no route decorator is on (a helper
of a controller that reads the request, a model method a handler calls) is served by the route of the nearest handler
whose calls reach that function (``_odoo_calls``).

Once the server runs (``align_running``), the database's administrator (the ``admin`` account the base module creates
with a new database) prepares what the Odoo flavour of the orm verifier proves an access-control bypass with, all read
from the running registry (``ir.model.fields``): the comodel of the many2one field the override's callback compares,
its stored numeric fields restricted to groups (``groups=``), an attacker that is an internal user with nothing but the
base user group, and a record of the vulnerable model, linked to a record of another model the attacker can search
through an x2many field (the hop), whose id is also the id of a comodel record (the override compares the two).

Requests are the web client's JSON-RPC: ``/web/session/authenticate`` signs a user in (the ``session_id`` cookie),
``/web/dataset/call_kw/<model>/<method>`` calls a model method.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import urllib.parse
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._odoo_calls import CallIndex
from pyspector.verify.adapters.base import AppModel, DbInfo, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import REPEAT_FUNCTION, ExploitPlan, RequestSpec, shell_word
from pyspector.verify.sandbox.base import LaunchSpec

__all__ = ["ADAPTER", "ADMIN", "DATABASE", "OdooAdapter", "OdooRpcError", "OdooTree", "call_kw",
           "controller_reproduction", "controller_routes", "default_entry", "install_set", "is_route_decorator",
           "login", "rpc_answer", "scan_tree"]

#: The database the sandbox creates, and the account the base module creates with it.
DATABASE = "pyspector"
ADMIN = ("admin", "admin")
#: How the official image reaches its database (its entrypoint's defaults): host ``db``, role and password ``odoo``.
DB_HOST, DB_USER, DB_PASSWORD = "db", "odoo", "odoo"
#: The port the official image serves, and where it keeps its data (its configuration's ``data_dir``).
PORT = 8069
DATA_DIR = "/var/lib/odoo"
#: The directories of a source tree that hold addons, in the order the server is given them.
ADDONS_DIRS = ("addons", "odoo/addons")
#: The server command of the official image (its Debian package's ``/usr/bin/odoo``), which serves a repository of
#: addons.
IMAGE_SERVER = "odoo"
#: A manifest ``version`` that declares its series: four or five numbers, the series first (``19.0.1.2.2``,
#: ``19.0.3.2``); a shorter one (``1.0``) is the module's own version, which Odoo prefixes with the server's series.
SERIES_VERSION = re.compile(r"^(\d+\.\d+)\.\d+\.\d+(?:\.\d+)?$")
#: The decorator of an Odoo controller route, as a module's imports name it.
ROUTE_DECORATOR = "odoo.http.route"
#: Route ``auth`` values that need a signed-in user (``bearer`` falls back to the session without an API key).
SIGNED_IN_AUTH = ("user", "bearer")
#: The interpreter of the official image's Odoo (its server script's): the packages an addon declares are installed
#: for it, not for the sandbox's own Python environment.
IMAGE_PYTHON = "/usr/bin/python3"
#: A Python package name as a manifest's ``external_dependencies`` lists it.
_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
#: Odoo's own test of a package an addon declares, as it runs it before installing the addon
#: (``odoo.modules.module.check_python_external_dependency``: the distribution's metadata at a version the declaration
#: accepts, or a module of that name): a package the image's Odoo already finds is not installed again.
_ODOO_FINDS = ("import sys; from odoo.modules.module import check_python_external_dependency as check; "
               "check(sys.argv[1])")
#: Odoo's refusal of an addon whose dependency is in none of its addons paths (``ir.module.module._state_update``).
MISSING_DEPENDENCY = re.compile(r'You try to install module "([\w.]+)" that depends on module "([\w.]+)"\.\s*'
                                r'But the latter module is not available in your system\.')
#: Odoo's refusal of an addon whose declared Python package it does not find (``_check_python_external_dependency``).
MISSING_PACKAGE = re.compile(r'Unable to install module "([\w.]+)" because an external dependency is not met: '
                             r'([A-Za-z0-9._-]+)')
#: An addon's own data that does not load (``odoo.tools.convert``): the file and line, from the addons path.
DATA_PARSE_ERROR = re.compile(r"ParseError: while parsing /app/([\w./-]+\.(?:xml|csv)):(\d+)")
#: The database's refusal of a record (a ``psycopg2.errors`` class and its message).
DATABASE_ERROR = re.compile(r"^(psycopg2\.errors\.\w+: .+)$", re.M)
#: Odoo's administrative groups: preconditions that make the attacker a member of one (directly or implied) are refused.
ADMIN_GROUPS = ("base.group_system", "base.group_erp_manager")
#: How many addons one start may fetch from elsewhere (a fetched addon's own dependencies included).
MAX_FETCHED_ADDONS = 3
#: The longest a clone of a proposed source may take.
FETCH_TIMEOUT_S = 180.0
#: The note a start that fetched an addon leaves on the app (and how many of them there are).
FETCHED_NOTE = "odoo: fetched"

#: Route ``type`` values of a JSON-RPC route: Odoo 19's spelling and the one before it.
JSONRPC_TYPES = ("jsonrpc", "json")
#: What a ``bearer`` route takes instead of an API key from a signed-in user's session: the headers a browser sends
#: on a navigation of its own (``ir.http._auth_method_bearer``'s ``check_sec_headers``).
BEARER_SESSION_HEADERS = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin",
                          "Sec-Fetch-User": "?1"}
#: Where the official image installs its own Odoo (as the Debian package does).  The sandbox hides it: where ``odoo``
#: and ``odoo.addons`` are namespace packages, ``odoo.addons`` would resolve every addon the image bundles to the
#: image's copy ahead of the scanned tree's addons paths, and the server would run the image's code, not the tree's.
IMAGE_ODOO = "/usr/lib/python3/dist-packages/odoo"
MANIFEST = "__manifest__.py"
MARKETPLACE_SOURCE = ".pyspector-odoo-source.json"
#: The directories of an addon that hold its translation catalogs (``odoo.tools.translate.get_po_paths``).
CATALOG_DIRS = ("i18n", "i18n_extra")
_TIMEOUT_S = 60.0
#: Field types a canary number can be stored in.
NUMERIC_TYPES = ("integer", "float", "monetary")
#: The most addons whose calls are searched for the routes that reach a function: the function's own, then those that
#: depend on it in name order (in a source tree, hundreds depend on ``base``).
CALLER_ADDONS = 40


class OdooRpcError(Exception):
    """A JSON-RPC call answered with an error (``name`` is the exception class, ``odoo.exceptions.AccessError``)."""

    def __init__(self, name: str, message: str) -> None:
        super().__init__("%s: %s" % (name, message))
        self.name = name
        self.message = message

# --------------------------------------------------------------------------------------------
# JSON-RPC
# --------------------------------------------------------------------------------------------


def rpc(path: str, params: Dict[str, Any], ident: int = 1) -> RequestSpec:
    return RequestSpec(method="POST", path=path, headers={"Content-Type": "application/json"},
                       json={"jsonrpc": "2.0", "method": "call", "params": params, "id": ident}, encoding="json",
                       timeout_s=_TIMEOUT_S)


def login(db: str, user: str, password: str) -> RequestSpec:
    """Sign ``user`` in (the answer sets the ``session_id`` cookie of that user)."""
    return rpc("/web/session/authenticate", {"db": db, "login": user, "password": password})


def call_kw(model: str, method: str, args: Sequence[Any] = (), kwargs: Optional[Dict[str, Any]] = None) -> RequestSpec:
    """Call ``model.method(*args, **kwargs)`` as the signed-in user, as the web client does."""
    return rpc("/web/dataset/call_kw/%s/%s" % (model, method),
               {"model": model, "method": method, "args": list(args), "kwargs": dict(kwargs or {})})


def rpc_answer(response: Any) -> Tuple[str, Any]:
    """``("result", value)``, ``("error", {"name", "message"})`` or ``("none", why)`` of a JSON-RPC response."""
    if response is None or not getattr(response, "status", 0):
        return "none", str(getattr(response, "error", "") or "no response")
    try:
        body = json.loads(response.body.decode("utf-8", "replace"))
    except (ValueError, AttributeError):
        return "none", "HTTP %s, not a JSON-RPC answer" % getattr(response, "status", "?")
    if not isinstance(body, dict):
        return "none", "not a JSON-RPC answer"
    if "result" in body:
        return "result", body["result"]
    error = body.get("error")
    if isinstance(error, dict):
        data = error.get("data") if isinstance(error.get("data"), dict) else {}
        return "error", {"name": str(data.get("name") or error.get("message") or "error"),
                         "message": str(data.get("message") or error.get("message") or "")[:500]}
    return "none", "a JSON-RPC answer without result or error"


# --------------------------------------------------------------------------------------------
# the source tree
# --------------------------------------------------------------------------------------------

@dataclass
class Addon:
    name: str
    path: str                                   # project-relative directory
    depends: List[str] = field(default_factory=list)
    auto_install: Any = False                   # False | True | [dependencies that trigger it]
    installable: bool = True
    series: Optional[str] = None                # the series its manifest's ``version`` declares (an addons repository)
    version_line: Optional[int] = None          # the line of that ``version`` in the manifest
    series_source: Optional[str] = None          # an explicit Apps listing when the manifest omits its series
    python: List[str] = field(default_factory=list)   # the Python packages it declares (``external_dependencies``)


@dataclass
class OdooTree:
    root: Path
    series: Optional[str] = None
    addons_dirs: List[str] = field(default_factory=list)
    addons: Dict[str, Addon] = field(default_factory=dict)
    #: ``source``: Odoo's own source tree (``odoo-bin``, the core and its addons); ``addons``: a repository of addons
    #: the official image's Odoo serves
    kind: str = "source"
    source_module: Optional[str] = None
    source_error: Optional[str] = None

    def addon_of(self, rel_file: str) -> Optional[Addon]:
        """The addon a project-relative file belongs to (the addons directory entry that holds it; a repository of
        addons keeps them at its root, the addons directory ``.``)."""
        norm = posixpath.normpath(rel_file.replace("\\", "/")).lstrip("./")
        for base in self.addons_dirs:
            prefix = "" if base == "." else base + "/"
            if norm.startswith(prefix):
                name = norm[len(prefix):].split("/", 1)[0]
                addon = self.addons.get(name)
                if addon is not None and addon.path == prefix + name:
                    return addon
        return None


def _manifest(path: Path) -> Optional[Dict[str, Any]]:
    text = C.read_text(path)
    if text is None:
        return None
    try:
        data = ast.literal_eval(text)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _version_series(manifest: Path) -> Tuple[Optional[str], Optional[int]]:
    """``(series, line)`` the ``version`` of a manifest declares (:data:`SERIES_VERSION`), else ``(None, None)``."""
    text = C.read_text(manifest)
    try:
        tree = ast.parse(text or "")
    except (SyntaxError, ValueError):
        return None, None
    body = tree.body[0].value if tree.body and isinstance(tree.body[0], ast.Expr) else None
    if not isinstance(body, ast.Dict):
        return None, None
    for key, value in zip(body.keys, body.values):
        if isinstance(key, ast.Constant) and key.value == "version" and isinstance(value, ast.Constant) \
                and isinstance(value.value, str):
            found = SERIES_VERSION.match(value.value.strip())
            return (found.group(1), value.lineno) if found else (None, None)
    return None, None


def _marketplace_source(root: Path) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """A pinned Odoo Apps artifact's private provenance, never a series guessed from a directory name."""
    path = root / MARKETPLACE_SOURCE
    if not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("source_kind") != "odoo_apps":
            raise ValueError("invalid source kind")
        series, name, url, digest = (data.get(k) for k in ("series", "technical_name", "listing_url", "sha256"))
        if series not in ("19.0", "20.0") or not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_]+", name):
            raise ValueError("invalid series or technical name")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid archive digest")
        parsed = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        if parsed is None or parsed.scheme != "https" or parsed.hostname != "apps.odoo.com" \
                or parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment \
                or parsed.path.rstrip("/") != "/apps/modules/%s/%s" % (series, name):
            raise ValueError("listing URL does not name the declared series and module")
        return {"series": series, "technical_name": name}, None
    except (OSError, UnicodeError, ValueError) as exc:
        return None, "invalid Odoo Apps source metadata: %s" % exc


def _scan_addons(root: Path) -> Optional[OdooTree]:
    """The repository of addons at ``root`` (see the module documentation), or ``None`` when it holds none."""
    tree = OdooTree(root=root, kind="addons")
    try:
        children = sorted(root.iterdir())
    except OSError:
        return None
    for child in children:
        manifest = child / MANIFEST
        if child.name.startswith(".") or not child.is_dir() or not manifest.is_file() \
                or not (child / "__init__.py").is_file():
            continue
        data = _manifest(manifest)
        if data is None:
            continue
        series, line = _version_series(manifest)
        auto = data.get("auto_install", False)
        external = data.get("external_dependencies") if isinstance(data.get("external_dependencies"), dict) else {}
        tree.addons[child.name] = Addon(
            name=child.name, path=child.name, depends=[str(d) for d in data.get("depends") or [] if isinstance(d, str)],
            auto_install=[str(d) for d in auto] if isinstance(auto, (list, tuple)) else bool(auto),
            installable=bool(data.get("installable", True)), series=series, version_line=line,
            python=[str(p) for p in external.get("python") or [] if isinstance(p, str) and _PACKAGE.match(p)])
    if not tree.addons:
        return None
    source, error = _marketplace_source(root)
    tree.source_error = error
    if source is not None:
        name, series = source["technical_name"], source["series"]
        tree.source_module = name
        target = tree.addons.get(name)
        if target is None:
            tree.source_error = "the Odoo Apps archive does not contain its listed addon %s" % name
        elif target.series is not None and target.series != series:
            tree.source_error = "the addon manifest declares series %s but its Apps listing declares %s" % (
                target.series, series)
        elif target.series is None:
            target.series = series
            target.series_source = MARKETPLACE_SOURCE
    tree.addons_dirs = ["."]
    declared = {a.series for a in tree.addons.values() if a.installable and a.series}
    tree.series = declared.pop() if len(declared) == 1 else None
    return tree


def scan_tree(root: Path) -> Optional[OdooTree]:
    """The Odoo source tree, else the repository of addons, at ``root`` (``None`` when it is neither): the series it
    declares and its addons."""
    from pyspector.verify.adapters.environment import odoo_series

    root = Path(root).resolve()
    declared = odoo_series(root)
    if declared is None:
        return _scan_addons(root)
    tree = OdooTree(root=root, series=declared[0])
    for base in ADDONS_DIRS:
        directory = root / base
        if not directory.is_dir():
            continue
        found = False
        for child in sorted(directory.iterdir()):
            manifest = child / MANIFEST
            if not child.is_dir() or not manifest.is_file():
                continue
            data = _manifest(manifest)
            if data is None:
                continue
            found = True
            auto = data.get("auto_install", False)
            tree.addons.setdefault(child.name, Addon(
                name=child.name, path="%s/%s" % (base, child.name),
                depends=[str(d) for d in data.get("depends") or [] if isinstance(d, str)],
                auto_install=[str(d) for d in auto] if isinstance(auto, (list, tuple)) else bool(auto),
                installable=bool(data.get("installable", True))))
        if found:
            tree.addons_dirs.append(base)
    return tree


def install_set(tree: OdooTree, addon: str) -> List[str]:
    """The addons a database gets when ``addon`` is installed: base, the addon and what it depends on, then every
    addon Odoo installs on its own once its trigger is (``auto_install``: all its dependencies, or the ones listed),
    with what that one depends on - repeated until nothing is added."""
    installed: Set[str] = set()

    def add(name: str) -> None:
        if name in installed or name not in tree.addons:
            return
        installed.add(name)
        for dep in tree.addons[name].depends:
            add(dep)

    add("base")
    add(addon)
    changed = True
    while changed:
        changed = False
        for name, info in sorted(tree.addons.items()):
            if name in installed or not info.installable or not info.auto_install:
                continue
            trigger = info.depends if info.auto_install is True else info.auto_install
            if set(trigger) <= installed:
                add(name)
                changed = True
    return sorted(installed)


# --------------------------------------------------------------------------------------------
# controller routes (a repository of addons)
# --------------------------------------------------------------------------------------------

def _module_imports(tree: ast.Module) -> Dict[str, str]:
    """Local name -> what it names (``http`` -> ``odoo.http`` after ``from odoo import http``)."""
    found: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                found[alias.asname or alias.name] = "%s.%s" % (node.module, alias.name)
    return found


def is_route_decorator(imports: Dict[str, str], decorator: ast.expr) -> bool:
    """Is ``decorator`` a call of Odoo's route decorator as the module imports it (``http.route(...)`` after ``from
    odoo import http``, ``route(...)`` after ``from odoo.http import route``)?"""
    if not isinstance(decorator, ast.Call):
        return False
    name = C.dotted_name(decorator.func)
    if not name:
        return False
    head, _, tail = name.partition(".")
    module = imports.get(head)
    return module is not None and ("%s.%s" % (module, tail) if tail else module) == ROUTE_DECORATOR


def _keyword(call: ast.Call, name: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _text(node: Optional[ast.expr]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class _Scope:
    """Where the names of a route decorator are looked up: the body of its class (a decorator runs in the class
    namespace), its module, then the modules it imports from: of its own package (relative imports) and of the
    repository's addons (``from odoo.addons.<addon>.utils.compat import JSON_ROUTE_TYPE``, an addon of the root)."""

    def __init__(self, tree: ast.Module, path: Path, cls: Optional[ast.ClassDef] = None,
                 root: Optional[Path] = None, extra_roots: Sequence[Path] = ()) -> None:
        self.tree, self.path, self.cls, self.root = tree, path, cls, root
        #: other directories of addons the install has (an addon fetched from another repository, ``repair_start``)
        self.extra_roots = tuple(extra_roots)

    def sibling(self, tree: ast.Module, path: Path) -> "_Scope":
        return _Scope(tree, path, root=self.root, extra_roots=self.extra_roots)

    def addon_module(self, dotted: str) -> Optional["_Scope"]:
        """The module ``odoo.addons.<addon>.<...>`` names when the addon is one of the repository's root (or of an
        addons directory the install adds)."""
        parts = dotted.split(".")
        if self.root is None or len(parts) < 3 or parts[:2] != ["odoo", "addons"]:
            return None
        for base in (self.root,) + self.extra_roots:
            target = base.joinpath(*parts[2:])
            for candidate in (target.with_suffix(".py"), target / "__init__.py"):
                if candidate.is_file() and (base / parts[2] / MANIFEST).is_file():
                    tree = C.parse_python(candidate)
                    if tree is not None:
                        return self.sibling(tree, candidate)
        return None

    def module(self, level: int, dotted: str) -> Optional["_Scope"]:
        base = self.path.parent
        for _ in range(max(level, 1) - 1):
            base = base.parent
        target = base.joinpath(*dotted.split(".")) if dotted else base
        for candidate in (target.with_suffix(".py"), target / "__init__.py"):
            if candidate.is_file():
                tree = C.parse_python(candidate)
                if tree is not None:
                    return self.sibling(tree, candidate)
        return None


def _assigned(body: Sequence[ast.stmt], name: str) -> Optional[ast.expr]:
    found = None
    for node in body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            found = node.value
    return found


def _lookup(scope: _Scope, name: str, depth: int) -> Optional[Tuple[ast.expr, _Scope]]:
    """The expression ``name`` is bound to where the decorator is evaluated, and the scope that expression's own names
    are looked up in."""
    if depth > 4:
        return None
    if scope.cls is not None:
        value = _assigned(scope.cls.body, name)
        if value is not None:
            return value, scope.sibling(scope.tree, scope.path)
    value = _assigned(scope.tree.body, name)
    if value is not None:
        return value, scope.sibling(scope.tree, scope.path)
    for node in scope.tree.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if (alias.asname or alias.name) == name:
                    other = (scope.module(node.level, node.module or "") if node.level
                             else scope.addon_module(node.module or ""))
                    return _lookup(other, alias.name, depth + 1) if other is not None else None
    return None


def _resolved_text(node: Optional[ast.expr], scope: _Scope, depth: int = 0) -> Optional[str]:
    """The string a route decorator's argument evaluates to, from the forms the controllers of an online run's addon
    repositories write: a literal, a name of the class body, of the module or imported from a module of the package
    (``ISSUER_PATH``), a module of the package's attribute (``domain.PATH`` after ``from . import domain``), ``+``,
    ``%`` with one value, and an f-string of those."""
    if node is None or depth > 6:
        return None
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        found = _lookup(scope, node.id, depth)
        return _resolved_text(found[0], found[1], depth + 1) if found is not None else None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        for imported in scope.tree.body:
            if isinstance(imported, ast.ImportFrom) and imported.level and any(
                    (a.asname or a.name) == node.value.id for a in imported.names):
                original = next(a.name for a in imported.names if (a.asname or a.name) == node.value.id)
                module = scope.module(imported.level, ".".join(p for p in (imported.module, original) if p))
                found = _lookup(module, node.attr, depth) if module is not None else None
                return _resolved_text(found[0], found[1], depth + 1) if found is not None else None
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _resolved_text(node.left, scope, depth + 1), _resolved_text(node.right, scope, depth + 1)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left, right = _resolved_text(node.left, scope, depth + 1), _resolved_text(node.right, scope, depth + 1)
        try:
            return left % right if left is not None and right is not None else None
        except (TypeError, ValueError):
            return None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue) and value.conversion == -1 and value.format_spec is None:
                text = _resolved_text(value.value, scope, depth + 1)
                if text is None:
                    return None
                parts.append(text)
            else:
                return None
        return "".join(parts)
    return None


def _route_type(node: Optional[ast.expr], scope: _Scope) -> Optional[str]:
    """A route decorator's ``type`` (``http`` when unset), ``None`` when it names something that cannot be evaluated
    statically (a constant another repository's addon defines); a name bound to a choice between the two JSON-RPC
    spellings by the Odoo version (``'jsonrpc' if ODOO_VERSION >= 19 else 'json'``) is a JSON-RPC route either way."""
    if node is None:
        return "http"
    if isinstance(node, ast.Name):
        found = _lookup(scope, node.id, 0)
        if found is not None and isinstance(found[0], ast.IfExp):
            branches = {_resolved_text(found[0].body, found[1]), _resolved_text(found[0].orelse, found[1])}
            return "jsonrpc" if branches <= set(JSONRPC_TYPES) else "http"
    return _resolved_text(node, scope)


def _route_paths(call: ast.Call, scope: _Scope) -> List[str]:
    """The paths a route decorator lists: its first argument, a string or a list of strings (see
    :func:`_resolved_text`); one that cannot be evaluated statically is left out."""
    first = call.args[0] if call.args else _keyword(call, "route")
    items = first.elts if isinstance(first, (ast.List, ast.Tuple)) else [first] if first is not None else []
    return [p for p in (_resolved_text(e, scope) for e in items) if p and p.startswith("/")]


def _base_class(base: ast.expr, scope: _Scope) -> Optional[Tuple[ast.ClassDef, _Scope]]:
    """A controller base in this scanned tree, including a relative or another scanned addon's import."""
    name = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else None)
    if name is None:
        return None
    if isinstance(base, ast.Name):
        local = next((n for n in scope.tree.body if isinstance(n, ast.ClassDef) and n.name == name), None)
        if local is not None:
            return local, _Scope(scope.tree, scope.path, local, scope.root, scope.extra_roots)
    for imported in scope.tree.body:
        if not isinstance(imported, ast.ImportFrom):
            continue
        for alias in imported.names:
            if isinstance(base, ast.Name) and (alias.asname or alias.name) == base.id:
                module = (scope.module(imported.level, imported.module or "") if imported.level
                          else scope.addon_module(imported.module or ""))
                original = alias.name
            elif isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) \
                    and (alias.asname or alias.name) == base.value.id:
                dotted = ".".join(p for p in (imported.module, alias.name) if p)
                module = scope.module(imported.level, dotted) if imported.level else scope.addon_module(dotted)
                original = base.attr
            else:
                continue
            if module is None:
                continue
            found = next((n for n in module.tree.body if isinstance(n, ast.ClassDef) and n.name == original), None)
            if found is not None:
                return found, _Scope(module.tree, module.path, found, module.root, module.extra_roots)
    return None


def _merged_route_call(parent: ast.Call, parent_scope: _Scope, child: ast.Call) -> ast.Call:
    """Odoo combines route options across overrides; the child's explicit options win."""
    kind = _route_type(_keyword(parent, "type"), parent_scope) or "http"
    auth = _resolved_text(_keyword(parent, "auth"), parent_scope) or "user"
    methods_node = _keyword(parent, "methods")
    methods = [str(m.value) for m in getattr(methods_node, "elts", [])
               if isinstance(m, ast.Constant) and isinstance(m.value, str)]
    csrf_node = _keyword(parent, "csrf")
    csrf = csrf_node.value if isinstance(csrf_node, ast.Constant) and isinstance(csrf_node.value, bool) else kind == "http"
    inherited = {"type": ast.Constant(kind), "auth": ast.Constant(auth), "csrf": ast.Constant(csrf)}
    if methods:
        inherited["methods"] = ast.List(elts=[ast.Constant(m) for m in methods], ctx=ast.Load())
    child_keywords = {k.arg: k for k in child.keywords if k.arg is not None}
    keywords = [ast.keyword(arg=name, value=value) for name, value in inherited.items() if name not in child_keywords]
    keywords.extend(child.keywords)
    return ast.Call(func=child.func, args=list(child.args) or list(parent.args), keywords=keywords)


def _inherited_route(cls: ast.ClassDef, method: str, scope: _Scope, depth: int = 0
                     ) -> Optional[Tuple[ast.Call, _Scope, List[str]]]:
    """Find the declared route in a scanned parent. Parents only in the image have no source here to verify."""
    if depth > 5:
        return None
    for base in cls.bases:
        found = _base_class(base, scope)
        if found is None:
            continue
        ancestor, home = found
        fn = next((n for n in ancestor.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.name == method), None)
        if fn is None:
            deeper = _inherited_route(ancestor, method, home, depth + 1)
            if deeper is not None:
                return deeper
            continue
        imports = _module_imports(home.tree)
        call = next((d for d in fn.decorator_list if is_route_decorator(imports, d)), None)
        if call is None:
            continue                              # an undecorated override unpublishes the route
        paths = _route_paths(call, home)
        if paths:
            return call, home, paths
        deeper = _inherited_route(ancestor, method, home, depth + 1)
        if deeper is not None:
            inherited, origin, paths = deeper
            return _merged_route_call(inherited, origin, call), home, paths
    return None


def _factory_definition(name: str, scope: _Scope) -> Optional[Tuple[ast.FunctionDef, "_Scope"]]:
    """The module-level ``def name(...)`` the module of ``scope`` defines, or imports from a module of its package or of
    the repository's addons, with that module's scope."""
    for node in scope.tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node, scope.sibling(scope.tree, scope.path)
    for node in scope.tree.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if (alias.asname or alias.name) == name:
                    other = (scope.module(node.level, node.module or "") if node.level
                             else scope.addon_module(node.module or ""))
                    if other is None:
                        return None
                    found = next((n for n in other.tree.body if isinstance(n, ast.FunctionDef) and n.name == alias.name),
                                 None)
                    return (found, other) if found is not None else None
    return None


class _Bound(ast.NodeTransformer):
    """A copy of an expression with the names of a factory's parameters replaced by what a call passes them; a
    ``list(x)``/``tuple(x)`` of a passed list or tuple is that list."""

    def __init__(self, bound: Dict[str, ast.expr]) -> None:
        self.bound = bound

    def visit_Name(self, node: ast.Name) -> ast.AST:
        return self.bound.get(node.id, node)

    def visit_Call(self, node: ast.Call) -> ast.AST:
        node = self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id in ("list", "tuple") and len(node.args) == 1 \
                and not node.keywords and isinstance(node.args[0], (ast.List, ast.Tuple)):
            return node.args[0]
        return node


def _factory_route(decorator: ast.expr, scope: _Scope) -> Optional[ast.Call]:
    """A decorator factory of the repository that wraps the handler in Odoo's route decorator: ``@app_route('/x',
    auth='none', methods=('GET', 'POST'))`` where ``def app_route(route, auth='user', methods=('POST',))`` returns a
    decorator whose wrapper is ``@http.route(route, type='http', auth=auth, methods=list(methods))``.  The route
    decorator as that call applies it: the factory's parameters replaced by the call's arguments (else their
    defaults)."""
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Name):
        return None
    found = _factory_definition(decorator.func.id, scope)
    if found is None:
        return None
    factory, home = found
    imports = _module_imports(home.tree)
    inner = None
    for node in ast.walk(factory):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not factory:
            inner = next((d for d in node.decorator_list if is_route_decorator(imports, d)), None)
            if inner is not None:
                break
    if inner is None:
        return None
    args = factory.args
    positional = list(args.posonlyargs) + list(args.args)
    bound: Dict[str, ast.expr] = dict(zip([a.arg for a in positional][len(positional) - len(args.defaults):],
                                          args.defaults))
    bound.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    bound.update({a.arg: value for a, value in zip(positional, decorator.args)})
    bound.update({k.arg: k.value for k in decorator.keywords if k.arg})
    call = _Bound(bound).visit(copy.deepcopy(inner))
    return call if isinstance(call, ast.Call) else None


def _kwarg_reads(fn: ast.AST, kwarg: str) -> List[Tuple[str, bool]]:
    """The keys a handler reads off its ``**kw``: ``kw.get('x')``/``kw.pop('x')`` (optional), ``kw['x']`` (required)."""
    reads: List[Tuple[int, int, str, bool]] = []

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) \
                    and child.func.attr in ("get", "pop") and isinstance(child.func.value, ast.Name) \
                    and child.func.value.id == kwarg and child.args and _text(child.args[0]):
                reads.append((child.lineno, child.col_offset, str(_text(child.args[0])), False))
            elif isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name) and child.value.id == kwarg:
                key = _text(C.subscript_slice(child))
                if key:
                    reads.append((child.lineno, child.col_offset, key, True))
            visit(child)

    visit(fn)
    out: Dict[str, bool] = {}
    for _line, _col, key, required in sorted(reads):
        out[key] = out.get(key, False) or required
    return list(out.items())


def _controller_route(template: str, call: ast.Call, fn: Any, cls: ast.ClassDef, rel: str, addon: Addon,
                      served: bool, kind: str = "http") -> RouteSpec:
    kind = "jsonrpc" if kind in JSONRPC_TYPES else kind
    auth = _text(_keyword(call, "auth")) or "user"
    methods_node = _keyword(call, "methods")
    methods = [str(m.value).upper() for m in getattr(methods_node, "elts", [])
               if isinstance(m, ast.Constant) and isinstance(m.value, str)]
    csrf_node = _keyword(call, "csrf")
    csrf = csrf_node.value if isinstance(csrf_node, ast.Constant) and isinstance(csrf_node.value, bool) else kind == "http"
    url_vars = {p.name: p.converter for p in C.parse_path_params(template, "flask")}
    takes_get = not methods or "GET" in methods
    location = "json" if kind == "jsonrpc" else ("query" if takes_get else "form")
    args = fn.args
    positional = list(args.posonlyargs) + list(args.args)
    defaults = dict(zip([a.arg for a in positional][len(positional) - len(args.defaults):], args.defaults))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    params: List[InputSpec] = []
    for arg in positional[1:] + list(args.kwonlyargs):
        default = defaults.get(arg.arg)
        params.append(InputSpec(name=arg.arg, location="path" if arg.arg in url_vars else location,
                                required=default is None,
                                default=ast.unparse(default) if default is not None else None))
    kwarg = args.kwarg.arg if args.kwarg is not None else None
    if kwarg:
        for key, required in _kwarg_reads(fn, kwarg):
            if not any(p.name == key for p in params):
                params.append(InputSpec(name=key, location=location, required=required))
    return RouteSpec(
        path=template, methods=methods or ["GET", "POST"], handler=fn.name, handler_qualname="%s.%s" % (cls.name, fn.name),
        file=rel, line=fn.lineno, end_line=getattr(fn, "end_lineno", None), params=params,
        body_kind="json" if kind == "jsonrpc" else ("form" if not takes_get else "none"),
        auth_required=auth in SIGNED_IN_AUTH,
        extras={"odoo_route_type": kind, "odoo_auth": auth, "odoo_csrf": csrf, "odoo_kwarg": kwarg,
                "odoo_addon": addon.name, "served": served, "path_converters": dict(url_vars),
                "root_file": addon.path, "root_scope": "", "root_app": addon.name})


def controller_routes(root: Path, addon: Addon, served: bool = True, extra_roots: Sequence[Path] = ()) -> List[RouteSpec]:
    """The routes the controllers of ``addon`` declare (one per path of each decorator), handlers in file order;
    names are also looked up in the addons of ``extra_roots``.  A route whose ``type`` cannot be evaluated is served
    as ``http`` and marked (``odoo_type_unresolved``)."""
    out: List[RouteSpec] = []
    for path in C.iter_python_files(Path(root) / addon.path):
        tree = C.parse_python(path)
        if tree is None:
            continue
        imports = _module_imports(tree)
        rel = C.rel_posix(path, Path(root))
        for cls in tree.body:
            if not isinstance(cls, ast.ClassDef):
                continue
            for fn in cls.body:
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                scope = _Scope(tree, path, cls, root=Path(root), extra_roots=extra_roots)
                call = next((d for d in fn.decorator_list if is_route_decorator(imports, d)), None)
                if call is None:
                    # a decorator factory of the repository that applies the route decorator to its wrapper
                    call = next((c for c in (_factory_route(d, scope) for d in fn.decorator_list) if c is not None),
                                None)
                if call is None:
                    continue
                paths = _route_paths(call, scope)
                effective = call
                if not paths:
                    inherited = _inherited_route(cls, fn.name, scope)
                    if inherited is not None:
                        parent, parent_scope, paths = inherited
                        effective = _merged_route_call(parent, parent_scope, call)
                kind = _route_type(_keyword(effective, "type"), scope)
                for template in paths:
                    route = _controller_route(template, effective, fn, cls, rel, addon, served, kind or "http")
                    if kind is None:
                        route.extras["odoo_type_unresolved"] = True
                    if effective is not call:
                        route.extras["odoo_inherited_path"] = True
                    out.append(route)
    return out


def refresh_route_types(app: AppModel, extra_root: Path) -> int:
    """Read again, with the addons of ``extra_root`` (an addon fetched from another repository), the routes of ``app``
    whose type could not be evaluated, and correct them in place (their type, body, the location of their
    parameters); returns how many changed."""
    tree = scan_tree(Path(app.project_root))
    if tree is None:
        return 0
    fresh: Dict[Tuple[str, bool], List[RouteSpec]] = {}
    changed = 0
    for route in app.routes:
        name = route.extras.get("odoo_addon")
        if not route.extras.get("odoo_type_unresolved") or name not in tree.addons:
            continue
        served = bool(route.extras.get("served", True))
        if (name, served) not in fresh:
            fresh[(name, served)] = controller_routes(Path(app.project_root), tree.addons[name], served=served,
                                                      extra_roots=[Path(extra_root)])
        match = next((r for r in fresh[(name, served)] if r.handler_qualname == route.handler_qualname
                      and r.path == route.path and C.paths_match(r.file, route.file)), None)
        if match is None or match.extras.get("odoo_type_unresolved"):
            continue
        extras = dict(route.extras)
        extras.update(match.extras)
        extras.pop("odoo_type_unresolved", None)
        for key in ("params", "body_kind", "methods"):
            setattr(route, key, copy.deepcopy(getattr(match, key)))
        route.extras = extras
        changed += 1
    return changed


def _flow_start(descriptor: FindingDescriptor) -> Optional[Tuple[str, str]]:
    """``(file, qualname)`` of the function a finding's flow starts in: its trace's first step (the source), else the
    function of its sink; ``None`` when that is module-level code."""
    for step in descriptor.trace or []:
        if step.location is not None and step.location.file:
            return (step.location.file, step.function) if step.function else None
    sink = descriptor.sink
    file = (sink.location.file if sink is not None and sink.location is not None else None) or descriptor.file_path
    function = sink.function if sink is not None else None
    return (file, function) if file and function else None


# --------------------------------------------------------------------------------------------
# what an addon's install needs from outside its repository
# --------------------------------------------------------------------------------------------

def package_install_command(package: str) -> List[str]:
    """The image build step for a Python package an addon declares: installed for the image's Odoo when Odoo would
    not find it."""
    # each one alone, and one that does not install (a name that is no distribution) leaves the others: Odoo then
    # names the one it lacks.  Only a package the image's Odoo does not find is installed: reinstalling one the
    # image ships put a newer copy ahead of the distribution's, which the distribution's other packages do not
    # load with (a newer cryptography under the image's pyOpenSSL: ``module 'lib' has no attribute 'GEN_EMAIL'``,
    # and Odoo itself no longer started)
    # Resolve against the image's installed distributions first.  Using --ignore-installed for every missing
    # package also reinstalls its already-present dependencies, and can put a new cryptography ahead of the
    # image's pyOpenSSL.  If pip cannot uninstall a distribution-owned package (no RECORD), install only the
    # requested distribution as a fallback; Odoo's startup will still expose any genuinely missing dependency.
    return ["sh", "-c", "%s -c %s %s >/dev/null 2>&1 && echo 'already installed: %s' || "
            "(%s -m pip install --break-system-packages %s || "
            "%s -m pip install --break-system-packages --ignore-installed --no-deps %s || "
            "echo 'not installed: %s')" % (
                IMAGE_PYTHON, shlex.quote(_ODOO_FINDS), shlex.quote(package), package,
                IMAGE_PYTHON, shlex.quote(package), IMAGE_PYTHON, shlex.quote(package), package)]


def start_failure_summary(detail: str) -> Optional[str]:
    """What stopped Odoo from installing the database, in a sentence, for the refusals seen on real repositories: a
    dependency in no addons path, a declared Python package that did not install, the addon's own data that does not
    load on the series (the addon does not install as published)."""
    text = detail or ""
    found = MISSING_DEPENDENCY.search(text)
    if found:
        return ("odoo: %s depends on the addon %s, which neither the repository nor the image holds"
                % (found.group(1), found.group(2)))
    found = MISSING_PACKAGE.search(text)
    if found:
        return ("odoo: %s declares the Python package %s, which does not install for the image's Odoo"
                % (found.group(1), found.group(2)))
    found = DATA_PARSE_ERROR.search(text)
    if found:
        cause = DATABASE_ERROR.search(text[:found.start()])
        return ("odoo: the addon does not install as published: its data %s (line %s) does not load%s"
                % (found.group(1), found.group(2), ": " + cause.group(1).strip()[:300] if cause else ""))
    return None


def remote_repository(root: Path) -> Optional[str]:
    """The public GitHub location of the checkout at ``root`` (its ``origin``, credentials dropped), else None."""
    from pyspector.verify.ai_environment import public_repository

    try:
        res = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True, text=True,
                             timeout=10, env=_git_env(None))
    except (OSError, subprocess.SubprocessError):
        return None
    return public_repository(res.stdout.strip()) if res.returncode == 0 else None


def _git_env(home: Optional[str]) -> Dict[str, str]:
    """The environment of a git command on a source nobody vouched for: no configuration of the host (credential
    helpers, URL rewrites carrying tokens), no prompt."""
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TMPDIR", "HTTPS_PROXY",
                                                         "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "HOME": home or tempfile.gettempdir()})
    return env


def clone_source(url: str, branch: Optional[str], dest: Path, timeout_s: float = FETCH_TIMEOUT_S) -> bool:
    """A shallow clone of the public repository ``url`` (``branch``, else its default one) into ``dest``, without the
    host's git configuration or credentials, hooks, submodules or symlinks."""
    argv = ["git", "-c", "credential.helper=", "-c", "core.hooksPath=%s" % os.devnull, "-c", "core.symlinks=false",
            "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "clone", "-q", "--depth", "1",
            "--single-branch", "--no-tags", "--no-recurse-submodules"]
    argv += (["--branch", branch] if branch else []) + [url, str(dest)]
    with tempfile.TemporaryDirectory(prefix="pyspector-git-home-") as home:
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s, env=_git_env(home))
        except (OSError, subprocess.SubprocessError):
            return False
    return res.returncode == 0


def fetch_addon(source: Any, missing: str, series: Optional[str], work: Path,
                clone: Optional[Callable[[str, Optional[str], Path], bool]] = None) -> Optional[Path]:
    """The directory of the addon ``missing`` in ``source`` (an ``ai_environment.AddonSource``) cloned under ``work``:
    the proposed branch (else the series', then the default one), the proposed directory (else the addon's name, or
    the repository itself when it is named after the addon), only when its manifest says it is installable and
    declares no other series."""
    from pyspector.verify.ai_environment import GITHUB_REPOSITORY

    found = GITHUB_REPOSITORY.match(source.repository)
    if found is None:
        return None
    repo = found.group(2)[:-4] if found.group(2).endswith(".git") else found.group(2)
    url = "https://github.com/%s/%s.git" % (found.group(1), repo)
    dest = work / "clone"
    cloned = False
    for branch in dict.fromkeys([source.branch or series, None]):
        if (clone or clone_source)(url, branch, dest):
            cloned = True
            break
        shutil.rmtree(dest, ignore_errors=True)       # a clone that failed may leave part of the directory
    if not cloned:
        return None
    candidates = ([dest / source.path] if source.path else []) + [dest / missing] + ([dest] if repo == missing else [])
    for directory in candidates:
        if not (directory / MANIFEST).is_file() or (directory != dest and directory.name != missing):
            continue
        data = _manifest(directory / MANIFEST) or {}
        declared, _ = _version_series(directory / MANIFEST)
        if data.get("installable", True) is False or (series and declared and declared != series):
            continue
        return directory
    return None


# --------------------------------------------------------------------------------------------
# the adapter
# --------------------------------------------------------------------------------------------

def _server_options(tree: OdooTree) -> List[str]:
    return ["--addons-path=%s" % ",".join(tree.addons_dirs), "--data-dir=%s" % DATA_DIR, "--db_host=%s" % DB_HOST,
            "--db_port=5432", "--db_user=%s" % DB_USER, "--db_password=%s" % DB_PASSWORD]


def launch_for(tree: OdooTree, addon: str) -> LaunchSpec:
    """Create the database with ``addon`` installed, then serve it: the tree's own ``odoo-bin`` with the image's Odoo
    hidden, or for a repository of addons the image's own Odoo."""
    from pyspector.verify.services import declared_service

    options = _server_options(tree)
    server = [IMAGE_SERVER] if tree.kind == "addons" else ["python3", "odoo-bin"]
    init = server + options + ["-d", DATABASE, "-i", addon, "--stop-after-init"]
    serve = server + options + ["-d", DATABASE, "--db-filter=^%s$" % DATABASE, "--http-interface=0.0.0.0",
                                "--http-port=%s" % C.PORT_TOKEN, "--max-cron-threads=0"]
    script = "%s && exec %s" % (" ".join(shlex.quote(a) for a in init), " ".join(shlex.quote(a) for a in serve))
    # the official image connects without TLS: no certificate image is built for its database
    service = declared_service("postgres", [DB_HOST], {"POSTGRES_USER": DB_USER, "POSTGRES_PASSWORD": DB_PASSWORD,
                                                        "POSTGRES_DB": "postgres"}, tls=False)
    return LaunchSpec(command=["sh", "-c", script], env={"PYTHONUNBUFFERED": "1"}, workdir=".", port=PORT,
                      health_path="/web/health", health_timeout_s=600, scratch_dirs=[DATA_DIR], services=[service],
                      hidden_dirs=[] if tree.kind == "addons" else [IMAGE_ODOO])


def default_entry(tree: OdooTree) -> str:
    """The addon a database gets when no finding chose one: ``base`` in a source tree, else the repository's first
    installable addon."""
    if tree.kind != "addons":
        return "base"
    if tree.source_module in tree.addons:
        return str(tree.source_module)
    return next((name for name, info in sorted(tree.addons.items()) if info.installable), sorted(tree.addons)[0])


class OdooAdapter(FrameworkAdapter):
    """An Odoo source tree or a repository of addons: one entry per addon, served by the official image of the series
    the tree declares."""

    name = "odoo"

    # -- detection -----------------------------------------------------------------------------
    def detect(self, project_root: Path) -> Optional[Detection]:
        tree = scan_tree(Path(project_root))
        if tree is None or not tree.addons:
            return None
        if tree.kind == "addons":
            evidence = "a repository of %d Odoo addons (%s), series %s" % (
                len(tree.addons), MANIFEST, tree.series or "not declared by their manifests' version")
        else:
            evidence = "Odoo %s source tree (odoo/release.py, odoo-bin) with %d addons in %s" % (
                tree.series, len(tree.addons), ", ".join(tree.addons_dirs))
        return Detection(adapter=self.name, confidence=0.9, app_dir=".", evidence=[evidence])

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        tree = scan_tree(root)
        if tree is None:
            raise ValueError("not an Odoo source tree")
        addon = getattr(detection, "entry", None) or default_entry(tree)
        if addon not in tree.addons:
            raise ValueError("no addon %r in the tree" % addon)
        if tree.kind == "addons":
            app = self._discover_addons(root, tree, addon, detection)
            if tree.source_error:
                app.unlaunchable = "odoo: %s" % tree.source_error
            return app
        modules = install_set(tree, addon)
        installed = [tree.addons[m].path for m in modules if not tree.addons[m].path.startswith("odoo/")]
        # a new database lists every addon of the addons paths (base's own data refers to the categories their
        # manifests declare), and installed addons import modules of others: the Python files (manifests included)
        # of every addon are copied too
        modules_of_all = ["%s/*.py" % base for base in tree.addons_dirs if not base.startswith("odoo/")]
        copy_paths = ["odoo-bin", "odoo"] + installed + modules_of_all
        # the database is created in English, for which no addon ships a translation catalog: none is read, and the
        # catalogs would make the copy several times larger
        catalogs = ["%s/%s" % (info.path, name) for info in tree.addons.values() for name in CATALOG_DIRS
                    if (root / info.path / name).is_dir()]
        notes = ["odoo: the series %s; the database gets %s and the %d addons installed with it" % (
                     tree.series, addon, len(modules) - 1),
                 "odoo: the sandbox copies the core, those addons, and the Python files of the %d others" % (
                     len(tree.addons) - len(modules)),
                 "odoo: the translation catalogs of %d addons are left out (the database is in English)" % len(
                     {c.rsplit("/", 1)[0] for c in catalogs})]
        entries = {C.root_id((info.path, "", info.name)): info.name for info in tree.addons.values()}
        return AppModel(framework=self.name, project_root=str(root), app_dir=".", routes=[],
                        launch=launch_for(tree, addon), health_path="/web/health",
                        databases=[DbInfo(kind="postgres", detail="the official Odoo image's database", external=True)],
                        services_provided=["postgres"], python_version=None, entrypoint="odoo-bin", notes=notes,
                        entry=getattr(detection, "entry", None), entries=entries, copy_paths=copy_paths,
                        copy_exclude=catalogs, runtime_dependencies=True)

    def _discover_addons(self, root: Path, tree: OdooTree, addon: str, detection: Detection) -> AppModel:
        """A repository of addons on the official image of its series: the whole repository is an addons path, the
        database gets ``addon`` and what it depends on, and its controllers' routes are listed."""
        info = tree.addons[addon]
        modules = install_set(tree, addon)
        catalogs = ["%s/%s" % (a.path, name) for a in tree.addons.values() for name in CATALOG_DIRS
                    if (root / a.path / name).is_dir()]
        routes = controller_routes(root, info, served=True)
        # the addons of the install, and the Python files of the others (addons import each other's modules); the
        # rest of a large repository (another addon's assets and data) is never read
        copy_paths = [tree.addons[m].path for m in modules] + ["*.py"]
        packages = list(dict.fromkeys(p for m in modules for p in tree.addons[m].python))
        notes = ["odoo: a repository of %d addons served by the official image's Odoo of the series %s; the database "
                 "gets %s and the %d addons of the repository installed with it (the image's own addons as they "
                 "depend on them)" % (len(tree.addons), info.series or tree.series or "?", addon, len(modules) - 1),
                 "odoo: the sandbox copies those addons and the Python files of the %d others" % (
                     len(tree.addons) - len(modules)),
                 "odoo: %d route(s) of the controllers of %s" % (len(routes), addon)]
        if packages:
            notes.append("odoo: the Python packages the install's manifests declare are installed for the image's "
                         "Odoo: %s" % ", ".join(packages))
        unlaunchable: Optional[str] = None
        if not info.installable:
            unlaunchable = "odoo: the manifest of %s declares it not installable" % addon
        elif info.series is None and tree.series is None:
            unlaunchable = ("odoo: the manifest of %s declares no Odoo series in its version, and the installable "
                            "addons declare no single one (%s)" % (addon, ", ".join(sorted(
                                {a.series or "none" for a in tree.addons.values() if a.installable}))))
        entries = {C.root_id((a.path, "", a.name)): a.name for a in tree.addons.values()}
        launch = launch_for(tree, addon)
        launch.install_commands = [package_install_command(p) for p in packages]
        return AppModel(framework=self.name, project_root=str(root), app_dir=".", routes=routes,
                        launch=launch, health_path="/web/health",
                        databases=[DbInfo(kind="postgres", detail="the official Odoo image's database", external=True)],
                        services_provided=["postgres"], python_version=None, entrypoint=IMAGE_SERVER, notes=notes,
                        unlaunchable=unlaunchable, entry=getattr(detection, "entry", None) or tree.source_module,
                        entries=entries,
                        copy_paths=copy_paths, copy_exclude=catalogs, runtime_dependencies=True)

    # -- preconditions -------------------------------------------------------------------------
    def ai_context(self, app: AppModel, route: RouteSpec, running: Any) -> Dict[str, Any]:
        """For a controller route a signed-in attacker calls: the addons of the install outside the image, their
        groups (by external id) and their models with their required fields, read from the running registry as the
        administrator.  What a hint's preconditions may name (``apply_preconditions``)."""
        attacker = route.extras.get("odoo_attacker")
        modules = install_addons(app)
        if not isinstance(attacker, dict) or not modules:
            return {}
        # the install's groups and models do not change while the server runs (a precondition creates records, no
        # models): read once per server, not per finding (some fifty calls, 23 s on the online run)
        known = getattr(running, "_odoo_ai_context", None)
        if isinstance(known, dict) and tuple(modules) in known:
            return _context_for(known[tuple(modules)], route.extras.get("odoo_addon"))
        context = self._read_ai_context(running, modules)
        try:
            running._odoo_ai_context = {**(known if isinstance(known, dict) else {}), tuple(modules): context}
        except AttributeError:
            pass
        return _context_for(context, route.extras.get("odoo_addon"))

    def _read_ai_context(self, running: Any, modules: List[str]) -> Dict[str, Any]:
        """The install's groups and every model its addons created, with their stored fields, in creation order: a
        handful of calls, whatever the number of models (:func:`_context_for` orders and bounds them per finding)."""
        admin = _Client(running)
        admin.login(*ADMIN)
        groups = admin.call("ir.model.data", "search_read", [[["model", "=", "res.groups"], ["module", "in", modules]]],
                            {"fields": ["module", "name", "res_id"], "limit": 40, "order": "module, name"}) or []
        labels = {g["id"]: g.get("name") for g in admin.call("res.groups", "read",
                                                              [[g["res_id"] for g in groups], ["name"]]) or []}
        owned = admin.call("ir.model.data", "search_read", [[["model", "=", "ir.model"], ["module", "in", modules]]],
                           {"fields": ["module", "name", "res_id"], "order": "id"}) or []
        # the addon that created each model: the first external id registered for it (an addon that only extends a
        # model of Odoo's own addons registers one after the creator's)
        creators: Dict[str, str] = {}
        names = sorted({o["name"] for o in owned})
        for row in (admin.call("ir.model.data", "search_read", [[["model", "=", "ir.model"], ["name", "in", names]]],
                               {"fields": ["module", "name"], "order": "id"}) or []) if names else []:
            creators.setdefault(row["name"], row["module"])
        created = {o["res_id"]: o["module"] for o in owned if creators.get(o["name"]) == o["module"]}
        rows = (admin.call("ir.model", "read", [sorted(created), ["model", "name"]]) or []) if created else []
        stored: Dict[str, List[Dict[str, Any]]] = {}
        if rows:
            for f in _fields(admin, [["model", "in", [r["model"] for r in rows]], ["store", "=", True]],
                             ["model", "name", "ttype", "relation", "required"]):
                if f["name"] not in ("id", "create_uid", "create_date", "write_uid", "write_date", "display_name",
                                     "__last_update"):
                    stored.setdefault(f["model"], []).append(f)
        models = []
        for row in sorted(rows, key=lambda r: r["id"]):
            own = stored.get(row["model"], [])
            models.append({"model": row["model"], "label": row.get("name"), "addon": created.get(row["id"]),
                           "required": [f["name"] for f in own if f.get("required")][:12],
                           "fields": [{"name": f["name"], "type": f["ttype"], "relation": f.get("relation") or None}
                                      for f in own][:30]})
        return {"odoo": {"attacker": "an internal user with nothing but the base user group",
                         "install_addons": modules,
                         "groups": [{"name": "%s.%s" % (g["module"], g["name"]), "label": labels.get(g["res_id"])}
                                    for g in groups],
                         "models": models}}

    @staticmethod
    def _created_by(admin: _Client, model: str, modules: Sequence[str]) -> Optional[str]:
        """The addon among ``modules`` that created ``model`` (the first addon its external id was registered by),
        else ``None``."""
        first = admin.call("ir.model.data", "search_read", [[["model", "=", "ir.model"],
                                                            ["name", "=", "model_" + model.replace(".", "_")]]],
                           {"fields": ["module"], "limit": 1, "order": "id"}) or []
        return first[0]["module"] if first and first[0]["module"] in modules else None

    def apply_preconditions(self, app: AppModel, route: RouteSpec, running: Any,
                            preconditions: Dict[str, Any]) -> Dict[str, Any]:
        """As the database's administrator: grant the attacker the groups (of the install's own addons, never one that
        makes it an administrator, :data:`ADMIN_GROUPS`) and create the records (of models the install's own addons
        created, ``{{ATTACKER}}`` the attacker's id, ``{{RECORD:alias}}`` an earlier record's); the calls made become
        setup steps between the administrator's and the attacker's sign-in, sent again before every attempt.  What the
        administrator's calls gave the attacker stays in the database, so it becomes every later plan's setup too
        (``setup_requests``: the attacker's ``kept`` steps, this hint's plans included), recorded even when a later
        step fails."""
        from pyspector.verify.adapters.base import PreconditionRefused

        attacker = route.extras.get("odoo_attacker")
        if not isinstance(attacker, dict):
            raise PreconditionRefused("no signed-in attacker calls this route")
        admin = _Client(running)
        kept = attacker.get("kept")
        earlier = list(attacker.get("kept_notes") or [])
        try:
            applied = self._apply_preconditions(app, running, attacker, admin, preconditions)
        finally:
            if isinstance(kept, list):
                kept.extend(s.to_dict() for s in admin.sent if not s.result_into)
        if isinstance(kept, list):
            # the hint's own plans get the administrator's part from ``setup_requests`` like every later plan
            own = [s for s in admin.sent if s.result_into]
            applied["setup"] = (([login(DATABASE, *ADMIN).to_dict()] + [s.to_dict() for s in own] if own else [])
                                + applied.pop("attacker_setup"))
            if applied.get("granted"):
                attacker["kept_notes"].append(applied["granted"])
            if earlier:
                applied["summary"] = "%s; the attacker also keeps what earlier hints gave it in this database (%s)" % (
                    applied["summary"], "; ".join(earlier))
        else:
            applied.pop("attacker_setup")
        applied.pop("granted", None)
        return applied

    def _apply_preconditions(self, app: AppModel, running: Any, attacker: Dict[str, Any], admin: "_Client",
                             preconditions: Dict[str, Any]) -> Dict[str, Any]:
        from pyspector.verify.adapters.base import PreconditionRefused
        from pyspector.verify.ai_exploit import ATTACKER_PLACEHOLDER

        modules = install_addons(app)
        admin.login(*ADMIN)
        found = admin.call("res.users", "search_read", [[["login", "=", attacker["login"]]]],
                           {"fields": ["id"], "limit": 1})
        if not found:
            raise PreconditionRefused("the attacker's account is not in the database")
        uid = int(found[0]["id"])
        admin.sent = []
        if preconditions.get("groups"):
            granted: List[int] = []
            for name in preconditions["groups"]:
                module, xml = name.split(".", 1)
                if module not in modules:
                    raise PreconditionRefused("%s is no group of the install's own addons" % name)
                gid = _xmlid(admin, module, xml, "res.groups")
                if gid is None:
                    raise PreconditionRefused("there is no group %s" % name)
                granted.append(gid)
            field, effective = _groups_field(admin)
            admin.call("res.users", "write", [[uid], {field: [[4, g] for g in granted]}], record=True)
            admins = {g for g in (_xmlid(admin, *a.split(".", 1), "res.groups") for a in ADMIN_GROUPS) if g}
            now = set(admin.call("res.users", "read", [[uid], [effective]])[0].get(effective) or [])
            if admins & now:
                admin.call("res.users", "write", [[uid], {field: [[3, g] for g in granted]}])
                admin.sent.pop()                      # taken back: nothing the attacker keeps
                raise PreconditionRefused("the groups would make the attacker an administrator")
        ids: Dict[str, int] = {}
        made: List[str] = []            # what the administrator created for the attacker
        by_attacker: List[str] = []     # what only its owner may create, which the attacker created itself
        reused: List[str] = []          # what the attacker had already, which the addon allows only once
        created_by: Dict[str, RequestSpec] = {}
        attacker_client: Optional[_Client] = None
        if preconditions.get("records"):
            # the database's administrator is no superuser: an addon's own models may be restricted to the addon's
            # own administrative group, so in the sandbox it takes the groups of the install's own addons first
            own = admin.call("ir.model.data", "search_read", [[["model", "=", "res.groups"],
                                                               ["module", "in", modules]]], {"fields": ["res_id"]}) or []
            field, _effective = _groups_field(admin)
            if own:
                admin.call("res.users", "write", [[admin.uid], {field: [[4, int(g["res_id"])] for g in own]}],
                           record=True)
        for record in preconditions.get("records") or []:
            model = record["model"]
            if self._created_by(admin, model, modules) is None:
                raise PreconditionRefused("%s is no model the install's own addons created" % model)
            values: Dict[str, Any] = {}
            for key, value in record["values"].items():
                if value == ATTACKER_PLACEHOLDER:
                    value = uid
                elif isinstance(value, str) and value.startswith("{{RECORD:"):
                    value = ids[value[len("{{RECORD:"):-2]]
                values[key] = value
            try:
                created = admin.call(model, "create", [values], record=True)
                by, creation = made, admin.sent[-1]
            except OdooRpcError as exc:
                if "AccessError" in exc.name:
                    # a record rule lets only its owner create it (a session the user saves into): the attacker
                    # creates it, as the application's own rules let any of its users
                    if attacker_client is None:
                        attacker_client = _Client(running)
                        attacker_client.login(str(attacker["login"]), str(attacker["password"]))
                    created = attacker_client.call(model, "create", [values], record=True)
                    by, creation = by_attacker, attacker_client.sent[-1]
                else:
                    # the addon's own rule refuses a second record of the kind for the attacker (a UserError: "An MCP
                    # record already exists for this user", an earlier hint created it in this sandbox): the
                    # attacker's own is used, and the creation stays a setup step for a replay's fresh database.
                    # Any other refusal (a field the model has not: "Invalid field") fails the preconditions
                    owner = [[name, "=", uid] for name, value in record["values"].items()
                             if value == ATTACKER_PLACEHOLDER]
                    if not exc.name.endswith(".UserError") or not owner:
                        raise
                    found = admin.call(model, "search", [owner], {"order": "id desc", "limit": 1})
                    if not found:
                        raise
                    created, creation = found[0], call_kw(model, "create", [values])
                    admin.sent.append(creation)
                    by = reused
            rid = int(created[0] if isinstance(created, list) else created)
            ids[record["as"]] = rid
            created_by[record["as"]] = creation
            by.append("%s %d" % (model, rid))
        siblings = {name: str(ids[alias]) for name, alias in (preconditions.get("siblings_from") or {}).items()}
        for name, alias in (preconditions.get("siblings_from") or {}).items():
            created_by[alias].result_into = name      # a replay names the record its own setup created
        mine = [login(DATABASE, str(attacker["login"]), str(attacker["password"])).to_dict()] + [
            s.to_dict() for s in (attacker_client.sent if attacker_client is not None else [])]
        setup = [login(DATABASE, *ADMIN).to_dict()] + [s.to_dict() for s in admin.sent] + mine
        granted = []
        if preconditions.get("groups"):
            granted.append("granted the attacker %s" % ", ".join(preconditions["groups"]))
        if made:
            granted.append("created %s for it" % ", ".join(made))
        parts = ["the database's administrator " + " and ".join(granted)] if granted else []
        if by_attacker:
            parts.append("the attacker created %s itself (a record only its owner may create)"
                         % ", ".join(by_attacker))
        if reused:
            parts.append("the attacker already had %s (the addon allows one)" % ", ".join(reused))
        if siblings:
            parts.append("the request names %s" % ", ".join("%s=%s" % kv for kv in sorted(siblings.items())))
        return {"siblings": siblings, "setup": setup, "attacker_setup": mine,
                "granted": parts[0] if granted else "",
                "summary": "; ".join(parts) + " (an access the application itself offers, before the attack)"}

    # -- start ---------------------------------------------------------------------------------
    def start_failure_summary(self, app: AppModel, detail: str) -> Optional[str]:
        return start_failure_summary(detail)

    def repair_start(self, app: AppModel, launch: Any, copy_dir: Path, detail: str, advisor: Any,
                     events: Any) -> Optional[Tuple[Any, str]]:
        """Odoo refused the install because an addon depends on one neither the repository nor the image holds: the
        AI lane's model names where that addon lives (``ai_environment``), each source it names is cloned, and the
        first that holds the addon for the series is placed beside the repository's addons (with the Python packages
        it declares); the start that follows proves it.  At most :data:`MAX_FETCHED_ADDONS` per start."""
        found = MISSING_DEPENDENCY.search(detail or "")
        locate = getattr(advisor, "locate_addon_sources", None)
        if found is None or locate is None or app.project_root is None:
            return None
        needed_by, missing = found.group(1), found.group(2)
        copy_dir = Path(copy_dir)
        if (copy_dir / missing).exists():
            return None                                     # placed already: the start failed with it
        if sum(1 for n in app.notes if n.startswith(FETCHED_NOTE)) >= MAX_FETCHED_ADDONS:
            return None
        tree = scan_tree(Path(app.project_root))
        if tree is None or tree.kind != "addons":
            return None
        entry = tree.addons.get(app.entry or "") or tree.addons.get(default_entry(tree))
        series = (entry.series if entry else None) or tree.series
        needing = copy_dir / needed_by / MANIFEST
        manifest = _manifest(needing) if needing.is_file() else None
        repository = remote_repository(Path(app.project_root))
        lanes = ["alternative"] + (["rescue"] if getattr(advisor, "lane_enabled", lambda _l: False)("rescue") else [])
        tried: List[Any] = []
        for lane in lanes:
            answer = locate(missing, needed_by, series, repository, manifest or {}, lane=lane,
                            refusal=" ".join(found.group(0).split()))
            fresh = [src for src in answer.sources if src not in tried]
            events.emit("verify.start.ai_addon", lane=lane, model=answer.model, missing=missing,
                        needed_by=needed_by, sources=len(fresh), notes=answer.notes[:5],
                        duration_s=round(answer.duration_s, 3), cost_usd=answer.cost_usd)
            for source in fresh:
                tried.append(source)
                with tempfile.TemporaryDirectory(prefix="pyspector-addon-") as work:
                    addon = fetch_addon(source, missing, series, Path(work))
                    if addon is None:
                        events.emit("verify.start.ai_addon.refused", missing=missing, source=source.describe())
                        continue
                    shutil.copytree(addon, copy_dir / missing, symlinks=False,
                                    ignore=shutil.ignore_patterns(".git", *CATALOG_DIRS))
                data = _manifest(copy_dir / missing / MANIFEST) or {}
                external = data.get("external_dependencies") if isinstance(data.get("external_dependencies"), dict) else {}
                packages = [str(p) for p in external.get("python") or [] if isinstance(p, str) and _PACKAGE.match(p)]
                commands = [list(c) for c in launch.install_commands]
                commands += [c for c in map(package_install_command, packages) if c not in commands]
                note = ("%s %s, which %s depends on and the repository does not hold, from %s (the source the AI lane's "
                        "%s named; the start proves it)" % (FETCHED_NOTE, missing, needed_by, source.describe(),
                                                            answer.model or lane))
                events.emit("verify.start.ai_addon.accepted", lane=lane, model=answer.model, missing=missing,
                            needed_by=needed_by, source=source.describe())
                # a route type the fetched addon defines (re-exported by the repository's own modules) reads now
                refreshed = refresh_route_types(app, copy_dir)
                if refreshed:
                    app.notes.append("odoo: %d route(s) whose type %s defines are served as declared" % (
                        refreshed, missing))
                fetched = list(launch.fetched) + ["the addon %s from %s, named by %s" % (
                    missing, source.describe(), answer.model or lane)]
                return replace(launch, install_commands=commands, fetched=fetched), note
        return None

    # -- routes ----------------------------------------------------------------------------------
    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The model the finding's search override belongs to, searched over JSON-RPC by a signed-in user, or the
        controller route whose handler reads the finding's input, or - a flow that starts in a function no route is
        on - the route of the nearest handler whose calls reach that function; the route is served by the entry of the
        addon that holds the handler."""
        if descriptor.entry is not None and descriptor.entry.odoo_route is not None:
            return self._resolve_controller(app, descriptor)
        odoo = descriptor.entry.odoo if descriptor.entry is not None else None
        if odoo is None or not odoo.model:
            return self._resolve_caller(app, descriptor)
        tree = scan_tree(Path(app.project_root))
        file = (descriptor.sink.location.file if descriptor.sink is not None else "") or descriptor.file_path
        addon = tree.addon_of(file) if tree is not None and file else None
        if addon is None:
            return None
        source = descriptor.source.location if descriptor.source is not None else None
        for route in app.routes:
            if route.extras.get("odoo_model") == odoo.model and route.extras.get("odoo_field") == odoo.field \
                    and route.extras.get("odoo_addon") == addon.name:
                return route
        route = RouteSpec(
            path="/web/dataset/call_kw", methods=["POST"], handler=odoo.method,
            handler_qualname=(descriptor.trace[0].function if descriptor.trace and descriptor.trace[0].function
                              else odoo.method),
            file=(source.file if source is not None else file), line=source.line if source is not None else None,
            params=[InputSpec(name="domain", location="json", required=True)], body_kind="json", auth_required=True,
            extras={"odoo_model": odoo.model, "odoo_field": odoo.field, "odoo_method": odoo.method,
                    "odoo_addon": addon.name, "served": (app.entry or default_entry(tree)) == addon.name,
                    "root_file": addon.path, "root_scope": "", "root_app": addon.name})
        app.routes.append(route)
        return route

    def _resolve_controller(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route of the finding's handler, a path the finding's entry names first.  The handler is the entry's
        route handler (``route.handler``), in the file of the trace's step that runs it; a finding whose flow goes
        on into another function (a model method the handler calls, also of another addon) names that function in
        ``route.handler_qualname`` and ``route.location``, tried next.  A handler of an addon the app does not serve
        is listed as that addon's (the engine starts its entry)."""
        context = descriptor.entry.route
        if context is None:
            return None
        steps = [(t.function, t.location.file) for t in descriptor.trace or []
                 if t.function and t.location is not None and t.location.file]
        candidates: List[Tuple[str, str]] = []
        for name in dict.fromkeys(n for n in (context.handler, context.handler_qualname) if n):
            candidates.extend((name, file) for function, file in steps[:1] + steps[1:] if function == name)
        if context.handler_qualname and context.location is not None and context.location.file:
            candidates.append((context.handler_qualname, context.location.file))
        candidates = list(dict.fromkeys(candidates))
        if not candidates:
            return None

        def pick(routes: Sequence[RouteSpec]) -> Optional[RouteSpec]:
            for name, file in candidates:
                mine = [r for r in routes if r.handler_qualname == name and C.paths_match(r.file, file)]
                if mine:
                    return next((r for r in mine if r.path == context.path), mine[0])
            return None

        found = pick(app.routes)
        if found is not None:
            return found
        tree = scan_tree(Path(app.project_root))
        if tree is None:
            return None
        for _name, file in candidates:
            addon = tree.addon_of(file)
            if addon is None:
                continue
            served = (app.entry or default_entry(tree)) == addon.name
            found = pick(controller_routes(Path(app.project_root), addon, served=served))
            if found is not None:
                app.routes.append(found)
                return found
        return None

    def _resolve_caller(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route of the nearest controller handler whose calls reach the function the finding's flow starts in (its
        source's, else its sink's): a helper of a controller that reads the request Odoo binds for every request, a
        model method a handler calls (see ``_odoo_calls``).  The calls are looked for in the addon of that function and
        in the addons that depend on it (no other can import or call it); a pathless override whose parent lives only
        in the official image has no resolvable path here, and the next nearest handler is taken."""
        start = _flow_start(descriptor)
        if start is None:
            return None
        root = Path(app.project_root)
        tree = scan_tree(root)
        if tree is None:
            return None
        addon = tree.addon_of(start[0])
        if addon is None:
            return None
        served = (app.entry or default_entry(tree)) == addon.name
        # the flow starts in a handler the core did not see as one (a route declared through a decorator factory of
        # the addon, ``_factory_route``)
        own = [r for r in controller_routes(root, addon, served=served)
               if r.handler_qualname == start[1] and C.paths_match(r.file, start[0])]
        if own:
            app.routes.append(own[0])
            return own[0]
        index = self._call_index(root, tree, addon)
        for handler, _depth in index.routes_reaching(start[0], start[1]):
            owner = tree.addon_of(handler.file)
            if owner is None:
                continue
            served = (app.entry or default_entry(tree)) == owner.name
            routes = [r for r in controller_routes(root, owner, served=served)
                      if r.handler_qualname == handler.qualname and C.paths_match(r.file, handler.file)]
            if routes:
                app.routes.append(routes[0])
                return routes[0]
        return None

    def _call_index(self, root: Path, tree: OdooTree, addon: Addon) -> CallIndex:
        """The calls of ``addon`` and of the addons that depend on it (:data:`CALLER_ADDONS` addons at most), built
        once per tree and addon."""
        key = (str(Path(root).resolve()), addon.name)
        cache: Optional[Dict[Tuple[str, str], CallIndex]] = getattr(self, "_call_indexes", None)
        if cache is None:
            cache = self._call_indexes = {}
        if key not in cache:
            dependents = [a for name, a in sorted(tree.addons.items())
                          if name != addon.name and addon.name in install_set(tree, name)]
            dirs = [addon.path] + [a.path for a in dependents[:CALLER_ADDONS - 1]]
            imports: Dict[int, Dict[str, str]] = {}

            def is_route(module: ast.Module, fn: Any) -> bool:
                names = imports.setdefault(id(module), _module_imports(module))
                return any(is_route_decorator(names, d) for d in getattr(fn, "decorator_list", []))

            if len(cache) >= 8:
                cache.clear()
            cache[key] = CallIndex(root, dirs, {name: a.path for name, a in tree.addons.items()}, is_route)
        return cache[key]

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        kind = route.extras.get("odoo_route_type")
        if kind is None:
            return ["json"]                       # a model's search over JSON-RPC
        source = descriptor.source
        source_kind = source.kind if source is not None else None
        if source_kind == "http-path":
            return ["path"]
        if kind == "jsonrpc" or source_kind == "http-json":
            return ["json"]
        if source_kind == "http-body":
            # the raw body, or a JSON one when the handler reads a key of it (``json.loads(...)["x"]``)
            return ["body", "json"] if source is not None and source.name else ["body"]
        methods = route.methods or []
        found = (["query"] if "GET" in methods else []) + (["form"] if "POST" in methods else [])
        return found or ["query"]

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """A search of the route's model with ``value`` as its domain (a JSON list of conditions), or a call of a
        controller route with ``value`` in its tainted input (a JSON-RPC call's ``params`` for a ``jsonrpc`` route)."""
        if route.extras.get("odoo_route_type") is not None:
            return self._controller_request(route, descriptor, value, variant)
        if variant != "json":
            raise ValueError("an Odoo model method takes its arguments as JSON-RPC parameters, not %r" % (variant,))
        try:
            domain = json.loads(value)
        except ValueError:
            raise ValueError("an Odoo search domain is a JSON list of conditions")
        if not isinstance(domain, list):
            raise ValueError("an Odoo search domain is a JSON list of conditions")
        return call_kw(str(route.extras.get("odoo_model")), "search_count", [domain])

    @staticmethod
    def _controller_request(route: RouteSpec, descriptor: FindingDescriptor, value: str, variant: str) -> RequestSpec:
        if variant == "path" and str(value).startswith("/"):
            # Odoo's werkzeug routing merges the slashes of a path and redirects there (``GET /x//etc/passwd`` -> 308
            # ``/x/etc/passwd``): a URL variable never receives a value that starts with one
            raise ValueError("a URL variable cannot carry a value that starts with '/': the slashes are merged")
        source = descriptor.source
        tainted = (source.name if source is not None and source.name else None) or next(
            (p.name for p in route.params if p.location != "path"), "value")
        bearer = route.extras.get("odoo_auth") == "bearer"
        if route.extras.get("odoo_route_type") != "jsonrpc":
            spec = C.assemble_request(route, tainted_name=tainted, variant=variant, value=value, path_syntax="flask")
            if spec.method.upper() not in ("GET", "HEAD", "OPTIONS", "TRACE") and route.extras.get("odoo_csrf"):
                # The token comes from this sandbox's own Odoo session, also on a fix proof's fresh database.
                spec.csrf_page = "/web/login"
            if bearer:
                spec.headers.update(BEARER_SESSION_HEADERS)
            return spec
        if variant not in ("json", "path"):
            raise ValueError("a jsonrpc route takes its arguments as a JSON-RPC call's params, not %r" % (variant,))
        converters = route.extras.get("path_converters") or {}
        path_values = {p.name: C.benign_value(p.name, p.type_hint, converters.get(p.name)) for p in route.params
                       if p.location == "path" and p.name != tainted}
        params: Dict[str, Any] = {}
        for p in route.params:
            if p.location != "path" and p.name != tainted and p.required:
                params[p.name] = C.benign_json_value(p.name, p.type_hint)
        if variant == "path":
            path_values[tainted] = value
        else:
            params[tainted] = value
        spec = rpc(C.substitute_path_params(route.path, path_values, "flask"), params)
        spec.encoding = variant
        spec.route = C.route_pattern(route.path, "flask")
        if bearer:
            spec.headers.update(BEARER_SESSION_HEADERS)
        return spec

    def setup_requests(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[RequestSpec]:
        """A controller route that needs a signed-in user is called by the attacker the running database got
        (``align_running``): the administrator signs in and creates that account (again, on a fresh database: a
        replay's), then the attacker signs in."""
        attacker = route.extras.get("odoo_attacker")
        if route.extras.get("odoo_route_type") is None or route.extras.get("odoo_auth") not in SIGNED_IN_AUTH \
                or not isinstance(attacker, dict):
            return []
        steps = [login(DATABASE, *ADMIN)]
        steps.extend(RequestSpec.from_dict(r) for r in attacker.get("prepared") or [] if isinstance(r, dict))
        # what earlier preconditions gave the attacker in this database: a plan that relies on it sends it too, so its
        # replay on a fresh database (a fix proof's) and its reproduction do (an online run verified a hint that asked
        # for a session only, on the access an earlier finding's hint had granted, and its reproduction left it out)
        steps.extend(RequestSpec.from_dict(r) for r in attacker.get("kept") or [] if isinstance(r, dict))
        steps.append(login(DATABASE, str(attacker["login"]), str(attacker["password"])))
        return steps

    def plan_facts(self, app: AppModel, route: RouteSpec) -> Dict[str, str]:
        if route.extras.get("odoo_route_type") is not None:
            return {"odoo_addon": str(route.extras.get("odoo_addon") or ""),
                    "odoo_route_type": str(route.extras.get("odoo_route_type")),
                    "odoo_auth": str(route.extras.get("odoo_auth") or "")}
        return {"odoo_model": str(route.extras.get("odoo_model") or ""),
                "odoo_field": str(route.extras.get("odoo_field") or ""),
                "odoo_addon": str(route.extras.get("odoo_addon") or "")}

    # -- the running server ------------------------------------------------------------------------
    def align_running(self, app: AppModel, running: Any) -> int:
        """Prepare, as the database's administrator, what the search of each served route is proven with (see the
        module documentation): ``route.extras["odoo_seed"]``, or ``route.extras["odoo_unseeded"]`` with the reason;
        the attacker that calls each served controller route needing a signed-in user (``route.extras
        ["odoo_attacker"]``: its credentials and the administrator's call that created it); and for a repository of
        addons, whether the database got the entry's addon installed (a note)."""
        routes = [r for r in app.routes if r.extras.get("odoo_model") and r.extras.get("served") is not False]
        signed_in = [r for r in app.routes if r.extras.get("odoo_route_type") is not None
                     and r.extras.get("odoo_auth") in SIGNED_IN_AUTH and r.extras.get("served") is not False]
        tree = scan_tree(Path(app.project_root))
        addons = tree is not None and tree.kind == "addons"
        if not (routes or signed_in or addons):
            return 0
        admin = _Client(running)
        admin.login(*ADMIN)
        if addons:
            _note_install(admin, app, app.entry or default_entry(tree))
        if not (routes or signed_in):
            return 0
        attacker = _attacker(admin, running)
        created = list(admin.sent)
        # what preconditions give this attacker (its groups, the records the administrator creates for it) stays in the
        # database: every later plan for it sends those steps too (``setup_requests``), one list for all its routes
        kept: List[Dict[str, Any]] = []
        notes: List[str] = []
        for route in signed_in:
            route.extras["odoo_attacker"] = {"login": attacker["login"], "password": attacker["password"],
                                             "prepared": [r.to_dict() for r in created], "kept": kept,
                                             "kept_notes": notes}
        if signed_in:
            app.notes.append("odoo: %d route(s) that need a signed-in user are called by %s, an internal user with "
                             "nothing but the base user group" % (len(signed_in), attacker["login"]))
        if not routes:
            return len(signed_in)
        prepared = 0
        for route in routes:
            admin.sent = list(created)
            try:
                seed = _seed(admin, attacker, route)
            except (OdooRpcError, _Unseeded) as exc:
                route.extras["odoo_unseeded"] = str(exc)
                app.notes.append("odoo: %s.%s: %s" % (route.extras.get("odoo_model"), route.extras.get("odoo_field"),
                                                      exc))
                continue
            route.extras["odoo_seed"] = seed
            prepared += 1
        app.notes.append("odoo: signed in as the database's administrator; prepared %d of %d search(es) of %s" % (
            prepared, len(routes), ", ".join(sorted({str(r.extras.get("odoo_model")) for r in routes}))))
        return prepared

    def prepare_replay(self, app: AppModel, plan: ExploitPlan, running: Any) -> int:
        """A replay starts a fresh database: what the administrator prepared for the verified plan (its oracle's
        ``prepared`` requests: the attacker's account and the records its search goes through) is sent again, as the
        administrator, before the plan's own setup and exploit run.  A fix proof replays the plan on each of its
        copies, and without them the exploit found no record to count."""
        prepared = [RequestSpec.from_dict(r) for r in plan.oracle.params.get("prepared") or [] if isinstance(r, dict)]
        if not prepared:
            return 0
        admin = _Client(running)
        admin.login(*ADMIN)
        sent = 0
        for spec in prepared:
            try:
                admin.send(spec)
            except OdooRpcError:
                # a call the verification's database refused too: plans recorded before only accepted calls were
                # kept it, and the preparation went on after it (the record it would have made was the next one's)
                continue
            sent += 1
        return sent

    # -- reproduction ---------------------------------------------------------------------------------
    def reproduction(self, app: AppModel, plan: ExploitPlan, base_url: str) -> Optional[List[str]]:
        """The JSON-RPC calls of a verified plan as ``curl`` with the session cookies (an administrator's, then the
        attacker's): what the sandbox prepared once, the plan's own setup, the exploit and its controls; for a
        controller route, the attacker's account and sign-in, then the exploit and its controls as they were sent."""
        if plan.shape.get("odoo_route_type"):
            return [controller_reproduction(base_url, plan)]
        prepared = [RequestSpec.from_dict(r) for r in plan.oracle.params.get("prepared") or [] if isinstance(r, dict)]
        return [reproduction_script(base_url, prepared, plan)]


# --------------------------------------------------------------------------------------------
# preparing the database (as its administrator)
# --------------------------------------------------------------------------------------------

class _Unseeded(Exception):
    """The database offers nothing the oracle can be built on for a route (the reason is reported)."""


class _Client:
    """A JSON-RPC client of the running server keeping one session's cookies."""

    def __init__(self, running: Any) -> None:
        self.running = running
        self.cookies: Dict[str, str] = {}
        self.sent: List[RequestSpec] = []
        self.uid: Optional[int] = None

    def send(self, spec: RequestSpec) -> Any:
        from pyspector.verify.session import capture

        request = RequestSpec.from_dict(spec.to_dict())
        request.cookies.update(self.cookies)
        response = self.running.request(request)
        self.cookies.update(capture(response).cookies)
        kind, value = rpc_answer(response)
        if kind == "error":
            raise OdooRpcError(value["name"], value["message"])
        if kind != "result":
            raise OdooRpcError("no answer", str(value))
        return value

    def login(self, user: str, password: str) -> int:
        result = self.send(login(DATABASE, user, password))
        uid = result.get("uid") if isinstance(result, dict) else None
        if not isinstance(uid, int):
            raise OdooRpcError("login", "%s could not sign in" % user)
        self.uid = uid
        return uid

    def call(self, model: str, method: str, args: Sequence[Any] = (), kwargs: Optional[Dict[str, Any]] = None,
             record: bool = False) -> Any:
        spec = call_kw(model, method, args, kwargs)
        result = self.send(spec)
        if record:
            # what the database did: a call it refused changed nothing, and neither the reproduction nor a replay
            # sends it again
            self.sent.append(spec)
        return result


#: an AI lane's view of the install: models shown with their fields (the finding's own addon's first), then the
#: install's other models by name.  An online run's install created 71 models in a dependency before the 5 of the
#: addon under test, and its first 25 never showed the session model a hint had to create: the model guessed its
#: fields (``messages_json``) and the preconditions failed
CONTEXT_MODELS = 25
CONTEXT_MODEL_NAMES = 150


def _context_for(context: Dict[str, Any], addon: Any) -> Dict[str, Any]:
    """``context`` (``_read_ai_context``) as a finding of ``addon`` sees it: its addon's models first."""
    odoo = context.get("odoo") if isinstance(context, dict) else None
    if not isinstance(odoo, dict) or "models" not in odoo:
        return context
    models = sorted(odoo.get("models") or [], key=lambda m: m.get("addon") != addon)
    view = dict(odoo, models=models[:CONTEXT_MODELS])
    if models[CONTEXT_MODELS:]:
        view["other_models"] = [m["model"] for m in models[CONTEXT_MODELS:]][:CONTEXT_MODEL_NAMES]
    return dict(context, odoo=view)


def _fields(client: _Client, domain: List[Any], names: Sequence[str], order: str = "id") -> List[Dict[str, Any]]:
    return client.call("ir.model.fields", "search_read", [domain], {"fields": list(names), "order": order}) or []


def _note_install(admin: _Client, app: AppModel, addon: str) -> None:
    """Record whether the database got ``addon`` installed (a dependency the image and the repository lack, or a
    Python package the image lacks, leaves it uninstalled: then none of its routes and models is served)."""
    try:
        found = admin.call("ir.module.module", "search_read", [[["name", "=", addon]]], {"fields": ["state"]})
    except OdooRpcError as exc:
        app.notes.append("odoo: the state of %s could not be read: %s" % (addon, exc))
        return
    state = str(found[0].get("state")) if found else "unknown to the database"
    app.notes.append("odoo: %s is %s" % (addon, state) if state == "installed" else
                     "odoo: %s is not installed (%s): its routes and models are not served" % (addon, state))


def _groups_field(admin: _Client) -> Tuple[str, str]:
    """The stored groups field of users (``group_ids`` since 19.0, ``groups_id`` before) and the one with the implied
    groups too (``all_group_ids`` where it exists)."""
    relations = {f["name"]: f for f in _fields(admin, [["model", "=", "res.users"], ["relation", "=", "res.groups"],
                                                         ["ttype", "=", "many2many"]], ["name", "store"])}
    stored = [n for n, f in relations.items() if f.get("store")]
    field = next((n for n in ("group_ids", "groups_id") if n in stored), stored[0] if stored else None)
    if field is None:
        raise OdooRpcError("setup", "users have no stored groups field")
    return field, ("all_group_ids" if "all_group_ids" in relations else field)


def _xmlid(admin: _Client, module: str, name: str, model: str) -> Optional[int]:
    found = admin.call("ir.model.data", "search_read", [[["module", "=", module], ["name", "=", name],
                                                         ["model", "=", model]]], {"fields": ["res_id"], "limit": 1})
    return int(found[0]["res_id"]) if found else None


def install_addons(app: AppModel) -> List[str]:
    """The addons of the install outside the official image: the repository's, and those fetched from another one
    (``repair_start``'s notes)."""
    tree = scan_tree(Path(app.project_root))
    names = set(tree.addons) if tree is not None else set()
    for note in app.notes:
        if note.startswith(FETCHED_NOTE + " "):
            names.add(note[len(FETCHED_NOTE) + 1:].split(",", 1)[0].strip())
    return sorted(names)


def _attacker(admin: _Client, running: Any) -> Dict[str, Any]:
    """An internal user with nothing but the base user group, created for this sandbox: its credentials, id and
    effective groups (the implied ones included)."""
    found = admin.call("ir.model.data", "search_read", [[["module", "=", "base"], ["name", "=", "group_user"]]],
                       {"fields": ["res_id"], "limit": 1})
    if not found:
        raise OdooRpcError("setup", "the base user group has no external id")
    group = int(found[0]["res_id"])
    groups_field, effective = _groups_field(admin)
    token = secrets.token_hex(6)
    user = {"login": "pyspector-%s" % token, "password": "Pys-%s-%s" % (token, secrets.token_hex(6))}
    created = admin.call("res.users", "create", [{"name": "PySpector attacker %s" % token, "login": user["login"],
                                                   "password": user["password"], groups_field: [[6, 0, [group]]]}],
                         record=True)
    uid = created[0] if isinstance(created, list) else created
    read = admin.call("res.users", "read", [[uid], [effective]])
    client = _Client(running)
    client.login(user["login"], user["password"])
    return dict(user, uid=uid, group=group, groups=sorted(read[0].get(effective) or [group]), client=client)


def _protected_fields(admin: _Client, comodel: str, attacker: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The comodel's stored numeric fields restricted to groups the attacker is in none of, writable ones first."""
    found = _fields(admin, [["model", "=", comodel], ["ttype", "in", list(NUMERIC_TYPES)], ["store", "=", True],
                            ["groups", "!=", False]], ["name", "ttype", "groups", "related", "readonly"], order="name")
    usable = [f for f in found if not f.get("related") and not set(f.get("groups") or []) & set(attacker["groups"])]
    usable.sort(key=lambda f: (bool(f.get("readonly")), f["name"]))
    return [{"name": f["name"], "type": f["ttype"]} for f in usable]


def _required_values(admin: _Client, model: str, token: str) -> Dict[str, Any]:
    """Values for the required fields of ``model`` that have no default: a text, the first choice, a number, a date
    (a required relation without default is left to the server: a delegated parent is created with the record)."""
    described = admin.call(model, "fields_get", [], {"attributes": ["required", "type", "selection", "readonly"]})
    required = sorted(n for n, f in described.items() if f.get("required") and not f.get("readonly"))
    defaults = admin.call(model, "default_get", [required]) if required else {}
    values: Dict[str, Any] = {}
    for name in required:
        if name in defaults:
            continue
        kind = described[name].get("type")
        if kind in ("char", "text", "html"):
            values[name] = "pyspector-%s" % token
        elif kind == "selection" and described[name].get("selection"):
            values[name] = described[name]["selection"][0][0]
        elif kind in ("integer", "float", "monetary"):
            values[name] = 1
        elif kind == "date":
            values[name] = "2024-01-01"
        elif kind == "datetime":
            values[name] = "2024-01-01 00:00:00"
    return values


def _visible(attacker: Dict[str, Any], model: str, record: int) -> bool:
    try:
        return attacker["client"].call(model, "search_count", [[["id", "=", record]]]) == 1
    except OdooRpcError:
        return False


def _seed(admin: _Client, attacker: Dict[str, Any], route: RouteSpec) -> Dict[str, Any]:
    model, field_name = str(route.extras["odoo_model"]), route.extras.get("odoo_field")
    if not field_name:
        raise _Unseeded("the search override compares no field")
    described = _fields(admin, [["model", "=", model], ["name", "=", field_name]], ["relation", "ttype"])
    if not described or described[0].get("ttype") != "many2one":
        raise _Unseeded("%s.%s is no many2one field of the running registry" % (model, field_name))
    comodel = str(described[0]["relation"])
    protected = _protected_fields(admin, comodel, attacker)
    if not protected:
        raise _Unseeded("%s stores no numeric field restricted to groups an internal user lacks" % comodel)
    # stored x2many fields of other models that hold records of the vulnerable model, which the attacker may search
    # (no groups, or one the attacker is in); a one2many first: its inverse links a new record at creation
    hops = _fields(admin, [["relation", "=", model], ["ttype", "in", ["one2many", "many2many"]],
                           ["model", "!=", model], ["store", "=", True]],
                   ["model", "name", "ttype", "relation_field", "groups"], order="model,name")
    hops = [h for h in hops if not h.get("groups") or set(h["groups"]) & set(attacker["groups"])]
    hops.sort(key=lambda h: (h["ttype"] != "one2many", h["model"], h["name"]))
    context = {"context": {"active_test": False}}
    token = secrets.token_hex(4)
    reasons: List[str] = []
    for hop in hops:
        holder_model, hop_field = str(hop["model"]), str(hop["name"])
        # a user other than the attacker holds the record (the attacker searches someone else's)
        others = [["id", "!=", attacker["uid"]]] if holder_model == "res.users" else []
        try:
            holders = admin.call(holder_model, "search", [others], {"limit": 20, "order": "id"})
        except OdooRpcError as exc:
            reasons.append("%s: %s" % (holder_model, exc.name))
            continue
        holders = [h for h in holders if _visible(attacker, holder_model, h)]
        if not holders:
            reasons.append("%s: no record the attacker can search" % holder_model)
            continue
        holder = holders[0]
        inverse = hop.get("relation_field") if hop["ttype"] == "one2many" else None
        if hop["ttype"] == "one2many" and not inverse:
            reasons.append("%s.%s: no inverse field" % (holder_model, hop_field))
            continue
        try:
            values = _required_values(admin, model, token)
            if inverse:
                values[inverse] = holder
            created = admin.call(model, "create", [[values]], record=True)
            record = created[0] if isinstance(created, list) else created
            if not inverse:
                admin.call(holder_model, "write", [[holder], {hop_field: [[4, record]]}], record=True)
            twin = admin.call(comodel, "search_count", [[["id", "=", record]]], context)
            linked = admin.call(holder_model, "search_count", [[["id", "=", holder], [hop_field, "in", [record]]]])
        except OdooRpcError as exc:
            reasons.append("%s.%s: %s" % (holder_model, hop_field, exc))
            continue
        if not twin:
            reasons.append("%s %d has no %s record of the same id" % (model, record, comodel))
            continue
        if not linked:
            reasons.append("%s %d is not reached from %s %d" % (model, record, holder_model, holder))
            continue
        return {"comodel": comodel, "protected": protected, "record": record,
                "hop": {"model": holder_model, "field": hop_field, "record": holder},
                "attacker": {k: attacker[k] for k in ("login", "password", "uid")},
                "prepared": [r.to_dict() for r in admin.sent]}
    raise _Unseeded("no model reaches %s through an x2many field the attacker can search (%s)" % (
        model, "; ".join(reasons[:4]) or "none found"))


# --------------------------------------------------------------------------------------------
# reproduction
# --------------------------------------------------------------------------------------------

def _shq(text: str) -> str:
    return shlex.quote(text)


def _curl(base_url: str, spec: RequestSpec, jar: str, save: bool = False) -> str:
    body = json.dumps(spec.json, separators=(",", ":"))
    return "curl -sS %s %s %s -H 'Content-Type: application/json' --data-raw %s" % (
        "-c" if save else "-b", _shq(jar), _shq(base_url.rstrip("/") + spec.path), shell_word(body)[0])


def _curl_any(base_url: str, spec: RequestSpec, jar: Optional[str]) -> str:
    """``spec`` as ``curl`` (any method and body) with the cookies of ``jar`` instead of the sandbox's own."""
    bare = RequestSpec.from_dict(spec.to_dict())
    bare.cookies = {}
    command = bare.curl(base_url, helper=False)
    return command.replace("curl ", "curl -b %s " % _shq(jar), 1) if jar else command


_CSRF_EXTRACT = (
    'import html,re,sys; s=sys.stdin.read(); '
    'p=re.search(r"<input\\b(?=[^>]*\\bname=[\\x22\\x27]csrf_token[\\x22\\x27])'
    '(?=[^>]*\\bvalue=[\\x22\\x27]([^\\x22\\x27]+))[^>]*>",s,re.I) or '
    're.search(r"\\bcsrf_token\\s*[:=]\\s*[\\x22\\x27]([A-Za-z0-9._~-]{16,256})'
    '[\\x22\\x27]",s,re.I); print(html.unescape(p.group(1)) if p else "",end="")'
)


def _csrf_curl(base_url: str, spec: RequestSpec, jar: Optional[str], needed: bool) -> str:
    """Write the fresh CSRF token as a shell variable, never the token of a verification sandbox."""
    if not needed or spec.method.upper() in ("GET", "HEAD", "OPTIONS", "TRACE"):
        return _curl_any(base_url, spec, jar)
    marked = RequestSpec.from_dict(spec.to_dict())
    marker = "PYSPECTORCSRFPLACEHOLDER"
    if marked.form is not None:
        marked.form["csrf_token"] = [marker]
    else:
        # Odoo's HTTP dispatcher reads query/form fields for CSRF, including a route whose handler reads JSON.
        marked.query["csrf_token"] = [marker]
    command = _curl_any(base_url, marked, jar)
    # RequestSpec.curl leaves an alphanumeric form field unquoted, but quotes a URL with query parameters as one shell
    # word. Break out of that single-quoted word for expansion, then resume it; otherwise the variable is literal.
    replacement = '"$CSRF_TOKEN"' if marked.form is not None else "'\"$CSRF_TOKEN\"'"
    return command.replace(marker, replacement)


#: the id a JSON-RPC ``create`` answers (``"result": 7`` or ``[7]``), for ``sed -nE``
_RESULT_ID_SED = r's/.*"result": *\[?([0-9]+).*/\1/p'


def _setup_lines(base_url: str, prepared: Sequence[RequestSpec],
                 setup: Sequence[RequestSpec]) -> Tuple[List[str], Dict[str, str]]:
    """The setup steps as ``curl``, each with the session of the sign-in before it: the database's administrator's
    in admin.jar, the attacker's in user.jar; what the sandbox prepared once is the administrator's, after its
    sign-in.  A record only its owner may create follows the attacker's sign-in.  A step whose created record an
    input of the exploit names (``result_into``) keeps the id it answers in a shell variable: ``(lines, {input:
    variable})``."""
    lines: List[str] = []
    variables: Dict[str, str] = {}
    jar = "admin.jar"
    pending = list(prepared)
    for spec in setup:
        if spec.path == "/web/session/authenticate":
            params = spec.json.get("params") if isinstance(spec.json, dict) else None
            jar = "admin.jar" if isinstance(params, dict) and params.get("login") == ADMIN[0] else "user.jar"
            lines.append(_curl(base_url, spec, jar, save=True))
            if jar == "admin.jar":
                lines += [_curl(base_url, p, jar) for p in pending]
                pending = []
            continue
        if spec.result_into:
            variable = re.sub(r"[^A-Za-z0-9]+", "_", spec.result_into).strip("_").upper() or "RECORD_ID"
            variables[spec.result_into] = variable
            lines.append("%s=$(%s | sed -nE %s)" % (variable, _curl(base_url, spec, jar), _shq(_RESULT_ID_SED)))
            continue
        lines.append(_curl(base_url, spec, jar))
    return [_curl(base_url, p, "admin.jar") for p in pending] + lines, variables


def _naming(spec: RequestSpec, variables: Dict[str, str], build: Any) -> str:
    """``build(spec)`` (a ``curl`` command) with each input a setup step's record fills (``variables``) written as its
    shell variable: ``"session_id":'"$SESSION_ID"'`` inside the quoted JSON."""
    from pyspector.verify.recipes_runtime import set_data_input

    if not variables:
        return build(spec)
    marked = RequestSpec.from_dict(spec.to_dict())
    markers = {}
    for name, variable in variables.items():
        marker = "@@PYSPECTOR_%s@@" % variable
        if set_data_input(marked, name, marker):
            markers[marker] = variable
    command = build(marked)
    for marker, variable in markers.items():
        command = command.replace('"%s"' % marker, "'\"$%s\"'" % variable).replace(marker, "'\"$%s\"'" % variable)
    return command


def _with_repeat(lines: List[str]) -> str:
    """The script, defining ``repeat`` first when a command writes a long run with it (:func:`shell_word`)."""
    if any('"$(repeat ' in line for line in lines):
        lines = ["# a long run of one repeated text is written as $(repeat TEXT COUNT)", REPEAT_FUNCTION] + lines
    return "\n".join(lines)


def controller_reproduction(base_url: str, plan: ExploitPlan) -> str:
    """A shell script that replays a verified plan on a controller route with ``curl``: when the route needs a
    signed-in user, the database's administrator creates the attacker's account and the attacker signs in (cookie
    jars admin.jar and user.jar); then the exploit and its controls as they were sent."""
    lines: List[str] = []
    logins = [s for s in plan.setup if s.path == "/web/session/authenticate"]
    jar: Optional[str] = None
    if len(logins) >= 2:
        lines.append("# the database's administrator creates an internal user with nothing but the base user group, "
                     "who signs in")
        if plan.shape.get("preconditions"):
            lines.append("# preconditions: %s" % plan.shape["preconditions"])
        steps, variables = _setup_lines(base_url, [], plan.setup)
        lines += steps
        jar = "user.jar"
    else:
        variables = {}
    csrf_needed = bool(plan.request.csrf_page)
    if csrf_needed:
        jar = jar or "odoo-csrf.jar"
        page = base_url.rstrip("/") + str(plan.request.csrf_page)
        lines.append("# get a CSRF token from Odoo for this session, on this database")
        lines.append("CSRF_TOKEN=$(curl -sS -b %s -c %s %s | python3 -c %s)" % (
            _shq(jar), _shq(jar), _shq(page), _shq(_CSRF_EXTRACT)))
        lines.append('test -n "$CSRF_TOKEN" || { echo "Odoo issued no CSRF token" >&2; exit 1; }')
    lines.append("# the exploit")
    lines.append(_naming(plan.request, variables, lambda spec: _csrf_curl(base_url, spec, jar, csrf_needed)))
    for control in plan.controls:
        lines.append("# control %s" % control.name)
        lines.append(_naming(control.request, variables, lambda spec: _csrf_curl(base_url, spec, jar, csrf_needed)))
    return _with_repeat(lines)


def reproduction_script(base_url: str, prepared: Sequence[RequestSpec], plan: ExploitPlan) -> str:
    """A shell script that replays a verified plan with ``curl``: the administrator prepares the database (what the
    sandbox prepared once, then the plan's setup up to the attacker's sign-in), the attacker signs in and searches
    (the exploit), then the controls; each sign-in keeps its session in a cookie jar."""
    lines = ["# Odoo JSON-RPC as the web client sends it; the database's administrator, then an internal user",
             "# with nothing but the base user group (two sessions, in admin.jar and user.jar)"]
    steps, variables = _setup_lines(base_url, prepared, plan.setup)
    lines += steps
    lines.append("# the exploit: a positive count answers that the protected value is above the threshold")
    lines.append(_naming(plan.request, variables, lambda spec: _curl(base_url, spec, "user.jar")))
    for control in plan.controls:
        lines.append("# control %s" % control.name)
        lines.append(_naming(control.request, variables, lambda spec: _curl(base_url, spec, "user.jar")))
    return _with_repeat(lines)


ADAPTER = OdooAdapter()
