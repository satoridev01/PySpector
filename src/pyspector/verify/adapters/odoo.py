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
import json
import posixpath
import re
import secrets
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters.base import AppModel, DbInfo, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.models import ExploitPlan, RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

__all__ = ["ADAPTER", "ADMIN", "DATABASE", "OdooAdapter", "OdooRpcError", "OdooTree", "call_kw", "install_set",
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
#: Where the official image installs its own Odoo (as the Debian package does).  The sandbox hides it: where ``odoo``
#: and ``odoo.addons`` are namespace packages, ``odoo.addons`` would resolve every addon the image bundles to the
#: image's copy ahead of the scanned tree's addons paths, and the server would run the image's code, not the tree's.
IMAGE_ODOO = "/usr/lib/python3/dist-packages/odoo"
MANIFEST = "__manifest__.py"
#: The directories of an addon that hold its translation catalogs (``odoo.tools.translate.get_po_paths``).
CATALOG_DIRS = ("i18n", "i18n_extra")
_TIMEOUT_S = 60.0
#: Field types a canary number can be stored in.
NUMERIC_TYPES = ("integer", "float", "monetary")


class OdooRpcError(Exception):
    """A JSON-RPC call answered with an error (``name`` is the exception class, ``odoo.exceptions.AccessError``)."""

    def __init__(self, name: str, message: str) -> None:
        super().__init__("%s: %s" % (name, message))
        self.name = name
        self.message = message

    @property
    def access_denied(self) -> bool:
        return self.name.rsplit(".", 1)[-1] == "AccessError"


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


@dataclass
class OdooTree:
    root: Path
    series: Optional[str] = None
    addons_dirs: List[str] = field(default_factory=list)
    addons: Dict[str, Addon] = field(default_factory=dict)

    def addon_of(self, rel_file: str) -> Optional[Addon]:
        """The addon a project-relative file belongs to (the addons directory entry that holds it)."""
        norm = posixpath.normpath(rel_file.replace("\\", "/")).lstrip("./")
        for base in self.addons_dirs:
            if norm.startswith(base + "/"):
                name = norm[len(base) + 1:].split("/", 1)[0]
                addon = self.addons.get(name)
                if addon is not None and addon.path == base + "/" + name:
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


def scan_tree(root: Path) -> Optional[OdooTree]:
    """The Odoo source tree at ``root`` (``None`` when it is none): the series it declares and its addons."""
    from pyspector.verify.adapters.environment import odoo_series

    root = Path(root).resolve()
    declared = odoo_series(root)
    if declared is None:
        return None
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
# the adapter
# --------------------------------------------------------------------------------------------

def _server_options(tree: OdooTree) -> List[str]:
    return ["--addons-path=%s" % ",".join(tree.addons_dirs), "--data-dir=%s" % DATA_DIR, "--db_host=%s" % DB_HOST,
            "--db_port=5432", "--db_user=%s" % DB_USER, "--db_password=%s" % DB_PASSWORD]


def launch_for(tree: OdooTree, addon: str) -> LaunchSpec:
    """Create the database with ``addon`` installed, then serve it (the tree's own ``odoo-bin``)."""
    from pyspector.verify.services import declared_service

    options = _server_options(tree)
    init = ["python3", "odoo-bin"] + options + ["-d", DATABASE, "-i", addon, "--stop-after-init"]
    serve = ["python3", "odoo-bin"] + options + ["-d", DATABASE, "--db-filter=^%s$" % DATABASE,
                                                 "--http-interface=0.0.0.0", "--http-port=%s" % C.PORT_TOKEN,
                                                 "--max-cron-threads=0"]
    script = "%s && exec %s" % (" ".join(shlex.quote(a) for a in init), " ".join(shlex.quote(a) for a in serve))
    # the official image connects without TLS: no certificate image is built for its database
    service = declared_service("postgres", [DB_HOST], {"POSTGRES_USER": DB_USER, "POSTGRES_PASSWORD": DB_PASSWORD,
                                                        "POSTGRES_DB": "postgres"}, tls=False)
    return LaunchSpec(command=["sh", "-c", script], env={"PYTHONUNBUFFERED": "1"}, workdir=".", port=PORT,
                      health_path="/web/health", health_timeout_s=600, scratch_dirs=[DATA_DIR], services=[service],
                      hidden_dirs=[IMAGE_ODOO])


class OdooAdapter(FrameworkAdapter):
    """An Odoo source tree: one entry per addon, served by the official image of the series the tree declares."""

    name = "odoo"

    # -- detection -----------------------------------------------------------------------------
    def detect(self, project_root: Path) -> Optional[Detection]:
        tree = scan_tree(Path(project_root))
        if tree is None or not tree.addons:
            return None
        return Detection(adapter=self.name, confidence=0.9, app_dir=".",
                         evidence=["Odoo %s source tree (odoo/release.py, odoo-bin) with %d addons in %s" % (
                             tree.series, len(tree.addons), ", ".join(tree.addons_dirs))])

    # -- discovery -----------------------------------------------------------------------------
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        root = Path(project_root).resolve()
        tree = scan_tree(root)
        if tree is None:
            raise ValueError("not an Odoo source tree")
        addon = getattr(detection, "entry", None) or "base"
        if addon not in tree.addons:
            raise ValueError("no addon %r in the tree" % addon)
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

    # -- routes ----------------------------------------------------------------------------------
    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The model the finding's search override belongs to, searched over JSON-RPC by a signed-in user; the route
        is served by the entry of the addon that holds the finding."""
        odoo = descriptor.entry.odoo if descriptor.entry is not None else None
        if odoo is None or not odoo.model:
            return None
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
                    "odoo_addon": addon.name, "served": (app.entry or "base") == addon.name,
                    "root_file": addon.path, "root_scope": "", "root_app": addon.name})
        app.routes.append(route)
        return route

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        return ["json"]

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """A search of the route's model with ``value`` as its domain (a JSON list of conditions)."""
        if variant != "json":
            raise ValueError("an Odoo model method takes its arguments as JSON-RPC parameters, not %r" % (variant,))
        try:
            domain = json.loads(value)
        except ValueError:
            raise ValueError("an Odoo search domain is a JSON list of conditions")
        if not isinstance(domain, list):
            raise ValueError("an Odoo search domain is a JSON list of conditions")
        return call_kw(str(route.extras.get("odoo_model")), "search_count", [domain])

    def plan_facts(self, app: AppModel, route: RouteSpec) -> Dict[str, str]:
        return {"odoo_model": str(route.extras.get("odoo_model") or ""),
                "odoo_field": str(route.extras.get("odoo_field") or ""),
                "odoo_addon": str(route.extras.get("odoo_addon") or "")}

    # -- the running server ------------------------------------------------------------------------
    def align_running(self, app: AppModel, running: Any) -> int:
        """Prepare, as the database's administrator, what the search of each served route is proven with (see the
        module documentation): ``route.extras["odoo_seed"]``, or ``route.extras["odoo_unseeded"]`` with the reason."""
        routes = [r for r in app.routes if r.extras.get("odoo_model") and r.extras.get("served") is not False]
        if not routes:
            return 0
        admin = _Client(running)
        admin.login(*ADMIN)
        attacker = _attacker(admin, running)
        created = list(admin.sent)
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
        attacker's): what the sandbox prepared once, the plan's own setup, the exploit and its controls."""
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


def _fields(client: _Client, domain: List[Any], names: Sequence[str], order: str = "id") -> List[Dict[str, Any]]:
    return client.call("ir.model.fields", "search_read", [domain], {"fields": list(names), "order": order}) or []


def _attacker(admin: _Client, running: Any) -> Dict[str, Any]:
    """An internal user with nothing but the base user group, created for this sandbox: its credentials, id and
    effective groups (the implied ones included)."""
    found = admin.call("ir.model.data", "search_read", [[["module", "=", "base"], ["name", "=", "group_user"]]],
                       {"fields": ["res_id"], "limit": 1})
    if not found:
        raise OdooRpcError("setup", "the base user group has no external id")
    group = int(found[0]["res_id"])
    relations = {f["name"]: f for f in _fields(admin, [["model", "=", "res.users"], ["relation", "=", "res.groups"],
                                                         ["ttype", "=", "many2many"]], ["name", "store"])}
    stored = [n for n, f in relations.items() if f.get("store")]
    groups_field = next((n for n in ("group_ids", "groups_id") if n in stored), stored[0] if stored else None)
    if groups_field is None:
        raise OdooRpcError("setup", "users have no stored groups field")
    token = secrets.token_hex(6)
    user = {"login": "pyspector-%s" % token, "password": "Pys-%s-%s" % (token, secrets.token_hex(6))}
    created = admin.call("res.users", "create", [{"name": "PySpector attacker %s" % token, "login": user["login"],
                                                   "password": user["password"], groups_field: [[6, 0, [group]]]}],
                         record=True)
    uid = created[0] if isinstance(created, list) else created
    effective = "all_group_ids" if "all_group_ids" in relations else groups_field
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
        "-c" if save else "-b", _shq(jar), _shq(base_url.rstrip("/") + spec.path), _shq(body))


def reproduction_script(base_url: str, prepared: Sequence[RequestSpec], plan: ExploitPlan) -> str:
    """A shell script that replays a verified plan with ``curl``: the administrator prepares the database (what the
    sandbox prepared once, then the plan's setup up to the attacker's sign-in), the attacker signs in and searches
    (the exploit), then the controls; each sign-in keeps its session in a cookie jar."""
    lines = ["# Odoo JSON-RPC as the web client sends it; the database's administrator, then an internal user",
             "# with nothing but the base user group (two sessions, in admin.jar and user.jar)"]
    admin_login = next((s for s in plan.setup if s.path == "/web/session/authenticate"), None)
    user_login = next((s for s in reversed(plan.setup) if s.path == "/web/session/authenticate"), None)
    if admin_login is not None:
        lines.append(_curl(base_url, admin_login, "admin.jar", save=True))
    for spec in list(prepared) + [s for s in plan.setup if s.path != "/web/session/authenticate"]:
        lines.append(_curl(base_url, spec, "admin.jar"))
    if user_login is not None and user_login is not admin_login:
        lines.append(_curl(base_url, user_login, "user.jar", save=True))
    lines.append("# the exploit: a positive count answers that the protected value is above the threshold")
    lines.append(_curl(base_url, plan.request, "user.jar"))
    for control in plan.controls:
        lines.append("# control %s" % control.name)
        lines.append(_curl(base_url, control.request, "user.jar"))
    return "\n".join(lines)


ADAPTER = OdooAdapter()
