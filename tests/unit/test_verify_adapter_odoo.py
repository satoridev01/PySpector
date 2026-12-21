"""The Odoo adapter: detection of a source tree, the series it declares and the official image it runs on, the addons
an install needs, the launch (database created with the addon, then served), the database service, the route of a
finding's addon, the preparation of the database as its administrator against a fake JSON-RPC server, and the
reproduction (no sandbox, no Odoo needed)."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from pyspector.findings.model import (ArgumentInfo, EntryContext, FindingDescriptor, Location, OdooContext, SinkInfo,
                                      SourceInfo, TraceStep)
from pyspector.verify.adapters import get_adapter
from pyspector.verify.adapters.base import Detection
from pyspector.verify.adapters.depinfer import augment_app_dependencies
from pyspector.verify.adapters.environment import apply_declared_environment, declared_environment, odoo_series
from pyspector.verify.adapters.odoo import (ADAPTER, OdooRpcError, call_kw, install_set, login, reproduction_script,
                                            rpc_answer, scan_tree)
from pyspector.verify.models import ExploitPlan, OracleSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult
from pyspector.verify.sandbox.copytree import safe_copy_project
from pyspector.verify.services import ServiceSpec, attach_services

RELEASE = """
    RELEASE_LEVELS = [ALPHA, BETA, RELEASE_CANDIDATE, FINAL] = ['alpha', 'beta', 'candidate', 'final']
    version_info = (20, 0, 0, FINAL, 0, '')
    series = serie = major_version = '.'.join(str(s) for s in version_info[:2])
"""


def tree(tmp_path: Path, addons: Dict[str, Dict[str, Any]], release: str = RELEASE, launcher: bool = True) -> Path:
    """A source tree: ``odoo/release.py``, ``odoo-bin``, the core's ``base`` and the given addons under ``addons``."""
    (tmp_path / "odoo" / "addons" / "base").mkdir(parents=True)
    (tmp_path / "odoo" / "release.py").write_text(textwrap.dedent(release).lstrip("\n"))
    (tmp_path / "odoo" / "addons" / "base" / "__manifest__.py").write_text("{'name': 'Base', 'depends': []}\n")
    (tmp_path / "odoo" / "addons" / "base" / "models.py").write_text("x = 1\n")
    if launcher:
        (tmp_path / "odoo-bin").write_text("import odoo.cli\nodoo.cli.main()\n")
    for name, manifest in addons.items():
        (tmp_path / "addons" / name).mkdir(parents=True)
        (tmp_path / "addons" / name / "__manifest__.py").write_text(repr(manifest) + "\n")
        (tmp_path / "addons" / name / "__init__.py").write_text("")
    return tmp_path


ADDONS = {
    "web": {"name": "Web", "depends": ["base"], "auto_install": True},
    "x_rental": {"name": "Rental", "depends": ["base"]},
    "x_rental_web": {"name": "Rental (web)", "depends": ["x_rental", "web"], "auto_install": True},
    "x_rental_mail": {"name": "Rental (mail)", "depends": ["x_rental", "mail"], "auto_install": ["x_rental"]},
    "mail": {"name": "Mail", "depends": ["web"]},
    "x_unrelated": {"name": "Other", "depends": ["base"]},
    "x_broken": {"name": "Not installable", "depends": ["base"], "auto_install": True, "installable": False},
}


def descriptor(file: str = "addons/x_rental/models/lease.py", field: Optional[str] = "current_terms_id"
               ) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-0dd00dd00dd00dd0", fingerprint="f", rule_id="ORM_SUDO001", family="orm-injection",
        sink_family="odoo-sudo-search", classification="causal", verifier="orm", file_path=file, line_number=40,
        sink=SinkInfo(call="_search", location=Location(file=file, line=40, col=28), argument=ArgumentInfo(index=0),
                      function="Lease._search.<locals>.adapt_condition"),
        source=SourceInfo(expression="domain", kind="odoo-rpc", name="domain", location=Location(file=file, line=24)),
        trace=[TraceStep(kind="source", location=Location(file=file, line=24), function="Lease._search")],
        entry=EntryContext(framework="odoo", odoo=OdooContext(model="x_rental.lease", field=field)))


def test_a_source_tree_is_detected_with_the_series_its_release_file_declares(tmp_path):
    root = tree(tmp_path, ADDONS)
    assert odoo_series(root) == ("20.0", 2)
    found = ADAPTER.detect(root)
    assert found is not None and found.adapter == "odoo" and found.app_dir == "."
    assert "Odoo 20.0 source tree" in found.evidence[0]
    assert get_adapter("odoo") is ADAPTER


def test_a_release_file_without_the_launcher_is_no_tree(tmp_path):
    root = tree(tmp_path, ADDONS, launcher=False)
    assert odoo_series(root) is None and ADAPTER.detect(root) is None and scan_tree(root) is None


def test_a_saas_series_is_read_as_written(tmp_path):
    root = tree(tmp_path, {}, release="version_info = ('saas~18', 3, 0, 'final', 0, '')\n")
    assert odoo_series(root) == ("saas~18.3", 1)


def test_the_official_image_of_the_series_is_the_declared_runtime_and_nothing_follows_it(tmp_path):
    root = tree(tmp_path, ADDONS)
    (root / "requirements.txt").write_text("psycopg2\nlxml\n")
    environment = declared_environment(root, ".")
    assert environment.runtime.image == "odoo:20.0" and environment.runtime.declared.kind == "odoo-release"
    assert environment.runtime.declared.source == "odoo/release.py:2" and environment.alternatives == []


def test_an_install_brings_the_dependencies_and_what_odoo_installs_with_them(tmp_path):
    found = scan_tree(tree(tmp_path, ADDONS))
    assert found is not None and found.series == "20.0" and found.addons_dirs == ["addons", "odoo/addons"]
    # x_rental_web once its dependencies are in, x_rental_mail (and the mail it needs) once x_rental is
    assert install_set(found, "x_rental") == ["base", "mail", "web", "x_rental", "x_rental_mail", "x_rental_web"]
    # an addon that is not installable never comes along, and an unrelated one neither
    assert "x_broken" not in install_set(found, "x_rental") and "x_unrelated" not in install_set(found, "x_rental")
    assert install_set(found, "base") == ["base", "web"]


def test_the_addon_of_a_file_is_the_addons_directory_entry_that_holds_it(tmp_path):
    found = scan_tree(tree(tmp_path, ADDONS))
    assert found.addon_of("addons/x_rental/models/lease.py").name == "x_rental"
    assert found.addon_of("odoo/addons/base/models.py").name == "base"
    assert found.addon_of("odoo/release.py") is None and found.addon_of("addons/nowhere/x.py") is None


def test_the_entry_of_an_addon_creates_its_database_and_serves_it(tmp_path):
    root = tree(tmp_path, ADDONS)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    launch = app.launch
    assert launch.command[:2] == ["sh", "-c"]
    init, serve = launch.command[2].split(" && exec ")
    assert init.startswith("python3 odoo-bin --addons-path=addons,odoo/addons --data-dir=/var/lib/odoo")
    assert init.endswith("-d pyspector -i x_rental --stop-after-init")
    assert "--db_host=db" in init and "--db_user=odoo" in init and "--db_password=odoo" in init
    assert serve.startswith("python3 odoo-bin") and "--http-port={port}" in serve and "--db-filter=^pyspector$" in serve
    assert "--http-interface=0.0.0.0" in serve and launch.port == 8069 and launch.health_path == "/web/health"
    assert launch.scratch_dirs == ["/var/lib/odoo"]
    # the image's own Odoo is hidden: its bundled addons would shadow the tree's
    assert launch.hidden_dirs == ["/usr/lib/python3/dist-packages/odoo"]
    [db] = launch.services
    assert (db.kind, db.host, db.user, db.password, db.tls) == ("postgres", "db", "odoo", "odoo", False)
    assert db.env["POSTGRES_DB"] == "postgres" and db.image.startswith("postgres:")
    # the core, the addons of the install, and the Python files of every addon (a new database lists them all, and
    # addons import each other's modules)
    assert app.copy_paths == ["odoo-bin", "odoo", "addons/mail", "addons/web", "addons/x_rental",
                              "addons/x_rental_mail", "addons/x_rental_web", "addons/*.py"]
    assert app.runtime_dependencies and not app.needs_external_database and app.entry == "x_rental"
    assert app.entries["addons/x_rental||x_rental"] == "x_rental"
    # the declared runtime, the services and no inferred dependency
    apply_declared_environment(app, root)
    assert launch.base_image == "odoo:20.0" and launch.runtime_source == "odoo/release.py:2"
    (root / "addons" / "x_rental" / "lease.py").write_text("import requests\nimport flask\n")
    augment_app_dependencies(app, root)
    assert launch.install_commands == []
    attach_services(app, root)
    assert app.launch.services == [db] and app.services_provided == ["postgres"]


def test_the_copy_of_a_tree_takes_the_addons_of_the_install_and_the_python_files_of_the_others(tmp_path):
    root = tree(tmp_path / "src", ADDONS)
    for name in ("x_rental", "x_unrelated"):
        (root / "addons" / name / "data").mkdir()
        (root / "addons" / name / "data" / "records.xml").write_text("<odoo/>\n")
        (root / "addons" / name / "tools").mkdir()
        (root / "addons" / name / "tools" / "__init__.py").write_text("x = 1\n")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    manifest = safe_copy_project(root, tmp_path / "copy", include=app.copy_paths)
    assert "odoo-bin" in manifest.files and "odoo/release.py" in manifest.files
    assert {"addons/x_rental/__manifest__.py", "addons/x_rental/data/records.xml",
            "addons/x_rental/tools/__init__.py"} <= set(manifest.files)
    # an addon the install does not need: listed (its manifest) and importable (its modules), its data left out
    assert sorted(f for f in manifest.files if f.startswith("addons/x_unrelated")) == [
        "addons/x_unrelated/__init__.py", "addons/x_unrelated/__manifest__.py", "addons/x_unrelated/tools/__init__.py"]


def test_the_translation_catalogs_of_the_addons_are_left_out_of_the_copy(tmp_path):
    root = tree(tmp_path / "src", ADDONS)
    catalogs = ["odoo/addons/base/i18n/fr.po", "addons/x_rental/i18n/fr.po", "addons/x_rental/i18n/x_rental.pot",
                "addons/web/i18n_extra/fr_BE.po", "addons/x_unrelated/i18n/fr.po"]
    for rel in catalogs:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text('msgid ""\nmsgstr ""\n')
    (root / "addons" / "x_rental" / "data").mkdir()
    (root / "addons" / "x_rental" / "data" / "records.xml").write_text("<odoo/>\n")
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    # the database is created in English, for which no addon ships a catalog: Odoo reads none of them
    assert sorted(app.copy_exclude) == ["addons/web/i18n_extra", "addons/x_rental/i18n", "addons/x_unrelated/i18n",
                                        "odoo/addons/base/i18n"]
    assert any("translation catalogs of 4 addons" in note for note in app.notes)
    manifest = safe_copy_project(root, tmp_path / "copy", include=app.copy_paths, exclude=app.copy_exclude)
    assert not set(catalogs) & set(manifest.files)
    assert {"odoo/addons/base/models.py", "addons/x_rental/data/records.xml"} <= set(manifest.files)


def test_a_fix_proof_leaves_the_catalogs_out_of_its_copies_as_the_sandbox_does(tmp_path):
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.pipeline import EngineExploitRunner

    root = tree(tmp_path / "src", ADDONS)
    for rel in ("odoo/addons/base/i18n/fr.po", "addons/x_rental/i18n/fr.po"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text('msgid ""\nmsgstr ""\n')
    engine = VerificationEngine(root, VerifyOptions(), adapters=[ADAPTER])
    assert sorted(engine.copy_exclude(root, descriptor())) == ["addons/x_rental/i18n", "odoo/addons/base/i18n"]
    assert sorted(EngineExploitRunner(engine).copy_exclude(root, descriptor())) == \
        ["addons/x_rental/i18n", "odoo/addons/base/i18n"]
    # no application the adapters detect: the proof copies the whole project, as before
    assert engine.copy_exclude(tmp_path / "elsewhere", descriptor()) == []


def test_a_replay_starts_the_entry_of_the_findings_addon_as_the_verification_does(tmp_path, monkeypatch):
    """A fix proof replays the verified exploit on its copies of the tree. The default entry of an Odoo tree does not
    install the finding's addon, so its model was missing and the exploit could not reproduce on any copy."""
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.sandbox.base import StartError

    root = tree(tmp_path / "src", ADDONS)
    d = descriptor()
    default = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    route = ADAPTER.resolve_route(default, d)
    wanted = default.entries["%s|%s|%s" % (route.extras["root_file"], route.extras["root_scope"],
                                           route.extras["root_app"])]
    engine = VerificationEngine(root, VerifyOptions(), adapters=[ADAPTER])
    started = []

    def start(sandbox, copy_dir, app, instrumented, events, run_id, adapter=None):
        started.append(app)
        raise StartError("start-failed", "the test stops at the start")

    monkeypatch.setattr(engine, "_prepare_and_start", start)
    plan = ExploitPlan(plan_id="p", finding_id=d.finding_id, family="orm-injection", verifier="orm", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="addons/x_rental/models/lease.py", line=1, call="_search"),
                       request=call_kw("res.users", "search_count", [[["x_lease_ids", "any", []]]]),
                       oracle=OracleSpec(kind="protected-field-differential", params={}))
    outcome = engine.replay(root, plan, d)
    assert outcome.error == "start-failed"
    assert [app.entry for app in started] == [wanted] and wanted != default.entry


def test_the_route_of_a_finding_belongs_to_the_entry_of_its_addon(tmp_path):
    root = tree(tmp_path, ADDONS)
    default = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    route = ADAPTER.resolve_route(default, descriptor())
    assert route is not None and route.extras["served"] is False
    assert (route.extras["root_file"], route.extras["root_app"]) == ("addons/x_rental", "x_rental")
    assert default.entries["%s|%s|%s" % (route.extras["root_file"], route.extras["root_scope"],
                                         route.extras["root_app"])] == "x_rental"
    served = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    route = ADAPTER.resolve_route(served, descriptor())
    assert route.extras["served"] is True and route.extras["odoo_model"] == "x_rental.lease"
    assert route.extras["odoo_field"] == "current_terms_id" and route.handler_qualname == "Lease._search"
    assert ADAPTER.resolve_route(served, descriptor()) is route and served.routes == [route]
    # a finding outside the addons, or without its model, has no route
    assert ADAPTER.resolve_route(served, descriptor(file="odoo/release.py")) is None
    without = descriptor()
    without.entry = EntryContext(framework="odoo")
    assert ADAPTER.resolve_route(served, without) is None


def test_a_search_request_carries_its_domain_as_json_rpc(tmp_path):
    root = tree(tmp_path, ADDONS)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    route = ADAPTER.resolve_route(app, descriptor())
    spec = ADAPTER.build_request(app, route, descriptor(), '[["name", "=", "x"]]', "json")
    assert spec.path == "/web/dataset/call_kw/x_rental.lease/search_count" and spec.method == "POST"
    assert spec.json["params"] == {"model": "x_rental.lease", "method": "search_count",
                                   "args": [[["name", "=", "x"]]], "kwargs": {}}
    with pytest.raises(ValueError):
        ADAPTER.build_request(app, route, descriptor(), "not json", "json")
    assert ADAPTER.variants(app, route, descriptor()) == ["json"]


def answer(body: Any, cookie: Optional[str] = None) -> HttpResult:
    headers = {"content-type": "application/json"}
    pairs: List[Tuple[str, str]] = [("Content-Type", "application/json")]
    if cookie:
        headers["set-cookie"] = "session_id=%s; Path=/; HttpOnly" % cookie
        pairs.append(("Set-Cookie", headers["set-cookie"]))
    return HttpResult(status=200, headers=headers, header_list=pairs, body=json.dumps(body).encode())


def test_json_rpc_answers_are_results_or_errors():
    assert rpc_answer(answer({"jsonrpc": "2.0", "id": 1, "result": 3})) == ("result", 3)
    kind, error = rpc_answer(answer({"jsonrpc": "2.0", "id": 1, "error": {
        "code": 200, "message": "Odoo Server Error",
        "data": {"name": "odoo.exceptions.AccessError", "message": "You do not have enough rights"}}}))
    assert kind == "error" and error["name"] == "odoo.exceptions.AccessError"
    assert rpc_answer(HttpResult(status=0, error="refused"))[0] == "none"
    assert rpc_answer(HttpResult(status=502, body=b"<html>"))[0] == "none"
    assert login("db", "u", "p").json["params"] == {"db": "db", "login": "u", "password": "p"}
    assert call_kw("res.users", "search_count", [[]]).path == "/web/dataset/call_kw/res.users/search_count"


class FakeOdoo:
    """The JSON-RPC the database's preparation talks to: a registry of a few models, sessions by cookie, the ACL that
    only the settings group reads leases."""

    GROUP_USER, GROUP_SYSTEM = 1, 4

    def __init__(self, hops: bool = True, twin: bool = True, protected: bool = True) -> None:
        self.hops, self.twin, self.protected = hops, twin, protected
        self.sessions: Dict[str, int] = {}
        self.passwords = {"admin": ("admin", 2)}
        self.users = {2: [self.GROUP_SYSTEM, self.GROUP_USER]}
        self.leases: Dict[int, Dict[str, Any]] = {}
        self.calls: List[Tuple[int, str, str]] = []

    def fields(self, domain: List[Any]) -> List[Dict[str, Any]]:
        registry = [
            {"model": "x_rental.lease", "name": "current_terms_id", "ttype": "many2one",
             "relation": "x_rental.lease.terms", "groups": [], "store": True},
            {"model": "x_rental.lease.terms", "name": "monthly_rent", "ttype": "float",
             "groups": [self.GROUP_SYSTEM] if self.protected else [], "related": False, "readonly": False,
             "store": True},
            {"model": "x_rental.lease.terms", "name": "deposit", "ttype": "integer", "groups": [self.GROUP_USER],
             "related": False, "readonly": False, "store": True},
            {"model": "res.users", "name": "group_ids", "ttype": "many2many", "relation": "res.groups",
             "store": True},
            {"model": "res.users", "name": "all_group_ids", "ttype": "many2many", "relation": "res.groups",
             "store": False},
        ]
        if self.hops:
            registry.append({"model": "res.users", "name": "x_lease_ids", "ttype": "one2many",
                             "relation": "x_rental.lease", "relation_field": "tenant_id", "groups": [], "store": True})
            # a hop restricted to a group the attacker lacks, and one computed (not stored): neither is searched through
            registry.append({"model": "res.partner", "name": "x_lease_ids", "ttype": "one2many",
                             "relation": "x_rental.lease", "relation_field": "tenant_id",
                             "groups": [self.GROUP_SYSTEM], "store": True})
            registry.append({"model": "res.company", "name": "x_lease_ids", "ttype": "many2many",
                             "relation": "x_rental.lease", "groups": [], "store": False})
        def holds(f: Dict[str, Any], name: str, op: str, value: Any) -> bool:
            have = bool(f.get(name)) if value is False else f.get(name)
            if op == "in":
                return have in value
            return (have == value) if op == "=" else (have != value)

        return [f for f in registry if all(holds(f, *c) for c in domain)]

    def request(self, spec: Any) -> HttpResult:
        body = spec.json or {}
        params = body.get("params") or {}
        if spec.path == "/web/session/authenticate":
            user = self.passwords.get(params.get("login"))
            if user is None or user[0] != params.get("password"):
                return answer({"jsonrpc": "2.0", "id": 1, "error": {"data": {
                    "name": "odoo.exceptions.AccessDenied", "message": "Access Denied"}}})
            sid = "sid%d" % (len(self.sessions) + 1)
            self.sessions[sid] = user[1]
            return answer({"jsonrpc": "2.0", "id": 1, "result": {"uid": user[1]}}, cookie=sid)
        uid = self.sessions.get(spec.cookies.get("session_id", ""))
        model, method, args = params["model"], params["method"], params["args"]
        self.calls.append((uid, model, method))
        try:
            result = self.call(uid, model, method, args, params.get("kwargs") or {})
        except PermissionError as exc:
            return answer({"jsonrpc": "2.0", "id": 1, "error": {"data": {
                "name": "odoo.exceptions.AccessError", "message": str(exc)}}})
        return answer({"jsonrpc": "2.0", "id": 1, "result": result})

    def call(self, uid: Optional[int], model: str, method: str, args: List[Any], kwargs: Dict[str, Any]) -> Any:
        admin = uid == 2
        if model == "ir.model.data":
            return [{"res_id": self.GROUP_USER}]
        if model == "ir.model.fields":
            return [{k: v for k, v in f.items() if k in kwargs["fields"] or k == "id"} for f in self.fields(args[0])]
        if model == "res.users" and method == "create":
            values = args[0]
            uid_new = 10 + len(self.users)
            self.users[uid_new] = list(values["group_ids"][0][2])
            self.passwords[values["login"]] = (values["password"], uid_new)
            return uid_new
        if model == "res.users" and method == "read":
            return [{"id": args[0][0], "all_group_ids": self.users[args[0][0]]}]
        if model == "res.users" and method == "search":
            return [u for u in sorted(self.users) if [c for c in args[0] if c[1] == "!=" and c[2] == u] == []]
        if model == "res.users" and method == "search_count":
            domain = args[0]
            ids = [c[2] for c in domain if c[0] == "id"]
            linked = [c[2] for c in domain if c[0] == "x_lease_ids"]
            if linked:
                return int(any(self.leases.get(i, {}).get("tenant_id") in ids for i in linked[0]))
            return int(bool(ids) and ids[0] in self.users)
        if model == "x_rental.lease":
            if not admin:
                raise PermissionError("leases are private")
            if method == "fields_get":
                return {"name": {"type": "char", "required": True}, "tenant_id": {"type": "many2one"},
                        "company_id": {"type": "many2one", "required": True}}
            if method == "default_get":
                return {"company_id": 1}
            if method == "create":
                lease = 1 + len(self.leases)
                self.leases[lease] = dict(args[0][0])
                return [lease]
        if model == "x_rental.lease.terms" and method == "search_count":
            return int(self.twin and args[0][0][2] in self.leases)
        raise AssertionError("unexpected call %s.%s" % (model, method))


def served_app(tmp_path: Path):
    root = tree(tmp_path, ADDONS)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9, entry="x_rental"))
    route = ADAPTER.resolve_route(app, descriptor())
    return app, route


def test_a_replay_on_a_fresh_database_sends_again_what_the_administrator_prepared(tmp_path):
    """A fix proof replays the verified plan on a freshly started copy: without the attacker's account and the record
    the administrator created, its exploit found nothing to count on any copy."""
    from pyspector.verify.engine import VerificationEngine

    app, route = served_app(tmp_path)
    assert ADAPTER.align_running(app, FakeOdoo()) == 1
    seed = route.extras["odoo_seed"]
    plan = ExploitPlan(plan_id="p", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search"),
                       request=call_kw("res.users", "search_count", [[["x_lease_ids", "any", []]]]),
                       oracle=OracleSpec(kind="protected-field-differential", params={"prepared": seed["prepared"]}))
    fresh = FakeOdoo()
    assert ADAPTER.prepare_replay(app, plan, fresh) == 2
    assert [(uid, model, method) for uid, model, method in fresh.calls] == [
        (2, "res.users", "create"), (2, "x_rental.lease", "create")]          # as the administrator, in order
    attacker = seed["attacker"]
    assert fresh.passwords[attacker["login"]][1] == attacker["uid"] and fresh.leases[1]["tenant_id"] == 2
    # nothing prepared: nothing sent; a hook that fails leaves a note and the replay runs as it is
    bare = ExploitPlan(plan_id="q", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
                       sink=plan.sink, request=plan.request, oracle=OracleSpec(kind="protected-field-differential"))
    assert ADAPTER.prepare_replay(app, bare, FakeOdoo()) == 0

    class Failing:
        def prepare_replay(self, app, plan, running):
            raise RuntimeError("the server went away")

    assert VerificationEngine._prepare_replay(Failing(), app, plan, fresh) == 0
    assert any("prepare replay: RuntimeError: the server went away" in n for n in app.notes)


class RefusingOdoo(FakeOdoo):
    """A database that refuses the administrator's first lease (as a real one refused a record whose required
    relation did not exist) and accepts the next."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.refused = 0

    def call(self, uid, model, method, args, kwargs):
        if model == "x_rental.lease" and method == "create" and args and args[0] and args[0][0].get("refuse"):
            self.refused += 1
            raise PermissionError("the department does not exist")
        return super().call(uid, model, method, args, kwargs)


def test_only_the_calls_the_database_accepted_are_recorded_and_a_replay_goes_on_after_a_refused_one():
    from pyspector.verify.adapters import odoo as O

    server = RefusingOdoo()
    admin = O._Client(server)
    admin.login(*O.ADMIN)
    with pytest.raises(OdooRpcError):
        admin.call("x_rental.lease", "create", [[{"refuse": True}]], record=True)
    admin.call("x_rental.lease", "create", [[{"name": "kept", "tenant_id": 2}]], record=True)
    assert [s.json["params"]["args"][0][0].get("name") for s in admin.sent] == ["kept"]
    # a plan recorded before kept the refused call: the replay sends it, is refused again, and goes on
    refused = call_kw("x_rental.lease", "create", [[{"refuse": True}]]).to_dict()
    kept = call_kw("x_rental.lease", "create", [[{"name": "kept", "tenant_id": 2}]]).to_dict()
    plan = ExploitPlan(plan_id="p", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search"),
                       request=call_kw("res.users", "search_count", [[["x_lease_ids", "any", []]]]),
                       oracle=OracleSpec(kind="protected-field-differential", params={"prepared": [refused, kept]}))
    fresh = RefusingOdoo()
    assert ADAPTER.prepare_replay(None, plan, fresh) == 1
    assert fresh.refused == 1 and fresh.leases[1]["name"] == "kept"


def test_a_replay_keeps_the_numeric_threshold_and_its_probe_watches_for_it():
    """The threshold is an integer in the search's domain, which the replay's text replacement of canaries never
    reached: the probe watched for a new token the search could not carry, so the replay never bound its effect."""
    from types import SimpleNamespace

    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.families.orm import VERIFIER
    from pyspector.verify.oracle.canary import CanaryFactory

    params = {"tokens": ["587056104"], "canary": 587056105, "above": 587056104, "below": 587056106,
              "controls": {"negative": {"tokens": ["587056106"]}, "direct": {"tokens": ["587056104"]}}}
    plan = ExploitPlan(plan_id="p", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search"),
                       request=call_kw("res.users", "search_count",
                                       [[["x_lease_ids", "any", [["monthly_rent", ">", 587056104]]]]]),
                       oracle=OracleSpec(kind="protected-field-differential", params=params))
    assert VERIFIER.replay_keeps(plan) == ["587056104", "587056106"]
    factory = CanaryFactory(seed=1)
    running = SimpleNamespace(canary_dir="/tmp/canaries", oracle_url="http://oracle.invalid/cb")
    engine = VerificationEngine.__new__(VerificationEngine)
    rebound = VerificationEngine._rebind_canaries(engine, plan, factory, running, VERIFIER)
    assert rebound.request.json == plan.request.json                      # the integer threshold stays
    assert {"587056104", "587056106"} <= set(factory.issued)              # and the probe watches for it
    # any other plan's tokens are still minted again
    other = ExploitPlan(plan_id="q", finding_id="f", family="orm-injection", verifier="orm", framework="django",
                        sink=plan.sink, request=plan.request, oracle=OracleSpec(kind="sql-differential",
                                                                                params={"tokens": ["pysabc12345"]}))
    assert VERIFIER.replay_keeps(other) == []


def test_the_administrator_prepares_the_record_the_canary_goes_to(tmp_path):
    app, route = served_app(tmp_path)
    server = FakeOdoo()
    assert ADAPTER.align_running(app, server) == 1
    seed = route.extras["odoo_seed"]
    assert seed["comodel"] == "x_rental.lease.terms"
    # the rent is restricted to the settings group; the deposit to a group the attacker has, so it is no secret
    assert seed["protected"] == [{"name": "monthly_rent", "type": "float"}]
    assert seed["hop"] == {"model": "res.users", "field": "x_lease_ids", "record": 2}
    assert seed["record"] == 1 and server.leases[1]["tenant_id"] == 2 and server.leases[1]["name"].startswith("pyspector-")
    attacker = seed["attacker"]
    assert attacker["login"].startswith("pyspector-") and server.users[attacker["uid"]] == [FakeOdoo.GROUP_USER]
    # what the administrator did is recorded for the reproduction: the attacker's account, the lease
    prepared = [(r["path"], r["json"]["params"]["method"]) for r in seed["prepared"]]
    assert prepared == [("/web/dataset/call_kw/res.users/create", "create"),
                        ("/web/dataset/call_kw/x_rental.lease/create", "create")]
    assert any("prepared 1 of 1" in n for n in app.notes)


@pytest.mark.parametrize("server, reason", [
    (FakeOdoo(protected=False), "stores no numeric field restricted to groups"),
    (FakeOdoo(hops=False), "no model reaches x_rental.lease through an x2many field"),
    (FakeOdoo(twin=False), "has no x_rental.lease.terms record of the same id"),
])
def test_a_database_without_what_the_oracle_needs_is_reported(tmp_path, server, reason):
    app, route = served_app(tmp_path)
    assert ADAPTER.align_running(app, server) == 0
    assert "odoo_seed" not in route.extras and reason in route.extras["odoo_unseeded"]


def test_routes_of_other_addons_are_not_prepared(tmp_path):
    root = tree(tmp_path, ADDONS)
    app = ADAPTER.discover(root, Detection(adapter="odoo", confidence=0.9))
    ADAPTER.resolve_route(app, descriptor())
    assert ADAPTER.align_running(app, FakeOdoo()) == 0


def test_an_administrator_that_cannot_sign_in_is_an_error(tmp_path):
    app, _route = served_app(tmp_path)
    server = FakeOdoo()
    server.passwords["admin"] = ("changed", 2)
    with pytest.raises(OdooRpcError):
        ADAPTER.align_running(app, server)


def test_the_reproduction_replays_both_sessions_with_cookie_jars():
    plan = ExploitPlan(
        plan_id="p", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
        sink=SinkTarget(sink_id="s", file="addons/x_rental/models/lease.py", line=40, call="_search"),
        request=call_kw("res.users", "search_count", [[["x_lease_ids", "any", []]]]),
        oracle=OracleSpec(kind="protected-field-differential", params={"prepared": [
            call_kw("res.users", "create", [{"login": "pyspector-x"}]).to_dict()]}),
        setup=[login("pyspector", "admin", "admin"), call_kw("x_rental.lease.terms", "write", [[1], {"monthly_rent": 5}]),
               login("pyspector", "pyspector-x", "secret")])
    [script] = ADAPTER.reproduction(None, plan, "http://app:8069")
    lines = script.splitlines()
    commands = [line for line in lines if line.startswith("curl")]
    assert len(commands) == 5
    assert "-c admin.jar" in commands[0] and '"login":"admin"' in commands[0]
    assert "-b admin.jar" in commands[1] and "res.users/create" in commands[1]
    assert "-b admin.jar" in commands[2] and "x_rental.lease.terms/write" in commands[2]
    assert "-c user.jar" in commands[3] and '"login":"pyspector-x"' in commands[3]
    assert "-b user.jar" in commands[4] and "res.users/search_count" in commands[4]
    assert reproduction_script("http://app:8069", [], plan).count("curl ") == 4


def test_a_hidden_image_directory_is_an_empty_read_only_tmpfs_and_nothing_else_is_hidden():
    from pyspector.verify.sandbox import docker
    from pyspector.verify.sandbox.base import LaunchSpec, safe_hidden_dir
    from pyspector.verify.sandbox.limits import ResourceLimits

    launch = LaunchSpec(command=["python3", "odoo-bin"], hidden_dirs=["/usr/lib/python3/dist-packages/odoo"])
    launch.validate()
    args = docker.app_run_args("abcdef123456", "net", "img", launch, {}, ResourceLimits())
    at = args.index("/usr/lib/python3/dist-packages/odoo:ro,nosuid,nodev,noexec,size=1m,mode=0555")
    assert args[at - 1] == "--tmpfs"
    for path in ("/", "/usr", "usr/lib/x", "/app/odoo", "/tmp/x", "/pyspector-out/x", "/usr/../app/x", "/usr/lib x"):
        with pytest.raises(ValueError):
            safe_hidden_dir(path)
        with pytest.raises(ValueError):
            LaunchSpec(command=["python3"], hidden_dirs=[path]).validate()
    unsafe = docker.app_run_args("abcdef123456", "net", "img", LaunchSpec(command=["x"], hidden_dirs=["/app/odoo"]),
                                 {}, ResourceLimits())
    assert not any(a.startswith("/app/odoo:") for a in unsafe)
