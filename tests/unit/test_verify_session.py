"""Sandbox-only sessions for findings behind a login (``verify.session``) and the engine's auth retry."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import HttpResult
from pyspector.verify.session import Session, apply, capture, is_auth_challenge


def response(status=200, body=None, cookies=()):
    pairs = [("Set-Cookie", c) for c in cookies]
    return HttpResult(status=status, body=json.dumps(body).encode() if body is not None else b"",
                      headers={"content-type": "application/json"}, header_list=pairs)


def test_the_login_cookies_and_a_bearer_token_in_the_body_are_captured():
    s = capture(response(body={"data": {"access_token": "eyJhbGciOi.eyJzdWIiOiJ4.c2lnbmF0dXJl"}},
                         cookies=["session=abc123; Path=/; HttpOnly", "csrftoken=t0k; Path=/"]))
    assert s.cookies == {"session": "abc123", "csrftoken": "t0k"}
    assert s.headers == {"Authorization": "Bearer eyJhbGciOi.eyJzdWIiOiJ4.c2lnbmF0dXJl"}
    assert not capture(response(status=401, body={"token": "abcdefghij"}))


def test_apply_adds_the_session_without_overriding_what_the_request_sets():
    req = RequestSpec(path="/x", headers={"authorization": "Basic zz"}, cookies={"a": "1"})
    out = apply(req, Session(cookies={"a": "2", "sid": "s"}, headers={"Authorization": "Bearer t"}))
    assert out.cookies == {"a": "1", "sid": "s"} and out.headers == {"authorization": "Basic zz"}
    assert req.cookies == {"a": "1"}                                   # the original is untouched


def test_auth_challenges():
    assert is_auth_challenge(401) and is_auth_challenge(403)
    assert is_auth_challenge(302, {"location": "/accounts/login/?next=/x"})
    assert not is_auth_challenge(302, {"location": "/dashboard"}) and not is_auth_challenge(404)


def test_the_engine_logs_in_and_replays_the_request_when_the_route_wants_a_session():
    from types import SimpleNamespace

    from pyspector.verify.engine import VerificationEngine

    sent = []

    class App:
        def request(self, spec):
            sent.append(spec)
            if spec.path == "/register":
                return response(201, {"id": 1})
            if spec.path == "/login":
                return response(200, {"token": "abcdefghijklmnop"})
            authed = spec.headers.get("Authorization") == "Bearer abcdefghijklmnop"
            return response(200 if authed else 401, {})

    steps = [RequestSpec(method="POST", path="/register"), RequestSpec(method="POST", path="/login")]
    session = VerificationEngine(Path("."))._run_setup(steps, App())
    assert session.headers["Authorization"] == "Bearer abcdefghijklmnop"
    plan = SimpleNamespace(request=RequestSpec(path="/x"), controls=[SimpleNamespace(request=RequestSpec(path="/c"))])
    VerificationEngine._carry_session(plan, session)
    assert App().request(plan.request).status == 200
    assert plan.controls[0].request.headers["Authorization"].startswith("Bearer ")


def test_a_replayed_plan_sends_the_session_its_own_setup_mints_not_the_recorded_one():
    """A fix proof replayed the exploit with the verification sandbox's JWT, which the new sandbox refused, so "the
    original exploit did not reproduce on the vulnerable tree"."""
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.models import ControlSpec, ExploitPlan, SinkTarget

    def app_issuing(token):
        class App:
            def request(self, spec):
                if spec.path == "/login":
                    return response(200, {"token": token})
                return response(200 if spec.headers.get("Authorization") == "Bearer " + token else 401, {})
        return App()

    plan = ExploitPlan(plan_id="p", finding_id="f", family="ssrf", verifier="ssrf", framework="fastapi",
                       sink=SinkTarget(sink_id="s", file="a.py", line=1, call="httpx.get"),
                       request=RequestSpec(method="POST", path="/api/extract", headers={"X-Trace": "1"}),
                       controls=[ControlSpec(name="negative", kind="negative",
                                             request=RequestSpec(method="POST", path="/api/extract"))],
                       setup=[RequestSpec(method="POST", path="/login")])
    engine = VerificationEngine(Path("."))
    engine._carry_session(plan, engine._run_setup(plan.setup, app_issuing("verification-sandbox-token")))
    assert plan.session == {"headers": ["Authorization"]}
    stored = ExploitPlan.from_dict(plan.to_dict())                # what the fix proof replays, in another sandbox
    assert stored.session == {"headers": ["Authorization"]}
    replay = app_issuing("replay-sandbox-token")
    engine._drop_carried_session(stored)
    engine._carry_session(stored, engine._run_setup(stored.setup, replay))
    assert replay.request(stored.request).status == 200 and replay.request(stored.controls[0].request).status == 200
    assert stored.request.headers["X-Trace"] == "1"


def test_a_value_the_request_sets_itself_is_never_taken_for_a_session_credential():
    from types import SimpleNamespace

    from pyspector.verify.engine import VerificationEngine

    plan = SimpleNamespace(request=RequestSpec(path="/x", headers={"Authorization": "Basic payload"},
                                               cookies={"theme": "x"}), controls=[])
    VerificationEngine._carry_session(plan, Session(cookies={"sid": "s1", "theme": "y"},
                                                    headers={"Authorization": "Bearer t", "Host": "localhost:8000",
                                                             "X-Requested-With": "1"}))
    assert plan.session == {"cookies": ["sid"]}
    assert plan.request.headers["Authorization"] == "Basic payload"
    VerificationEngine._drop_carried_session(plan)
    assert plan.request.cookies == {"theme": "x"} and plan.request.headers["Authorization"] == "Basic payload"


def test_what_the_app_answered_to_each_sign_in_request_is_kept():
    from pyspector.verify.engine import VerificationEngine

    class App:
        def request(self, spec):
            if spec.path == "/register":
                return response(201, {"id": 1})
            return response(401, {"detail": "Not authenticated"})          # as the run's apps answered

    trace = []
    steps = [RequestSpec(method="POST", path="/register"), RequestSpec(method="POST", path="/login")]
    session = VerificationEngine(Path("."))._run_setup(steps, App(), trace)
    assert not session
    assert trace == ["POST /register -> 201", 'POST /login -> 401: {"detail": "Not authenticated"}']


def test_a_refused_host_is_recognised():
    from pyspector.verify.session import host_refused

    assert host_refused(421, b'{"error":{"code":"host_not_allowed","params":{"host":"app"}}}')
    assert host_refused(400, b"Invalid host header")
    assert host_refused(400, b"DisallowedHost at / Invalid HTTP_HOST header: 'app:8000'")
    assert not host_refused(400, b'{"detail":"bad request"}') and not host_refused(200, b"host_not_allowed")


def test_the_nearest_route_is_in_the_sink_file_then_in_a_trace_file():
    from types import SimpleNamespace as NS

    from pyspector.verify.engine import _nearest_route

    routes = [NS(path="/a", file="app/other.py"), NS(path="/dash/{f}", file="src/http_routes/dashboard.py")]
    d = NS(sink=NS(location=NS(file="src/storage.py")),
           trace=[NS(location=NS(file="src/http_routes/dashboard.py")), NS(location=NS(file="src/storage.py"))])
    assert _nearest_route(NS(routes=routes), d).path == "/dash/{f}"
    assert _nearest_route(NS(routes=routes), NS(sink=NS(location=NS(file="x.py")), trace=[])) is None
    assert _nearest_route(NS(routes=[]), d) is None


def test_a_failing_health_route_falls_back_to_the_root_when_the_server_answers():
    """An app's health route /admin/ping shells out to ``ping`` (absent in the slim image) and answers 500;
    the app itself is up, so every finding must not end inconclusive."""
    import json as _json
    from types import SimpleNamespace as NS

    from pyspector.verify.sandbox.docker import DockerRunningApp

    calls = []

    def exec_oracle(args, timeout):
        calls.append(args[2])
        if args[2].endswith("/admin/ping"):
            return NS(returncode=1, out=_json.dumps({"ok": False, "status": 500, "detail": "health endpoint answered 500"}))
        return NS(returncode=0, out=_json.dumps({"ok": True, "status": 200}))

    app = DockerRunningApp.__new__(DockerRunningApp)
    app.launch = NS(port=8000, health_path="/admin/ping", health_timeout_s=30)
    app.limits = NS(start_timeout_s=30)
    app.run_id = "abcdef123456"
    app.events = NS(emit=lambda *a, **k: None)
    app._exec_oracle = exec_oracle
    app.is_running = lambda: True
    app.cancelled = None
    app._wait_app_healthy()
    assert calls == ["http://app:8000/admin/ping", "http://app:8000/"]


def test_a_test_fixture_app_never_stands_for_findings_outside_its_directory(tmp_path):
    from types import SimpleNamespace as NS

    from pyspector.verify.engine import VerificationEngine

    eng = VerificationEngine.__new__(VerificationEngine)
    eng._resolver = None
    eng._adapters = None
    eng.project_root = tmp_path
    fixture = (NS(name="flask"), NS(app_dir="test_files/realistic_app/python", confidence=0.9))
    eng._detections = [fixture]
    outside = NS(file_path="oasis/web.py", sink=NS(location=NS(file="oasis/web.py")), normalized_framework=None)
    inside = NS(file_path="test_files/realistic_app/python/ticketing_app.py",
                sink=NS(location=NS(file="test_files/realistic_app/python/ticketing_app.py")), normalized_framework=None)
    assert eng._detect(outside) is None
    assert eng._detect(inside) == fixture


def test_the_launchers_build_a_factory_argument_from_its_annotation():
    """A factory ``create_app(settings: Settings)`` got the string "development" and failed on
    ``settings.config_file``; the annotation's class built with no arguments (pydantic settings read the env) works."""
    from pyspector.verify.adapters import _fastapi_launch, flask

    class Settings:
        config_file = "config.toml"

    def create_app(settings: Settings):
        return {"config": settings.config_file}

    create_app.__annotations__ = {"settings": Settings}       # as a module-level class resolves in the real app

    for module in (flask, _fastapi_launch):
        text = module.render_launcher("app", "app.py", "create_app", True, ["."])
        ns = {"__name__": "pyspector_launch_test", "__file__": "/tmp/pyspector_launch.py"}
        exec(compile(text, "launcher", "exec"), ns)   # noqa: S102 - our own generated launcher
        assert ns["_call_factory"](create_app) == {"config": "config.toml"}, module.__name__


def test_a_factory_argument_annotated_any_gets_a_conventional_value_not_an_instance_of_any():
    """``create_app(config: Any)``: typing.Any is a class since Python 3.11, so the launcher called ``Any()`` and the
    app never started ("Any cannot be instantiated")."""
    import typing

    from pyspector.verify.adapters import _fastapi_launch, flask

    def create_app(config):
        return {"config": config}

    create_app.__annotations__ = {"config": typing.Any}

    for module in (flask, _fastapi_launch):
        text = module.render_launcher("app", "app.py", "create_app", True, ["."])
        ns = {"__name__": "pyspector_launch_test", "__file__": "/tmp/pyspector_launch.py"}
        exec(compile(text, "launcher", "exec"), ns)   # noqa: S102 - our own generated launcher
        assert ns["_call_factory"](create_app) == {"config": "development"}, module.__name__


def test_the_launchers_raise_the_apps_own_error_for_an_argument_its_annotation_declares():
    """Two apps' ``create_app(settings: Settings)`` was retried with the string "development" and reported ``'str'
    object has no attribute 'db_path'`` / ``'ledger'``, hiding the error a start remedy could act on: the settings
    that cannot be built, the database the app cannot open."""
    import dataclasses
    import sqlite3

    from pyspector.verify.adapters import _fastapi_launch, flask

    @dataclasses.dataclass
    class Settings:                       # one app's config.py: fields without defaults
        roots: dict
        data_dir: str

    def create_app(settings: Settings):
        return settings.db_path

    class LedgerSettings:                 # the other's config.py: every field has a default
        ledger = "/ledger/helios.db"

    def create_ledger_app(settings: LedgerSettings):
        return sqlite3.connect(settings.ledger)

    create_app.__annotations__ = {"settings": Settings}
    create_ledger_app.__annotations__ = {"settings": LedgerSettings}
    for module in (flask, _fastapi_launch):
        text = module.render_launcher("app", "app.py", "create_app", True, ["."])
        ns = {"__name__": "pyspector_launch_test", "__file__": "/tmp/pyspector_launch.py"}
        exec(compile(text, "launcher", "exec"), ns)   # noqa: S102 - our own generated launcher
        with pytest.raises(TypeError, match="'roots' and 'data_dir'"):
            ns["_call_factory"](create_app)
        with pytest.raises(sqlite3.OperationalError, match="unable to open database file"):
            ns["_call_factory"](create_ledger_app)
        # a parameter without an annotation still gets the conventional config names
        assert ns["_call_factory"](lambda config_name: {"development": "dev"}[config_name]) == "dev"


def test_a_legitimate_control_refused_as_invalid_input_does_not_block_the_proof():
    """The SSRF callback carried the run's token from the planned sink and the negative
    control was clean, but the legitimate sample URL got 400 - uninformative, not a contradiction."""
    from pyspector.verify.models import ControlResult, VerificationResult

    def errors(*controls):
        r = VerificationResult(finding_id="f", outcome="verified", controls=list(controls))
        return [e for e in r.proof_errors() if e.startswith(("control", "negative", "no negative"))]

    neg = ControlResult(name="negative", kind="negative", passed=True, status=400)
    assert errors(neg, ControlResult(name="legitimate", kind="legitimate", passed=False, status=400)) == []
    assert errors(neg, ControlResult(name="legitimate", kind="legitimate", passed=False, status=500)) == [
        "control 'legitimate' failed"]
    assert errors(neg, ControlResult(name="legitimate", kind="legitimate", passed=False, status=400,
                                     effect_observed=True)) == ["control 'legitimate' failed"]
    assert errors(ControlResult(name="negative", kind="negative", passed=False, status=400, effect_observed=True)) \
        == ["control 'negative' failed", "negative control 'negative' produced the effect"]


def test_launches_sharing_a_dependency_set_that_timed_out_are_not_rebuilt():
    from pyspector.verify.engine import _deps_key
    from pyspector.verify.sandbox.base import LaunchSpec

    a = LaunchSpec(command=["python", "a.py"], requirements_files=["requirements.txt"])
    b = LaunchSpec(command=["gunicorn", "app:app"], requirements_files=["requirements.txt"])
    c = LaunchSpec(command=["python", "a.py"], requirements_files=["requirements.txt"],
                   install_commands=[["pip", "install", "torch"]])
    assert _deps_key(a) == _deps_key(b) and _deps_key(a) != _deps_key(c)


@pytest.mark.parametrize("body", [
    '{"detail":"forbidden host"}', '{"detail":"localhost only"}', '{"error":"unknown host"}',
    '{"detail":"Unexpected Host header."}', '{"detail":"Lokaler Dienst: ungültiger Host."}',
    '{"detail":"Chỉ cho phép localhost"}', '{"error":"Host non consentito","success":false}', '{"detail":"Hôte refusé."}',
    '{"detail":"requests must target the loopback runtime address"}', '{"error":"仅允许SSH回环访问"}',
    "Refused: Fantasy GM only serves this machine. Open it at http://localhost:8000",
])
def test_a_refusal_naming_the_host_in_any_wording_is_a_host_refusal(body):
    """The answers of run43-30d's local tools, which serve only ``localhost`` (68 repositories)."""
    from pyspector.verify.session import host_refused

    assert host_refused(403, body.encode())
    assert not host_refused(403, b'{"detail":"Insufficient permissions"}')
    assert not host_refused(401, body.encode())                         # a login challenge is not about the host


@pytest.mark.parametrize("body", [
    '{"detail":"Request origin is not allowed"}', '{"code":"origin_not_allowed"}',
    '{"detail":"Neplatný požadavek (cross-origin)"}',
    '{"error":{"code":"cross_site","message":"Запрос с чужого сайта отклонён"}}',
    '{"code":"origin_invalid","message":"请求来源不受信任"}',
    '{"detail":"Configuration endpoints are restricted to local origins."}',
])
def test_a_request_refused_for_not_coming_from_the_apps_own_pages_is_recognised(body):
    from pyspector.verify.session import origin_refused

    assert origin_refused(403, body.encode())
    assert not origin_refused(403, b'{"detail":"Not authenticated"}') and not origin_refused(200, body.encode())


def test_the_apps_own_origin_is_kept_with_a_stored_plan_never_taken_for_a_credential():
    from types import SimpleNamespace

    from pyspector.verify.engine import VerificationEngine

    plan = SimpleNamespace(request=RequestSpec(method="POST", path="/api/settings"), controls=[], session=None)
    page = Session(headers={"Host": "localhost:8000", "Origin": "http://localhost:8000",
                            "Referer": "http://localhost:8000/"})
    VerificationEngine._carry_session(plan, page)
    assert plan.request.headers["Origin"] == "http://localhost:8000"
    assert not plan.session                     # a replay keeps them: they are the app's address, not a login
    VerificationEngine._drop_carried_session(plan)
    assert plan.request.headers["Referer"] == "http://localhost:8000/"


def test_the_apps_own_address_is_no_login_so_the_engine_still_signs_in():
    """After a same-origin retry the session holds Host, Origin and Referer: a route that wants a login must still get
    the sandbox-only sign-in."""
    from pyspector.verify.engine import _signed_in

    assert not _signed_in(Session(headers={"Host": "localhost:8000", "Origin": "http://localhost:8000",
                                           "Referer": "http://localhost:8000/", "X-Requested-With": "1"}))
    assert _signed_in(Session(headers={"Authorization": "Bearer t"})) and _signed_in(Session(cookies={"sid": "s"}))
    assert not _signed_in(None) and not _signed_in(Session())


def test_a_sign_in_step_the_app_fails_on_records_the_exception_it_logged():
    from pyspector.verify.engine import VerificationEngine

    class App:
        def request(self, spec):
            return response(500, {"detail": "Internal Server Error"})

        def logs(self):
            return ('INFO: started\nTraceback (most recent call last):\n  File "/app/api/auth.py", line 40, in register\n'
                    "sqlite3.OperationalError: no such table: users\n")

    trace = []
    VerificationEngine(Path("."))._run_setup([RequestSpec(method="POST", path="/api/v1/auth/register")], App(), trace)
    assert trace == ['POST /api/v1/auth/register -> 500: {"detail": "Internal Server Error"} '
                     "[app: sqlite3.OperationalError: no such table: users]"]


def test_a_sign_in_step_refused_for_its_origin_is_sent_again_as_the_apps_own_page():
    """Two apps: the exploit's GET passed the origin check (it only guards changes) and answered 401; the register
    and login POSTs were then refused with "request origin rejected"."""
    from pyspector.verify.engine import VerificationEngine

    own = "http://localhost:8000"

    class App:
        base_url = "http://app:8000"

        def request(self, spec):
            if spec.headers.get("Origin") != own:
                return response(403, {"detail": "request origin rejected"})
            if spec.path == "/api/v1/auth/login":
                return response(200, {"access_token": "abcdefghijklmnop"})
            return response(201, {"id": 1})

        def logs(self):
            return ""

    trace = []
    steps = [RequestSpec(method="POST", path="/api/v1/auth/register", json={"u": "x"}),
             RequestSpec(method="POST", path="/api/v1/auth/login", json={"u": "x"})]
    session = VerificationEngine(Path("."))._run_setup(steps, App(), trace)
    assert session.headers["Authorization"] == "Bearer abcdefghijklmnop"
    assert session.headers["Origin"] == own and session.headers["Host"] == "localhost:8000"
    assert trace == ["POST /api/v1/auth/register -> 201", "POST /api/v1/auth/login -> 200"]


def test_any_421_is_a_host_refusal():
    from pyspector.verify.session import host_refused

    assert host_refused(421, "Hôte non autorisé : l'API n'accepte que des requêtes locales.".encode())


def test_a_missing_custom_header_is_recognised():
    from pyspector.verify.session import missing_header

    assert missing_header(403, "En-tête X-ATO-Request manquant : requête de modification refusée.".encode()) == \
        "X-ATO-Request"
    assert missing_header(400, b'{"detail":"Missing X-Requested-With header"}') == "X-Requested-With"
    assert missing_header(403, b'{"detail":"Not authenticated"}') is None
    assert missing_header(200, b"X-Foo missing") is None


def test_the_gate_of_a_finding_whose_every_attempt_was_refused():
    from pyspector.verify.engine import _gate_of
    from pyspector.verify.models import AttemptRecord, VerificationResult

    def result(*attempts, outcome="not-reproduced"):
        return VerificationResult(finding_id="f", outcome=outcome, attempts=list(attempts))

    local = AttemptRecord(strategy="s", status=403, body_excerpt='{"code":"local_peer_required"}')
    auth = AttemptRecord(strategy="s", status=401, body_excerpt='{"detail":"Not authenticated"}')
    ok = AttemptRecord(strategy="s", status=200)
    assert _gate_of(result(local, local)) == "local clients only"
    assert _gate_of(result(auth, auth)) == "authentication required, no session obtainable"
    assert _gate_of(result(auth, ok)) is None and _gate_of(result()) is None
    logged = AttemptRecord(strategy="s", status=403, detail="authenticated as a sandbox-only user; forbidden")
    assert _gate_of(result(logged)) is None


def test_an_app_that_failed_to_start_is_not_rebuilt_for_the_next_batch():
    import inspect

    from pyspector.verify import engine

    source = inspect.getsource(engine.VerificationEngine._run_group_impl)
    assert "self._start_failures.get(group.key)" in source and "self._start_failures.setdefault" in source


def test_form_logins_send_back_the_anti_csrf_token_of_the_form_page():
    from pyspector.verify.engine import VerificationEngine

    sent = []

    class DjangoApp:
        def request(self, spec):
            sent.append(spec)
            if spec.method == "GET":
                body = '<form><input type="hidden" name="csrfmiddlewaretoken" value="tok123456789abc"></form>'
                return HttpResult(status=200, body=body.encode(), headers={"content-type": "text/html"},
                                  header_list=[("Set-Cookie", "csrftoken=cookie123456; Path=/")])
            ok = spec.form and spec.form.get("csrfmiddlewaretoken") == ["tok123456789abc"]
            return HttpResult(status=302 if ok else 403, headers={"location": "/"},
                              header_list=[("Set-Cookie", "sessionid=s3ss10n; Path=/")] if ok else [])

    login = RequestSpec(method="POST", path="/login/", form={"username": ["u"], "password": ["p"]}, encoding="form")
    session = VerificationEngine(Path("."))._run_setup([login], DjangoApp())
    assert session.cookies.get("sessionid") == "s3ss10n"
    assert sent[1].headers.get("X-CSRFToken") == "tok123456789abc" and sent[1].cookies.get("csrftoken") == "cookie123456"


def test_an_odoo_http_post_refreshes_its_csrf_token_for_each_sandbox():
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.families.command import CommandVerifier
    from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, SinkTarget
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.oracle.canary import CanaryFactory
    from tests.unit.test_verify_engine_command import _FakeRunningApp

    class Odoo(_FakeRunningApp):
        def __init__(self, token):
            super().__init__()
            self.token, self.sent = token, []

        def request(self, spec):
            self.sent.append(spec)
            if spec.path == "/web/login":
                return HttpResult(status=200, body=(
                    '<input type="hidden" name="csrf_token" value="%s">' % self.token).encode(),
                    header_list=[("Set-Cookie", "session_id=%s; Path=/" % self.token)])
            assert spec.cookies.get("session_id") == self.token
            if spec.form is not None:
                assert spec.form.get("csrf_token") == [self.token]
            else:
                assert spec.query.get("csrf_token") == [self.token]
                assert "csrf_token" not in spec.json
            return HttpResult(status=200)

    plan = ExploitPlan(plan_id="p", finding_id="f", family="command-injection", verifier="command", framework="odoo",
                       sink=SinkTarget(sink_id="f", file="app.py", line=1, call="os.system"),
                       request=RequestSpec(method="POST", path="/protected", form={"value": ["canary"]},
                                           csrf_page="/web/login"),
                       controls=[ControlSpec(name="negative", kind="negative", request=RequestSpec(
                           method="POST", path="/protected", form={"value": ["normal"]}))],
                       oracle=OracleSpec(kind="canary-file", params={"tokens": ["pyscsrftoken01"],
                                                                     "marker_path": "/canary/pyscsrftoken01_cmd.txt",
                                                                     "canary_dir": "/canary"}))
    engine = VerificationEngine(Path("."), VerifyOptions(oracle_wait_s=0.001))
    first, second = Odoo("first-token-123456"), Odoo("second-token-12345")
    engine._run_plan(CommandVerifier(), plan, first, CanaryFactory(seed=1))
    engine._run_plan(CommandVerifier(), plan, second, CanaryFactory(seed=2))
    assert [r.path for r in first.sent] == ["/web/login", "/protected"]
    assert [r.path for r in second.sent] == ["/web/login", "/protected"]
    assert plan.request.form["csrf_token"] == ["second-token-12345"]
    assert plan.controls[0].request.form["csrf_token"] == ["second-token-12345"]
    assert plan.request.cookies["session_id"] == "second-token-12345"

    json_plan = ExploitPlan.from_dict(plan.to_dict())
    json_plan.request = RequestSpec(method="POST", path="/protected", json={"value": "canary"},
                                    csrf_page="/web/login")
    json_plan.controls[0].request = RequestSpec(method="POST", path="/protected", json={"value": "normal"})
    json_app = Odoo("json-token-1234567")
    engine._run_plan(CommandVerifier(), json_plan, json_app, CanaryFactory(seed=4))
    assert json_plan.request.query["csrf_token"] == ["json-token-1234567"]
    assert json_plan.controls[0].request.query["csrf_token"] == ["json-token-1234567"]

    class NoToken(Odoo):
        def request(self, spec):
            self.sent.append(spec)
            assert spec.path == "/web/login"
            return HttpResult(status=200, body=b"<html>no token</html>")

    no_token = NoToken("unused")
    attempt, _observation, _outcome, _controls = engine._run_plan(
        CommandVerifier(), plan, no_token, CanaryFactory(seed=3))
    assert attempt.error == "odoo-csrf-token-unavailable"
    assert [r.path for r in no_token.sent] == ["/web/login"]


def test_a_replay_names_the_record_its_own_setup_created():
    """The form of an online run: the attacker's chat session was created as record 2 in the verification sandbox (a
    refused attempt had used number 1), and every fix proof replayed the exploit naming session 2, which the fresh
    sandbox numbered 1: "Session not found", so "the original exploit did not reproduce on the vulnerable tree"."""
    from pyspector.verify.adapters.odoo import call_kw, login, rpc
    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.models import ControlSpec, ExploitPlan, SinkTarget

    class FreshDatabase:
        def __init__(self):
            self.sessions = []

        def request(self, spec):
            params = (spec.json or {}).get("params") or {}
            if spec.path == "/web/session/authenticate":
                return response(200, {"jsonrpc": "2.0", "id": 1, "result": {"uid": 5}},
                                cookies=["session_id=attacker-cookie; Path=/; HttpOnly"])
            if params.get("model") == "x.chat.session":
                self.sessions.append(len(self.sessions) + 1)
                return response(200, {"jsonrpc": "2.0", "id": 1, "result": self.sessions[-1]})
            found = params.get("session_id") in self.sessions
            return response(200, {"jsonrpc": "2.0", "id": 1, "result": {"status": "ok" if found else "error"}})

    create = call_kw("x.chat.session", "create", [{"user_id": 5, "name": "New chat"}])
    create.result_into = "session_id"
    signin = login("pyspector", "pyspector-attacker", "p")
    stored = ExploitPlan(
        plan_id="p", finding_id="f", family="redos", verifier="redos", framework="odoo",
        sink=SinkTarget(sink_id="s", file="x/models/session.py", line=264, call="re.sub"),
        request=rpc("/x/sessions/save", {"session_id": 2, "messages": "x"}),
        controls=[ControlSpec(name="negative", kind="negative",
                              request=rpc("/x/sessions/save", {"session_id": 2, "messages": "y"}))],
        setup=[signin, create])
    stored = ExploitPlan.from_dict(stored.to_dict())                # what the fix proof replays, in another sandbox
    fresh, engine = FreshDatabase(), VerificationEngine(Path("."))
    engine._drop_carried_session(stored)
    engine._carry_session(stored, engine._run_setup(stored.setup, fresh))
    assert stored.request.json["params"]["session_id"] == 1 == stored.controls[0].request.json["params"]["session_id"]
    assert json.loads(fresh.request(stored.request).body)["result"] == {"status": "ok"}
    # Odoo's own session cookie is named session_id too: the record's id never replaces it (run 20: "Session Expired")
    assert stored.request.cookies["session_id"] == "attacker-cookie" == stored.controls[0].request.cookies["session_id"]
