"""Tests for the mass-assignment family verifier and the static model reading it relies on: the model class the request
body is unpacked into (its fields, defaults and requirements, inherited ones included) and the fields the route names;
which field is sent beyond the route's own; the planned write, its controls and read routes; and the oracle
(``stored-value`` for a text field, ``state-differential`` for a flag), including echoes and controls that must not
verify."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, SourceInfo
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.families.base import EvalContext, PlanContext, verifier_for
from pyspector.verify.families.mass_assignment import (
    MassAssignmentVerifier,
    expected_fields,
    extra_candidates,
    same_value,
)
from pyspector.verify.model_fields import find_model, model_class_name, route_named_fields
from pyspector.verify.models import ControlSpec, ProbeObservation, RequestSpec
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, LaunchSpec, RunningApp

FLASK_MODELS = '''\
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Stamped(db.Model):
    __abstract__ = True
    created = db.Column(db.DateTime)


class Account(Stamped):
    __tablename__ = "accounts"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False, unique=True)
    email = db.Column(db.String(120))
    role = db.Column(db.String(20), default="member")
    is_admin = db.Column(db.Boolean, default=False)
    credits = db.Column(db.Integer, default=0)
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id"))
'''

FLASK_APP = '''\
from flask import Flask, jsonify, request

from models import Account, db

app = Flask(__name__)


@app.route("/accounts", methods=["POST"])
def create_account():
    data = request.get_json()
    if not data.get("username"):
        return jsonify(error="username required"), 400
    account = Account(**data)  # sink
    db.session.add(account)
    db.session.commit()
    return jsonify(id=account.id), 201


@app.route("/accounts", methods=["GET"])
def list_accounts():
    return jsonify([])


@app.route("/accounts/<int:account_id>")
def show_account(account_id):
    return jsonify({})


@app.route("/health")
def health():
    return "ok"
'''


def write(root: Path, files: Dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text().split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError(marker)


def descriptor(root: Path, call: str = "Account", rel: str = "app.py", marker: str = "# sink",
               kind: str = "http-json", encoding: str = "json") -> FindingDescriptor:
    line = line_of(root, rel, marker)
    return FindingDescriptor(
        finding_id="pys1-" + "a" * 16, fingerprint="f" * 40, rule_id="MASS_ASSIGN001", family="mass-assignment",
        sink_family="model-write", classification="causal", verifier="mass_assignment",
        sink=SinkInfo(call=call, location=Location(file=rel, line=line), argument=ArgumentInfo(expression="data")),
        file_path=rel, line_number=line, code="", flow_shape="direct", request_encoding=encoding,
        source=SourceInfo(expression="request.get_json()", kind=kind))


# --------------------------------------------------------------------------------------------
# reading the model and the route
# --------------------------------------------------------------------------------------------

def test_model_class_name_of_the_sink_call():
    assert model_class_name("Account") == "Account"
    assert model_class_name("models.Account") == "Account"
    assert model_class_name("Note.objects.create") == "Note"
    assert model_class_name("") is None


def test_flask_sqlalchemy_model_fields_through_an_import_and_an_abstract_base(tmp_path):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    model = find_model(root, descriptor(root))
    assert model is not None and model.name == "Account" and model.file == "models.py" and model.orm == "sqlalchemy"
    assert model.names == ["created", "id", "username", "email", "role", "is_admin", "credits", "team_id"]
    username, role, flag, team = model.get("username"), model.get("role"), model.get("is_admin"), model.get("team_id")
    assert username.required and username.kind == "text" and username.max_length == 80
    assert role.kind == "text" and role.has_default and role.default == "member" and not role.required
    assert flag.kind == "bool" and flag.default is False
    assert team.foreign_key and model.get("id").primary_key and model.get("email").email


def test_route_named_fields_are_the_keys_the_handler_reads(tmp_path):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    assert route_named_fields(root, descriptor(root)) == ["username"]


def test_django_model_fields_and_the_create_manager(tmp_path):
    root = write(tmp_path, {
        "notes/models.py": '''\
            from django.db import models


            class Note(models.Model):
                title = models.CharField(max_length=100)
                body = models.TextField(blank=True)
                pinned = models.BooleanField(default=False)
                owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
                created = models.DateTimeField(auto_now_add=True)
            ''',
        "notes/views.py": '''\
            from django.http import JsonResponse

            from .models import Note


            def create(request):
                note = Note.objects.create(**request.POST.dict())  # sink
                return JsonResponse({"id": note.id})
            ''',
    })
    model = find_model(root, descriptor(root, call="Note.objects.create", rel="notes/views.py", kind="http-form"))
    assert model is not None and model.orm == "django" and model.name == "Note"
    assert model.names[0] == "id" and model.get("id").primary_key
    assert not model.get("title").required                      # Django stores "" for a text field without a value
    assert model.get("owner").required and model.get("owner").foreign_key
    assert model.get("pinned").has_default and model.get("created").has_default


def test_sqlalchemy_declarative_model_with_mapped_annotations(tmp_path):
    root = write(tmp_path, {
        "db.py": '''\
            from typing import Optional

            from sqlalchemy import String
            from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


            class Base(DeclarativeBase):
                pass


            class Item(Base):
                __tablename__ = "items"
                id: Mapped[int] = mapped_column(primary_key=True)
                name: Mapped[str] = mapped_column(String(50))
                note: Mapped[Optional[str]]
                featured: Mapped[bool] = mapped_column(default=False)
            ''',
        "main.py": '''\
            from fastapi import FastAPI

            from db import Item

            app = FastAPI()


            @app.post("/items")
            def create_item(payload: dict):
                item = Item(**payload)  # sink
                return {"id": item.id}
            ''',
    })
    model = find_model(root, descriptor(root, call="Item", rel="main.py"))
    assert model is not None and model.orm == "sqlalchemy"
    assert model.get("name").required and model.get("name").max_length == 50
    assert not model.get("note").required and model.get("featured").kind == "bool"


def test_an_unreadable_model_is_none(tmp_path):
    root = write(tmp_path, {"app.py": "def create(data):\n    return Unknown(**data)  # sink\n"})
    assert find_model(root, descriptor(root, call="Unknown")) is None


# --------------------------------------------------------------------------------------------
# which field is sent
# --------------------------------------------------------------------------------------------

def test_the_extra_field_is_one_the_model_fills_itself_text_first(tmp_path):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    model = find_model(root, descriptor(root))
    expected = expected_fields(model, ["username"])
    assert expected == ["username"]
    assert [f.name for f in extra_candidates(model, expected)] == ["role", "is_admin", "credits"]
    # a field the route names is never the extra one
    assert "role" not in [f.name for f in extra_candidates(model, expected_fields(model, ["username", "role"]))]


def test_same_value_reads_flags_and_numbers_as_documents_render_them():
    assert same_value(True, True) and same_value("true", True) and same_value(1, True)
    assert not same_value(False, True) and not same_value("false", True) and not same_value(None, True)
    assert same_value(123456, 123456) and same_value("123456", 123456) and not same_value(True, 1)
    assert same_value("pysabc", "pysabc") and not same_value("pysabcd", "pysabc")


# --------------------------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------------------------

class JsonAdapter:
    def variants(self, app, route, descr):
        return ["json"]

    def build_request(self, app, route, descr, value, variant):
        return RequestSpec(method="POST", path=route.path, json={"username": value}, encoding=variant)


def routes() -> List[RouteSpec]:
    return [
        RouteSpec(path="/accounts", methods=["POST"], handler="create_account", handler_qualname="create_account",
                  file="app.py", line=9, end_line=17),
        RouteSpec(path="/accounts", methods=["GET"], handler="list_accounts", handler_qualname="list_accounts",
                  file="app.py", line=20, end_line=22),
        RouteSpec(path="/accounts/<int:account_id>", methods=["GET"], handler="show_account",
                  handler_qualname="show_account", file="app.py", line=25, end_line=27),
        RouteSpec(path="/health", methods=["GET"], handler="health", handler_qualname="health", file="app.py",
                  line=30, end_line=32),
        RouteSpec(path="/teams", methods=["GET"], handler="teams", handler_qualname="teams", file="other.py"),
    ]


def plan_ctx(root: Path, d: FindingDescriptor, limit: int = 8) -> PlanContext:
    app = AppModel(framework="flask", project_root=str(root), app_dir=".", routes=routes(),
                   launch=LaunchSpec(command=["python", "app.py"]))
    return PlanContext(descriptor=d, app=app, route=app.routes[0], adapter=JsonAdapter(),
                       canary_factory=CanaryFactory(seed=5), canary_dir="/canary", oracle_url="http://oracle",
                       recipe=RequestRecipe(), limit=limit, project_root=root)


def test_plans_send_the_route_fields_plus_one_model_field_with_controls_and_read_routes(tmp_path):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    ctx = plan_ctx(root, descriptor(root))
    plans = MassAssignmentVerifier().build_plans(ctx)
    assert [p.oracle.params["field"] for p in plans] == ["role", "is_admin", "credits"]
    text, flag, number = plans
    params = text.oracle.params
    assert text.oracle.kind == "stored-value" and flag.oracle.kind == "state-differential"
    assert set(text.request.json) == {"username", "role"} and text.request.json["role"] == params["value"]
    assert params["tokens"][0] == params["value"]                          # the sink must carry the field's own token
    assert flag.request.json["is_admin"] is True and number.request.json["credits"] not in (0, None)
    assert flag.oracle.params["tokens"][0] == flag.request.json["username"]  # a flag is bound by the record's token
    assert params["lists"] == [{"path": "/accounts", "query": {}}]
    assert params["items"] == [{"path": "/accounts/<int:account_id>", "query": {}, "param": "account_id"}]
    negative, legit = text.controls
    assert negative.kind == "negative" and "role" not in negative.request.json
    assert legit.kind == "legitimate" and set(legit.request.json) == {"username"}
    tokens = set(params["tokens"])
    assert negative.request.json["username"] in tokens and legit.request.json["username"] in tokens
    assert text.request.json["username"] != negative.request.json["username"] != legit.request.json["username"]
    assert all(t in ctx.canary_factory.issued for t in tokens)


def test_a_model_without_a_field_beyond_the_route_refuses_statically(tmp_path):
    root = write(tmp_path, {
        "models.py": '''\
            from flask_sqlalchemy import SQLAlchemy

            db = SQLAlchemy()


            class Tag(db.Model):
                id = db.Column(db.Integer, primary_key=True)
                label = db.Column(db.String(40), nullable=False)
            ''',
        "app.py": '''\
            from flask import request
            from models import Tag


            def create():
                return Tag(**request.get_json())  # sink
            ''',
    })
    d = descriptor(root, call="Tag")
    reason = MassAssignmentVerifier().static_refusal(d, root)
    assert reason and "declares no field beyond" in reason
    assert MassAssignmentVerifier().build_plans(plan_ctx(root, d)) == []


def test_the_verifier_is_registered_for_its_family(tmp_path):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    assert isinstance(verifier_for(descriptor(root)), MassAssignmentVerifier)
    targets = MassAssignmentVerifier().sink_targets(descriptor(root))
    assert targets[0].argument_index is None and targets[0].argument_keyword is None


# --------------------------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------------------------

class FakeRun(RunningApp):
    """Answers the read routes with the records stored so far."""

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def __init__(self, records: Optional[List[Dict]] = None, item: Optional[Dict] = None, text: Optional[str] = None):
        self.records = list(records or [])
        self.item = item
        self.text = text
        self.seen: List[RequestSpec] = []

    def request(self, spec):
        self.seen.append(spec)
        if spec.path == "/accounts":
            body = self.text if self.text is not None else json.dumps(self.records)
            return HttpResult(status=200, body=body.encode())
        if spec.path.startswith("/accounts/") and self.item is not None:
            return HttpResult(status=200, body=json.dumps(self.item).encode())
        return HttpResult(status=404)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return False

    def read_file(self, path):
        return None

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


BOUND = ProbeObservation(sink_id="f", file="app.py", line=13, call="Account", matched_planned_sink=True,
                         carries_canary=True)


def planned(tmp_path, index: int = 0):
    root = write(tmp_path, {"models.py": FLASK_MODELS, "app.py": FLASK_APP})
    plan = MassAssignmentVerifier().build_plans(plan_ctx(root, descriptor(root)))[index]
    return plan


def exploit(plan, run, response=None, observation=BOUND) -> EvalContext:
    return EvalContext(plan=plan, responses=[response or HttpResult(status=201, body=b'{"id": 7}')], run=run,
                       observation=observation)


def control(plan, run, name="negative", response=None) -> EvalContext:
    spec: ControlSpec = next(c for c in plan.controls if c.name == name)
    return EvalContext(plan=plan, responses=[response or HttpResult(status=201, body=b'{"id": 8}')], run=run,
                       control=spec)


def test_a_text_field_read_back_with_the_sent_token_is_stored(tmp_path):
    plan = planned(tmp_path)
    value = plan.oracle.params["value"]
    run = FakeRun(records=[{"id": 7, "username": plan.request.json["username"], "role": value}])
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, run))
    assert outcome.effect_observed and outcome.evidence.kind == "stored-value"
    assert "/accounts" in outcome.evidence.detail and outcome.evidence.data["field"] == "role"
    # read with the write's own session
    assert all(s.method == "GET" for s in run.seen)


def test_the_role_the_model_gives_itself_is_no_proof(tmp_path):
    plan = planned(tmp_path)
    run = FakeRun(records=[{"id": 7, "username": plan.request.json["username"], "role": "member"}])
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, run))
    assert not outcome.effect_observed and "no record shows role" in outcome.evidence.detail


def test_an_unbound_write_reads_nothing_back(tmp_path):
    plan = planned(tmp_path)
    run = FakeRun(records=[{"role": plan.oracle.params["value"]}])
    unbound = ProbeObservation(sink_id="f", file="app.py", line=13, call="Account", matched_planned_sink=True,
                               carries_canary=False)
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, run, observation=unbound))
    assert not outcome.effect_observed and run.seen == []


def test_an_echo_of_the_request_is_not_the_stored_record(tmp_path):
    plan = planned(tmp_path)
    echo = HttpResult(status=201, body=json.dumps(plan.request.json).encode())
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, FakeRun(), response=echo))
    assert not outcome.effect_observed


def test_the_write_response_showing_the_record_counts_when_no_read_route_does(tmp_path):
    plan = planned(tmp_path)
    record = dict(plan.request.json, id=7)
    response = HttpResult(status=201, body=json.dumps(record).encode())
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, FakeRun(), response=response))
    assert outcome.effect_observed and "the write's response" in outcome.evidence.detail


def test_the_item_route_is_read_with_the_id_the_write_answered(tmp_path):
    plan = planned(tmp_path)
    item = {"id": 7, "username": plan.request.json["username"], "role": plan.oracle.params["value"]}
    run = FakeRun(records=[], item=item)
    outcome = MassAssignmentVerifier().evaluate(exploit(plan, run))
    assert outcome.effect_observed and "/accounts/7" in outcome.evidence.detail


def test_the_negative_control_is_judged_on_the_field_only(tmp_path):
    plan = planned(tmp_path)
    negative = next(c for c in plan.controls if c.name == "negative").request.json
    clean = FakeRun(records=[{"id": 8, "username": negative["username"], "role": "member"}])
    assert not MassAssignmentVerifier().evaluate(control(plan, clean)).effect_observed
    copied = FakeRun(records=[{"id": 8, "username": negative["username"], "role": negative["username"]}])
    assert MassAssignmentVerifier().evaluate(control(plan, copied)).effect_observed


def test_a_flag_is_a_differential_against_the_write_without_it(tmp_path):
    plan = planned(tmp_path, index=1)
    assert plan.oracle.params["field"] == "is_admin"
    mine = plan.request.json["username"]
    negative = next(c for c in plan.controls if c.name == "negative").request.json["username"]
    run = FakeRun(records=[{"id": 7, "username": mine, "is_admin": True},
                           {"id": 8, "username": negative, "is_admin": False}])
    verifier = MassAssignmentVerifier()
    outcome = verifier.evaluate(exploit(plan, run))
    assert outcome.effect_observed and outcome.evidence.kind == "state-differential"
    assert not verifier.evaluate(control(plan, run)).effect_observed
    # every record an admin: the flag is the app's own doing, not the request's
    forced = FakeRun(records=[{"id": 7, "username": mine, "is_admin": True},
                              {"id": 8, "username": negative, "is_admin": True}])
    assert verifier.evaluate(control(plan, forced)).effect_observed
    # the control's record cannot be read back: the differential is not shown
    assert verifier.evaluate(control(plan, FakeRun(records=[{"id": 7, "username": mine, "is_admin": True}]))
                             ).effect_observed


def test_a_flag_of_another_record_is_not_this_write(tmp_path):
    plan = planned(tmp_path, index=1)
    run = FakeRun(records=[{"id": 1, "username": "someone", "is_admin": True},
                           {"id": 7, "username": plan.request.json["username"], "is_admin": False}])
    assert not MassAssignmentVerifier().evaluate(exploit(plan, run)).effect_observed


def test_a_text_rendering_shows_the_field_with_its_value(tmp_path):
    plan = planned(tmp_path)
    shown = FakeRun(text="<li>username: x role: %s</li>" % plan.oracle.params["value"])
    assert MassAssignmentVerifier().evaluate(exploit(plan, shown)).effect_observed
    elsewhere = FakeRun(text="<li>note: %s</li>" % plan.oracle.params["value"])
    assert not MassAssignmentVerifier().evaluate(exploit(plan, elsewhere)).effect_observed


def test_precheck_discards_an_attempt_whose_token_is_already_stored(tmp_path):
    plan = planned(tmp_path)
    stale = FakeRun(records=[{"role": plan.oracle.params["value"]}])
    ctx = EvalContext(plan=plan, responses=[], run=stale)
    assert "already holds" in (MassAssignmentVerifier().precheck(ctx) or "")
    assert MassAssignmentVerifier().precheck(EvalContext(plan=plan, responses=[], run=FakeRun())) is None


def test_explain_names_the_field_and_the_route_fields(tmp_path):
    text = MassAssignmentVerifier().explain(planned(tmp_path))
    assert "`role`" in text and "username" in text and "Account" in text and '"member"' in text
