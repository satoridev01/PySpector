"""The scanner's mass-assignment rule (``MASS_ASSIGN001``): the request body written wholesale into a model the
project declares is a causal finding; named fields, validated copies, a key of the body and classes that are no model
are not.  Runs the real Rust core over small invented projects."""
from __future__ import annotations

import ast
import json
import textwrap
import warnings
from pathlib import Path
from typing import Dict, List

import pytest

from pyspector.findings import enrich
from pyspector.findings.model import FindingDescriptor

RULE = "MASS_ASSIGN001"

FLASK_MODELS = '''\
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    role = db.Column(db.String(20), default="member")


class Plain:
    def __init__(self, **values):
        self.values = values
'''


def scan(root: Path, files: Dict[str, str]) -> List[FindingDescriptor]:
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    payload = []
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            payload.append({"file_path": str(path.resolve()), "content": code,
                            "ast_json": json.dumps(ast.parse(code), cls=AstEncoder)})
    issues = list(run_scan(str(root.resolve()), get_default_rules(), {"exclude": []}, payload))
    return enrich.descriptors_from_issues(issues, str(root.resolve()))


def found(descriptors: List[FindingDescriptor], rel: str) -> Dict[int, FindingDescriptor]:
    """The rule's findings in ``rel``, by line."""
    return {d.line_number: d for d in descriptors if d.rule_id == RULE and d.file_path == rel}


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text().split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError(marker)


def test_the_request_body_unpacked_into_a_flask_sqlalchemy_model_is_causal(tmp_path):
    files = {"models.py": FLASK_MODELS, "app.py": '''\
        from flask import Flask, jsonify, request
        from models import Account, db

        app = Flask(__name__)


        @app.route("/accounts", methods=["POST"])
        def create_account():
            account = Account(**request.get_json())  # whole-json
            db.session.add(account)
            db.session.commit()
            return jsonify(id=account.id)


        @app.route("/signup", methods=["POST"])
        def signup():
            data = request.form.to_dict()
            account = Account(**data)  # whole-form
            db.session.add(account)
            return "ok"
        '''}
    descriptors = scan(tmp_path, files)
    hits = found(descriptors, "app.py")
    json_line, form_line = line_of(tmp_path, "app.py", "# whole-json"), line_of(tmp_path, "app.py", "# whole-form")
    assert set(hits) == {json_line, form_line}
    for line, kind in ((json_line, "http-json"), (form_line, "http-form")):
        d = hits[line]
        assert d.classification == "causal" and d.family == "mass-assignment" and d.verifier == "mass_assignment"
        assert d.source.kind == kind and d.sink.call == "Account"
        assert d.sink.argument.index is None and d.sink.argument.keyword is None
        assert d.entry.framework == "flask" and d.entry.route.methods == ["POST"]


def test_named_fields_validated_copies_and_other_classes_are_not_mass_assignment(tmp_path):
    files = {"models.py": FLASK_MODELS, "app.py": '''\
        from flask import Flask, request
        from models import Account, Plain

        app = Flask(__name__)


        def validate(data):
            return {"username": data["username"]}


        @app.route("/named", methods=["POST"])
        def named():
            data = request.get_json()
            return str(Account(username=data["username"]))


        @app.route("/validated", methods=["POST"])
        def validated():
            data = request.get_json()
            data = validate(data)
            return str(Account(**data))


        @app.route("/nested", methods=["POST"])
        def nested():
            return str(Account(**request.json["account"]))


        @app.route("/plain", methods=["POST"])
        def plain():
            return str(Plain(**request.get_json()))
        '''}
    assert found(scan(tmp_path, files), "app.py") == {}


def test_a_django_manager_create_of_the_posted_form_is_causal(tmp_path):
    files = {
        "notes/models.py": '''\
            from django.db import models


            class Note(models.Model):
                title = models.CharField(max_length=100)
                pinned = models.BooleanField(default=False)
            ''',
        "notes/views.py": '''\
            from django.http import JsonResponse
            from django.views.decorators.http import require_POST

            from .models import Note


            @require_POST
            def create(request):
                note = Note.objects.create(**request.POST.dict())  # whole-post
                return JsonResponse({"id": note.id})
            ''',
    }
    descriptors = scan(tmp_path, files)
    hits = found(descriptors, "notes/views.py")
    line = line_of(tmp_path, "notes/views.py", "# whole-post")
    assert list(hits) == [line]
    d = hits[line]
    assert d.classification == "causal" and d.sink.call == "Note.objects.create" and d.source.kind == "http-form"


def test_a_fastapi_dict_body_unpacked_into_a_declarative_model_is_causal(tmp_path):
    files = {
        "database.py": '''\
            from sqlalchemy import Boolean, Column, Integer, String
            from sqlalchemy.orm import declarative_base

            Base = declarative_base()


            class Item(Base):
                __tablename__ = "items"
                id = Column(Integer, primary_key=True)
                name = Column(String(50), nullable=False)
                featured = Column(Boolean, default=False)
            ''',
        "main.py": '''\
            from fastapi import FastAPI
            from pydantic import BaseModel

            from database import Item

            app = FastAPI()


            class ItemIn(BaseModel):
                name: str


            @app.post("/items")
            def create_item(payload: dict):
                item = Item(**payload)  # whole-dict
                return {"id": item.id}


            @app.post("/checked")
            def create_checked(item_in: ItemIn):
                item = Item(**item_in.dict())  # validated
                return {"id": item.id}
            ''',
    }
    descriptors = scan(tmp_path, files)
    hits = found(descriptors, "main.py")
    line = line_of(tmp_path, "main.py", "# whole-dict")
    assert list(hits) == [line]
    assert hits[line].classification == "causal" and hits[line].sink.call == "Item"


@pytest.mark.parametrize("rule", [RULE])
def test_the_rule_is_cataloged_as_causal_with_its_verifier(rule):
    from pyspector.findings.catalog import classify

    entry = classify(rule)
    assert entry.classification == "causal" and entry.family == "mass-assignment"
    assert entry.verifier == "mass_assignment"
