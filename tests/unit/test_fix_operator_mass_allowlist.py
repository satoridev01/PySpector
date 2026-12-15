"""Operator ``mass-assignment-allowlist``: the mapping a route unpacks into its model is filtered to the fields the route
names and those the model requires; a route that names none of them gets no invented allowlist."""
from __future__ import annotations

import ast
import textwrap
from pathlib import Path
from typing import Dict, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, SourceInfo
from pyspector.fix import registry
from pyspector.fix.operators.base import NoSafeFix, build_context
from test_fix_support import scratch_dir

OP = "mass-assignment-allowlist"

MODELS = '''\
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120))
    nickname = db.Column(db.String(40), nullable=False)
    role = db.Column(db.String(20), default="member")
'''

APP = '''\
from flask import Flask, jsonify, request

from models import Account, db

app = Flask(__name__)


@app.route("/accounts", methods=["POST"])
def create_account():
    data = request.get_json()
    if "username" not in data or not data.get("email"):
        return jsonify(error="missing"), 400
    account = Account(**data)
    db.session.add(account)
    db.session.commit()
    return jsonify(id=account.id), 201
'''


def descriptor(source: str, call: str, needle: str) -> FindingDescriptor:
    line = next(i for i, text in enumerate(source.split("\n"), 1) if needle in text)
    node = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call) and n.lineno == line
                and ast.unparse(n.func) == call)
    return FindingDescriptor(
        finding_id="pys1-" + "b" * 16, fingerprint="f" * 40, rule_id="MASS_ASSIGN001", family="mass-assignment",
        sink_family="model-write", classification="causal", verifier="mass_assignment",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line, col=node.col_offset,
                                                   end_line=node.end_lineno, end_col=node.end_col_offset),
                      argument=ArgumentInfo(expression="data")),
        file_path="app.py", line_number=line, code=needle, flow_shape="direct", request_encoding="json",
        source=SourceInfo(expression="request.get_json()", kind="http-json"))


def fix(files: Dict[str, str], call: str = "Account", needle: str = "Account(**") -> str:
    root = scratch_dir()
    for rel, text in files.items():
        (root / rel).write_text(textwrap.dedent(text), encoding="utf-8")
    source = (root / "app.py").read_text()
    ctx = build_context(root, descriptor(source, call, needle))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None
    edit = op.apply(match, registry.validate_params(OP, {}))
    assert op.postconditions(ctx, edit, {}) == []
    ast.parse(edit.new_source)
    assert "pyspector" not in edit.new_source
    return edit.new_source


def refusal(files: Dict[str, str], call: str = "Account", needle: str = "Account(**") -> str:
    with pytest.raises(NoSafeFix) as info:
        fix(files, call, needle)
    return info.value.reason


def test_the_unpacked_mapping_keeps_the_route_fields_and_the_required_ones():
    out = fix({"models.py": MODELS, "app.py": APP})
    expected = ('account = Account(**{name: value for name, value in data.items() '
                'if name in ("username", "email", "nickname")})')
    assert expected in out
    assert out.replace(expected, "account = Account(**data)") == textwrap.dedent(APP)    # nothing else changed


def test_the_filtered_write_drops_what_the_route_does_not_expect():
    out = fix({"models.py": MODELS, "app.py": APP})
    line = next(text.strip() for text in out.split("\n") if text.strip().startswith("account = Account("))
    expression = line.split("Account(**", 1)[1][:-1]
    data = {"username": "u", "email": "e", "nickname": "n", "role": "admin", "id": 9}
    assert eval(expression, {"data": data}) == {"username": "u", "email": "e", "nickname": "n"}  # noqa: S307


def test_a_body_read_in_the_call_is_filtered_in_place():
    app = APP.replace("    account = Account(**data)\n", "    account = Account(**request.get_json())\n")
    out = fix({"models.py": MODELS, "app.py": app})
    assert ("Account(**{name: value for name, value in request.get_json().items() "
            'if name in ("username", "email", "nickname")})') in out


def test_a_route_that_names_no_field_gets_no_allowlist():
    app = textwrap.dedent('''\
        from flask import request

        from models import Account


        def create_account():
            return Account(**request.get_json())
        ''')
    assert "names none of the fields" in refusal({"models.py": MODELS, "app.py": app})


def test_an_unreadable_model_is_refused():
    app = APP.replace("from models import Account, db", "from elsewhere import Account, db")
    assert "cannot be read" in refusal({"app.py": app})


def test_a_django_manager_create_is_filtered_too():
    models = textwrap.dedent('''\
        from django.db import models


        class Note(models.Model):
            title = models.CharField(max_length=100)
            pinned = models.BooleanField(default=False)
        ''')
    app = textwrap.dedent('''\
        from django.http import JsonResponse

        from models import Note


        def create(request):
            if not request.POST.get("title"):
                return JsonResponse({}, status=400)
            note = Note.objects.create(**request.POST.dict())
            return JsonResponse({"id": note.id})
        ''')
    out = fix({"models.py": models, "app.py": app}, call="Note.objects.create", needle="Note.objects.create(**")
    assert ('Note.objects.create(**{name: value for name, value in request.POST.dict().items() '
            'if name in ("title",)})') in out


def test_the_operator_is_registered_for_its_family():
    op = registry.get(OP)
    assert op.families == ("mass-assignment",) and registry.for_family("mass-assignment") == [op]
