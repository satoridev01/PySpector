"""The real scanner on the two classes JSSpector verifies and PySpector now proves too: the request's Origin granted
in ``Access-Control-Allow-Origin`` (``CORS001``, an assignment sink of the Rust core) and an upload saved under the
name its sender chose (``UPLOAD001``).  The forms are JSSpector's tested ones written in Python: what it flags, and
the allowlisted and fixed values it does not."""
from __future__ import annotations

import ast
import json
import tempfile
import textwrap
import warnings
from pathlib import Path
from typing import List

import pytest

from pyspector.findings import enrich
from pyspector.findings.model import FindingDescriptor


def scan(code: str) -> List[FindingDescriptor]:
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    code = textwrap.dedent(code)
    with tempfile.TemporaryDirectory() as root:
        (Path(root) / "app.py").write_text(code)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files = [{"file_path": "app.py", "content": code, "ast_json": ast_json}]
        issues = list(run_scan(root, get_default_rules(), {"exclude": []}, files))
        return enrich.descriptors_from_issues(issues, root)


def lines_of(descriptors: List[FindingDescriptor], rule: str) -> List[int]:
    return sorted(d.line_number for d in descriptors if d.rule_id == rule)


CORS = '''\
    import os

    from flask import Flask, jsonify, request

    app = Flask(__name__)
    ALLOWED_ORIGINS = {"https://app.example.com"}


    @app.after_request
    def add_cors(response):
        origin = request.headers.get("Origin")
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        return response


    @app.route("/allowlisted")
    def allowlisted():
        origin = request.headers.get("Origin")
        resp = jsonify(ok=True)
        if origin in ALLOWED_ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin
        if origin and origin in ALLOWED_ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin
        return resp


    @app.route("/configured")
    def configured():
        resp = jsonify(ok=True)
        resp.headers["Access-Control-Allow-Origin"] = os.environ.get("FRONTEND_ORIGIN", "")
        resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
        return resp
'''


def test_the_requests_origin_written_into_the_grant_is_a_causal_cors_finding():
    found = scan(CORS)
    assert lines_of(found, "CORS001") == [12]
    (d,) = [x for x in found if x.rule_id == "CORS001"]
    assert (d.family, d.verifier, d.classification) == ("cross-origin-access", "cors", "causal")
    assert d.sink.call == 'response.headers["Access-Control-Allow-Origin"]'
    assert d.source is not None and (d.source.kind, d.source.name) == ("http-header", "Origin")
    assert d.sink.argument.expression == "origin" and d.severity == "High" and d.cwe == "CWE-942"


def test_an_allowlisted_configured_or_fixed_origin_is_no_finding():
    found = scan(CORS)
    assert [d.line_number for d in found if d.rule_id == "CORS001" and d.line_number > 13] == []


UPLOAD = '''\
    import os
    import uuid

    from flask import Flask, request

    app = Flask(__name__)
    UPLOADS = os.path.join(os.path.dirname(__file__), "static", "uploads")


    @app.route("/upload", methods=["POST"])
    def upload():
        f = request.files["file"]
        f.save(os.path.join(UPLOADS, f.filename))
        return "saved"


    @app.route("/avatar", methods=["POST"])
    def avatar():
        f = request.files["file"]
        f.save(os.path.join(UPLOADS, "avatar.png"))
        f.save(os.path.join(UPLOADS, uuid.uuid4().hex + ".png"))
        return "saved"
'''


def test_an_upload_saved_under_its_senders_name_is_a_causal_upload_finding():
    found = scan(UPLOAD)
    assert lines_of(found, "UPLOAD001") == [13]
    (d,) = [x for x in found if x.rule_id == "UPLOAD001"]
    assert (d.family, d.verifier, d.classification) == ("unrestricted-upload", "upload", "causal")
    assert d.sink.call == "f.save" and d.sink.argument.index == 0
    assert d.source is not None and (d.source.kind, d.source.name) == ("http-file", "file")
    assert d.request_encoding == "multipart" and d.severity == "High" and d.cwe == "CWE-434"


@pytest.mark.parametrize("rule_id", ["CORS001", "UPLOAD001"])
def test_explain_names_the_sink_and_the_verifier(rule_id):
    from pyspector.explain import explain_rule, render_rule

    info = explain_rule(rule_id)
    text = render_rule(info)
    assert info["classification"] == "causal" and "`scan --verify` proves it" in text
    if rule_id == "CORS001":
        assert info["detection"] == ['taint assigned to a ["Access-Control-Allow-Origin"] subscript']
        assert info["verifier"] == "cors"
    else:
        assert info["detection"] == ["taint reaching save (argument 0)"] and info["verifier"] == "upload"
    assert info["fix_operators"] == []
