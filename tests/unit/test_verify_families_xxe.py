"""XXE family verifier: which parsers it attempts (only those that resolve external entities), the two plan shapes
(an in-band system-file read with two negative controls, an out-of-band callback to the isolated oracle), the
oracle evaluation, and the scanner's request-driven XXE findings."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.findings.model import (
    ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo)
from pyspector.verify.adapters.flask import ADAPTER
from pyspector.verify.families import xxe as X
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.models import ProbeObservation
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult

APP = '''\
from flask import Flask, request
from lxml import etree
from xml.dom.pulldom import START_ELEMENT, parseString
from xml.sax import make_parser
from xml.sax.handler import feature_external_ges

app = Flask(__name__)


@app.route("/import", methods=["POST"])
def import_feed():
    parser = make_parser()
    parser.setFeature(feature_external_ges, True)
    count = 0
    for event, node in parseString(request.data.decode("utf-8"), parser=parser):
        count += event == START_ELEMENT
    return "imported %d elements" % count


@app.route("/preview", methods=["POST"])
def preview():
    root = etree.fromstring(request.data, etree.XMLParser(resolve_entities=True))
    return root.text or ""
'''


def project(tmp_path: Path, text: str = APP) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text(text, encoding="utf-8")
    return root


def descriptor(root: Path, snippet: str, call: str, route_path: str) -> FindingDescriptor:
    lines = (root / "app.py").read_text().splitlines()
    line = next(i for i, text in enumerate(lines, 1) if snippet in text)
    return FindingDescriptor(
        finding_id="pys1-" + "d" * 16, fingerprint="e" * 40, rule_id="XXE002", family="xxe", sink_family="xml-parser",
        classification="causal", verifier="xxe",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line, col=lines[line - 1].index(call)),
                      argument=ArgumentInfo(index=0, expression="request.data")),
        file_path="app.py", line_number=line, code=snippet, flow_shape="direct", request_encoding="body",
        source=SourceInfo(expression="request.data", kind="http-body", name="body"),
        required_inputs=[InputSpec(name="body", location="body", role="tainted", required=True)],
        entry=EntryContext(framework="flask", route=RouteContext(path=route_path, methods=["POST"])))


def ctx_for(root: Path, d: FindingDescriptor) -> PlanContext:
    app = ADAPTER.discover(root, ADAPTER.detect_all(root)[0])
    route = ADAPTER.resolve_route(app, d)
    assert route is not None
    return PlanContext(descriptor=d, app=app, route=route, adapter=ADAPTER, canary_factory=CanaryFactory(seed=5),
                       canary_dir="/canary", oracle_url="http://oracle:9000", sink=sink_target_for(d),
                       recipe=RequestRecipe(), limit=8, project_root=root)


# --------------------------------------------------------------------------------------------
# which parsers are attempted
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call,source,attempted", [
    ("parseString", "parser.setFeature(feature_external_ges, True)", True),
    ("xml.sax.parseString", "p.setFeature('http://xml.org/sax/features/external-general-entities', True)", True),
    ("parseString", "doc = parseString(data)", False),                      # expat's default: no external entities
    ("etree.fromstring", "etree.fromstring(data)", True),
    ("etree.fromstring", "etree.fromstring(data, etree.XMLParser(resolve_entities=False))", False),
    ("json.loads", "json.loads(data)", False),
])
def test_only_parsers_that_may_resolve_external_entities_are_attempted(call, source, attempted):
    assert (X.parser_resolves_external(call, source) is None) is attempted


def test_a_parser_left_at_its_safe_default_is_not_attempted(tmp_path):
    root = project(tmp_path, APP.replace("    parser.setFeature(feature_external_ges, True)\n", ""))
    ctx = ctx_for(root, descriptor(root, "parseString(request.data", "parseString", "/import"))
    assert X.VERIFIER.build_plans(ctx) == []
    assert "does not enable external general entities" in ctx.notes[0]


# --------------------------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------------------------

def test_plans_read_a_system_file_in_band_and_call_the_oracle_out_of_band(tmp_path):
    root = project(tmp_path)
    plans = X.VERIFIER.build_plans(ctx_for(root, descriptor(root, "parseString(request.data", "parseString",
                                                            "/import")))
    by_shape = {p.shape["payload"]: p for p in plans}
    read = by_shape["external-file-entity"]
    token = read.oracle.params["tokens"][0]
    assert read.oracle.kind == "distinctive-system" and read.request.body == (
        '<?xml version="1.0"?>\n<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n<r>%s &x;</r>' % token)
    negatives = [c for c in read.controls if c.kind == "negative"]
    assert [c.name for c in negatives] == ["negative", "negative-missing-file"]
    assert 'SYSTEM' not in negatives[0].request.body                         # an internal entity: no file access
    assert "file:///etc/pyspector-" in negatives[1].request.body and "-missing" in negatives[1].request.body
    call = by_shape["external-callback-entity"]
    assert call.oracle.kind == "http-callback"
    assert 'SYSTEM "http://oracle:9000/cb/%s"' % call.oracle.params["tokens"][0] in call.request.body
    assert "file:///etc/passwd" in X.VERIFIER.explain(read) and "isolated oracle" in X.VERIFIER.explain(call)


# --------------------------------------------------------------------------------------------
# oracle evaluation
# --------------------------------------------------------------------------------------------

class Run:
    def __init__(self, hits=()):
        self.hits = list(hits)

    def oracle_hits(self, token=None):
        return [h for h in self.hits if token is None or h.get("token") == token]


def _eval(plan, body: bytes, control=None, run=None, request_ts=100.0, matched=True):
    obs = ProbeObservation(sink_id="s", file="app.py", line=1, call="parseString", matched_planned_sink=matched,
                           carries_canary=True)
    return X.VERIFIER.evaluate(EvalContext(plan=plan, responses=[HttpResult(status=200, body=body)], run=run or Run(),
                                           observation=obs, events=[], request_ts=request_ts, control=control))


def test_the_file_read_is_seen_only_in_the_response_of_the_bound_request(tmp_path):
    root = project(tmp_path)
    read = next(p for p in X.VERIFIER.build_plans(ctx_for(root, descriptor(
        root, "parseString(request.data", "parseString", "/import"))) if p.oracle.kind == "distinctive-system")
    assert _eval(read, b"pysX root:x:0:0:root:/root:/bin/bash").effect_observed
    assert not _eval(read, b"imported 1 elements").effect_observed
    assert not _eval(read, b"root:x:0:0:root:", matched=False).effect_observed
    negative = read.controls[0]
    assert not _eval(read, b"pyspector-benign", control=negative).effect_observed


def test_the_callback_counts_the_token_and_the_control_ignores_the_exploits_late_fetch(tmp_path):
    root = project(tmp_path)
    call = next(p for p in X.VERIFIER.build_plans(ctx_for(root, descriptor(
        root, "parseString(request.data", "parseString", "/import"))) if p.oracle.kind == "http-callback")
    token = call.oracle.params["tokens"][0]
    assert _eval(call, b"ok", run=Run([{"token": token, "path": "/cb/" + token, "ts": 100.2}])).effect_observed
    assert not _eval(call, b"ok", run=Run()).effect_observed
    late = Run([{"token": token, "path": "/cb/" + token, "ts": 101.0}])
    assert not _eval(call, b"ok", control=call.controls[0], run=late, request_ts=100.9).effect_observed
    stray = Run([{"token": "other", "path": "/cb/other", "ts": 101.0}])
    assert _eval(call, b"ok", control=call.controls[0], run=stray, request_ts=100.9).effect_observed


# --------------------------------------------------------------------------------------------
# the scanner reports request-driven XXE as causal
# --------------------------------------------------------------------------------------------

def test_request_xml_reaching_a_resolving_parser_is_a_causal_finding(tmp_path):
    import subprocess
    import sys

    root = project(tmp_path)
    out = tmp_path / "report.json"
    subprocess.run([sys.executable, "-c", "from pyspector.cli import cli; cli()", "scan", str(root), "-f", "json",
                    "-o", str(out)], check=True, capture_output=True, timeout=300)
    issues = [i for i in json.loads(out.read_text())["issues"] if i.get("family") == "xxe"]
    by_line = {i["line_number"]: i for i in issues}
    text = (root / "app.py").read_text().splitlines()
    pulldom = next(n for n, line in enumerate(text, 1) if "parseString(request.data" in line)
    lxml = next(n for n, line in enumerate(text, 1) if "etree.fromstring(request.data" in line)
    assert by_line[pulldom]["classification"] == "causal" and by_line[pulldom]["verifier"] == "xxe"
    assert by_line[lxml]["classification"] == "causal" and by_line[lxml]["verifier"] == "xxe"
