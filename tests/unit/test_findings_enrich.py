"""Issue -> FindingDescriptor enrichment: semantic_json parsing, fallbacks, batching, v1/v2 report keys."""
import json

import pytest

from pyspector.findings import enrich
from pyspector.findings.model import FindingDescriptor
from pyspector.reporting import Reporter


class FakeIssue:
    def __init__(self, rule_id="PY103", file_path="/repo/app.py", line_number=7,
                 code="os.system(request.args.get('host'))", severity="Severity.High", cwe="CWE-78",
                 description="Use of os.system is a command injection risk.", remediation="Avoid shell.",
                 semantic_json=None, confidence="High"):
        self.rule_id, self.file_path, self.line_number, self.code = rule_id, file_path, line_number, code
        self.severity, self.cwe, self.description, self.remediation = severity, cwe, description, remediation
        self.semantic_json, self.confidence = semantic_json, confidence

    def get_fingerprint(self):
        return "legacy-%s-%s" % (self.rule_id, self.line_number)


SEMANTIC = {
    "v": 1, "kind": "taint",
    "function": {"name": "ping", "qualname": "ping", "class": None, "line": 5, "end_line": 8,
                 "is_async": False, "decorators": ["app.route('/ping', methods=['GET'])"], "params": []},
    "source": {"expression": "request.args.get('host')", "kind": "http-query", "name": "host",
               "line": 7, "col": 14, "end_line": 7, "end_col": 38},
    "sink": {"call": "os.system", "arg_index": 0, "arg_keyword": None, "arg_expression": "request.args.get('host')",
             "receiver": False, "line": 7, "col": 4, "end_line": 7, "end_col": 39,
             "arg_line": 7, "arg_col": 14, "arg_end_line": 7, "arg_end_col": 38},
    "trace": [
        {"kind": "source", "file": "/repo/app.py", "line": 7, "col": 14, "function": "ping",
         "expression": "request.args.get('host')", "note": None},
        {"kind": "sink", "file": "/repo/app.py", "line": 7, "col": 4, "function": "ping",
         "expression": "os.system(...)"},
    ],
    "flow_shape": "direct",
    "framework": {"name": "flask", "evidence": "from flask import Flask",
                  "route": {"path": "/ping", "methods": ["get"], "decorator": "app.route('/ping')", "handler": "ping"},
                  "auth": {"required": False, "mechanisms": [], "evidence": []}},
    "inputs": {"names": [{"name": "host", "location": "query"}, {"name": "count", "location": "query"}],
               "encoding": "query"},
}


def sem_issue(sem=None, **kw):
    return FakeIssue(semantic_json=json.dumps(SEMANTIC if sem is None else sem), **kw)


# ---- semantic_json present ---------------------------------------------------------------------

def test_full_semantic_json_is_parsed():
    d = enrich.descriptor_from_issue(sem_issue(), "/repo")
    assert d.file_path == "app.py"
    assert d.classification == "causal" and d.verifier == "command"
    assert d.family == "command-injection" and d.sink_family == "os-system"
    assert d.source.kind == "http-query" and d.source.name == "host"
    assert d.source.location.file == "app.py" and d.source.location.line == 7 and d.source.location.col == 14
    assert d.sink.call == "os.system" and d.sink.function == "ping"
    assert d.sink.location.col == 4 and d.sink.location.end_col == 39
    assert d.sink.argument.index == 0 and d.sink.argument.expression == "request.args.get('host')"
    assert d.sink.argument.location.col == 14
    assert [t.kind for t in d.trace] == ["source", "sink"] and d.trace[0].location.file == "app.py"
    assert d.flow_shape == "direct" and d.request_encoding == "query"
    assert d.entry.framework == "flask"
    assert d.entry.route.path == "/ping" and d.entry.route.methods == ["GET"]
    assert d.entry.route.handler == "ping" and d.entry.route.handler_qualname == "ping"
    assert d.entry.route.decorators == ["app.route('/ping', methods=['GET'])"]
    assert d.entry.authentication.required is False
    roles = {i.name: i.role for i in d.required_inputs}
    assert roles == {"host": "tainted", "count": "sibling"}
    assert d.is_request_driven and d.normalized_framework == "flask"
    assert d.severity == "High" and d.cwe == "CWE-78" and d.line_number == 7


def test_a_source_in_another_file_than_the_sink_has_the_file_of_the_traces_source_step():
    """A route's parameter that reaches a method of another addon: the core gives the source's position without a
    file, and the finding's own file (the sink's) is not the source's."""
    sem = json.loads(json.dumps(SEMANTIC))
    sem["source"] = {"expression": "model", "kind": "http-query", "name": "model",
                     "line": 24, "col": 26, "end_line": 24, "end_col": 31}
    sem["trace"] = [
        {"kind": "source", "file": "/repo/routes/dataset.py", "line": 24, "col": 26, "function": "Routes.call_button",
         "expression": "model"},
        {"kind": "sink", "file": "/repo/app.py", "line": 7, "col": 4, "function": "ping", "expression": "os.system(...)"},
    ]
    d = enrich.descriptor_from_issue(sem_issue(sem), "/repo")
    assert d.file_path == "app.py"
    assert d.source.location.file == "routes/dataset.py" and d.source.location.line == 24


def test_semantic_json_may_be_passed_as_dict_and_bytes():
    assert enrich.descriptor_from_issue(FakeIssue(semantic_json=SEMANTIC), "/repo").source.kind == "http-query"
    raw = json.dumps(SEMANTIC).encode()
    assert enrich.descriptor_from_issue(FakeIssue(semantic_json=raw), "/repo").source.kind == "http-query"


def test_semantic_downgrades_apply_to_the_classification():
    cli = dict(SEMANTIC, source=dict(SEMANTIC["source"], kind="cli"))
    assert enrich.descriptor_from_issue(sem_issue(cli), "/repo").classification == "static-only"
    tornado = dict(SEMANTIC, framework=dict(SEMANTIC["framework"], name="tornado"))
    d = enrich.descriptor_from_issue(sem_issue(tornado), "/repo")
    assert d.classification == "unsupported-framework" and d.verifier is None
    starlette = dict(SEMANTIC, framework=dict(SEMANTIC["framework"], name="starlette"))
    assert enrich.descriptor_from_issue(sem_issue(starlette), "/repo").classification == "causal"


def test_static_only_rule_with_http_source_is_not_upgraded():
    issue = sem_issue(rule_id="G101", code='password = "x"', description="Hardcoded password")
    assert enrich.descriptor_from_issue(issue, "/repo").classification == "static-only"


def test_unknown_vocabulary_values_are_sanitised():
    sem = json.loads(json.dumps(SEMANTIC))
    sem["source"]["kind"] = "http-telepathy"
    sem["flow_shape"] = "spiral"
    sem["inputs"]["encoding"] = "carrier-pigeon"
    sem["trace"][0]["kind"] = "teleport"
    d = enrich.descriptor_from_issue(sem_issue(sem), "/repo")
    assert d.source.kind == "unknown" and d.flow_shape == "unknown"
    assert d.request_encoding == "unknown"
    assert d.trace[0].kind == "assign"
    assert d.classification == "static-only"


def test_tainted_input_is_added_when_inputs_do_not_list_it():
    sem = json.loads(json.dumps(SEMANTIC))
    sem["inputs"] = {"names": []}
    d = enrich.descriptor_from_issue(sem_issue(sem), "/repo")
    assert [(i.name, i.location, i.role) for i in d.required_inputs] == [("host", "query", "tainted")]
    assert d.request_encoding == "query"  # derived from the source kind


# ---- fallbacks ---------------------------------------------------------------------------------

def test_fallback_without_semantic_json():
    d = enrich.descriptor_from_issue(FakeIssue(), "/repo")
    assert d.source is None and d.trace == [] and d.flow_shape == "unknown"
    assert d.sink.call == "os.system"
    assert d.sink.argument.index == 0 and d.sink.argument.expression == "request.args.get('host')"
    assert d.sink.location.line == 7 and d.sink.location.file == "app.py"
    assert d.sink.function is None
    assert d.family == "command-injection" and d.sink_family == "os-system"
    assert d.classification == "static-only"  # no source identified -> never causal
    assert d.verifier is None and "source" in d.classification_reason
    assert d.fingerprint == "legacy-PY103-7"
    assert d.finding_id.startswith("pys1-")
    assert d.request_encoding == "unknown" and d.entry.framework is None


@pytest.mark.parametrize("raw", [
    "", "   ", "not json", "{", "[]", "123", "null", '"str"', "{\"v\": 1}", b"\xff\xfe", 12, ["x"], object(),
    json.dumps({"source": "oops", "sink": [], "trace": "no", "function": 5, "framework": 7, "inputs": "x"}),
    json.dumps({"source": {"expression": 5, "kind": None}, "sink": {"call": ["a"], "line": "x"},
                "trace": [None, 3, {"kind": "source"}, {"line": "q"}], "function": {"qualname": {"a": 1}},
                "framework": {"name": {}, "route": "r", "auth": []}, "inputs": {"names": [None, 5, {"name": ""}]}}),
])
def test_malformed_semantic_json_degrades_to_the_fallback(raw):
    d = enrich.descriptor_from_issue(FakeIssue(semantic_json=raw), "/repo")
    fallback = enrich.descriptor_from_issue(FakeIssue(), "/repo")
    assert d.finding_id == fallback.finding_id
    assert d.sink.call == "os.system" and d.source is None
    assert d.classification == "static-only"
    assert d.trace == []
    assert enrich.report_fields(d)["finding_id"] == d.finding_id


def test_partially_valid_semantic_json_keeps_the_valid_sections():
    sem = {"source": {"expression": "request.form['q']", "kind": "http-form", "name": "q", "line": 3},
           "sink": "garbage", "trace": 5, "framework": {"name": "django"}}
    d = enrich.descriptor_from_issue(FakeIssue(semantic_json=json.dumps(sem)), "/repo")
    assert d.source.kind == "http-form" and d.source.location.line == 3
    assert d.sink.call == "os.system"  # sink section fell back
    assert d.entry.framework == "django" and d.classification == "causal"


def test_pattern_rule_without_calls_uses_the_code_line_for_the_selector():
    a = enrich.descriptor_from_issue(FakeIssue(rule_id="G403", file_path="/repo/a.py", code="app.run(debug=True)",
                                               line_number=3), "/repo")
    b = enrich.descriptor_from_issue(FakeIssue(rule_id="DKR002", file_path="/repo/a.py", code="FROM x:latest",
                                               line_number=3), "/repo")
    assert a.sink.call == "app.run"
    assert b.sink.call == "" and b.finding_id != a.finding_id


def test_secret_text_is_not_hashed_into_the_id():
    one = enrich.descriptor_from_issue(FakeIssue(rule_id="G101", code='api_key = "AAAAAAAAAAAA1"'), "/repo")
    two = enrich.descriptor_from_issue(FakeIssue(rule_id="G101", code='api_key = "BBBBBBBBBBBB2"'), "/repo")
    assert one.finding_id == two.finding_id  # distinct findings are told apart by the occurrence index


def test_sink_call_is_matched_against_the_rules_taint_sinks():
    issue = FakeIssue(rule_id="PY101", code="cursor.execute('select ' + q, ())", line_number=4)
    d = enrich.descriptor_from_issue(issue, "/repo")
    assert d.sink.call == "cursor.execute" and d.sink.argument.index == 0
    assert d.sink.argument.expression == "'select ' + q"
    getattr_issue = FakeIssue(rule_id="GETATTR828", code="v = getattr(obj, request.args['a'], None)")
    g = enrich.descriptor_from_issue(getattr_issue, "/repo")
    assert g.sink.call == "getattr" and g.sink.argument.index == 1
    assert g.sink.argument.expression == "request.args['a']"


def test_receiver_sinks_are_flagged():
    d = enrich.descriptor_from_issue(FakeIssue(rule_id="PATH813", code="Path(p).read_text()"), "/repo")
    assert d.sink.argument.receiver is True and d.sink.argument.index is None


def test_unknown_rule_falls_back_to_static_only_unclassified():
    d = enrich.descriptor_from_issue(FakeIssue(rule_id="NOPE1", code="foo()"), "/repo")
    assert d.family == "unclassified" and d.classification == "static-only"


def test_paths_are_normalised_to_posix_relative():
    assert enrich.descriptor_from_issue(FakeIssue(file_path="/repo/pkg/app.py"), "/repo").file_path == "pkg/app.py"
    assert enrich.descriptor_from_issue(FakeIssue(file_path="pkg\\app.py"), None).file_path == "pkg/app.py"
    assert enrich.descriptor_from_issue(FakeIssue(file_path="./pkg/app.py"), "/repo").file_path == "pkg/app.py"
    assert enrich.descriptor_from_issue(FakeIssue(file_path="pkg/app.py"), "/repo").file_path == "pkg/app.py"


def test_id_does_not_depend_on_the_scan_root_spelling():
    a = enrich.descriptor_from_issue(FakeIssue(file_path="/a/b/app.py"), "/a/b")
    b = enrich.descriptor_from_issue(FakeIssue(file_path="/x/y/app.py"), "/x/y")
    assert a.finding_id == b.finding_id


def test_id_is_unchanged_when_only_the_line_changes_with_semantic_json():
    moved = json.loads(json.dumps(SEMANTIC))
    for section in ("source", "sink"):
        for key in ("line", "end_line", "arg_line", "arg_end_line"):
            if key in moved[section]:
                moved[section][key] += 100
    a = enrich.descriptor_from_issue(sem_issue(), "/repo")
    b = enrich.descriptor_from_issue(sem_issue(moved, line_number=107), "/repo")
    assert a.finding_id == b.finding_id and a.sink.location.line != b.sink.location.line


def test_id_changes_with_source_function_and_file():
    base = enrich.descriptor_from_issue(sem_issue(), "/repo").finding_id
    other_src = json.loads(json.dumps(SEMANTIC))
    other_src["source"]["expression"] = "request.args.get('cmd')"
    other_fn = json.loads(json.dumps(SEMANTIC))
    other_fn["function"]["qualname"] = "pong"
    assert enrich.descriptor_from_issue(sem_issue(other_src), "/repo").finding_id != base
    assert enrich.descriptor_from_issue(sem_issue(other_fn), "/repo").finding_id != base
    assert enrich.descriptor_from_issue(sem_issue(file_path="/repo/other.py"), "/repo").finding_id != base


# ---- batching ----------------------------------------------------------------------------------

def test_batch_assigns_occurrence_indexes_by_position_and_keeps_input_order():
    code = "logging.info('x %s', request.args['q'])"
    issues = [
        FakeIssue(rule_id="LOG741", code=code, line_number=30),
        FakeIssue(rule_id="LOG741", code=code, line_number=10),
        FakeIssue(rule_id="LOG741", code=code, line_number=20),
        FakeIssue(rule_id="LOG741", code=code, line_number=5, file_path="/repo/other.py"),
    ]
    ds = enrich.descriptors_from_issues(issues, "/repo")
    assert [d.line_number for d in ds] == [30, 10, 20, 5]
    assert len({d.finding_id for d in ds}) == 4
    solo = enrich.descriptor_from_issue(FakeIssue(rule_id="LOG741", code=code, line_number=10), "/repo")
    assert ds[1].finding_id == solo.finding_id  # lowest position -> occurrence index 0
    assert ds[3].finding_id != ds[1].finding_id  # different file
    shifted = enrich.descriptors_from_issues(
        [FakeIssue(rule_id="LOG741", code=code, line_number=n + 100) for n in (30, 10, 20)], "/repo")
    assert [d.finding_id for d in shifted] == [d.finding_id for d in ds[:3]]


def test_batch_of_nothing():
    assert enrich.descriptors_from_issues([], "/repo") == []


def test_identical_duplicate_issues_still_get_distinct_ids():
    ds = enrich.descriptors_from_issues([FakeIssue(), FakeIssue()], "/repo")
    assert ds[0].finding_id != ds[1].finding_id


# ---- round trip + report fields ------------------------------------------------------------------

@pytest.mark.parametrize("issue", [FakeIssue(), sem_issue(), FakeIssue(rule_id="G101", code='k = "x"')])
def test_descriptor_round_trip(issue):
    d = enrich.descriptor_from_issue(issue, "/repo")
    again = FindingDescriptor.from_dict(json.loads(json.dumps(d.to_dict())))
    assert again.to_dict() == d.to_dict()
    assert again.finding_id == d.finding_id
    assert enrich.descriptor_roundtrip_ok(d)


def test_report_fields_shape():
    d = enrich.descriptor_from_issue(sem_issue(), "/repo")
    f = enrich.report_fields(d)
    assert set(f) == {"finding_id", "fingerprint", "family", "sink_family", "classification", "verifier",
                      "classification_reason", "source", "sink", "trace", "entry", "inputs", "flow_shape"}
    assert f["inputs"]["encoding"] == "query"
    assert {i["name"] for i in f["inputs"]["required"]} == {"host", "count"}
    assert f["source"]["kind"] == "http-query"
    assert f["entry"]["route"]["path"] == "/ping"
    json.dumps(f)  # JSON serialisable


def test_report_fields_always_emit_source_even_when_absent():
    f = enrich.report_fields(enrich.descriptor_from_issue(FakeIssue(), "/repo"))
    assert "source" in f and f["source"] is None
    assert f["trace"] == [] and f["classification"] == "static-only"
    assert "verifier" not in f and "classification_reason" in f


# ---- v1 stability --------------------------------------------------------------------------------

V1_GOLDEN = {
    "rule_id": "PY103", "cwe": "CWE-78", "description": "Use of os.system is a command injection risk.",
    "file_path": "/repo/app.py", "line_number": 7, "code": "os.system(request.args.get('host'))",
    "severity": "High", "remediation": "Avoid shell.",
}


def test_v1_keys_are_exactly_the_reporter_keys():
    assert enrich.V1_KEYS == tuple(V1_GOLDEN)
    reporter_issue = json.loads(Reporter([FakeIssue()], "json").generate())["issues"][0]
    assert tuple(reporter_issue) == enrich.V1_KEYS


def test_v1_projection_of_v2_issue_is_byte_identical_to_the_v1_report():
    issue = sem_issue()
    d = enrich.descriptor_from_issue(issue, "/repo")
    v2 = enrich.issue_v2_dict(issue, d)
    assert list(v2)[:8] == list(enrich.V1_KEYS)  # v1 keys first, in v1 order
    v1_text = Reporter([issue], "json").generate()
    v1_issue = json.loads(v1_text)["issues"][0]
    assert enrich.v1_projection(v2) == v1_issue == V1_GOLDEN
    assert json.dumps(enrich.v1_projection(v2)) == json.dumps(V1_GOLDEN)
    assert enrich.issue_v1_dict(issue) == V1_GOLDEN


def test_v1_projection_drops_everything_but_v1_keys():
    d = {"zzz": 1, "rule_id": "R", "severity": "Low", "finding_id": "x", "code": "c"}
    assert enrich.v1_projection(d) == {"rule_id": "R", "code": "c", "severity": "Low"}
    assert enrich.v1_projection({}) == {}
