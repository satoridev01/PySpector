"""The JSON v2 report's ``findings`` (``pyspector.satori_format``): the shape Satori's verification-aware parser
reads, so a verified finding reaches Satori with its proof, its reproduction and its proven fix."""
from __future__ import annotations

import json

from cvss import CVSS4

from pyspector.satori_format import PROOF_HEADING, advisory_markdown, jsspector_findings

VERIFIED = {
    "rule_id": "PY-SQLI-001", "cwe": "CWE-89", "description": "SQL injection: a query is built from user input.",
    "file_path": "app.py", "line_number": 12, "code": "cur.execute('SELECT * FROM t WHERE n = ' + name)",
    "severity": "Critical", "remediation": "Use bound parameters.", "family": "sql-injection",
    "fingerprint": "fp-1", "finding_id": "id-1",
    "source": {"expression": "request.args['name']", "kind": "http-query"},
    "sink": {"call": "cursor.execute", "function": "search", "argument": {"index": 0},
             "location": {"file": "app.py", "line": 12}},
    "entry": {"framework": "flask", "route": {"path": "/search", "methods": ["GET"]}},
    "exploitation": {"outcome": "verified", "tried": 3, "how": "the injected predicate returned every row",
                     "runtime": "docker", "framework": "flask",
                     "controls": [{"name": "benign", "kind": "legitimate", "passed": True}]},
    "poc": {"command": "curl 'http://127.0.0.1:8000/search?name=x%27%20OR%20%271%27=%271'",
            "evidence": "the injected predicate returned every row", "output_safety": "sink-bound-transcript",
            "stdout": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"id\":1}]\n",
            "stderr": "", "exit_code": 0},
    "fix": {"outcome": "proven", "strategy": "parameterize-query", "file": "app.py", "benign_status": 200,
            "diff": "--- a/app.py\n+++ b/app.py\n@@ -12 +12 @@\n-x\n+y\n",
            "validation": {"steps": [{"name": "reproduce-original", "passed": True},
                                     {"name": "exploit-blocked", "passed": True},
                                     {"name": "restore-and-reproduce", "passed": True}]}},
}


def test_a_verified_finding_carries_its_proof_reproduction_and_fix():
    (f,) = jsspector_findings({"issues": [VERIFIED]})
    assert f["title"] == "SQL injection in GET /search"
    assert f["class"] == "PY-SQLI-001" and f["cwe"] == "CWE-89"
    # PySpector's own CVSS 4.0 rating travels with the finding: an injection into a query that reads, reached without
    # signing in, and the severity the vector derives (not the rule's)
    assert f["cvss_vector"] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
    computed = CVSS4(f["cvss_vector"])
    assert f["severity"] == computed.severity.lower() and f["security_severity"] == "%.1f" % computed.base_score
    assert f["sink"] == {"file": "app.py", "line": 12} and f["resource"] == "app.py:12"
    assert f["source"] == {"expr": "request.args['name']"} and f["function"] == "search"
    assert f["entry"] == "GET /search" and f["fingerprint"] == "fp-1"
    assert f["exploitation"] == {"outcome": "verified", "how": VERIFIED["exploitation"]["how"], "tried": 3}
    assert f["poc"]["command"].startswith("curl ") and f["poc"]["output_safety"] == "sink-bound-transcript"
    assert f["poc"]["stdout"].startswith("HTTP/1.1 200 OK") and f["poc"]["exit_code"] == 0
    assert f["fix"]["outcome"] == "proven" and f["fix"]["diff"] == VERIFIED["fix"]["diff"]
    assert "validation" not in f["fix"]
    # Satori renders the structured PoC and fix panels; the description must not duplicate either one. It states the
    # rating, so the issue carries its vector from the moment Satori creates it.
    assert f["description"].startswith(VERIFIED["description"] + "\n\n**Severity:** ")
    assert f["description"].count(f["cvss_vector"]) == 1
    assert "PySpector" not in f["title"] and "Verified by" not in f["description"]
    assert "Proven fix" not in f["description"] and "```diff" not in f["description"]


def test_a_verified_finding_uses_the_runtime_route_when_the_static_router_path_is_incomplete():
    issue = dict(VERIFIED)
    issue["entry"] = {
        "framework": "fastapi",
        "route": {"path": "/", "methods": ["GET"], "decorators": ['router.get("/")'],
                  "location": {"file": "app/api/web_tools.py", "line": 20}},
    }
    issue["exploitation"] = dict(
        VERIFIED["exploitation"],
        plan={"method": "GET", "path": "/api/v1/tools/website-meta/"},
    )

    (finding,) = jsspector_findings({"issues": [issue]})

    assert finding["title"] == "SQL injection in GET /api/v1/tools/website-meta/"
    assert finding["entry"] == "GET /api/v1/tools/website-meta/"
    assert "entry: GET /api/v1/tools/website-meta/" in finding["affected"]


def test_affected_renders_file_line_numbers_and_the_annotated_source_to_sink_trace():
    issue = dict(VERIFIED)
    issue.update({
        "file_path": "/checkout/casmonitor.py",
        "line_number": 3401,
        "code": "result = subprocess.run(",
        "source": {"expression": "request.json", "kind": "http-json", "name": "command",
                   "location": {"file": "casmonitor.py", "line": 3344}},
        "sink": {"call": "subprocess.run", "function": "terminal_execute",
                 "location": {"file": "casmonitor.py", "line": 3401, "end_line": 3403}},
        "entry": {"framework": "flask", "authentication": {"required": False},
                  "route": {"path": "/api/terminal/execute", "methods": ["POST"],
                            "decorators": ["app.route('/api/terminal/execute', methods=['POST'])"],
                            "location": {"file": "casmonitor.py", "line": 3341}}},
        "trace": [
            {"kind": "source", "expression": "request.json",
             "location": {"file": "casmonitor.py", "line": 3344}},
            {"kind": "assign", "expression": "data = request.json",
             "location": {"file": "casmonitor.py", "line": 3344}},
            {"kind": "assign", "expression": "command = data.get('command', '')",
             "location": {"file": "casmonitor.py", "line": 3345}},
            {"kind": "sink", "expression": "subprocess.run(\n    shell_cmd + [command],\n    capture_output=True\n)",
             "location": {"file": "casmonitor.py", "line": 3401}},
        ],
    })
    (finding,) = jsspector_findings({"issues": [issue]})
    affected = finding["affected"]
    assert affected.startswith("- `casmonitor.py`\n\n  ```python")
    assert "3341  @app.route('/api/terminal/execute', methods=['POST'])" in affected
    assert "[1] entry: POST /api/terminal/execute, no authentication check detected" in affected
    assert "3344  data = request.json" in affected and "[2] origin: request.json (http-json)" in affected
    assert "3345  command = data.get('command', '')" in affected and "[3] through assign" in affected
    assert "3401  result = subprocess.run(" in affected
    assert "[4] VULNERABLE: request.json reaches subprocess.run" in affected
    assert "3402      shell_cmd + [command]," in affected and "3403      capture_output=True" in affected


def test_unverified_outcomes_map_to_the_parser_scale_and_static_findings_have_no_verdict():
    def one(outcome, **extra):
        issue = dict(VERIFIED, exploitation=dict({"outcome": outcome, "tried": 2}, **extra))
        issue.pop("poc")
        return jsspector_findings({"issues": [issue]})[0]

    assert one("not-reproduced")["exploitation"] == {"outcome": "not-reproduced", "tried": 2}
    assert one("inconclusive", reason="timeout")["exploitation"]["outcome"] == "skipped"
    assert one("skipped")["exploitation"] == {"outcome": "skipped", "tried": 2, "reason": "skipped"}
    static = one("static-only")
    assert "exploitation" not in static and "poc" not in static and "Verified by" not in static["description"]
    # only a verified finding is rated; the others keep the rule's severity
    assert "cvss_vector" not in one("not-reproduced") and static["severity"] == "critical"
    assert "**Severity:**" not in static["description"]


def test_a_plain_static_issue_is_located_by_its_v1_fields_and_unlocated_issues_are_dropped():
    plain = {"rule_id": "PY-X", "description": "Use of eval. Avoid it.", "file_path": "m.py", "line_number": 3,
             "severity": "High", "code": "eval(x)"}
    (f,) = jsspector_findings({"issues": [plain, {"rule_id": "PY-Y", "description": "d"}]})
    assert f["title"] == "Use of eval in m.py:3"
    assert f["sink"] == {"file": "m.py", "line": 3}
    assert f["affected"] == "- `m.py`\n\n  ```python\n  3  eval(x)  # [1] VULNERABLE: attacker input reaches PY-X\n  ```"
    assert "exploitation" not in f and "fix" not in f
    json.dumps(f)


def test_the_v2_report_carries_findings_beside_issues(tmp_path):
    from pyspector.reporting import Reporter

    class Issue:
        rule_id, cwe, description, file_path, line_number = "PY-X", None, "Use of eval.", "m.py", 3
        code, severity, remediation = "eval(x)", "Severity.HIGH", None

    v1 = json.loads(Reporter([Issue()], "json").to_json())
    assert "findings" not in v1
    v2 = json.loads(Reporter([Issue()], "json", scan_root=str(tmp_path), meta={"verified": False}).to_json())
    assert v2["issues"] and v2["findings"][0]["class"] == "PY-X" and v2["findings"][0]["severity"] == "high"


def test_an_advisory_reads_as_the_issue_summary_proof_fix_and_code():
    (f,) = jsspector_findings({"issues": [dict(VERIFIED, poc=dict(VERIFIED["poc"], evidence=(
        "differential oracle observed the effect at app.py:12; negative controls clean\n"
        "Payload: the query parameter `name` is set to `x' OR '1'='1`.\n"
        "Observed: the response lists every row:\n[{\"id\":1}]\n"
        "Negative control (the same request with a benign value): one row")))]})
    body = advisory_markdown(f, "Satori finding: https://dashboard.example/reports/r/issue/i")
    sections = [line for line in body.splitlines() if line.startswith("### ")]
    assert sections == ["### Summary", PROOF_HEADING, "### Fix", "### Affected code"]
    assert "**%s**" % f["title"] in body and f["cvss_vector"] in body
    assert "```bash\n" + f["poc"]["command"] + "\n```" in body and "```http\nHTTP/1.1 200 OK" in body
    # the plain-language lines explain the proof; the verifier's own wording would only repeat it in jargon
    assert "- **Payload:** the query parameter" in body and "differential oracle" not in body
    assert "- **Negative control (the same request with a benign value):** one row" in body
    assert '[{"id":1}]\n```' not in body.split("Response:")[0]          # the excerpt is the response, shown once
    assert "```diff\n" + VERIFIED["fix"]["diff"].rstrip("\n") + "\n```" in body and "(HTTP 200)" in body
    assert body.rstrip().endswith("Satori finding: https://dashboard.example/reports/r/issue/i")


def test_an_advisory_keeps_the_verifiers_summary_when_nothing_plainer_explains_the_proof():
    (f,) = jsspector_findings({"issues": [dict(VERIFIED, poc=dict(VERIFIED["poc"], evidence="the injected predicate "
                                                                                          "returned every row"))]})
    assert "- **Verification:** the injected predicate returned every row" in advisory_markdown(f)


def test_an_advisory_fences_text_with_backticks_and_bounds_long_outputs():
    (f,) = jsspector_findings({"issues": [dict(VERIFIED, poc=dict(VERIFIED["poc"], stdout="```\n" + "x" * 9000))]})
    body = advisory_markdown(f)
    assert "````http\n```" in body and "characters omitted" in body and len(body) < 20000
