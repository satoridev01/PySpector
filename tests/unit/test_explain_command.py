"""``pyspector explain``: a rule (detection, exploitability, verifier, fix operators) or one finding of a JSON
report by its finding id or fingerprint prefix."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from pyspector.explain import ExplainError, explain_rule, find_in_report, render_finding


def test_a_causal_rule_names_its_sinks_its_verifier_and_its_fix_operators():
    info = explain_rule("py101")
    assert info["id"] == "PY101" and info["cwe"] == "CWE-89"
    assert info["classification"] == "causal" and info["verifier"] == "sql" and info["family"] == "sql-injection"
    assert any("execute" in d for d in info["detection"])
    assert info["fix_operators"]                                    # the SQL fix operator of its family


def test_a_sink_two_rule_files_declare_is_listed_once():
    detection = explain_rule("PY103")["detection"]
    assert detection and len(detection) == len(set(detection))


def test_an_unknown_rule_is_an_error():
    with pytest.raises(ExplainError):
        explain_rule("NOPE999")


REPORT = {"summary": {"issue_count": 2}, "schema_version": 2, "issues": [
    {"rule_id": "PY103", "cwe": "CWE-78", "description": "Use of os.system", "file_path": "app.py", "line_number": 9,
     "severity": "High", "remediation": "Avoid the shell.", "finding_id": "pys1-1111aaaa2222bbbb",
     "fingerprint": "abcdef0123456789", "classification": "causal", "family": "command-injection",
     "source": {"kind": "http-query", "name": "host", "expression": "request.args.get('host')"},
     "sink": {"call": "os.system"}, "entry": {"route": {"path": "/ping", "methods": ["GET"]}},
     "exploitation": {"outcome": "verified"}, "poc": {"command": "curl -sS 'http://127.0.0.1:PORT/ping?host=x'"},
     "fix": {"outcome": "proven", "operator": "shell-free-argument-execution", "diff": "--- a/app.py\n+++ b/app.py\n"}},
    {"rule_id": "PY101", "description": "SQL", "file_path": "db.py", "line_number": 3, "severity": "High",
     "finding_id": "pys1-3333cccc4444dddd", "fingerprint": "abcd000000000000"},
]}


def test_a_finding_is_found_by_a_unique_prefix_of_its_id_or_fingerprint():
    assert find_in_report(REPORT, "PYS1-1111AAAA2222BBBB")["rule_id"] == "PY103"
    assert find_in_report(REPORT, "pys1-1111aaaa")["rule_id"] == "PY103"          # the id as the README shows it
    assert find_in_report(REPORT, "abcde")["rule_id"] == "PY103"
    for ambiguous_short_or_unknown in ("abcd", "ab", "ffff", "pys1-", "pys1-111", "pys1-9999"):
        with pytest.raises(ExplainError):
            find_in_report(REPORT, ambiguous_short_or_unknown)
    text = render_finding(find_in_report(REPORT, "abcde"))
    assert "GET /ping" in text and "os.system" in text and "Exploitation: verified" in text
    assert "Fix: proven (shell-free-argument-execution)" in text and "--- a/app.py" in text


def test_the_command_explains_a_rule_a_finding_and_lists_the_rules(tmp_path: Path):
    from pyspector.cli import cli

    runner = CliRunner()
    rule = runner.invoke(cli, ["explain", "PY101"])
    assert rule.exit_code == 0 and "PY101" in rule.output and "sql" in rule.output
    assert json.loads(runner.invoke(cli, ["explain", "PY101", "--json"]).output)["verifier"] == "sql"
    report = tmp_path / "report.json"
    report.write_text(json.dumps(REPORT))
    finding = runner.invoke(cli, ["explain", "pys1-3333cccc4444dddd", "--report", str(report)])
    assert finding.exit_code == 0 and "db.py:3" in finding.output
    empty = tmp_path / "empty"
    empty.mkdir()
    assert runner.invoke(cli, ["explain", "NOPE999", str(empty)]).exit_code != 0   # no such rule nor finding
    listed = runner.invoke(cli, ["explain", "--list"])
    assert listed.exit_code == 0 and "PY101" in listed.output


def test_a_finding_is_found_by_scanning_the_project_again(tmp_path: Path):
    from pyspector.cli import cli

    (tmp_path / "app.py").write_text(
        "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/ping')\n"
        "def ping():\n    os.system('ping -c 1 ' + request.args.get('host'))\n    return 'ok'\n")
    from pyspector.explain import scan_report

    issue = next(i for i in scan_report(tmp_path)["issues"] if i["rule_id"] in ("PY102", "PY103"))
    out = CliRunner().invoke(cli, ["explain", issue["finding_id"], str(tmp_path)])
    assert out.exit_code == 0, out.output
    assert "app.py:9" in out.output and "/ping" in out.output
    prefix = CliRunner().invoke(cli, ["explain", issue["fingerprint"][:12], str(tmp_path), "--json"])
    assert json.loads(prefix.output)["finding_id"] == issue["finding_id"]
