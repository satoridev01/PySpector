"""The console and HTML reports of a verified scan: below each verified finding, its outcome, reproduction command,
evidence and proven fix diff (bounded), rendered with ``pyspector explain``'s lines; every other finding reads
exactly as before.  No scanner or sandbox involved, except the CLI test (real scan, fake verification pipeline)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from bs4 import BeautifulSoup
from click_compat import CliRunner

import pyspector.cli as cli_module
from pyspector.cli import cli
from pyspector.explain import PROOF_DIFF_LINES, render_proof
from pyspector.fix.models import PROOF_SANDWICH_STEPS, FixResult, ProofStep
from pyspector.reporting import Reporter
from pyspector.verify.models import VerificationResult
from test_cli_verify_scan import fake_pipeline
from test_report_v2_support import PROJECTS, make_descriptor, verified_result, write_files

VERIFIED, STATIC = "pys1-" + "1" * 16, "pys1-" + "2" * 16
DIFF = "--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n"


def issues():
    def issue(file_path, line, rule_id, code):
        return SimpleNamespace(rule_id=rule_id, description="description of %s" % rule_id, file_path=file_path,
                               line_number=line, code=code, severity="High", remediation="", cwe="CWE-78")
    return [issue("app.py", 12, "PY103", 'os.system("ping -c 1 " + host)'),
            issue("util.py", 3, "PY002", "return pickle.loads(blob)")]


def fix_result(outcome="proven", diff=DIFF):
    return FixResult(finding_id=VERIFIED, outcome=outcome, operator="op", file="app.py", files=["app.py"], diff=diff,
                     steps=[ProofStep(name=name, passed=True) for name in PROOF_SANDWICH_STEPS])


def reporter(fmt, *, fix=None, complete=True):
    descriptors = [make_descriptor(VERIFIED),
                   make_descriptor(STATIC, classification="static-only", file="util.py", line=3)]
    verification = {VERIFIED: verified_result(VERIFIED, complete=complete),
                    STATIC: VerificationResult(finding_id=STATIC, outcome="static-only", reason="documented reason")}
    return Reporter(issues(), fmt, scan_root="/srv/app", descriptors=descriptors, verification=verification,
                    fixes={VERIFIED: fix} if fix is not None else {},
                    meta={"mode": "strict", "runtime": "local", "verified": True, "summary": {}})


def json_issue(fix=None):
    """The verified finding as the JSON report carries it."""
    return json.loads(reporter("json", fix=fix).to_json())["issues"][0]


def test_the_console_shows_the_proof_and_the_proven_fix_below_a_verified_finding():
    text = reporter("console", fix=fix_result()).to_console()
    proof = render_proof(json_issue(fix_result()))
    assert proof[0] == "Exploitation: verified"
    assert proof[1].startswith("Reproduction: ") and proof[1] == "Reproduction: %s" % json_issue()["poc"]["command"]
    assert proof[2] == ("Evidence: canary-file oracle observed the effect at app.py:12 (os.system); "
                        "negative controls clean")
    assert proof[3:] == ["Fix: proven (op)", "  --- a", "  +++ b", "  @@ -1 +1 @@", "  -x", "  +y"]
    # every other line reads as without verification: the proof is inserted below the verified finding only
    plain = Reporter(issues(), "console").to_console()
    code = '    Code: `os.system("ping -c 1 " + host)`'
    assert text == plain.replace(code, code + "".join("\n    " + line for line in proof))


def test_an_unproven_fix_is_named_without_its_diff():
    proof = render_proof(json_issue(fix_result(outcome="unproven")))
    assert proof[-1] == "Fix: unproven (op)" and not any(line.startswith("  ") for line in proof)


def test_findings_that_are_not_verified_read_as_before():
    plain = Reporter(issues(), "console").to_console()
    assert reporter("console", complete=False).to_console() == plain      # an incomplete proof is not verified
    assert Reporter(issues(), "console", verification={}).to_console() == plain
    assert render_proof({"exploitation": {"outcome": "inconclusive", "reason": "no negative control"}}) == []


def test_a_long_diff_is_bounded_with_a_note():
    diff = "--- a\n+++ b\n@@ -1,65 +1,65 @@\n" + "".join("-x\n+y\n" for _ in range(65))     # 133 lines
    proof = render_proof(json_issue(fix_result(diff=diff)))
    shown = [line for line in proof if line.startswith("  ")]
    assert len(shown) == PROOF_DIFF_LINES + 1
    assert shown[-1] == "  [13 more lines of the diff: the JSON report (-f json) has all of it]"
    assert json_issue(fix_result(diff=diff))["fix"]["diff"] == diff          # the JSON report keeps all of it


def test_the_html_report_adds_the_proof_in_a_row_below_a_verified_finding():
    soup = BeautifulSoup(reporter("html", fix=fix_result()).to_html(), "html.parser")
    rows = soup.find("table").find_all("tr")
    plain = BeautifulSoup(Reporter(issues(), "html").to_html(), "html.parser").find("table").find_all("tr")
    assert len(rows) == len(plain) + 1
    assert [str(rows[1]), str(rows[3])] == [str(plain[1]), str(plain[2])]   # the findings' rows are unchanged
    cell = rows[2].find("td")
    assert cell["colspan"] == "5"
    assert cell.get_text() == "\n".join(render_proof(json_issue(fix_result())))   # escaped, and read back whole


# ---- through the CLI -----------------------------------------------------------------------------------------

@pytest.fixture()
def flask_project(tmp_path_factory, monkeypatch):
    monkeypatch.setattr(cli_module, "get_startup_note", lambda: "note")
    return write_files(tmp_path_factory.mktemp("proof") / "app", PROJECTS["flask_cmd"])


def test_scan_verify_fix_prints_the_proof_in_the_console_and_html_reports(flask_project, tmp_path, monkeypatch,
                                                                          capfd):
    fake_pipeline(monkeypatch)
    result = CliRunner().invoke(cli, ["scan", str(flask_project), "--verify", "--fix", "--local"])
    assert result.exit_code == 0, result.output
    out = capfd.readouterr().out
    assert "    Exploitation: verified\n    Reproduction: " in out
    assert "    Fix: proven (op)\n      --- a\n      +++ b\n      @@ -1 +1 @@\n      -x\n      +y" in out
    assert out.count("Exploitation:") == 1                  # FLASK001 is static-only: its block is unchanged
    html = tmp_path / "report.html"
    result = CliRunner().invoke(cli, ["scan", str(flask_project), "--verify", "--fix", "--local", "-f", "html",
                                      "-o", str(html)])
    assert result.exit_code == 0, result.output
    assert "Fix: proven (op)" in BeautifulSoup(html.read_text(), "html.parser").get_text()
