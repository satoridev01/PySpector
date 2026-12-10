"""``pyspector online --show``: the verified-finding card read from a pass's own artifacts."""
from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from pyspector.online.show import matches, render, response_excerpt, show, verified_findings

ISSUE = {
    "rule_id": "PY102", "cwe": "CWE-78", "severity": "Critical", "family": "command-injection",
    "description": "Command Injection detected via Taint Analysis.", "finding_id": "pys1-57050f70282d2fa6",
    "fingerprint": "d8b6e9c848721e2f525e80afab8c0044a39c7408",
    "file_path": "/state/runs/acme__shop/checkout/services/api/app.py", "line_number": 29,
    "code": "process = subprocess.Popen(\n    command, shell=True)",
    "entry": {"route": {"path": "/lookup", "methods": ["GET", "POST"]}},
    "trace": [{"kind": "source", "expression": "request.form.get('domain')", "location": {"line": 19}},
              {"kind": "sink", "expression": "subprocess.Popen(command, shell=True)", "location": {"line": 29}}],
    "exploitation": {"outcome": "verified", "runtime": "docker", "how": "canary-file oracle observed the effect",
                     "controls": [{"name": "negative", "passed": True, "detail": "marker absent"}]},
    "poc": {"command": "curl -sS -i -X POST --data-urlencode 'domain=localhost ; id' http://app:8000/lookup",
            "stdout": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><h4>Output:</h4>"
                      "<pre>uid=10001(pyspector) gid=10001(pyspector)\n&lt;done&gt;</pre></body></html>",
            "environment": {"runtime": "docker", "base_image": "python:3.9-slim", "declared_by": "services/api/Dockerfile:1",
                            "base_image_digest": "python@sha256:" + "ab" * 32},
            "payload": "the form field `domain` is set to `localhost ; id`",
            "observed": "the sandbox file <canary-dir>/pysT_cmd.txt was created by this request",
            "negative_control": {"command": "curl ...", "observed": "HTTP 200; no effect (marker absent)"},
            "demonstration": {"what": "id in the same slot", "output": "<pre>uid=10001(pyspector)</pre>"},
            "documented_usage": {"value": "example.com", "source": "services/api/templates/lookup.html:3",
                                 "status": 200}},
    "fix": {"outcome": "proven", "diff": "--- a/services/api/app.py\n+++ b/services/api/app.py\n-    cmd = f'dig {d}'\n"
                                         "+    cmd = f'dig {shlex.quote(d)}'\n",
            "validation": {"steps": [{"name": "reproduce-original", "passed": True, "detail": "effect reproduced"},
                                     {"name": "exploit-blocked", "passed": True, "detail": "no effect"}]}},
    "peer_review": {"verdict": {"decision": "publish_fixed", "reviewer": {"model": "claude-opus-5-5"},
                                "agents": [{"conclusion": "Real unauthenticated OS command injection."}],
                                "fix": {"bypasses_tested": ["semicolon chaining"]}}},
}


def _state(tmp_path: Path, synced: bool = True) -> Path:
    repo = tmp_path / "runs" / "acme__shop"
    repo.mkdir(parents=True)
    unverified = dict(ISSUE, rule_id="PY001", exploitation={"outcome": "not-reproduced"})
    (repo / "report.json").write_text(json.dumps({"issues": [ISSUE, unverified]}))
    if synced:
        (tmp_path / "satori-sync.json").write_text(json.dumps({"pending": {}, "synced": {"k": {
            "execution_id": "lKb4Kpnk0NZQL3zeOpfyU", "repository": "acme/shop", "confirmed_status": "TP",
            "synced_at": "2026-12-09T20:45:29Z", "fingerprints": [ISSUE["fingerprint"]]}}}))
    return tmp_path


def test_only_verified_findings_are_listed(tmp_path):
    found = verified_findings(_state(tmp_path))
    assert [(repo, issue["rule_id"]) for repo, issue in found] == [("acme/shop", "PY102")]


def test_queries_match_rule_ids_prefixes_and_text():
    assert matches(ISSUE, "PY102") and matches(ISSUE, "all") and matches(ISSUE, "")
    assert matches(ISSUE, "57050f70") and matches(ISSUE, "pys1-5705") and matches(ISSUE, "d8b6e9c8")
    assert matches(ISSUE, "services/api") and matches(ISSUE, "command-injection")
    assert not matches(ISSUE, "PY101") and not matches(ISSUE, "sql")


def test_response_excerpt_keeps_the_command_output():
    assert response_excerpt(ISSUE["poc"]["stdout"]) == "uid=10001(pyspector) gid=10001(pyspector)\n<done>"
    plain = "HTTP/1.1 200 OK\r\n\r\n<html><script>x()</script><p>Logged in as admin</p></html>"
    assert response_excerpt(plain) == "Logged in as admin"


def test_card_carries_exploit_output_fix_proof_peer_review_and_satori(tmp_path):
    state = _state(tmp_path)
    text = render("acme/shop", ISSUE, state_dir=state,
                  satori_issues=lambda eid: [{"id": "inyLEE0f", "status": "TP", "title": "OS command injection"}])
    assert "services/api/app.py:29  process = subprocess.Popen( command, shell=True)" in text
    assert "/checkout/" not in text
    assert "uid=10001(pyspector)" in text and "$ curl -sS -i -X POST" in text
    assert "built on python:3.9-slim (declared by services/api/Dockerfile:1)  python@sha256:abab" in text
    for needle in ("payload: the form field `domain` is set to `localhost ; id`",
                   "observed: the sandbox file <canary-dir>/pysT_cmd.txt was created by this request",
                   "negative control: HTTP 200; no effect (marker absent)",
                   "demonstration (id in the same slot): uid=10001(pyspector)",
                   "documented use: 'example.com' (services/api/templates/lookup.html:3) answers HTTP 200"):
        assert needle in text, needle
    assert "+    cmd = f'dig {shlex.quote(d)}'" in text and "✔ 2. exploit-blocked" in text
    assert "publish_fixed" in text and "semicolon chaining" in text
    assert "execution lKb4Kpnk0NZQL3zeOpfyU" in text and "inyLEE0f" in text and "\033[" not in text


def test_unsynced_finding_and_failing_satori_listing(tmp_path):
    text = render("acme/shop", ISSUE, state_dir=_state(tmp_path, synced=False))
    assert "not synchronized" in text

    def boom(_eid):
        raise RuntimeError("satori down")

    state = tmp_path / "other"
    state.mkdir()
    text = render("acme/shop", ISSUE, state_dir=_state(state), satori_issues=boom)
    assert "issues not listed: satori down" in text and "execution lKb4Kpnk0NZQL3zeOpfyU" in text


def test_show_exit_codes(tmp_path):
    assert show(tmp_path, "PY102", list_satori=False)[0] == 1
    state = _state(tmp_path)
    code, text = show(state, "PY101", list_satori=False)
    assert code == 1 and "verified rules: PY102" in text
    code, text = show(state, "PY102", list_satori=False)
    assert code == 0 and "FINDING  acme/shop" in text


def test_cli_show_starts_no_work(tmp_path, monkeypatch):
    from pyspector.online import cli as online_cli
    from pyspector.online import satori

    state = _state(tmp_path, synced=False)

    def refuse(*_a, **_k):
        raise AssertionError("--show must not start a pass")

    monkeypatch.setattr(online_cli, "OnlineController", refuse)
    monkeypatch.setattr(satori.SatoriClient, "issues", lambda self, eid: [])
    result = CliRunner().invoke(online_cli.online_command, ["--state-dir", str(state), "--show", "PY102"])
    assert result.exit_code == 0, result.output
    assert "uid=10001(pyspector)" in result.output and "not synchronized" in result.output


def test_show_all_lists_the_satori_issues_once(tmp_path, monkeypatch):
    from pyspector.online import satori

    state = _state(tmp_path)
    report = state / "runs" / "acme__shop" / "report.json"
    second = dict(ISSUE, rule_id="PY101", finding_id="pys1-ce1847d9d0a8bd94")
    report.write_text(json.dumps({"issues": [ISSUE, second]}))
    calls = []
    monkeypatch.setattr(satori.SatoriClient, "issues",
                        lambda self, eid: calls.append(eid) or [{"id": "inyLEE0f", "status": "TP", "title": "x"}])
    code, text = show(state, "all")
    assert code == 0 and calls == ["lKb4Kpnk0NZQL3zeOpfyU"]
    assert text.count("inyLEE0f") == 1 and "(issues listed above)" in text


def test_an_out_of_band_effect_is_shown_before_the_http_response(tmp_path):
    import copy

    from pyspector.verify.presentation import HTTP_SECTION

    issue = copy.deepcopy(ISSUE)
    issue["poc"]["stdout"] = ("== effect in the sandbox: <canary-dir>/pysT_deser.txt (written by the exploited "
                              "process) ==\npysT uid=10001(app) gid=10001(app)\n" + HTTP_SECTION +
                              "\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Invalid user data</p>")
    lines = render("acme/shop", issue, state_dir=_state(tmp_path)).splitlines()
    at = lines.index("pysT uid=10001(app) gid=10001(app)")
    assert lines[at - 1].startswith("== effect in the sandbox: <canary-dir>/pysT_deser.txt")
    assert lines[at + 1:at + 4] == [HTTP_SECTION, "HTTP/1.1 200 OK", "Invalid user data"]
