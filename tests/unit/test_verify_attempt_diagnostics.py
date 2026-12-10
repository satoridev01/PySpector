"""Diagnostics of findings that were not verified: every attempt's request, HTTP status, whether it reached the planned
sink (with the payload), the oracle's verdict and the start of an error response - in the report, summarised per
repository by the online pass and shown by its dashboard."""
from __future__ import annotations

import jsonschema

from pyspector.online import pipeline as P
from pyspector.online.tui import DashboardState
from pyspector.verify.engine import _error_excerpt, _http_transcript
from pyspector.verify.models import MAX_REPORTED_ATTEMPTS, AttemptRecord, ControlResult, VerificationResult
from pyspector.verify.sandbox.base import HttpResult
from test_report_v2_support import REPORT_SCHEMA, make_descriptor, make_plan, verified_result

ATTEMPTS = [
    AttemptRecord(strategy="native:query:boolean-whole", status=422, request="GET /items (query)",
                  detail="rows 0 vs baseline 0",
                  body_excerpt='{"detail":[{"loc":["query","limit"],"msg":"value is not a valid integer"}]}'),
    AttemptRecord(strategy="ai:alternative:query:boolean-whole", status=200, request="GET /items (query)",
                  sink_observed=True, carries_canary=True, detail="rows 0 vs baseline 0"),
    AttemptRecord(strategy="native:json:computed-whole", status=None, error="connection refused"),
]


def exploitation_schema():
    return jsonschema.Draft202012Validator({"$defs": REPORT_SCHEMA["$defs"], "$ref": "#/$defs/exploitation"})


def test_a_not_reproduced_finding_reports_why_each_attempt_failed():
    v = VerificationResult(finding_id="pys1-0123456789abcdef", outcome="not-reproduced",
                           reason="tried 3 plan(s); none reproduced the effect", attempts=list(ATTEMPTS))
    ex = v.to_report_fields()["exploitation"]
    assert ex["attempts"][0] == {
        "strategy": "native:query:boolean-whole", "request": "GET /items (query)", "status": 422,
        "sink_reached": False, "canary_at_sink": False, "effect": False, "detail": "rows 0 vs baseline 0",
        "body_excerpt": '{"detail":[{"loc":["query","limit"],"msg":"value is not a valid integer"}]}'}
    assert ex["attempts"][1]["sink_reached"] and ex["attempts"][1]["canary_at_sink"]
    assert ex["attempts"][2]["status"] is None and ex["attempts"][2]["error"] == "connection refused"
    assert list(exploitation_schema().iter_errors(ex)) == []
    many = VerificationResult(finding_id="f", outcome="not-reproduced", attempts=[ATTEMPTS[0]] * 30)
    assert len(many.to_report_fields()["exploitation"]["attempts"]) == MAX_REPORTED_ATTEMPTS
    restored = AttemptRecord.from_dict(ATTEMPTS[1].to_dict())
    assert restored == ATTEMPTS[1]


def test_a_verified_finding_keeps_its_proof_without_the_attempt_list():
    result = verified_result("pys1-0123456789abcdef")
    fields = result.to_report_fields()
    ex = fields["exploitation"]
    assert ex["outcome"] == "verified" and "attempts" not in ex
    assert "out of band" in fields["poc"]["evidence"]


def test_a_verified_finding_says_whether_its_exploit_needed_the_signed_in_user():
    from dataclasses import replace

    result = verified_result("pys1-0123456789abcdef")
    assert "authenticated" not in result.to_report_fields()["exploitation"]
    signed_in = replace(result, attempts=[AttemptRecord(strategy="native:query", status=401),
                                          AttemptRecord(strategy="native:query", status=200, effect_observed=True,
                                                        authenticated=True)])
    assert signed_in.to_report_fields()["exploitation"]["authenticated"] is True
    # a session used only by an attempt that proved nothing does not count
    probing = replace(result, attempts=[AttemptRecord(strategy="native:query", status=403, authenticated=True),
                                        AttemptRecord(strategy="native:query", status=200, effect_observed=True)])
    assert "authenticated" not in probing.to_report_fields()["exploitation"]
    assert AttemptRecord.from_dict(signed_in.attempts[1].to_dict()).authenticated is True


def test_out_of_band_callback_and_visible_system_file_explain_their_output():
    callback = verified_result("pys1-0123456789abcdef")
    callback.oracle.kind = "http-callback"
    fields = callback.to_report_fields()
    assert fields["exploitation"]["how"].startswith("the isolated marker service received CANARY `tok`")
    assert "the same request executed the planned sink `app.py:12` (`os.system`)" in fields["poc"]["evidence"]
    assert "controller-injected runtime marker" in fields["poc"]["evidence"]
    assert "out of band" in fields["poc"]["evidence"]

    system = verified_result("pys1-0123456789abcdef")
    system.oracle.kind = "distinctive-system"
    system.oracle.data = {"target": "/etc/passwd"}
    system.sink_observation.carries_canary = False
    system.controls.insert(1, ControlResult(name="negative-substitution", kind="negative", passed=True,
                                            effect_observed=False, status=404))
    fields = system.to_report_fields()
    assert fields["exploitation"]["outcome"] == "verified"
    assert "HTTP output below contains data read from /etc/passwd" in fields["poc"]["evidence"]


def test_only_refused_responses_contribute_an_excerpt_without_control_characters():
    refused = HttpResult(status=500, body=b"Traceback\x1b[31m (most recent call last):\n  KeyError: 'DB_HOST'" + b"x" * 500)
    text = _error_excerpt(refused)
    assert text.startswith("Traceback") and "\x1b" not in text and len(text) <= 240
    assert _error_excerpt(HttpResult(status=200, body=b"fine")) == ""
    assert _error_excerpt(HttpResult(status=0, error="timed out")) == ""


def test_the_poc_transcript_contains_observed_output_but_not_sensitive_response_headers():
    response = HttpResult(
        status=200,
        body=b'{"stdout":"uid=1000(pyspector) gid=1000(pyspector)"}\n',
        headers={"content-type": "application/json", "set-cookie": "session=secret"},
        header_list=[("Content-Type", "application/json"), ("Set-Cookie", "session=secret")],
    )
    stdout, stderr, exit_code = _http_transcript(response)
    assert stdout.startswith("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n")
    assert "uid=1000(pyspector)" in stdout and "secret" not in stdout
    assert stderr == "" and exit_code == 0
    assert _http_transcript(HttpResult(status=0, error="connection refused")) == ("", "connection refused", 1)


def test_the_online_pass_counts_statuses_and_sink_hits_of_not_reproduced_attempts():
    d1, d2 = make_descriptor("pys1-%016x" % 1), make_descriptor("pys1-%016x" % 2)
    not_reproduced = VerificationResult(finding_id=d1.finding_id, outcome="not-reproduced", attempts=list(ATTEMPTS))
    from pyspector.verify.pipeline import PipelineResult

    pr = PipelineResult(descriptors=[d1, d2], fixes={}, meta={"timing": {}, "runtimes_used": ["docker"]},
                        verification={d1.finding_id: not_reproduced, d2.finding_id: verified_result(d2.finding_id)})
    r = P.RepoResult(repo="o/r")
    P.summarize_pipeline(r, pr, pre_s=0.0)
    assert r.attempt_statuses == {"200": 1, "422": 1, "error": 1}
    assert (r.attempts_sink_reached, r.attempts_canary_at_sink) == (1, 1)
    fields = r.to_event_fields()
    assert fields["attempt_statuses"] == {"200": 1, "422": 1, "error": 1} and fields["attempts_canary_at_sink"] == 1
    assert P.RepoResult.from_dict(r.to_dict()).attempt_statuses == r.attempt_statuses


def test_the_dashboard_says_where_the_attempts_were_refused():
    s = DashboardState()
    s.apply({"event": "repo.end", "ts": 1.0, "repo": "o/a", "lane": "ai", "outcome": "done",
             "attempt_statuses": {"422": 7, "500": 2}, "attempts_sink_reached": 3, "attempts_canary_at_sink": 1})
    s.apply({"event": "repo.end", "ts": 2.0, "repo": "o/b", "lane": "deterministic", "outcome": "done",
             "attempt_statuses": {"422": 1}, "attempts_sink_reached": 0, "attempts_canary_at_sink": 0})
    line = next(l for l in s.improvement_lines() if l.startswith("not reproduced"))
    assert line == "not reproduced: 10 attempts (422 ×8, 500 ×2); sink reached 3, with the payload 1"
