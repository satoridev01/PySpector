"""The evidence standard (``pyspector.verify.presentation``): what a verified proof shows a reader - the payload in
words, the effect bound to the run, the negative control beside it, a harmless demonstration, the application's
documented use of the input - and transcripts cut around the evidence instead of at their start."""
from __future__ import annotations

import base64
import json
import pickle
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from pyspector.verify import presentation as P
from pyspector.verify.models import (
    ControlResult, ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, Reproduction, RequestSpec, SinkTarget,
    VerificationResult)


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def plan(kind: str, params: dict, request: RequestSpec, controls=()) -> ExploitPlan:
    return ExploitPlan(plan_id="p1", finding_id="f1", family="x", verifier="x", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=3, call="eval"), request=request,
                       oracle=OracleSpec(kind=kind, params=params), controls=list(controls))


# --------------------------------------------------------------------------------------------
# transcripts keep the evidence
# --------------------------------------------------------------------------------------------

def test_a_short_transcript_is_kept_whole():
    text = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
    assert P.transcript_excerpt(text, ["hello"]) == text


def test_a_long_transcript_keeps_the_headers_and_the_window_around_the_evidence():
    body = "<p>%s</p>\n<pre>root:x:0:0:root:/root:/bin/bash</pre>\n%s" % ("x" * 3000, "y" * 3000)
    text = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + body
    cut = P.transcript_excerpt(text, ["root:x:0:0:root:"])
    assert len(cut) <= P.TRANSCRIPT_LIMIT + 200
    assert cut.startswith("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n")
    assert "root:x:0:0:root:/root:/bin/bash" in cut
    assert "characters omitted" in cut


def test_without_evidence_in_the_body_the_start_of_the_body_is_kept():
    text = "HTTP/1.1 200 OK\r\n\r\n" + "a" * 5000
    cut = P.transcript_excerpt(text, ["absent-marker"])
    assert cut.startswith("HTTP/1.1 200 OK\r\n\r\naaa") and "characters omitted" in cut


def test_markers_put_the_specific_evidence_first():
    result = SimpleNamespace(plan=plan("response-contains", {"tokens": ["pysTOKEN"], "product": 1193359},
                                       RequestSpec()), oracle=OracleEvidence(kind="response-contains", observed=True,
                                                                             detail="", data={}))
    assert P.markers_for(result)[:3] == ["1193359", "uid=", "pysTOKEN"]


# --------------------------------------------------------------------------------------------
# the payload in words
# --------------------------------------------------------------------------------------------

class _Gadget:
    def __reduce__(self):
        import os
        return (os.system, ("echo pysTOKEN $(id) > /canary/pysTOKEN_deser.txt",))


def test_a_pickle_is_described_by_the_call_it_makes_without_being_loaded():
    wire = base64.b64encode(pickle.dumps(_Gadget())).decode("ascii")
    described = P.describe_pickle(wire)
    assert described.endswith(".system('echo pysTOKEN $(id) > /canary/pysTOKEN_deser.txt')")
    assert P.describe_pickle("not base64!") is None
    assert P.describe_pickle(base64.b64encode(b"plain bytes").decode()) is None


def test_the_generic_explanation_names_the_field_and_its_value():
    request = RequestSpec(method="POST", path="/lookup", form={"host": ["localhost ; id"], "other": ["1"]},
                          encoding="form")
    p = plan("canary-file", {"tokens": ["pysT"]}, request)
    descriptor = SimpleNamespace(required_inputs=[SimpleNamespace(name="host", role="tainted")])
    assert P.explain_payload(object(), p, descriptor) == "the form field `host` is set to `localhost ; id`"


def test_a_verifier_explanation_wins_and_a_pickle_field_is_decoded():
    wire = base64.b64encode(pickle.dumps(_Gadget())).decode("ascii")
    p = plan("canary-file", {"tokens": ["pysTOKEN"]}, RequestSpec(cookies={"session": wire}))
    assert "calls posix.system(" in P.explain_payload(object(), p) or "calls nt.system(" in P.explain_payload(object(), p)
    verifier = SimpleNamespace(explain=lambda _plan: "custom words")
    assert P.explain_payload(verifier, p) == "custom words"
    assert P.field_carrying(p.request, wire) == ("cookie", "session")


# --------------------------------------------------------------------------------------------
# the observed effect and the negative control
# --------------------------------------------------------------------------------------------

def _result(kind: str, params: dict, data=None, stdout="", controls=()):
    request = RequestSpec(method="POST", path="/x", form={"v": ["pysT"]}, encoding="form")
    negative = ControlSpec(name="negative", kind="negative",
                           request=RequestSpec(method="POST", path="/x", form={"v": ["benign"]}, encoding="form"))
    return VerificationResult(
        finding_id="f", outcome="verified", plan=plan(kind, params, request, [negative]),
        oracle=OracleEvidence(kind=kind, observed=True, detail="seen", data=dict(data or {})),
        reproduction=Reproduction(requests=[request], stdout=stdout), controls=list(controls))


def test_the_report_names_the_route_a_path_payload_was_sent_to():
    request = RequestSpec(path="/api/story//tmp/c/pys7e3005ddc4eabb21_secret", encoding="path",
                          route="/api/story/{story_id}")
    result = VerificationResult(
        finding_id="f", outcome="verified", plan=plan("canary-file", {"tokens": ["pys7e3005ddc4eabb21"],
                                                                     "canary_dir": "/tmp/c"}, request),
        oracle=OracleEvidence(kind="canary-file", observed=True, detail="seen", data={}),
        reproduction=Reproduction(requests=[request], stdout=""))
    shown = result.to_report_fields()["exploitation"]["plan"]
    assert shown["path"] == "/api/story/<canary-dir>/pys7e3005ddc4eabb21_secret"
    assert shown["route"] == "/api/story/{story_id}"


def test_observed_effects_are_spelled_out_per_oracle():
    canary = _result("canary-file", {"tokens": ["pysT"], "marker_path": "/canary/pysT_cmd.txt"})
    assert P.observed_effect(canary, "pysT uid=10001(app)\n") == (
        "the sandbox file /canary/pysT_cmd.txt was created by this request and contains:\npysT uid=10001(app)")
    arithmetic = _result("response-contains", {"tokens": ["pysT"], "product": 1193359, "operands": [1229, 971]})
    assert "1193359, the value of 1229*971" in P.observed_effect(arithmetic)
    passwd = _result("distinctive-system", {"tokens": ["pysT"]}, {"target": "/etc/passwd"},
                     stdout="HTTP/1.1 200 OK\r\n\r\n<pre>root:x:0:0:root:/root:/bin/bash\napp:x:10001:10001::/:/sbin/nologin</pre>")
    assert "app:x:10001:10001" in P.observed_effect(passwd) and "/etc/passwd" in P.observed_effect(passwd)
    callback = _result("http-callback", {"tokens": ["pysT"]})
    assert "received a request carrying pysT" in P.observed_effect(callback)


def test_the_negative_control_is_shown_with_what_did_not_happen():
    result = _result("canary-file", {"tokens": ["pysT"]}, controls=[
        ControlResult(name="negative", kind="negative", passed=True, effect_observed=False, status=200,
                      detail="marker absent")])
    summary = P.negative_summary(result, "http://app:8000")
    assert summary["command"].startswith("curl ") and "benign" in summary["command"]
    assert summary["observed"] == "HTTP 200; no effect (marker absent)"


# --------------------------------------------------------------------------------------------
# the application's documented use of an input
# --------------------------------------------------------------------------------------------

def _route(path: str, rel: str, line: int, end: int):
    return SimpleNamespace(path=path, file=rel, line=line, end_line=end)


def test_documented_examples_come_from_the_app_itself_strongest_first(tmp_path):
    write(tmp_path, "app.py", '''
        from flask import Flask, render_template, request
        app = Flask(__name__)

        @app.route("/calc", methods=["GET", "POST"])
        def calc():
            expression = request.form.get("expr", "0")
            return render_template("calc.html", result=expression)
        ''')
    write(tmp_path, "templates/calc.html", '''
        <form method="post"><input type="text" name="expr" placeholder="e.g., 7*7">
        <input type="hidden" name="expr" value="{{ last }}"></form>
        ''')
    write(tmp_path, "tests/test_calc.py", '''
        def test_sum(client):
            client.post("/calc", data={"expr": "2+3"})
        ''')
    app = SimpleNamespace(app_dir=".")
    examples = P.documented_examples(tmp_path, app, _route("/calc", "app.py", 4, 7), "expr", "form")
    assert examples == [("2+3", "tests/test_calc.py:2"), ("7*7", "templates/calc.html:1"), ("0", "app.py:6")]


def test_attack_shaped_values_and_attack_tests_are_never_documented_use(tmp_path):
    write(tmp_path, "app.py", '''
        from flask import Flask, request
        app = Flask(__name__)

        @app.route("/files")
        def files():
            return open("files/" + request.args.get("name", "../outside.txt")).read()
        ''')
    write(tmp_path, "tests/test_payloads.py", '''
        def test_reads(client):
            client.get("/files", query_string={"name": "notes.txt"})
        ''')
    write(tmp_path, "tests/test_files.py", '''
        def test_traversal_is_possible(client):
            client.get("/files", query_string={"name": "report.txt"})

        def test_listing(client):
            client.get("/files", query_string={"name": "../secret.txt"})

        def test_download(client):
            client.get("/files", query_string={"name": "readme.txt"})
        ''')
    examples = P.documented_examples(tmp_path, SimpleNamespace(app_dir="."), _route("/files", "app.py", 4, 6), "name",
                                     "query")
    # the attack tests (by file or function name) and the payload-shaped values (a test's, the default) are out
    assert examples == [("readme.txt", "tests/test_files.py:8")]


@pytest.mark.parametrize("value,attack", [
    ("../secret.txt", True), ("/etc/passwd", True), ("localhost ; id", True), ("' OR '1'='1", True),
    ("{{7*7}}", True), ("http://127.0.0.1:8000/", True), ("<script>x</script>", True),
    ("7*7", False), ("google.com", False), ("blogs/blog1.txt", False), ("http://example.com/a.png", False),
])
def test_attack_shaped_values(value, attack):
    assert P.is_attack_shaped(value) is attack


@pytest.mark.parametrize("placeholder,expected", [
    ("e.g., 7*7", "7*7"),
    ("Enter domain (e.g., google.com)", "google.com"),
    ("https://example.com/feed.xml", "https://example.com/feed.xml"),
    ("Example: notes.txt", "notes.txt"),
    ("Enter an expression", None),
    ("Search...", None),
])
def test_placeholder_examples(placeholder, expected):
    assert P._clean_example(placeholder) == expected


def test_a_value_is_replaced_only_where_the_request_carries_the_input():
    form = RequestSpec(method="POST", path="/c", form={"expr": ["2"]}, encoding="form")
    assert P.with_input_value(form, "expr", "form", "7*7").form == {"expr": ["7*7"]}
    assert form.form == {"expr": ["2"]}                                   # the original is untouched
    query = RequestSpec(path="/c", query={"q": ["a"]})
    assert P.with_input_value(query, "q", "query", "b").query == {"q": ["b"]}
    body = RequestSpec(method="POST", path="/c", json={"name": "a"}, encoding="json")
    assert P.with_input_value(body, "name", "json", "b").json == {"name": "b"}
    assert P.with_input_value(form, "missing", "form", "x") is None


# --------------------------------------------------------------------------------------------
# the optional public reference (Satori's callback collaborator)
# --------------------------------------------------------------------------------------------

CB_TOKEN = "0123456789abcdef0123456789abcdef"
CB_HOST = CB_TOKEN + ".callback.satori.ci"


class _Response:
    def __init__(self, status=200, body=b""):
        self.status, self._body = status, body

    def read(self, *_size):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_only_the_satori_callback_service_is_ever_configured(monkeypatch):
    monkeypatch.delenv("PYSPECTOR_VERIFY_CALLBACK_URL", raising=False)
    assert P.callback_host() is None
    for bad in ("http://%s" % CB_HOST, "https://evil.example/", "https://%s.evil" % CB_HOST,
                "https://abc123.callback.satori.ci", "https://%s/path" % CB_HOST):
        monkeypatch.setenv("PYSPECTOR_VERIFY_CALLBACK_URL", bad)
        assert P.callback_host() is None, bad
    monkeypatch.setenv("PYSPECTOR_VERIFY_CALLBACK_URL", "https://%s" % CB_HOST)
    assert P.callback_host() == CB_HOST


def test_a_verified_hit_is_mirrored_to_the_payloads_callback_and_confirmed_by_its_canary():
    """As JSSpector's relay: the request goes to the registered host the payload named, from the verifier's machine,
    with the metadata Satori keeps; the registered token's canary in the answer confirms the callback recorded it."""
    sent = []

    def opener(request):
        sent.append((request.full_url, {k.lower(): v for k, v in request.header_items()}))
        return _Response(200, ("SATORI_CANARY_%s\n" % CB_TOKEN).encode())

    out = P.relay_public_callback({"path": "/cb/pysT", "method": "POST", "user_agent": "python-requests/2.32"},
                                  "pysT", CB_HOST, opener=opener)
    assert out == {"url": "https://%s/cb/pysT" % CB_HOST, "relayed": True, "confirmed": True,
                   "what": "the hit was mirrored to"}
    url, headers = sent[0]
    assert url == "https://%s/cb/pysT" % CB_HOST
    assert headers["x-satori-callback-relay"] == "isolated-target"
    assert headers["x-satori-original-method"] == "POST" and headers["user-agent"] == "python-requests/2.32"
    # the deployed service spells it ``CANARY <token>``
    deployed = P.relay_public_callback({"path": "/cb/pysT"}, "pysT", CB_HOST,
                                       opener=lambda _r: _Response(200, ("CANARY %s\n" % CB_TOKEN).encode()))
    assert deployed["confirmed"] is True
    # an answer without the registered canary (an expired token answers 404) is not a confirmation
    unconfirmed = P.relay_public_callback({"path": "/cb/pysT"}, "pysT", CB_HOST,
                                          opener=lambda _r: _Response(200, b"unknown or expired token"))
    assert unconfirmed["relayed"] is True and unconfirmed["confirmed"] is False
    # a hit that does not carry the token, or a host that is not Satori's callback service, is never relayed
    assert P.relay_public_callback({"path": "/cb/other"}, "pysT", CB_HOST, opener=opener) is None
    assert P.relay_public_callback({"path": "/cb/pysT"}, "pysT", "oracle", opener=opener) is None
    assert len(sent) == 1


def test_a_relay_failure_is_reported_not_raised():
    def broken(_request):
        raise OSError("network down")

    out = P.relay_public_callback({"path": "/cb/pysT"}, "pysT", CB_HOST, opener=broken)
    assert out["relayed"] is False and out["confirmed"] is False and out["error"] == "OSError"


# --------------------------------------------------------------------------------------------
# the report carries the evidence standard
# --------------------------------------------------------------------------------------------

def test_the_poc_shows_the_evidence_and_satori_gets_the_excerpt(tmp_path):
    from pyspector.satori_format import satori_findings

    long_body = "<p>%s</p><pre>1193359</pre>%s" % ("x" * 3000, "y" * 3000)
    result = _result("response-contains", {"tokens": ["pysT"], "product": 1193359, "operands": [1229, 971]},
                     stdout="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + long_body,
                     controls=[ControlResult(name="negative", kind="negative", passed=True, effect_observed=False,
                                             status=200, detail="product absent")])
    result.sink_observation = __import__("pyspector.verify.models", fromlist=["ProbeObservation"]).ProbeObservation(
        sink_id="s", file="app.py", line=3, call="eval", matched_planned_sink=True, carries_canary=True)
    result.presentation = {"payload": "the form field `v` carries `('pysT' and 1229*971)`",
                           "observed": "the response contains 1193359, the value of 1229*971",
                           "negative_control": {"command": "curl ...", "observed": "HTTP 200; no effect"},
                           "demonstration": {"what": "the same slot evaluates id", "command": "curl ...",
                                             "output": "<pre>uid=10001(app) gid=10001(app)</pre>"},
                           "documented_usage": {"value": "7*7", "source": "templates/calc.html:1", "status": 200}}
    poc = result.to_report_fields()["poc"]
    assert "1193359" in poc["stdout"] and len(poc["stdout"]) < len(poc["stdout_full"])
    # the demonstration leads the output: Satori keeps only the start of the evidence text
    assert poc["stdout"].startswith("== demonstration: the same slot evaluates id ==\nuid=10001(app) gid=10001(app)\n"
                                    "== HTTP response to the exploit request ==\nHTTP/1.1 200 OK")
    for needle in ("Payload: the form field", "Observed: the response contains 1193359",
                   "Negative control (the same request with a benign value): HTTP 200; no effect",
                   "Demonstration (the same slot evaluates id): uid=10001(app) gid=10001(app)",
                   "Documented use: '7*7' (templates/calc.html:1) answers HTTP 200"):
        assert needle in poc["evidence"], needle
    issue = {"rule_id": "PY001", "family": "code-injection", "file_path": "app.py", "line_number": 3,
             "exploitation": {"outcome": "verified"}, "poc": poc}
    sent = satori_findings({"issues": [issue]})[0]["poc"]
    assert "stdout_full" not in sent and sent["stdout"] == poc["stdout"]
    result.presentation["public_callback"] = {"url": "https://abc123.callback.satori.ci/cb/pysT", "relayed": True,
                                              "confirmed": True}
    assert ("External reference: the hit was mirrored to https://abc123.callback.satori.ci/cb/pysT (recorded by "
            "Satori)") in result.to_report_fields()["poc"]["evidence"]


@pytest.mark.parametrize("text,expected", [
    ("<pre>uid=10001(app) gid=10001(app) groups=10001(app)\n</pre>", "uid=10001(app) gid=10001(app) groups=10001(app)"),
    ("pysT uid=0(root) gid=0(root) groups=0(root),1(bin)<br>", "uid=0(root) gid=0(root) groups=0(root),1(bin)"),
    ("uid=33(www-data)", "uid=33(www-data)"),
    ("no identity here", ""),
])
def test_the_identity_is_read_out_of_any_markup(text, expected):
    assert P.id_output(text) == expected


def _observed(result):
    from pyspector.verify.models import ProbeObservation

    result.sink_observation = ProbeObservation(sink_id="s", file="app.py", line=3, call="sink",
                                               matched_planned_sink=True, carries_canary=True)
    result.controls.append(ControlResult(name="negative", kind="negative", passed=True, effect_observed=False,
                                         status=200, detail="no effect"))
    return result


def test_an_out_of_band_effect_leads_the_poc_output():
    transcript = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Invalid user data</p>" + "z" * 4000
    canary = _observed(_result("canary-file", {"tokens": ["pysT"], "marker_path": "/canary/pysT_deser.txt"},
                               stdout=transcript))
    canary.presentation = {"canary": {"path": "/canary/pysT_deser.txt",
                                      "content": "pysT uid=10001(app) gid=10001(app) groups=10001(app)\n"}}
    stdout = canary.to_report_fields()["poc"]["stdout"]
    assert stdout.startswith("== effect in the sandbox: /canary/pysT_deser.txt (written by the exploited process) ==\n"
                             "pysT uid=10001(app) gid=10001(app) groups=10001(app)\n" + P.HTTP_SECTION + "\nHTTP/1.1 200 OK")
    assert len(stdout) <= P.TRANSCRIPT_LIMIT + 50                    # still fits a consumer that keeps 2000
    hits = [{"method": "GET", "path": "/cb/pysT", "query": "", "remote": "172.18.0.3",
             "headers": {"user-agent": "Python-urllib/3.9", "host": "oracle:9000"}, "token": "pysT"}]
    callback = _observed(_result("http-callback", {"tokens": ["pysT"]}, stdout="HTTP/1.1 200 OK\r\n\r\nok"))
    callback.presentation = {"oracle_log": P.oracle_log(hits)}
    poc = callback.to_report_fields()["poc"]
    assert poc["stdout"].startswith("== request received by the isolated oracle (sandbox network, no internet access) "
                                    "==\nGET /cb/pysT from 172.18.0.3 (User-Agent: Python-urllib/3.9)\n")
    assert "Oracle log: GET /cb/pysT from 172.18.0.3 (User-Agent: Python-urllib/3.9)" in poc["evidence"]
    in_band = _observed(_result("response-contains", {"tokens": ["pysT"], "product": 12, "operands": [3, 4]},
                                stdout="HTTP/1.1 200 OK\r\n\r\n12"))
    assert in_band.to_report_fields()["poc"]["stdout"].startswith("HTTP/1.1 200 OK")   # the effect is the response


# --------------------------------------------------------------------------------------------
# a published proof names neither the sandbox's oracle nor its application (as JSSpector's)
# --------------------------------------------------------------------------------------------

def _argv(command: str):
    """What ``curl`` would receive from ``command`` in a shell where the reader set ``TARGET_HOST``."""
    import os
    import subprocess

    done = subprocess.run(["bash", "-c", command.replace("curl ", "printf '%s\\n' ", 1)], capture_output=True,
                          text=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TARGET_HOST": "victim.example"})
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


def test_a_published_command_names_target_host_and_callback_host_in_every_quoting_context():
    request = RequestSpec(method="POST", path="/like", query={"url": ["https://example.com/"]},
                          form={"next": ["http://%s:9000/r/pysT" % CB_HOST]},
                          headers={"Origin": "http://app:8000", "X-Note": "it's http://app:8000/z"}, encoding="form")
    public = P.public_command(request.curl("http://app:8000"), "http://app:8000", [CB_HOST + ":9000"])
    assert public.startswith('TARGET_HOST="${TARGET_HOST:-127.0.0.1}"; curl ')
    assert "app:8000" not in public and CB_HOST not in public
    argv = _argv(public)
    assert "http://victim.example:8000/like?url=https%3A%2F%2Fexample.com%2F" in argv
    assert "Origin: http://victim.example:8000" in argv and "X-Note: it's http://victim.example:8000/z" in argv
    assert "next=http://CALLBACK_HOST/r/pysT" in argv
    bare = P.public_command(RequestSpec(path="/x").curl("http://app:8000"), "http://app:8000", ["oracle:9000"])
    assert _argv(bare)[-1] == "http://victim.example:8000/x"


def test_a_request_whose_path_walks_out_of_its_route_reaches_the_route_with_curl():
    """``curl`` squashes ``/../`` out of a URL unless told not to: ``GET /_next/../../etc/passwd`` must not become
    ``GET /etc/passwd``.  The command is run with the real ``curl`` against a server that records the request line."""
    import http.server
    import shutil
    import subprocess
    import threading

    if shutil.which("curl") is None:
        pytest.skip("curl is not installed")
    lines = []

    class Recorder(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the handler's own name
            lines.append(self.requestline)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Recorder)
    thread = threading.Thread(target=server.handle_request)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        walked = RequestSpec(path="/_next/../../etc/passwd").curl(base)
        done = subprocess.run(["bash", "-c", walked], capture_output=True, text=True, timeout=30)
        thread.join(30)
    finally:
        server.server_close()
    assert done.returncode == 0, done.stderr
    assert lines == ["GET /_next/../../etc/passwd HTTP/1.1"]
    assert "--path-as-is" not in RequestSpec(path="/_next/readme.txt").curl(base)


def test_a_quote_in_a_comment_of_a_published_script_leaves_the_target_host_expanded():
    """The Odoo reproduction opens with ``# ... the database's administrator ...``: the apostrophe of a comment quotes
    nothing, so every URL after it still expands ``TARGET_HOST``."""
    import os
    import subprocess

    from pyspector.verify.adapters.odoo import call_kw, login, reproduction_script
    from pyspector.verify.models import ExploitPlan, OracleSpec, SinkTarget

    plan = ExploitPlan(plan_id="p", finding_id="f", family="orm-injection", verifier="orm", framework="odoo",
                       sink=SinkTarget(sink_id="s", file="x.py", line=1, call="_search"),
                       request=call_kw("res.users", "search_count", [[]]), oracle=OracleSpec(kind="k"),
                       setup=[login("db", "admin", "admin"), login("db", "user", "secret")])
    script = reproduction_script("http://app:8069", [], plan)
    assert "database's" in script
    public = P.public_command(script, "http://app:8069", [])
    assert "app:8069" not in public
    done = subprocess.run(["bash", "-c", public.replace("curl ", "printf '%s\\n' ")], capture_output=True, text=True,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TARGET_HOST": "victim.example"})
    assert done.returncode == 0, done.stderr
    urls = [line for line in done.stdout.splitlines() if line.startswith("http")]
    assert len(urls) == 3 and all(u.startswith("http://victim.example:8069/web/") for u in urls)


def test_published_text_replaces_every_spelling_of_the_private_oracle():
    text = ("Location 'http://oracle:9000/r/pysT' points at the oracle host oracle:9000; the form field `u` carries "
            "`http%3A%2F%2Foracle%3A9000%2Fcb%2FpysT`; the app at http://app:8000/x")
    assert P.public_text(text, "http://app:8000", ["oracle:9000"]) == (
        "Location 'http://CALLBACK_HOST/r/pysT' points at the oracle host CALLBACK_HOST; the form field `u` carries "
        "`http%3A%2F%2FCALLBACK_HOST%2Fcb%2FpysT`; the app at http://TARGET_HOST:8000/x")
    named = "GET /cb/pysT Host: %s:9000 (%s)" % (CB_HOST, CB_HOST)
    assert P.public_text(named, "", [CB_HOST + ":9000"]) == "GET /cb/pysT Host: CALLBACK_HOST (CALLBACK_HOST)"


def test_a_published_redirect_proof_names_placeholders_and_the_satori_callback_that_recorded_it():
    """An open redirect was published as ``next=http://oracle:9000/r/pys...`` against ``http://app:8000``: addresses
    that exist only in the sandbox."""
    from pyspector.verify.models import ProbeObservation

    netloc = CB_HOST + ":9000"
    request = RequestSpec(method="POST", path="/like", form={"next": ["http://%s/r/pysT" % netloc]}, encoding="form")
    negative = ControlSpec(name="negative", kind="negative",
                           request=RequestSpec(method="POST", path="/like", form={"next": ["/allowed/pysC"]},
                                               encoding="form"))
    result = VerificationResult(
        finding_id="f", outcome="verified",
        plan=plan("redirect-location", {"tokens": ["pysT"], "target_netloc": netloc}, request, [negative]),
        oracle=OracleEvidence(kind="redirect-location", observed=True,
                              detail="Location 'http://%s/r/pysT' (status 302) points at the oracle host %s"
                              % (netloc, netloc), data={"location": "http://%s/r/pysT" % netloc, "status": 302}),
        reproduction=Reproduction(requests=[request], curl=[request.curl("http://app:8000")], target="http://app:8000",
                                  stdout="HTTP/1.1 302 FOUND\r\nLocation: http://%s/r/pysT\r\n\r\n" % netloc),
        controls=[ControlResult(name="negative", kind="negative", passed=True, effect_observed=False, status=302,
                                detail="Location '/allowed/pysC'")],
        sink_observation=ProbeObservation(sink_id="s", file="app.py", line=3, call="redirect",
                                          matched_planned_sink=True, carries_canary=True))
    result.presentation = {"public_callback": {"url": "https://%s/r/pysT" % CB_HOST, "relayed": True, "confirmed": True,
                                               "what": "the redirect target was opened at"}}
    poc = result.to_report_fields()["poc"]
    published = json.dumps({k: v for k, v in poc.items() if k != "public_callback"})
    assert "oracle:9000" not in published and "//oracle" not in published and "app:8000" not in published
    assert CB_HOST not in published.replace("External reference: the redirect target was opened at https://%s/r/pysT"
                                             % CB_HOST, "")
    assert "Location: http://CALLBACK_HOST/r/pysT" in poc["stdout"]
    assert poc["command"].startswith('TARGET_HOST="${TARGET_HOST:-127.0.0.1}"; curl ')
    assert "next=http://CALLBACK_HOST/r/pysT" in _argv(poc["command"])
    # first, so that a consumer keeping only the start of the evidence (Satori: 500 characters) keeps it
    assert poc["evidence"].startswith("External reference: the redirect target was opened at https://%s/r/pysT "
                                      "(recorded by Satori)\n" % CB_HOST)
    assert poc["public_callback"]["url"] == "https://%s/r/pysT" % CB_HOST
