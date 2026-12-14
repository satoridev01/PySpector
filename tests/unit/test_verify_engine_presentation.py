"""The engine's presentation step: after a proof it replays the application's documented use of the input as a
legitimate control whose *response* the fix proof must preserve, and runs the verifier's harmless demonstration.
Neither can change the verdict."""
from __future__ import annotations

import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import List

from pyspector.findings.model import InputSpec
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.models import (
    ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec, SinkTarget, VerificationResult)
from pyspector.verify.sandbox.base import HttpResult


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")


class FakeRunning:
    """Answers form posts with a page that shows what the app computed; ``unstable`` adds a changing nonce."""

    base_url = "http://app:8000"

    def __init__(self, answer, unstable: bool = False) -> None:
        self.answer, self.unstable, self.sent = answer, unstable, []
        self.files = {}

    def request(self, spec: RequestSpec) -> HttpResult:
        self.sent.append(spec)
        value = (spec.form or {}).get("expr", [""])[0]
        nonce = "nonce-%s" % ("abcdefghij"[len(self.sent) % 10] * 6) if self.unstable else ""
        body = "<html><pre>%s</pre>%s</html>" % (self.answer(value), nonce)
        return HttpResult(status=200, headers={"content-type": "text/html"}, body=body.encode())

    def read_file(self, path: str):
        return self.files.get(path)


def _setup(tmp_path: Path):
    write(tmp_path, "app.py", '''
        from flask import Flask, render_template, request
        app = Flask(__name__)

        @app.route("/calc", methods=["GET", "POST"])
        def calc():
            return render_template("calc.html", result=eval(request.form.get("expr", "")))
        ''')
    write(tmp_path, "templates/calc.html", '<input name="expr" placeholder="e.g., 7*7">\n')
    engine = VerificationEngine(tmp_path)
    descriptor = SimpleNamespace(required_inputs=[InputSpec(name="expr", location="form", role="tainted",
                                                            required=True)])
    route = SimpleNamespace(path="/calc", file="app.py", line=4, end_line=6)
    app = SimpleNamespace(app_dir=".")
    legit = ControlSpec(name="legitimate", kind="legitimate",
                        request=RequestSpec(method="POST", path="/calc", form={"expr": ["2"]}, encoding="form"))
    plan = ExploitPlan(plan_id="p", finding_id="f", family="code-injection", verifier="code", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=6, call="eval"),
                       request=RequestSpec(method="POST", path="/calc", form={"expr": ["('pysT' and 3*4)"]},
                                           encoding="form"),
                       oracle=OracleSpec(kind="response-contains", params={"tokens": ["pysT"], "product": 12,
                                                                            "operands": [3, 4]}),
                       controls=[legit])
    result = VerificationResult(finding_id="f", outcome="verified", plan=plan,
                                oracle=OracleEvidence(kind="response-contains", observed=True, detail="seen"))
    return engine, descriptor, route, app, plan, result


def test_the_documented_use_joins_the_plan_as_a_response_compared_control(tmp_path):
    engine, descriptor, route, app, plan, result = _setup(tmp_path)
    running = FakeRunning(lambda v: str(eval(v)) if v else "")
    shown = engine._documented_control(descriptor, app, route, plan, result, running)
    assert shown["value"] == "7*7" and shown["source"] == "templates/calc.html:1" and shown["status"] == 200
    added = [c for c in plan.controls if c.name == "documented"]
    assert len(added) == 1 and added[0].compare_response and added[0].request.form == {"expr": ["7*7"]}
    assert added[0].expect_status == [200]
    control = [c for c in result.controls if c.name == "documented"][0]
    assert control.passed and control.fingerprint
    assert [s.form["expr"][0] for s in running.sent] == ["7*7", "7*7"]       # replayed twice: stable


def test_an_unstable_or_failing_documented_use_is_not_used(tmp_path):
    engine, descriptor, route, app, plan, result = _setup(tmp_path)
    assert engine._documented_control(descriptor, app, route, plan, result,
                                      FakeRunning(lambda v: "x", unstable=True)) is None
    assert [c.name for c in plan.controls] == ["legitimate"]

    class Failing(FakeRunning):
        def request(self, spec):
            return HttpResult(status=500, headers={}, body=b"boom")

    assert engine._documented_control(descriptor, app, route, plan, result, Failing(lambda v: "")) is None


def test_a_control_that_compares_its_response_gets_a_fingerprint(tmp_path):
    engine, _descriptor, _route, _app, plan, _result = _setup(tmp_path)
    verifier = SimpleNamespace(legitimate_response_stable=False, evaluate=None)
    running = FakeRunning(lambda v: "49")
    plain = engine._run_control(verifier, plan, plan.controls[0], running, factory=None)
    compared = engine._run_control(verifier, plan, ControlSpec(
        name="documented", kind="legitimate", request=plan.controls[0].request, compare_response=True),
        running, factory=None)
    assert plain.fingerprint is None and compared.fingerprint and compared.passed


def test_a_compared_control_that_echoes_its_replays_canary_keeps_one_fingerprint(tmp_path):
    # the fix proof replays the plan before and after the fix, each time with canaries of its own; the fixture app
    # answers ``value: <the seeded attribute>``, so the documented control's response carries the canary
    engine, _descriptor, _route, _app, plan, _result = _setup(tmp_path)
    verifier = SimpleNamespace(legitimate_response_stable=False, evaluate=None)
    control = ControlSpec(name="documented", kind="legitimate", request=plan.controls[0].request,
                          compare_response=True)
    prints = []
    for canary in ("pys3fa2c9e1b7d5a0c4", "pysa1b2c3d4e5f6a7b8"):          # one replay's canary each
        running = FakeRunning(lambda v, canary=canary: "value: %s" % canary)
        prints.append(engine._run_control(verifier, plan, control, running, SimpleNamespace(issued=[canary]))
                      .fingerprint)
    assert prints[0] and prints[0] == prints[1]
    other = FakeRunning(lambda v: "value: n/a")
    assert engine._run_control(verifier, plan, control, other, SimpleNamespace(issued=[])).fingerprint != prints[0]


def test_the_demonstration_is_attached_only_when_it_shows_the_identity(tmp_path):
    engine, _descriptor, _route, _app, plan, _result = _setup(tmp_path)
    demo_value = "('pysT' and __import__('os').popen('id').read())"
    verifier = SimpleNamespace(demonstration=lambda p: {"replace": [("('pysT' and 3*4)", demo_value)],
                                                        "expect": "uid=", "what": "id in the same slot"})
    shows = FakeRunning(lambda v: "uid=10001(app) gid=10001(app)" if "popen" in v else "12")
    demo = engine._demonstrate(verifier, plan, shows, "http://app:8000")
    assert demo["what"] == "id in the same slot" and "uid=10001(app)" in demo["output"]
    assert "popen" in demo["command"] and shows.sent[-1].form["expr"] == [demo_value]
    silent = FakeRunning(lambda v: "nothing")
    assert engine._demonstrate(verifier, plan, silent, "http://app:8000") is None
    assert plan.request.form["expr"] == ["('pysT' and 3*4)"]                  # the verified plan is untouched


def test_the_code_verifier_plans_a_demonstration_in_the_same_slot(tmp_path):
    from pyspector.verify.families.code import CodeVerifier
    from test_verify_families_code import fixture, make_descriptor, plan_ctx

    root = fixture(tmp_path, "code_eval_calc")
    descriptor = make_descriptor(root, "app.py", "result = eval(expr)", call="eval", source_name="expr",
                                 route_path="/calc")
    plans: List[ExploitPlan] = CodeVerifier().build_plans(plan_ctx(root, descriptor))
    arithmetic = next(p for p in plans if p.oracle.params.get("product") is not None)
    spec = CodeVerifier().demonstration(arithmetic)
    old, new = spec["replace"][0]
    assert old == arithmetic.oracle.params["value"] and "popen" in new and spec["expect"] == "uid="
    assert "only code evaluation turns it into %s" % arithmetic.oracle.params["product"] in \
        CodeVerifier().explain(arithmetic)


def test_a_callback_proof_records_what_the_isolated_oracle_received(tmp_path):
    engine, descriptor, route, app, plan, result = _setup(tmp_path)
    plan.oracle = OracleSpec(kind="http-callback", params={"tokens": ["pysT"]})
    result.oracle = OracleEvidence(kind="http-callback", observed=True, detail="1 callback")

    class Calling(FakeRunning):
        def oracle_hits(self, token=None):
            hits = [{"token": "pysT", "method": "GET", "path": "/cb/pysT", "query": "", "remote": "172.18.0.3",
                     "headers": {"user-agent": "Python-urllib/3.9"}},
                    {"token": "other", "method": "GET", "path": "/cb/other", "remote": "172.18.0.9", "headers": {}}]
            return [h for h in hits if token is None or h["token"] == token]

    engine._present(SimpleNamespace(), descriptor, app, route, plan, result, Calling(lambda v: "49"))
    assert result.presentation["oracle_log"] == [{"method": "GET", "path": "/cb/pysT", "from": "172.18.0.3",
                                                  "user_agent": "Python-urllib/3.9"}]
    assert "public_callback" not in result.presentation                   # the collaborator is opt-in
    assert not [n for n in result.presentation.get("notes", []) if n.startswith("oracle log")]


CALLBACK = "0123456789abcdef0123456789abcdef.callback.satori.ci"


def test_a_callback_proof_is_mirrored_to_the_satori_host_its_payload_named(tmp_path, monkeypatch):
    from pyspector.verify import presentation

    engine, descriptor, route, app, plan, result = _setup(tmp_path)
    plan.oracle = OracleSpec(kind="http-callback", params={"tokens": ["pysT"], "oracle_url": "http://%s:9000" % CALLBACK})
    result.oracle = OracleEvidence(kind="http-callback", observed=True, detail="1 callback")
    relayed = []

    def relay(hit, token, host=None, opener=None, what="the hit was mirrored to"):
        relayed.append((hit["path"], token, host, what))
        return {"url": "https://%s%s" % (host, hit["path"]), "relayed": True, "confirmed": True, "what": what}

    monkeypatch.setattr(presentation, "relay_public_callback", relay)

    class Calling(FakeRunning):
        def oracle_hits(self, token=None):
            return [{"token": "pysT", "method": "GET", "path": "/cb/pysT", "remote": "172.18.0.3",
                     "headers": {"user-agent": "python-requests/2.32", "host": CALLBACK + ":9000"}}]

    engine._present(SimpleNamespace(), descriptor, app, route, plan, result, Calling(lambda v: "49"))
    assert relayed == [("/cb/pysT", "pysT", CALLBACK, "the hit was mirrored to")]
    assert result.presentation["public_callback"]["url"] == "https://%s/cb/pysT" % CALLBACK


def test_a_redirect_to_the_satori_host_is_opened_there_as_a_victims_browser_would(tmp_path, monkeypatch):
    from pyspector.verify import presentation

    engine, descriptor, route, app, plan, result = _setup(tmp_path)
    plan.oracle = OracleSpec(kind="redirect-location", params={"tokens": ["pysT"], "target_netloc": CALLBACK + ":9000"})
    result.oracle = OracleEvidence(kind="redirect-location", observed=True, detail="seen",
                                   data={"location": "http://%s:9000/r/pysT" % CALLBACK, "status": 302})
    relayed = []

    def relay(hit, token, host=None, opener=None, what="the hit was mirrored to"):
        relayed.append((hit["path"], token, host, what))
        return {"url": "https://%s%s" % (host, hit["path"]), "relayed": True, "confirmed": True, "what": what}

    monkeypatch.setattr(presentation, "relay_public_callback", relay)
    engine._present(SimpleNamespace(), descriptor, app, route, plan, result, FakeRunning(lambda v: "49"))
    assert relayed == [("/r/pysT", "pysT", CALLBACK, "the redirect target was opened at")]
    # a redirect to the private oracle name is not mirrored anywhere
    relayed.clear()
    plan.oracle = OracleSpec(kind="redirect-location", params={"tokens": ["pysT"], "target_netloc": "oracle:9000"})
    result.oracle = OracleEvidence(kind="redirect-location", observed=True, detail="seen",
                                   data={"location": "http://oracle:9000/r/pysT", "status": 302})
    result.presentation = None
    engine._present(SimpleNamespace(), descriptor, app, route, plan, result, FakeRunning(lambda v: "49"))
    assert relayed == [] and "public_callback" not in (result.presentation or {})


def test_a_replay_names_the_oracle_as_the_sandbox_that_replays_it(tmp_path):
    """A plan made where the oracle answered as one registered callback host is replayed (the fix proof) in a
    sandbox whose oracle has another name: every spelling of the old one follows, the bare authority included."""
    from pyspector.verify.oracle.canary import CanaryFactory

    other = "f" * 32 + ".callback.satori.ci"
    request = RequestSpec(method="POST", path="/fetch", encoding="form",
                          form={"url": ["http://%s:9000/cb/pysT" % CALLBACK], "host": ["%s:9000/cb/pysT" % CALLBACK]})
    plan = ExploitPlan(plan_id="p", finding_id="f", family="ssrf", verifier="ssrf", framework="flask",
                       sink=SinkTarget(sink_id="s", file="app.py", line=6, call="requests.get"), request=request,
                       oracle=OracleSpec(kind="http-callback",
                                         params={"tokens": ["pysT"], "oracle_url": "http://%s:9000" % CALLBACK}))
    running = SimpleNamespace(canary_dir="/c", oracle_url="http://%s:9000" % other)
    rebound = VerificationEngine._rebind_canaries(None, plan, CanaryFactory(seed=7), running)
    assert CALLBACK not in str(rebound.to_dict())
    assert rebound.request.form["url"][0].startswith("http://%s:9000/cb/" % other)
    assert rebound.request.form["host"][0].startswith("%s:9000/cb/" % other)
    redirect = ExploitPlan(plan_id="r", finding_id="f", family="open-redirect", verifier="redirect", framework="flask",
                           sink=SinkTarget(sink_id="s", file="app.py", line=6, call="redirect"),
                           request=RequestSpec(method="GET", path="/go", query={"next": ["http://oracle:9000/r/pysR"]}),
                           oracle=OracleSpec(kind="redirect-location",
                                             params={"tokens": ["pysR"], "target_netloc": "oracle:9000"}))
    moved = VerificationEngine._rebind_canaries(None, redirect, CanaryFactory(seed=8), running)
    assert moved.oracle.params["target_netloc"] == "%s:9000" % other
    assert moved.request.query["next"][0].startswith("http://%s:9000/r/" % other)
