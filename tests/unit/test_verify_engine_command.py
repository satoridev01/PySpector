"""End-to-end tests for ``VerificationEngine`` with a fake adapter, real ``LocalSandbox`` and real
instrumentation, driving a tiny stdlib HTTP app through the command-injection family verifier."""
from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from pyspector.findings.model import ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location
from pyspector.findings.model import RouteContext, SinkInfo, SourceInfo
from pyspector.verify import engine as engine_module
from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families.base import EvalContext, EvalOutcome, FamilyVerifier, PlanContext
from pyspector.verify.models import (
    ControlResult,
    ControlSpec,
    ExploitPlan,
    OracleEvidence,
    OracleSpec,
    RequestSpec,
)
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.options import VerifyOptions
from pyspector.verify.sandbox.base import HttpResult, LaunchSpec, RunningApp, VerificationCancelled

SERVER_SOURCE = textwrap.dedent(r'''
    import os, shlex, sys
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit, parse_qs

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status=200, body=b"ok"):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            host = q.get("host", [""])[0]
            if u.path == "/health":
                return self._send(200, b"ok")
            if u.path == "/run":
                os.system("ping -c 1 " + host)                        # VULNERABLE
                return self._send(200, b"done")
            if u.path == "/run_safe":
                os.system("ping -c 1 " + shlex.quote(host))           # SANITIZED
                return self._send(200, b"done")
            if u.path == "/run_broken":
                os.system("true")                                     # hardcoded, host never reaches it
                return self._send(500, ("error: " + host).encode())   # reflects payload, always 500
            if u.path == "/run_unreached":
                if self.headers.get("X-Debug") == "yes":
                    os.system("ping -c 1 " + host)                    # only reachable with a header we never send
                return self._send(200, b"done")
            return self._send(404, b"not found")

    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
''')

BROKEN_SOURCE = "import pyspector_no_such_module_xyz\n"


def test_cancelled_engine_does_no_classification_or_sandbox_work(tmp_path):
    engine = VerificationEngine(tmp_path, VerifyOptions(cancelled=lambda: True))
    with pytest.raises(VerificationCancelled):
        engine.verify([])


def write_project(tmp_path: Path, source: str = SERVER_SOURCE) -> Path:
    root = tmp_path / "proj"
    root.mkdir(parents=True)
    (root / "server.py").write_text(source, encoding="utf-8")
    return root


def line_of(source: str, marker: str) -> int:
    for i, line in enumerate(source.split("\n"), 1):
        if marker in line:
            return i
    raise AssertionError("marker not found: %r" % marker)


def make_route(path: str) -> RouteSpec:
    return RouteSpec(path=path, methods=["GET"], handler="do_GET", handler_qualname="H.do_GET",
                     file="server.py", module="server", params=[InputSpec(name="host", location="query",
                                                                          role="tainted", required=True)],
                     body_kind="none", auth_required=False)


def make_descriptor(path: str, line: int, finding_id: str) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id=finding_id, fingerprint="f" * 40, rule_id="SHELL100", family="command-injection",
        sink_family="os-system", classification="causal",
        sink=SinkInfo(call="os.system", location=Location(file="server.py", line=line),
                      argument=ArgumentInfo(index=0, expression="host")),
        verifier="command", file_path="server.py", line_number=line,
        code='os.system("ping -c 1 " + host)', flow_shape="concat", request_encoding="query",
        source=SourceInfo(expression="request.args.get('host')", kind="http-query", name="host"),
        required_inputs=[InputSpec(name="host", location="query", role="tainted", required=True)],
        entry=EntryContext(framework="fake", route=RouteContext(path=path, methods=["GET"], handler="do_GET")),
    )


class FakeAdapter(FrameworkAdapter):
    name = "fake"

    def __init__(self, routes: Dict[str, RouteSpec], health_path: str = "/health") -> None:
        self._routes = routes
        self.health_path = health_path

    def detect(self, project_root: Path) -> Optional[Detection]:
        return Detection(adapter=self.name, confidence=1.0, evidence=["fake"], app_dir=".")

    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        return AppModel(
            framework="fake", project_root=str(project_root), app_dir=".",
            routes=list(self._routes.values()),
            launch=LaunchSpec(command=[sys.executable, "server.py", "{port}"], health_path=self.health_path,
                             health_timeout_s=15),
            health_path=self.health_path,
        )

    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        path = descriptor.entry.route.path if descriptor.entry.route else None
        return self._routes.get(path)

    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        return ["query"]

    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor, value: str,
                      variant: str) -> RequestSpec:
        return RequestSpec(method="GET", path=route.path, query={"host": [value]}, encoding="query")


def make_engine(project_root: Path, routes: Dict[str, RouteSpec], **opt_kwargs) -> VerificationEngine:
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False,
                            oracle_wait_s=2.0, max_attempts=6, limits=_fast_limits(), **opt_kwargs)
    return VerificationEngine(project_root, options, adapters=[FakeAdapter(routes)])


def _fast_limits():
    from pyspector.verify.sandbox.limits import ResourceLimits
    return ResourceLimits(build_timeout_s=30, start_timeout_s=15, request_timeout_s=10)


# --------------------------------------------------------------------------------------------
# positive / negative end-to-end scenarios
# --------------------------------------------------------------------------------------------

def test_vulnerable_app_is_verified_with_passing_controls(tmp_path):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "1" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "verified", r.reason
    assert r.is_verified()
    assert not r.proof_errors()
    assert r.sink_observation is not None
    assert r.sink_observation.matched_planned_sink
    assert r.sink_observation.carries_canary
    assert any(c.kind == "negative" and c.passed for c in r.controls)
    assert any(c.kind == "legitimate" and c.passed for c in r.controls)
    assert r.reproduction is not None and r.reproduction.requests
    assert "id; echo" in r.reproduction.requests[0].query["host"][0]
    poc = r.to_report_fields()["poc"]
    # the out-of-band effect leads the output: the canary file the command wrote, then the HTTP exchange
    effect, section, transcript = poc["stdout"].partition("== HTTP response to the exploit request ==\n")
    assert effect.startswith("== effect in the sandbox: <canary-dir>/") and "uid=" in effect and section
    assert transcript.startswith("HTTP/1.1 200 OK") and transcript.endswith("done")
    assert poc["stderr"] is None and poc["exit_code"] == 0
    assert r.plan is not None and r.plan.verifier == "command"


def test_sanitized_variant_is_not_reproduced(tmp_path):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "SANITIZED")
    routes = {"/run_safe": make_route("/run_safe")}
    d = make_descriptor("/run_safe", line, "pys1-" + "2" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "not-reproduced"
    assert not r.is_verified()
    assert len(r.attempts) > 0


def test_reflected_payload_in_error_page_is_not_verified(tmp_path):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, 'os.system("true")')
    routes = {"/run_broken": make_route("/run_broken")}
    d = make_descriptor("/run_broken", line, "pys1-" + "3" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome != "verified"
    assert not r.is_verified()
    # the app did answer (500s), proving status/body alone were not mistaken for proof
    assert any(a.status == 500 for a in r.attempts)


def test_handler_never_reaching_sink_is_not_verified(tmp_path):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "only reachable")
    routes = {"/run_unreached": make_route("/run_unreached")}
    d = make_descriptor("/run_unreached", line, "pys1-" + "4" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "not-reproduced"
    assert not r.is_verified()


def test_start_error_yields_inconclusive(tmp_path):
    root = write_project(tmp_path, source=BROKEN_SOURCE)
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", 1, "pys1-" + "5" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "inconclusive"
    assert r.reason   # carries the StartError reason/detail
    assert "module" in r.reason.lower() or "import" in r.reason.lower() or "failed" in r.reason.lower()


def test_multiple_findings_share_one_app_start(tmp_path):
    root = write_project(tmp_path)
    routes = {"/run": make_route("/run"), "/run_safe": make_route("/run_safe")}
    d1 = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "6" * 16)
    d2 = make_descriptor("/run_safe", line_of(SERVER_SOURCE, "SANITIZED"), "pys1-" + "7" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d1, d2])
    assert results[d1.finding_id].outcome == "verified"
    assert results[d2.finding_id].outcome == "not-reproduced"


def test_batches_of_one_app_instrument_the_same_copy_so_its_image_is_built_once(tmp_path, monkeypatch):
    from pyspector.verify.sandbox.image import tree_hash

    root = write_project(tmp_path)
    routes = {"/run": make_route("/run"), "/run_safe": make_route("/run_safe")}
    d1 = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "a" * 16)
    d2 = make_descriptor("/run_safe", line_of(SERVER_SOURCE, "SANITIZED"), "pys1-" + "b" * 16)
    copies: List[tuple] = []
    real = engine_module.prepare_probe

    def recording(copy_dir, sinks, **kw):
        out = real(copy_dir, sinks, **kw)
        copies.append((tuple(sorted(s.sink_id for s in sinks)), tree_hash(Path(copy_dir))))
        return out

    monkeypatch.setattr(engine_module, "prepare_probe", recording)
    eng = make_engine(root, routes)
    eng.instrument_pool([d1, d2])
    first, second = eng.verify([d1]), eng.verify([d2])
    assert first[d1.finding_id].outcome == "verified" and second[d2.finding_id].outcome == "not-reproduced"
    assert len(copies) == 2 and copies[0] == copies[1] and len(copies[0][0]) == 2
    # without the pool each batch instruments only its own sink: two different copies, two images
    copies.clear()
    alone = make_engine(root, routes)
    alone.verify([d1]), alone.verify([d2])
    assert copies[0][1] != copies[1][1]


def test_a_finding_its_verifier_refuses_from_the_source_never_builds_or_starts_the_app(tmp_path, monkeypatch):
    root = write_project(tmp_path)
    descriptor = make_descriptor("/run", line_of(SERVER_SOURCE, "VULNERABLE"), "pys1-" + "c" * 16)
    real = engine_module.verifier_for(descriptor)

    class Refusing(type(real)):
        def static_refusal(self, d, project_root):
            return "the statement binds the request values"

    monkeypatch.setattr(engine_module, "verifier_for", lambda d: Refusing())
    monkeypatch.setattr(engine_module, "select_sandbox", lambda *a, **k: pytest.fail("a sandbox was selected"))
    result = make_engine(root, {"/run": make_route("/run")}).verify([descriptor])[descriptor.finding_id]
    assert result.outcome == "skipped"
    assert result.reason == "no exploit plan could be built; the statement binds the request values"


# --------------------------------------------------------------------------------------------
# fresh canaries: a stale marker created before the run must not verify
# --------------------------------------------------------------------------------------------

class _FakeRunningApp(RunningApp):
    def __init__(self, files: Optional[Dict[str, bytes]] = None):
        self.files = dict(files or {})

    @property
    def base_url(self):
        return "http://127.0.0.1:1"

    @property
    def oracle_url(self):
        return "http://127.0.0.1:2"

    @property
    def canary_dir(self):
        return "/canary"

    def request(self, spec):
        return HttpResult(status=200)

    def logs(self):
        return ""

    def probe_events(self):
        return []

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)

    def oracle_hits(self, token=None):
        return []

    def oracle_put(self, name, value):
        pass

    def oracle_get(self, name):
        return None

    def oracle_clear(self):
        pass

    def is_running(self):
        return True

    def stop(self):
        pass


def test_engine_run_plan_refuses_stale_marker():
    from pyspector.verify.families.command import CommandVerifier
    from pyspector.verify.models import SinkTarget

    token = "pysstaletoken01"
    path = "/canary/%s_cmd.txt" % token
    plan = ExploitPlan(
        plan_id="p1", finding_id="f1", family="command-injection", verifier="command", framework="fake",
        sink=SinkTarget(sink_id="f1", file="server.py", line=1, call="os.system"),
        request=RequestSpec(method="GET", path="/run", query={"host": ["x"]}),
        oracle=OracleSpec(kind="canary-file", params={"tokens": [token], "marker_path": path,
                                                      "canary_dir": "/canary"}),
    )
    run = _FakeRunningApp({path: b"pre-existing"})
    eng = VerificationEngine.__new__(VerificationEngine)   # bypass __init__ (no project root needed)
    eng.options = VerifyOptions()
    attempt, observation, outcome, controls = eng._run_plan(CommandVerifier(), plan, run, CanaryFactory(seed=1))
    assert attempt.effect_observed is False
    assert "already exists" in (attempt.error or "")
    assert observation is None
    assert controls == []


# --------------------------------------------------------------------------------------------
# proof_errors() is the enforcement point: a verifier with incomplete evidence never verifies
# --------------------------------------------------------------------------------------------

class _AlwaysHitVerifier(FamilyVerifier):
    """Claims the effect every time but supplies no controls at all - proof_errors() must catch it."""

    id = "command"
    families = ("command-injection",)

    def __init__(self, with_failing_legitimate: bool = False):
        self.with_failing_legitimate = with_failing_legitimate

    def build_plans(self, ctx: PlanContext):
        # a real canary token embedded unmodified (alnum, harmless) so the REAL probe genuinely
        # observes it at the REAL sink - only the controls are deliberately incomplete/forced.
        token = ctx.canary_factory.token("stub").token
        controls: List[ControlSpec] = []
        if self.with_failing_legitimate:
            controls = [ControlSpec(name="negative", kind="negative", request=ctx.request("benign", "query")),
                       ControlSpec(name="legitimate", kind="legitimate", request=ctx.request("benign2", "query"))]
        plan = ExploitPlan(
            plan_id="", finding_id=ctx.descriptor.finding_id, family="command-injection", verifier="command",
            framework="fake", sink=ctx.sink_target, request=ctx.request(token, "query"), controls=controls,
            oracle=OracleSpec(kind="canary-file", params={"tokens": [token]}),
        )
        return [plan]

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        if ctx.control is None:
            return EvalOutcome(True, OracleEvidence(kind="canary-file", observed=True, detail="always hits"))
        if ctx.control.kind == "negative":
            return EvalOutcome(False, OracleEvidence(kind="canary-file", observed=False, detail="benign"))
        return EvalOutcome(not self.with_failing_legitimate,
                          OracleEvidence(kind="canary-file", observed=not self.with_failing_legitimate))


def _patched_run_control_for_legitimate_status(monkeypatch):
    """Force the 'legitimate' control's HTTP status to fail the engine's default 2xx/3xx check."""
    from pyspector.verify import engine as mod

    real_run_control = mod.VerificationEngine._run_control

    def fake(self, verifier, plan, control, running, factory):
        if control.kind == "legitimate":
            return ControlResult(name=control.name, kind="legitimate", passed=False, status=500,
                                 detail="forced failure")
        return real_run_control(self, verifier, plan, control, running, factory)

    monkeypatch.setattr(mod.VerificationEngine, "_run_control", fake)


def test_proof_errors_downgrades_missing_controls_to_inconclusive(tmp_path, monkeypatch):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "8" * 16)
    stub = _AlwaysHitVerifier(with_failing_legitimate=False)
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: stub)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "inconclusive"
    assert "negative control" in r.reason


def test_strict_mode_downgrades_failed_legitimate_control(tmp_path, monkeypatch):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "9" * 16)
    stub = _AlwaysHitVerifier(with_failing_legitimate=True)
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: stub)
    _patched_run_control_for_legitimate_status(monkeypatch)
    eng = make_engine(root, routes, mode="strict")
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "inconclusive"
    assert "legitimate" in r.reason


def test_lenient_mode_tolerates_failed_legitimate_control(tmp_path, monkeypatch):
    root = write_project(tmp_path)
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "a" * 16)
    stub = _AlwaysHitVerifier(with_failing_legitimate=True)
    monkeypatch.setattr(engine_module, "verifier_for", lambda descriptor: stub)
    _patched_run_control_for_legitimate_status(monkeypatch)
    eng = make_engine(root, routes, mode="lenient")
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "verified"
    assert any(c.kind == "legitimate" and not c.passed for c in r.controls)
    assert any(c.kind == "negative" and c.passed for c in r.controls)


# --------------------------------------------------------------------------------------------
# replay()
# --------------------------------------------------------------------------------------------

def test_replay_reexecutes_a_stored_plan_on_another_tree(tmp_path):
    root = write_project(tmp_path / "orig")
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "b" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    r = results[d.finding_id]
    assert r.outcome == "verified"
    plan = r.plan
    assert plan is not None

    # a fresh, independent checkout of the same vulnerable source
    other_root = write_project(tmp_path / "replay-copy")
    outcome = eng.replay(other_root, plan, d)
    assert outcome.outcome == "verified"
    assert outcome.effect_observed is True
    assert outcome.result.sink_observation is not None
    assert outcome.result.sink_observation.carries_canary
    # the replay must use FRESH canaries, not the ones embedded in the original stored plan
    old_tokens = set(plan.oracle.params.get("tokens") or [])
    new_tokens = set(outcome.result.plan.oracle.params.get("tokens") or [])
    assert old_tokens.isdisjoint(new_tokens)


def test_replay_not_reproduced_when_fix_blocks_the_exploit(tmp_path):
    root = write_project(tmp_path / "orig2")
    line = line_of(SERVER_SOURCE, "VULNERABLE")
    routes = {"/run": make_route("/run")}
    d = make_descriptor("/run", line, "pys1-" + "c" * 16)
    eng = make_engine(root, routes)
    results = eng.verify([d])
    plan = results[d.finding_id].plan
    assert plan is not None

    fixed_root = write_project(tmp_path / "fixed", source=SERVER_SOURCE.replace(
        'os.system("ping -c 1 " + host)', 'os.system("ping -c 1 " + shlex.quote(host))'))
    outcome = eng.replay(fixed_root, plan, d)
    assert outcome.outcome == "not-reproduced"
    assert outcome.effect_observed is False
