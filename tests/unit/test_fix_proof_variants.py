"""The fix proof against the other spellings of the verified exploit, end to end on the real local sandbox: a stdlib
app whose handler redirects to the request value, verified by the open-redirect family, then ``engine.replay`` with
``variants`` and ``prove_fix`` through ``EngineExploitRunner`` for a fix that stops only the reproduced spelling and
for one that stops every spelling."""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from pyspector.findings.model import ArgumentInfo, EntryContext, FindingDescriptor, InputSpec, Location
from pyspector.findings.model import RouteContext, SinkInfo, SourceInfo
from pyspector.fix import diffing
from pyspector.fix.engine import FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.proof import prove_fix
from pyspector.fix.tests_runner import TestOutcome
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.models import ALL_VARIANTS
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import EngineExploitRunner
from test_verify_engine_command import FakeAdapter, _fast_limits, line_of, make_route

pytestmark = pytest.mark.usefixtures("disposable")

SERVER = textwrap.dedent(r'''
    import sys
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit


    def go(target):
        return target


    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, location=None):
            self.send_response(status)
            if location is not None:
                self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            u = urlsplit(self.path)
            target = parse_qs(u.query).get("host", ["/"])[0]
            if u.path == "/health":
                return self._send(200)
            if u.path == "/go":
                return self._send(302, go(target))                          # SINK
            return self._send(404)

    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
''')

GUARD = "def go(target):\n    return target\n"
#: blocks the spelling that reproduced (an absolute http URL) and nothing else
ONE_SPELLING = ("def go(target):\n    if target.startswith(\"http://\"):\n        return \"/\"\n"
                "    return target\n")
#: judges the target after parsing it, a backslash read as a slash: every spelling off the site is refused
EVERY_SPELLING = ("def go(target):\n    parts = urlsplit(target.replace(\"\\\\\", \"/\"))\n"
                  "    if parts.scheme or parts.netloc or target.replace(\"\\\\\", \"/\").startswith(\"//\"):\n"
                  "        return \"/\"\n    return target\n")


@pytest.fixture()
def disposable(monkeypatch):
    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")


def descriptor() -> FindingDescriptor:
    line = line_of(SERVER, "# SINK")
    return FindingDescriptor(
        finding_id="pys1-" + "e" * 16, fingerprint="f" * 40, rule_id="OPEN_REDIRECT001", family="open-redirect",
        sink_family="redirect", classification="causal",
        sink=SinkInfo(call="go", location=Location(file="server.py", line=line),
                      argument=ArgumentInfo(index=0, expression="target")),
        verifier="redirect", file_path="server.py", line_number=line, code="go(target)", flow_shape="direct",
        request_encoding="query", source=SourceInfo(expression="request.args.get('host')", kind="http-query",
                                                    name="host"),
        required_inputs=[InputSpec(name="host", location="query", role="tainted", required=True)],
        entry=EntryContext(framework="fake", route=RouteContext(path="/go", methods=["GET"], handler="do_GET")),
    )


def write(root: Path, source: str = SERVER) -> Path:
    root.mkdir(parents=True)
    (root / "server.py").write_text(source, encoding="utf-8")
    return root


def proposal(root: Path, guard: str) -> FixProposal:
    old = (root / "server.py").read_text(encoding="utf-8")
    new = old.replace(GUARD, guard)
    assert new != old
    return FixProposal(finding_id=descriptor().finding_id, operator="test-guard", params={}, edits=[],
                       diff=diffing.multi_file_diff([("server.py", old, new)]), file="server.py", files=["server.py"],
                       originals={"server.py": old.encode("utf-8")}, new_contents={"server.py": new.encode("utf-8")})


class PassingTests:
    def run(self, tree, modified_files):
        return TestOutcome(ran=True, passed=True, command="pytest", summary="1 passed", framework="pytest")


@pytest.fixture()
def verified(tmp_path):
    root = write(tmp_path / "orig")
    options = VerifyOptions(runtime="local", allow_unsafe_local=True, install_deps=False, oracle_wait_s=1.0,
                            max_attempts=6, limits=_fast_limits())
    engine = VerificationEngine(root, options, adapters=[FakeAdapter({"/go": make_route("/go")})])
    d = descriptor()
    result = engine.verify([d])[d.finding_id]
    assert result.outcome == "verified", result.reason
    assert result.plan is not None and result.plan.shape["payload"] == "absolute"
    return root, engine, d, result


def test_the_replay_also_sends_every_other_spelling_of_the_target(tmp_path, verified):
    root, engine, d, result = verified
    plain = engine.replay(write(tmp_path / "plain"), result.plan, d)
    assert plain.variants == []                                       # nothing asked, nothing sent
    outcome = engine.replay(write(tmp_path / "same"), result.plan, d, variants=list(ALL_VARIANTS))
    assert outcome.oracle_effect is True
    seen = {v.variant_id: v.effect_observed for v in outcome.variants}
    # the handler echoes the target into ``Location``: every spelling that leaves the app does; ``/.//host`` stays on
    # it until a URL parser normalizes it, which this handler never does
    assert seen == {"protocol-relative": True, "backslash": True, "absolute-https": True, "dot-segment": False,
                    "userinfo": True}
    assert all(v.bound_effect for v in outcome.variants if v.effect_observed)
    assert all(v.error is None for v in outcome.variants)
    only = engine.replay(write(tmp_path / "one"), result.plan, d, variants=["backslash"])
    assert [v.variant_id for v in only.variants] == ["backslash"]


def test_a_fix_that_stops_only_the_reproduced_spelling_is_not_proven(tmp_path, verified):
    root, engine, d, result = verified
    work = tmp_path / "work"
    work.mkdir()
    fix = prove_fix(root, d, result, proposal(root, ONE_SPELLING), EngineExploitRunner(engine), PassingTests(),
                    work_dir=work)
    assert fix.outcome == "unproven" and not fix.is_proven()
    assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS[:4]) and not fix.steps[3].passed
    assert fix.reason.startswith("exploit-blocked: the fix stops the reproduced request, but the attack still works "
                                 "when the target is written scheme-relative (`//host/...`): parse the target and "
                                 "redirect only when its origin is the app's own")
    assert fix.steps[3].data["variant"] == "protocol-relative"
    reproduced = [v["variant"] for v in fix.steps[0].data["variants"] if v["effect_observed"]]
    assert reproduced == ["protocol-relative", "backslash", "absolute-https", "userinfo"]
    assert list(work.iterdir()) == []


def test_a_fix_that_stops_every_spelling_is_proven_against_each_of_them(tmp_path, verified):
    root, engine, d, result = verified
    work = tmp_path / "work"
    work.mkdir()
    fix = prove_fix(root, d, result, proposal(root, EVERY_SPELLING), EngineExploitRunner(engine), PassingTests(),
                    work_dir=work)
    assert fix.outcome == "proven", fix.reason
    assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in fix.steps)
    blocked = fix.steps[3]
    assert [v["variant"] for v in blocked.data["variants"]] == ["protocol-relative", "backslash", "absolute-https",
                                                                "userinfo"]
    assert not any(v["effect_observed"] for v in blocked.data["variants"])
    assert "neither does any other spelling that reproduced" in blocked.detail
    assert fix.steps[-1].data["reapplied"] is True
    assert (root / "server.py").read_text(encoding="utf-8") == SERVER
    assert list(work.iterdir()) == []
