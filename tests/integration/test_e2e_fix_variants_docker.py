"""Docker: a fix is proven against the other spellings of the verified exploit, replayed inside the isolated network.

A vendored Flask app (offline image build, as in ``test_e2e_flask_command_docker``) with three routes: an SSRF fetch
(``urllib``), an open redirect and a document read.  ``run_pipeline`` verifies each in Docker and proves its
deterministic fix, and the proof replays every other spelling the original serves and requires the fix to block it:

* for the SSRF, the oracle's private address written as an IP literal and as one decimal or hexadecimal number, and
  a public-looking name the network's own DNS resolves to the oracle (DNS rebinding) - only Docker has them;
* for the redirect, the scheme-relative, ``https://`` and user-information targets;
* for the read, ``/etc/passwd`` reached by climbing with ``../`` when the absolute path verified.

A fix that refuses internal host *names* (no dot, ``localhost``) stops the verified request but not the private
address: it is not proven, and its reason names that spelling.  Skips cleanly without a Docker daemon or the
``python:3.12-slim`` base image; the stale-resource sweep is off (other runs may share the daemon) and only this run's
``pyspector-*`` resources are removed afterwards.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

pytest.importorskip("flask")

from pyspector.fix import diffing
from pyspector.fix.engine import FixProposal
from pyspector.fix.models import PROOF_SANDWICH_STEPS
from pyspector.fix.proof import prove_fix
from pyspector.fix.tests_runner import TestOutcome
from pyspector.telemetry import EventLog
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.options import VerifyOptions
from pyspector.verify.pipeline import EngineExploitRunner, PipelineOptions, run_pipeline
from pyspector.verify.sandbox.limits import ResourceLimits
from test_e2e_families_path import ast_descriptor as path_descriptor
from test_e2e_fix_redirect_policy import ast_descriptor as redirect_descriptor
from test_e2e_fix_ssrf_policy import ast_descriptor as ssrf_descriptor
from test_e2e_flask_command_docker import BASE_IMAGE, _cleanup, _docker_ok, _leftovers, _vendor

pytestmark = pytest.mark.skipif(not _docker_ok(), reason="Docker daemon or %s not available" % BASE_IMAGE)

APP = '''\
"""Vulnerable Flask app (SSRF, open redirect, path traversal); dependencies are vendored so the build is offline."""
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))

from flask import Flask, redirect, request

app = Flask(__name__)
BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


@app.route("/health")
def health():
    return "healthy"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    with urllib.request.urlopen(url, timeout=5) as response:  # sink: ssrf
        return response.read()[:200]


@app.route("/go")
def go():
    target = request.args.get("next", "/")
    return redirect(target)  # sink: redirect


@app.route("/read")
def read_document():
    name = request.args.get("name", "readme.txt")
    with open(os.path.join(BASE, name)) as handle:  # sink: read
        return handle.read()
'''

#: refuses internal host names, as a fix that blocks names rather than destinations does
NAMES_ONLY = ('    host = urllib.parse.urlsplit(url).hostname or ""\n'
              '    if host == "localhost" or "." not in host:\n'
              '        return "refused", 400\n')


class PassingTests:
    def run(self, tree, modified_files):
        return TestOutcome(ran=True, passed=True, command="pytest", summary="no project tests", framework="pytest")


def blocked(fix) -> List[str]:
    """The other spellings the original tree served; each was replayed after the fix and blocked."""
    reproduced = [v["variant"] for v in fix.steps[0].data["variants"] if v["effect_observed"]]
    after = fix.steps[3].data["variants"]
    assert [v["variant"] for v in after] == reproduced and not any(v["effect_observed"] for v in after)
    return reproduced


@pytest.fixture(scope="module")
def docker_run(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.delenv("PYSPECTOR_DISPOSABLE", raising=False)               # the Docker path needs no host trust
    mp.delenv("PYSPECTOR_VERIFY_CALLBACK_URL", raising=False)      # the oracle keeps its private name
    workspace = tmp_path_factory.mktemp("variantsdocker")
    root = workspace / "flaskapp"
    (root / "files").mkdir(parents=True)
    (root / "app.py").write_text(APP, encoding="utf-8")
    (root / ".python-version").write_text("3.12\n", encoding="utf-8")
    (root / "files" / "readme.txt").write_text("the documents of this app\n", encoding="utf-8")
    _vendor(root / "vendor")
    descriptors = {
        "ssrf": ssrf_descriptor(root, "# sink: ssrf", "urllib.request.urlopen", route="/fetch", param="url"),
        "redirect": redirect_descriptor(root, "# sink: redirect", route="/go", param="next", flow="direct",
                                        expression="target"),
        "read": path_descriptor(root, "# sink: read", "open", route="/read", family="path-traversal",
                                verifier="path", rule="OPEN1149", param="name", flow="join"),
    }
    events_path = workspace / "events.jsonl"
    log = EventLog(str(events_path), component="test")
    vopts = VerifyOptions(runtime="docker", oracle_wait_s=2.0, max_attempts=6, events=log,
                          limits=ResourceLimits(memory_mb=512, start_timeout_s=60, request_timeout_s=15))
    try:
        result = run_pipeline(root, [], PipelineOptions(verify=True, fix=True, verify_options=vopts, events=log,
                                                        use_recipes=False, janitor=lambda options: None),
                              descriptors=list(descriptors.values()))
        yield {"root": root, "result": result, "descriptors": descriptors, "vopts": vopts, "workspace": workspace}
    finally:
        mp.undo()
        log.close()
        events: List[Dict[str, Any]] = []
        if events_path.exists():
            events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
        _cleanup(events)
        left = _leftovers(events)
        assert not left, "pyspector-* Docker resources leaked: %s" % sorted(left)


def test_each_fix_is_proven_against_every_spelling_its_original_serves(docker_run):
    result, found = docker_run["result"], docker_run["descriptors"]
    for name, descriptor in found.items():
        verification = result.verification[descriptor.finding_id]
        assert verification.outcome == "verified" and verification.runtime == "docker", (name, verification.reason)
        fix = result.fixes[descriptor.finding_id]
        assert fix.outcome == "proven", (name, fix.reason)
        assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS) and all(s.passed for s in fix.steps)
        assert fix.steps[-1].data["reapplied"] is True
    ssrf, redirect, read = (blocked(result.fixes[found[name].finding_id]) for name in ("ssrf", "redirect", "read"))
    assert {"private-ip-literal", "private-ip-decimal", "private-ip-hex", "rebinding-hostname"} <= set(ssrf)
    assert {"protocol-relative", "absolute-https", "userinfo"} <= set(redirect)
    assert "dot-dot-path" in read


def test_a_fix_that_refuses_internal_host_names_only_is_not_proven(docker_run, tmp_path):
    root, descriptor = docker_run["root"], docker_run["descriptors"]["ssrf"]
    verification = docker_run["result"].verification[descriptor.finding_id]
    old = (root / "app.py").read_text(encoding="utf-8")
    anchor = '    url = request.args.get("url", "")\n'
    new = old.replace(anchor, anchor + NAMES_ONLY, 1)
    assert new != old
    proposal = FixProposal(finding_id=descriptor.finding_id, operator="test-host-name-check", params={}, edits=[],
                           diff=diffing.multi_file_diff([("app.py", old, new)]), file="app.py", files=["app.py"],
                           originals={"app.py": old.encode("utf-8")}, new_contents={"app.py": new.encode("utf-8")})
    work = tmp_path / "work"
    work.mkdir()
    engine = VerificationEngine(root, docker_run["vopts"])
    fix = prove_fix(root, descriptor, verification, proposal, EngineExploitRunner(engine), PassingTests(),
                    work_dir=work)
    assert fix.outcome == "unproven" and not fix.is_proven()
    assert [s.name for s in fix.steps] == list(PROOF_SANDWICH_STEPS[:4]) and not fix.steps[3].passed
    assert ("the fix stops the reproduced request, but the attack still works when the destination is a private IP "
            "address written as a literal host: reject private, loopback, link-local and reserved literals"
            ) in fix.reason
    assert fix.steps[3].data["variant"] == "private-ip-literal"
    assert (root / "app.py").read_text(encoding="utf-8") == old and list(work.iterdir()) == []
