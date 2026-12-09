"""Unit tests for the deserialization family verifier: gadget construction (harmlessness: only the
canary directory is ever touched, no shell metacharacter other than the fixed redirect), encoding for
the wire, and ``evaluate``/``precheck`` against a fake ``RunningApp``."""
from __future__ import annotations

import base64
import pickle
from typing import Any, Dict, Optional

import pytest
import yaml

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, Location, SinkInfo, TraceStep
from pyspector.verify.families.base import EvalContext
from pyspector.verify.families.deserialization import (
    DeserializationVerifier,
    _BENIGN_BUILDERS,
    _BUILDERS,
    dill_payload,
    encode_for_wire,
    jsonpickle_payload,
    pickle_benign_payload,
    pickle_payload,
    sink_family_of,
    yaml_benign_payload,
    yaml_payload,
)
from pyspector.verify.models import ExploitPlan, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.sandbox.base import HttpResult


def descriptor(call="pickle.loads", sink_family="pickle-loads", source_name="data",
              flow_shape="direct", line=5) -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "c" * 16, fingerprint="f" * 40, rule_id="PY002",
        family="deserialization", sink_family=sink_family, classification="causal",
        sink=SinkInfo(call=call, location=Location(file="app.py", line=line),
                      argument=ArgumentInfo(index=0, expression=source_name)),
        verifier="deserialization", file_path="app.py", line_number=line,
        code="%s(%s)" % (call, source_name), flow_shape=flow_shape, request_encoding="form",
        trace=[TraceStep(kind="param", location=Location(file="app.py", line=1), expression=source_name)],
    )


# --------------------------------------------------------------------------------------------
# sink_family_of
# --------------------------------------------------------------------------------------------

def test_sink_family_of_prefers_the_descriptor_field():
    d = descriptor(call="pickle.loads", sink_family="pickle-loads")
    assert sink_family_of(d) == "pickle-loads"


def test_sink_family_of_falls_back_to_call_text():
    d = descriptor(call="yaml.load", sink_family="")
    assert sink_family_of(d) == "yaml-load"
    d2 = descriptor(call="jsonpickle.decode", sink_family="")
    assert sink_family_of(d2) == "jsonpickle-decode"
    d3 = descriptor(call="dill.loads", sink_family="")
    assert sink_family_of(d3) == "dill-loads"


def test_every_causal_sink_family_has_a_builder_and_benign_builder():
    for family in ("pickle-loads", "pickle-load", "dill-loads", "yaml-load", "jsonpickle-decode"):
        assert family in _BUILDERS, family
        assert family in _BENIGN_BUILDERS, family


# --------------------------------------------------------------------------------------------
# payload harmlessness: the gadget runs exactly one action, confined to the given path
# --------------------------------------------------------------------------------------------

def _assert_harmless_action(action: str, token: str, path: str) -> None:
    for forbidden in ("rm ", "curl", "wget", "nc ", "mkfifo", "chmod", "sudo", ";", "&&", "||", "|", "\n"):
        assert forbidden not in action, (forbidden, action)
    # one harmless command: the run token and the identity it runs as (``id``), written into the canary file
    assert action == "echo %s $(id) > %s" % (token, path)
    assert token in action
    assert path in action


def _patch_os_system(fn):
    """``os.system`` is a re-export (``os.system.__module__`` is ``posix``/``nt``); pickle's REDUCE
    opcode resolves the GLOBAL reference by its *defining* module, so the patch must go there too."""
    import os as _os

    target_module = __import__(_os.system.__module__)
    name = _os.system.__name__
    real = getattr(target_module, name)
    setattr(target_module, name, fn)
    return target_module, name, real


def test_pickle_payload_gadget_is_a_harmless_os_system_reduce():
    token, path = "pystoken000", "/canary/pystoken000_deser.txt"
    data = pickle_payload(token, path)
    assert isinstance(data, bytes)
    # loading it executes exactly the marker-write action (and nothing else) - this is how the
    # *application* would process it; the host never calls pickle.loads on attacker data elsewhere.
    calls = []
    module, name, real = _patch_os_system(lambda cmd: calls.append(cmd) or 0)
    try:
        pickle.loads(data)
    finally:
        setattr(module, name, real)
    assert len(calls) == 1
    _assert_harmless_action(calls[0], token, path)


def test_pickle_benign_payload_is_a_plain_mapping():
    obj = pickle.loads(pickle_benign_payload("ctltoken000"))
    assert obj == {"status": "ok", "token": "ctltoken000"}


def test_dill_payload_is_pickle_compatible():
    token, path = "pystoken111", "/canary/x.txt"
    data = dill_payload(token, path)
    assert data == pickle_payload(token, path)


def test_yaml_payload_executes_only_the_marker_action():
    token, path = "pystoken222", "/canary/pystoken222_deser.txt"
    text = yaml_payload(token, path)
    assert text.startswith("!!python/object/apply:os.system [")
    calls = []
    import os as _os

    # PyYAML's ``python/object/apply`` constructor resolves the dotted path literally ("os.system"),
    # unlike pickle (which resolves by the function's *defining* module) - patch ``os`` itself here.
    real_system = _os.system
    try:
        _os.system = lambda cmd: calls.append(cmd) or 0
        yaml.load(text, Loader=yaml.Loader)
    finally:
        _os.system = real_system
    assert len(calls) == 1
    _assert_harmless_action(calls[0], token, path)


def test_yaml_payload_is_rejected_by_safe_load():
    text = yaml_payload("tok", "/canary/x.txt")
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(text)


def test_yaml_benign_payload_is_plain_data():
    obj = yaml.safe_load(yaml_benign_payload("ctltoken111"))
    assert obj == {"status": "ok", "token": "ctltoken111"}


def test_jsonpickle_payload_shape_is_py_reduce_calling_os_system():
    import json

    token, path = "pystoken333", "/canary/x.txt"
    obj = json.loads(jsonpickle_payload(token, path))
    assert obj["py/reduce"][0] == {"py/function": "os.system"}
    action = obj["py/reduce"][1]["py/tuple"][0]
    _assert_harmless_action(action, token, path)


def test_encode_for_wire_base64_encodes_bytes_and_passes_through_text():
    raw = b"\x80\x04\x95"
    assert base64.b64decode(encode_for_wire(raw)) == raw
    assert encode_for_wire("plain text") == "plain text"


# --------------------------------------------------------------------------------------------
# evaluate / precheck
# --------------------------------------------------------------------------------------------

class FakeRunningApp:
    def __init__(self, files: Optional[Dict[str, bytes]] = None) -> None:
        self.files = files or {}

    base_url = "http://127.0.0.1:1"
    oracle_url = "http://127.0.0.1:2"
    canary_dir = "/canary"

    def request(self, spec):
        return HttpResult(status=200)

    def file_exists(self, path):
        return path in self.files

    def read_file(self, path):
        return self.files.get(path)


def make_plan(token="pystoken000", path="/canary/pystoken000_deser.txt") -> ExploitPlan:
    return ExploitPlan(
        plan_id="p1", finding_id="f1", family="deserialization", verifier="deserialization", framework="flask",
        sink=SinkTarget(sink_id="f1", file="app.py", line=5, call="pickle.loads"),
        request=RequestSpec(method="POST", path="/load", form={"data": ["x"]}),
        oracle=OracleSpec(kind="canary-file", params={"tokens": [token], "marker_path": path, "canary_dir": "/canary"}),
    )


def test_evaluate_observes_marker_with_correct_token():
    plan = make_plan()
    run = FakeRunningApp({"/canary/pystoken000_deser.txt": b"pystoken000\n"})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = DeserializationVerifier().evaluate(ctx)
    assert outcome.effect_observed is True


def test_evaluate_absent_marker_is_not_observed():
    plan = make_plan()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = DeserializationVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_evaluate_marker_with_wrong_content_is_not_observed():
    plan = make_plan()
    run = FakeRunningApp({"/canary/pystoken000_deser.txt": b"someone-else\n"})
    ctx = EvalContext(plan=plan, responses=[HttpResult(status=200)], run=run)
    outcome = DeserializationVerifier().evaluate(ctx)
    assert outcome.effect_observed is False


def test_precheck_refuses_preexisting_marker():
    plan = make_plan()
    run = FakeRunningApp({"/canary/pystoken000_deser.txt": b"stale\n"})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    reason = DeserializationVerifier().precheck(ctx)
    assert reason is not None and "already exists" in reason


def test_precheck_passes_when_marker_absent():
    plan = make_plan()
    run = FakeRunningApp({})
    ctx = EvalContext(plan=plan, responses=[], run=run)
    assert DeserializationVerifier().precheck(ctx) is None


# --------------------------------------------------------------------------------------------
# replay: the base64 gadget is rebuilt around the re-minted token and canary directory
# --------------------------------------------------------------------------------------------

_PICKLE_APP = '''\
import base64
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/import", methods=["POST"])
def import_state():
    data = request.form.get("state", "")
    obj = pickle.loads(base64.b64decode(data))
    return str(obj)
'''


def _pickle_plan(tmp_path):
    from pyspector.findings.model import EntryContext, InputSpec, RouteContext, SourceInfo
    from pyspector.verify.adapters.flask import ADAPTER
    from pyspector.verify.families.base import PlanContext
    from pyspector.verify.oracle.canary import CanaryFactory
    from pyspector.verify.planning import sink_target_for
    from pyspector.verify.recipes_runtime import RequestRecipe

    (tmp_path / "app.py").write_text(_PICKLE_APP)
    line = _PICKLE_APP.splitlines().index("    obj = pickle.loads(base64.b64decode(data))") + 1
    d = descriptor(source_name="data", line=line)
    d.source = SourceInfo(expression="request.form.get('state', '')", kind="http-form",
                          name="state")
    d.required_inputs = [InputSpec(name="state", location="form", role="tainted", required=False)]
    d.entry = EntryContext(framework="flask", route=RouteContext(path="/import", methods=["POST"]))
    app = ADAPTER.discover(tmp_path, ADAPTER.detect_all(tmp_path)[0])
    route = ADAPTER.resolve_route(app, d)
    assert route is not None
    ctx = PlanContext(descriptor=d, app=app, route=route, adapter=ADAPTER, canary_factory=CanaryFactory(seed=3),
                      canary_dir="/canary", oracle_url="http://127.0.0.1:9", sink=sink_target_for(d),
                      recipe=RequestRecipe(), limit=4, project_root=tmp_path)
    plans = DeserializationVerifier().build_plans(ctx)
    assert plans
    return plans[0]


def _gadget_strings(wire: str):
    import pickletools

    raw = base64.b64decode(wire)
    return [arg for _op, arg, _pos in pickletools.genops(raw) if isinstance(arg, str)]


def test_replay_rebuilds_the_base64_pickle_gadget_with_the_new_token_and_canary_dir(tmp_path):
    from types import SimpleNamespace

    from pyspector.verify.engine import VerificationEngine
    from pyspector.verify.oracle.canary import CanaryFactory

    plan = _pickle_plan(tmp_path)
    old_token = plan.oracle.params["tokens"][0]
    old_wire = plan.request.form["state"][0]
    assert any(old_token in s for s in _gadget_strings(old_wire))

    running = SimpleNamespace(canary_dir="/replay/canary-xyz", oracle_url="http://10.0.0.2:8080")
    rebound = VerificationEngine._rebind_canaries(None, plan, CanaryFactory(seed=99), running,
                                                  DeserializationVerifier())
    new_token = rebound.oracle.params["tokens"][0]
    new_marker = rebound.oracle.params["marker_path"]
    assert new_token != old_token and new_marker.startswith("/replay/canary-xyz/") and new_token in new_marker
    new_wire = rebound.request.form["state"][0]
    assert new_wire != old_wire
    action = [s for s in _gadget_strings(new_wire) if s.startswith("echo ")]
    assert action == ["echo %s $(id) > %s" % (new_token, new_marker)]
    # the gadget, the negative control and the recorded payload stay consistent for a further replay
    assert rebound.oracle.params["payload"]["value"] == new_wire
    assert old_token not in str(rebound.to_dict())


def test_rebind_payloads_is_a_no_op_for_plans_without_a_recorded_payload(tmp_path):
    plan = _pickle_plan(tmp_path)
    params = dict(plan.oracle.params)
    params.pop("payload")
    bare = ExploitPlan.from_dict({**plan.to_dict(), "oracle": {"kind": plan.oracle.kind, "params": params}})
    assert DeserializationVerifier().rebind_payloads(bare, lambda s: s) == []
