"""End-to-end proof of the ``safe-deserialization`` operator: real scanner finding -> ``VerificationEngine``
(instrumented Flask app, local sandbox, ``__reduce__`` / ``!!python/object/apply`` gadget that only writes the
run token into a canary marker) -> ``FixEngine.propose`` -> ``prove_fix`` (six-step sandwich, the engine's replay)
-> ``proven`` for ``yaml.load`` -> ``yaml.safe_load`` and ``pickle.loads`` -> restricted unpickler; a client that
legitimately sends a class the restricted loader does not know (``regressed``, through the project's tests and
through a legitimate control); an unpickled object used as a rich object (``no-safe-fix``).  Loopback only."""
from __future__ import annotations

import base64
import pickle
import shutil
import textwrap
from fractions import Fraction

import pytest

pytest.importorskip("flask")
pytest.importorskip("yaml")

from pyspector.fix.engine import FixEngine, FixProposal
from pyspector.fix.operators.base import NoSafeFix
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.families.deserialization import encode_for_wire, pickle_benign_payload, pickle_payload
from pyspector.verify.models import ControlSpec, RequestSpec
from test_e2e_families_deserialization import ast_descriptor as deser_descriptor  # noqa: E402
from test_e2e_families_path import (  # noqa: E402
    _disposable,  # noqa: F401  (autouse fixture)
    assert_verified,
    copy_fixture,
    make_engine,
    verify,
)
from test_e2e_fix_path_confine import assert_proven, digests, load_app_module, prove

OPERATOR = "safe-deserialization"


class RebindingEngine(VerificationEngine):
    """``VerificationEngine`` whose *replay* rebuilds the binary (base64 pickle) payloads for the fresh canaries.

    ``rebind_plan`` substitutes tokens and the canary directory in plain strings only; the base64 text of a pickle
    gadget has the old token/path baked in (and length-prefixed), so a stored pickle plan replayed on another tree
    would write to the OLD marker path and could never reproduce.  The proof sandwich needs the replay to work, so
    this test double regenerates the payloads with the verifier's own builders (see the report's ``requests``).
    """

    def _rebind_canaries(self, plan, factory, running, verifier=None):
        rebound = super()._rebind_canaries(plan, factory, running, verifier)
        if plan.shape.get("sink_family") not in ("pickle-loads", "pickle-load"):
            return rebound
        params = rebound.oracle.params
        old_exploit = plan.request.form["data"][0]
        old_benign = next((c.request.form["data"][0] for c in plan.controls if c.request.form), None)
        new_exploit = encode_for_wire(pickle_payload(params["tokens"][0], params["marker_path"]))
        new_benign = encode_for_wire(pickle_benign_payload(params["tokens"][1]))
        mapping = {old_exploit: new_exploit}
        if old_benign:
            mapping[old_benign] = new_benign
        for request in [rebound.request] + [c.request for c in rebound.controls]:
            if request.form and request.form.get("data") and request.form["data"][0] in mapping:
                request.form["data"] = [mapping[request.form["data"][0]]]
        return rebound


def rebinding_engine(root):
    return RebindingEngine(root, make_engine(root).options)


@pytest.fixture(scope="module")
def yaml_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_deser_yaml")
    descriptor = deser_descriptor(root, "# sink", "yaml.load", route="/config", param="body", location="body",
                                  sink_family="yaml-load", rule="YAML001", encoding="body")
    result = verify(root, [descriptor])[descriptor.finding_id]
    assert_verified(result, "deserialization")
    return root, descriptor, result


def test_unsafe_yaml_load_is_fixed_with_safe_load_and_proven(yaml_app, tmp_path):
    root, descriptor, verification = yaml_app
    assert verification.oracle.kind == "canary-file"
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", operator=OPERATOR)
    assert_proven(result, proposal, OPERATOR, "yaml.safe_load")
    assert "-        obj = yaml.load(text, Loader=yaml.Loader)  # sink" in proposal.diff
    assert "+        obj = yaml.safe_load(text)  # sink" in proposal.diff
    assert result.benign_status == 200


def test_fixed_yaml_app_parses_documents_and_rejects_python_tags(yaml_app, tmp_path):
    root, descriptor, verification = yaml_app
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    proposal.apply_to(copy)
    module = load_app_module(copy / "app.py", "fix_deser_yaml_app")
    marker = copy / "PWNED"
    try:
        client = module.app.test_client()
        ok = client.post("/config", data="a: 1\nb: [1, 2]\n")
        assert ok.status_code == 200 and b"{'a': 1, 'b': [1, 2]}" in ok.data
        bad = client.post("/config", data='!!python/object/apply:builtins.open ["%s", "w"]' % marker)
        assert bad.status_code == 400 and b"ConstructorError" in bad.data or b"could not determine" in bad.data
        assert not marker.exists()
    finally:
        import sys
        sys.modules.pop("fix_deser_yaml_app", None)


@pytest.fixture(scope="module")
def pickle_app(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_deser_pickle")
    descriptor = deser_descriptor(root, "# sink", "pickle.loads", route="/load", param="data", location="form",
                                  sink_family="pickle-loads", rule="PY002", encoding="form")
    result = verify(root, [descriptor])[descriptor.finding_id]
    assert_verified(result, "deserialization")
    return root, descriptor, result


def test_pickle_loads_of_plain_data_is_fixed_with_a_restricted_unpickler_and_proven(pickle_app, tmp_path):
    root, descriptor, verification = pickle_app
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", engine=rebinding_engine(root),
                             operator=OPERATOR)
    assert_proven(result, proposal, OPERATOR, "_restricted_unpickle")
    assert "obj = _restricted_unpickle(base64.b64decode(raw))  # sink" in proposal.diff
    assert result.benign_status == 200


def post_pickle(client, obj):
    return client.post("/load", data={"data": base64.b64encode(pickle.dumps(obj)).decode()})


def test_fixed_pickle_app_loads_plain_data_and_refuses_gadgets(pickle_app, tmp_path):
    root, descriptor, verification = pickle_app
    proposal = FixEngine().propose(root, descriptor, verification)
    assert isinstance(proposal, FixProposal)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    proposal.apply_to(copy)
    module = load_app_module(copy / "app.py", "fix_deser_pickle_app")
    marker = copy / "PWNED"

    class Gadget:
        def __reduce__(self):
            return (open, (str(marker), "w"))

    try:
        client = module.app.test_client()
        ok = post_pickle(client, {"status": "ok", "items": [1, 2, 3], "when": None})
        assert ok.status_code == 200 and b"'items': [1, 2, 3]" in ok.data
        bad = post_pickle(client, Gadget())
        assert bad.status_code == 400 and b"is not allowed" in bad.data
        assert not marker.exists()
    finally:
        import sys
        sys.modules.pop("fix_deser_pickle_app", None)


FRACTION_TEST = textwrap.dedent('''
    import base64
    import pickle
    from fractions import Fraction

    from app import app


    def post(obj):
        return app.test_client().post("/load", data={"data": base64.b64encode(pickle.dumps(obj)).decode()})


    def test_plain_data():
        assert post({"a": 1}).status_code == 200


    def test_clients_send_fractions_on_purpose():
        response = post(Fraction(1, 3))
        assert response.status_code == 200 and b"Fraction(1, 3)" in response.data
    ''')


def test_a_client_that_sends_other_classes_on_purpose_makes_the_fix_regressed_through_the_tests(
        pickle_app, tmp_path_factory, tmp_path):
    root, descriptor, verification = pickle_app
    project = tmp_path_factory.mktemp("e2e_deser_tests") / "proj"
    shutil.copytree(root, project, ignore=shutil.ignore_patterns("__pycache__", ".pyspector_cache"))
    (project / "test_load.py").write_text(FRACTION_TEST, encoding="utf-8")
    proposal, result = prove(project, descriptor, verification, tmp_path / "work", engine=rebinding_engine(project),
                             operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    assert "the project's tests fail after the fix" in result.reason and not result.is_proven()


def test_a_legitimate_control_with_another_class_makes_the_fix_regressed(pickle_app, tmp_path):
    root, descriptor, verification = pickle_app
    blob = base64.b64encode(pickle.dumps(Fraction(1, 3))).decode()
    control = ControlSpec(name="fraction", kind="legitimate", expect_status=[200], request=RequestSpec(
        method="POST", path="/load", form={"data": [blob]}, encoding="form"))
    proposal, result = prove(root, descriptor, verification, tmp_path / "work", controls=[control],
                             engine=rebinding_engine(root), operator=OPERATOR)
    assert result.outcome == "regressed", "%s: %s" % (result.outcome, result.reason)
    # the app refuses the other class as invalid input (400): the proof holds the fix to the control's status
    assert "the legitimate control 'fraction' changed HTTP status after the fix (200 to 400)" in result.reason


def test_a_pickle_used_as_a_rich_object_is_refused_not_guessed(tmp_path_factory):
    root = copy_fixture(tmp_path_factory, "fix_deser_opaque")
    descriptor = deser_descriptor(root, "# sink", "pickle.loads", route="/load", param="data", location="form",
                                  sink_family="pickle-loads", rule="PY002", encoding="form")
    before = digests(root)
    result = FixEngine().propose(root, descriptor)
    assert isinstance(result, NoSafeFix) and "expected classes are not statically visible" in result.reason
    assert FixEngine.no_safe_fix_result(descriptor, result).outcome == "no-safe-fix"
    assert digests(root) == before
