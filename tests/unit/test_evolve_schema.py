import copy
import json
from pathlib import Path

import jsonschema
import pytest

from pyspector.evolve import operator_ids as ids
from pyspector.evolve import schema
from pyspector.evolve.canonical import with_id
from test_evolve_samples import (
    DROP, KINDS, detection_recipe, exploit_recipe, fix_recipe, mutate, sanitizer_detection_recipe,
    source_detection_recipe, transformation_recipe,
)

ALL_VALID = [exploit_recipe, fix_recipe, detection_recipe, source_detection_recipe, sanitizer_detection_recipe,
             transformation_recipe]


@pytest.mark.parametrize("factory", ALL_VALID)
def test_valid_recipes_have_no_errors(factory):
    r = factory()
    assert schema.validate(r) == []
    assert schema.semantic_errors(r) == []
    assert schema.structural_errors(r) == []
    assert schema.is_valid(r)


def errors_of(recipe):
    return schema.validate(recipe)


def has(errors, text):
    return any(text in e for e in errors)


# ---- allowlist enforcement -------------------------------------------------------------------

@pytest.mark.parametrize("op", ids.EXPLOIT_OPERATORS)
def test_every_allowlisted_exploit_operator_is_accepted_when_consistent(op):
    ops = [op]
    extra = {}
    if op == "select-payload-family":
        extra["payload_family"] = "command-injection"
    if op == "select-oracle-family":
        extra["oracle_family"] = "canary-file"
    r = mutate(exploit_recipe(), operators=ops, oracle_family=extra.get("oracle_family", DROP), **{k: v for k, v in extra.items() if k == "payload_family"})
    assert schema.validate(r) == [], schema.validate(r)


@pytest.mark.parametrize("bad", ["rm-rf", "move-entry-to-url", "use-get", "Use-Native-Route", "", None, 7, {"route": "use-native-route"}])
def test_unlisted_exploit_operator_rejected(bad):
    r = mutate(exploit_recipe(), operators=["use-native-route", bad])
    errs = errors_of(r)
    assert has(errs, "operators"), errs


@pytest.mark.parametrize("op", ids.FIX_OPERATORS)
def test_every_allowlisted_fix_operator_is_accepted_for_its_class(op):
    cls = ids.FIX_OPERATOR_CLASSES[op][0]
    app = dict(fix_recipe()["applicability"], **{"class": cls})
    r = mutate(fix_recipe(), operator=op, applicability=app)
    assert schema.validate(r) == [], schema.validate(r)


@pytest.mark.parametrize("bad", ["eval-it", "shell-free-argument-execution ", "replace-eval-with-existing-fallback", "", None, ["import-allowlist"]])
def test_unlisted_fix_operator_rejected(bad):
    r = mutate(fix_recipe(), operator=bad)
    assert has(errors_of(r), "operator")


def test_fix_operator_must_fit_the_class():
    app = dict(fix_recipe()["applicability"], **{"class": "ssrf"})
    r = mutate(fix_recipe(), applicability=app)
    assert has(errors_of(r), "cannot fix class ssrf")


def test_every_operator_has_category_and_class_mapping():
    assert set(ids.EXPLOIT_OPERATOR_CATEGORIES) == set(ids.EXPLOIT_OPERATORS)
    assert set(ids.FIX_OPERATOR_CLASSES) == set(ids.FIX_OPERATORS)
    assert len(set(ids.EXPLOIT_OPERATORS)) == 15 and len(set(ids.FIX_OPERATORS)) == 17
    assert ids.DETECTION_CAPABILITIES == ("source", "sink", "propagator", "sanitizer", "guard")
    for classes in ids.FIX_OPERATOR_CLASSES.values():
        assert set(classes) <= set(ids.RECIPE_CLASSES)


def test_alternative_operators_of_one_category_rejected():
    r = mutate(exploit_recipe(), operators=["move-entry-to-query", "move-entry-to-body"])
    assert has(errors_of(r), "alternatives of the same category")
    ok = mutate(exploit_recipe(), operators=["infer-required-siblings-from-schema", "infer-fixed-guard-values", "encode-as-json"],
                oracle_family=DROP)
    assert schema.validate(ok) == []


def test_duplicate_operator_rejected():
    r = mutate(exploit_recipe(), operators=["use-native-route", "use-native-route"])
    assert has(errors_of(r), "duplicate")


def test_payload_and_oracle_family_tie_to_operators():
    assert has(errors_of(mutate(exploit_recipe(), payload_family="command-injection")), "select-payload-family")
    assert has(errors_of(mutate(exploit_recipe(), operators=["use-native-route", "select-payload-family"])), "payload_family")
    assert has(errors_of(mutate(exploit_recipe(), oracle_family="nope")), "oracle_family")
    ok = mutate(exploit_recipe(), operators=["use-native-route", "select-payload-family", "select-oracle-family"],
                payload_family="command-injection", oracle_family="canary-file")
    assert schema.validate(ok) == []


def test_unknown_detection_capability_rejected():
    r = detection_recipe()
    cap = dict(r["capability"], type="rewrite")
    assert has(errors_of(mutate(r, capability=cap)), "capability.type")


# ---- common structure ------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["exploit", "fix", "detection"])
def test_unknown_top_level_field_rejected(kind):
    r = mutate(KINDS[kind](), diff="x")
    assert has(errors_of(r), "unknown fields")


@pytest.mark.parametrize("kind", ["exploit", "fix", "detection"])
def test_missing_applicability_rejected(kind):
    r = mutate(KINDS[kind](), applicability=DROP)
    assert errors_of(r)


@pytest.mark.parametrize("field,value", [
    ("class", "regex-denial"), ("sink_family", "Os System"), ("source_kind", "carrier-pigeon"),
    ("entry_shape", "url-field"), ("flow_shape", "teleport"), ("framework", "rails"),
])
def test_applicability_vocabulary_enforced(field, value):
    app = dict(exploit_recipe()["applicability"], **{field: value})
    errs = errors_of(mutate(exploit_recipe(), applicability=app))
    assert has(errs, "applicability"), errs


def test_exploit_requires_source_entry_and_flow():
    for field in ("source_kind", "entry_shape", "flow_shape"):
        app = {k: v for k, v in exploit_recipe()["applicability"].items() if k != field}
        assert has(errors_of(mutate(exploit_recipe(), applicability=app)), field)


def test_applicability_unknown_field_rejected():
    app = dict(exploit_recipe()["applicability"], route="/api")
    assert has(errors_of(mutate(exploit_recipe(), applicability=app)), "unknown fields")


@pytest.mark.parametrize("pre", [["made-up"], ["route-resolved", "route-resolved"], "route-resolved", [3]])
def test_preconditions_closed_vocabulary(pre):
    assert has(errors_of(mutate(exploit_recipe(), preconditions=pre)), "preconditions")


@pytest.mark.parametrize("neg", [["made-up"], [None], "x"])
def test_negative_constraints_closed_vocabulary(neg):
    assert has(errors_of(mutate(exploit_recipe(), negative_constraints=neg)), "negative_constraints")


def test_all_vocabulary_preconditions_and_constraints_are_accepted():
    r = mutate(exploit_recipe(), preconditions=list(ids.PRECONDITIONS)[:16], negative_constraints=list(ids.NEGATIVE_CONSTRAINTS)[:15])
    assert schema.validate(r) == []


def test_maturity_values():
    for m in ids.MATURITIES:
        assert schema.validate(mutate(exploit_recipe(), maturity=m)) == []
    assert has(errors_of(mutate(exploit_recipe(), maturity="trusted")), "maturity")
    assert has(errors_of(mutate(exploit_recipe(), maturity=DROP)), "maturity")


# ---- ids / versions --------------------------------------------------------------------------

def test_noncanonical_id_rejected():
    r = exploit_recipe()
    r["id"] = "0123456789abcdef"
    assert has(errors_of(r), "id is not canonical")
    r["id"] = "XYZ"
    assert has(errors_of(r), "id must be 16 lowercase hex")


def test_editing_content_without_refreshing_id_is_caught():
    r = exploit_recipe()
    r["operators"] = ["use-native-route", "encode-as-json", "select-oracle-family"]
    assert has(errors_of(r), "id is not canonical")


def test_v1_and_unknown_versions_are_guidance_only():
    v1 = {"schema_version": 1, "id": "b36bc982634e80e4", "class": "ssrf", "sink": "fetch", "source_kind": "http", "deterministic": True}
    assert schema.schema_status(v1) == schema.STATUS_GUIDANCE_ONLY
    assert not schema.is_v2(v1)
    errs = schema.validate(v1)
    assert len(errs) == 1 and "guidance only" in errs[0]
    for version in (3, "2", None, 2.5, True):
        r = dict(exploit_recipe(), schema_version=version)
        assert schema.schema_status(r) == schema.STATUS_GUIDANCE_ONLY
        assert schema.validate(r)
    assert schema.schema_status({}) == schema.STATUS_GUIDANCE_ONLY


def test_non_dict_input():
    assert schema.validate([1]) == ["a recipe must be a JSON object"]
    assert schema.validate("x")


def test_bad_kind():
    assert has(errors_of(dict(exploit_recipe(), kind="rewrite")), "kind")


# ---- exploit controls / fix proof ------------------------------------------------------------

def test_exploit_requires_causal_proof_controls():
    for needed in ids.EXPLOIT_REQUIRED_CONTROLS:
        controls = [c for c in exploit_recipe()["controls"] if c != needed]
        assert has(errors_of(mutate(exploit_recipe(), controls=controls)), needed)
    assert has(errors_of(mutate(exploit_recipe(), controls=DROP)), "controls")
    assert has(errors_of(mutate(exploit_recipe(), controls=["planned-sink-marker", "oracle-observed", "negative-control", "free-text"])), "controls")


def test_fix_requires_proof_gates_and_constraints():
    for needed in ids.FIX_REQUIRED_PROOF_GATES:
        proof = [p for p in fix_recipe()["proof"] if p != needed]
        assert has(errors_of(mutate(fix_recipe(), proof=proof)), needed)
    assert has(errors_of(mutate(fix_recipe(), preconditions=[])), "precondition")
    assert has(errors_of(mutate(fix_recipe(), negative_constraints=[])), "negative constraint")
    assert has(errors_of(mutate(fix_recipe(), proof=DROP)), "proof")


@pytest.mark.parametrize("params,ok", [
    ({}, True), ({"mode": "strict"}, True), ({"max_depth": 3, "allow": ["a-b", "c"]}, True), ({"flag": True}, True),
    ({"Mode": "x"}, False), ({"mode": "Has Space"}, False), ({"mode": "x" * 60}, False), ({"n": 5000}, False),
    ({"x": {"nested": 1}}, False), ({"x": 1.5}, False), ("abc", False), ({"x": ["a"] * 20}, False),
])
def test_fix_params_are_typed(params, ok):
    r = mutate(fix_recipe(), params=params)
    assert (schema.validate(r) == []) == ok, schema.validate(r)


# ---- detection -------------------------------------------------------------------------------

def test_detection_requires_structural_predicate_not_api_name_alone():
    r = detection_recipe()
    only_name = mutate(r, predicates=[{"type": "exact-callee"}])
    assert has(errors_of(only_name), "API name alone is never enough")
    assert has(errors_of(mutate(r, predicates=[])), "predicates")
    assert has(errors_of(mutate(r, predicates=DROP)), "predicates")
    src = source_detection_recipe()
    assert has(errors_of(mutate(src, predicates=[{"type": "exact-callee"}])), "structural")
    san = sanitizer_detection_recipe()
    assert has(errors_of(mutate(san, predicates=[{"type": "exact-callee"}])), "structural")


def test_sink_predicates_must_agree_with_capability_slot():
    r = detection_recipe()
    assert has(errors_of(mutate(r, predicates=[{"type": "exact-callee"}, {"type": "keyword-argument"}])), "keyword-argument")
    cap = dict(r["capability"])
    cap.pop("argument_index")
    cap["argument_keyword"] = "command"
    ok = mutate(r, capability=cap, predicates=[{"type": "exact-callee"}, {"type": "keyword-argument"}])
    assert schema.validate(ok) == []
    both = dict(r["capability"], argument_keyword="command")
    assert has(errors_of(mutate(r, capability=both)), "exactly one")
    recv = {k: v for k, v in r["capability"].items() if k != "argument_index"}
    recv["receiver"] = True
    assert schema.validate(mutate(r, capability=recv, predicates=[{"type": "receiver-tainted"}])) == []


def test_sink_rule_id_must_exist_and_match_the_class():
    cap = dict(detection_recipe()["capability"])
    assert has(errors_of(mutate(detection_recipe(), capability=dict(cap, rule_id="NOPE999"))), "catalogued")
    assert has(errors_of(mutate(detection_recipe(), capability=dict(cap, rule_id="XSS001"))) + errors_of(mutate(detection_recipe(), capability=dict(cap, rule_id="PY101"))), "different vulnerability class")
    no_rule = {k: v for k, v in cap.items() if k != "rule_id"}
    assert has(errors_of(mutate(detection_recipe(), capability=no_rule)), "rule_id")


@pytest.mark.parametrize("callee", ["os.system(x)", "a b", "x/y", "../x", "a..b", "1abc", "http://x", ""])
def test_callee_must_be_a_dotted_identifier(callee):
    cap = dict(detection_recipe()["capability"], callee=callee)
    assert errors_of(mutate(detection_recipe(), capability=cap))


def test_detection_module_predicate():
    r = detection_recipe()
    good = mutate(r, predicates=[{"type": "argument-position"}, {"type": "module-imported", "module": "taskrunner"}])
    assert schema.validate(good) == []
    assert errors_of(mutate(r, predicates=[{"type": "argument-position"}, {"type": "module-imported"}]))
    assert errors_of(mutate(r, predicates=[{"type": "argument-position", "module": "x"}]))
    assert errors_of(mutate(r, predicates=[{"type": "argument-position", "extra": 1}]))


def test_propagator_and_guard_shapes():
    base = detection_recipe()
    prop = mutate(base, capability={"type": "propagator", "callee": "util.passthrough", "from_argument": 0, "to": "return"},
                  predicates=[{"type": "argument-flows-to-return"}])
    assert schema.validate(prop) == []
    assert errors_of(mutate(prop, capability={"type": "propagator", "callee": "util.passthrough"}))
    guard = mutate(base, capability={"type": "guard", "guard_kind": "allowlist-membership"}, predicates=[{"type": "dominates-sink"}])
    assert schema.validate(guard) == []
    assert errors_of(mutate(guard, capability={"type": "guard", "guard_kind": "vibes"}))
    assert errors_of(mutate(guard, predicates=[{"type": "exact-callee"}]))


def test_source_detection_requires_source_kind():
    r = source_detection_recipe()
    app = {k: v for k, v in r["applicability"].items() if k != "source_kind"}
    assert has(errors_of(mutate(r, applicability=app)), "source_kind")


def test_sanitizer_transform_origin_closed():
    r = sanitizer_detection_recipe()
    assert schema.validate(mutate(r, capability=dict(r["capability"], transforms_to=None))) == []
    assert errors_of(mutate(r, capability=dict(r["capability"], transforms_to="Cleared")))


# ---- gates / stats / evidence / quarantine ---------------------------------------------------

def test_gates_validation():
    ok = {"peer_reviewed": True, "review_sha256": "a" * 64, "positive_fixtures": 2, "negative_fixtures": 1, "holdout_passed": True}
    assert schema.validate(mutate(exploit_recipe(), gates=ok)) == []
    for bad in (dict(ok, review_sha256="xyz"), dict(ok, peer_reviewed="yes"), dict(ok, positive_fixtures=-1),
                dict(ok, extra=1), dict(ok, review_sha256=None), dict(ok, holdout_passed=1), "x"):
        assert errors_of(mutate(exploit_recipe(), gates=bad)), bad


def test_exploit_stats_consistency():
    good = {"matched": 5, "attempted": 4, "sink_reached": 3, "oracle_verified": 2, "accelerated": 1, "timed_out": 1,
            "independent_shapes": 1, "regressions": 0, "false_matches": 0, "duration_s": 12.5, "docker_minutes": 0.5,
            "rejected": {"proof": 1}}
    assert schema.validate(mutate(exploit_recipe(), stats=good)) == []
    assert has(errors_of(mutate(exploit_recipe(), stats=dict(good, oracle_verified=4))), "inconsistent")
    assert has(errors_of(mutate(exploit_recipe(), stats=dict(good, sink_reached=9))), "inconsistent")
    assert has(errors_of(mutate(exploit_recipe(), stats=dict(good, timed_out=9))), "timed_out")
    assert errors_of(mutate(exploit_recipe(), stats=dict(good, fix_proven=1)))
    assert errors_of(mutate(exploit_recipe(), stats=dict(good, attempted=-1)))
    assert errors_of(mutate(exploit_recipe(), stats=dict(good, duration_s=-1)))
    assert errors_of(mutate(exploit_recipe(), stats=dict(good, rejected={"mystery": 1})))


def test_fix_and_detection_stats_consistency():
    good = {"matched": 3, "attempted": 3, "fix_materialized": 2, "fix_proven": 1}
    assert schema.validate(mutate(fix_recipe(), stats=good)) == []
    assert has(errors_of(mutate(fix_recipe(), stats=dict(good, fix_proven=3))), "inconsistent")
    assert errors_of(mutate(fix_recipe(), stats=dict(good, oracle_verified=1)))
    det = {"matched": 3, "attempted": 3, "detected": 2}
    assert schema.validate(mutate(detection_recipe(), stats=det)) == []
    assert has(errors_of(mutate(detection_recipe(), stats=dict(det, detected=5))), "inconsistent")


def test_evidence_and_quarantine_objects():
    ok_ev = {"events": 4, "positive_passes": 2, "negative_passes": 1, "holdout_positive_passes": 1, "independent_repositories": 2}
    assert schema.validate(mutate(exploit_recipe(), evidence=ok_ev)) == []
    assert errors_of(mutate(exploit_recipe(), evidence=dict(ok_ev, events=-1)))
    assert errors_of(mutate(exploit_recipe(), evidence=dict(ok_ev, repository="x")))
    assert schema.validate(mutate(exploit_recipe(), quarantine={"reasons": ["false-match"], "events": 2})) == []
    assert schema.validate(mutate(exploit_recipe(), quarantine=None)) == []
    assert errors_of(mutate(exploit_recipe(), quarantine={"reasons": []}))
    assert errors_of(mutate(exploit_recipe(), quarantine={"reasons": ["Has Space"]}))


# ---- JSON schema files -----------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["detection", "exploit", "fix"])
def test_schema_files_are_valid_draft_2020_12(kind):
    s = schema.load_schema(kind)
    jsonschema.Draft202012Validator.check_schema(s)
    assert s["$id"] == "urn:pyspector:schema:recipe-%s-v2" % kind
    assert s["properties"]["kind"] == {"const": kind}
    assert s["properties"]["schema_version"] == {"const": 2}


def _enum(node):
    return list(node["enum"])


def test_schema_enums_match_operator_ids():
    ex = schema.load_schema("exploit")
    assert _enum(ex["properties"]["operators"]["items"]) == list(ids.EXPLOIT_OPERATORS)
    assert _enum(ex["properties"]["payload_family"]) == list(ids.EXPLOIT_PAYLOAD_FAMILIES)
    assert _enum(ex["properties"]["oracle_family"]) == list(ids.EXPLOIT_ORACLE_FAMILIES)
    assert _enum(ex["properties"]["controls"]["items"]) == list(ids.EXPLOIT_CONTROLS)
    assert _enum(ex["$defs"]["applicability"]["properties"]["entry_shape"]) == list(ids.ENTRY_SHAPES)
    fx = schema.load_schema("fix")
    assert _enum(fx["properties"]["operator"]) == list(ids.FIX_OPERATORS)
    assert _enum(fx["properties"]["proof"]["items"]) == list(ids.FIX_PROOF_GATES)
    assert _enum(fx["$defs"]["preconditions"]["items"]) == list(ids.PRECONDITIONS)
    assert _enum(fx["$defs"]["negative_constraints"]["items"]) == list(ids.NEGATIVE_CONSTRAINTS)
    de = schema.load_schema("detection")
    assert _enum(de["$defs"]["predicate"]["properties"]["type"]) == list(ids.DETECTION_PREDICATES)
    types = [de["$defs"]["capability_%s" % t]["properties"]["type"]["const"] for t in ids.DETECTION_CAPABILITIES]
    assert types == list(ids.DETECTION_CAPABILITIES)
    for kind in ("exploit", "fix", "detection"):
        s = schema.load_schema(kind)
        assert _enum(s["$defs"]["maturity"]) == list(ids.MATURITIES)
        assert _enum(s["$defs"]["applicability"]["properties"]["class"]) == list(ids.RECIPE_CLASSES)


@pytest.mark.parametrize("factory", ALL_VALID)
def test_json_schema_accepts_valid_samples(factory):
    r = factory()
    validator = jsonschema.Draft202012Validator(schema.load_schema(r["kind"]))
    assert list(validator.iter_errors(r)) == []


def _mutations():
    yield "exploit", lambda r: dict(r, operators=["bogus"])
    yield "exploit", lambda r: dict(r, extra=1)
    yield "exploit", lambda r: dict(r, controls=["planned-sink-marker"])
    yield "exploit", lambda r: dict(r, payload_family="command-injection")
    yield "exploit", lambda r: {k: v for k, v in r.items() if k != "operators"}
    yield "exploit", lambda r: dict(r, applicability={k: v for k, v in r["applicability"].items() if k != "entry_shape"})
    yield "exploit", lambda r: dict(r, schema_version=1)
    yield "exploit", lambda r: dict(r, id="nothex")
    yield "fix", lambda r: dict(r, operator="bogus")
    yield "fix", lambda r: dict(r, operator="import-allowlist")      # wrong class
    yield "fix", lambda r: dict(r, preconditions=[])
    yield "fix", lambda r: dict(r, proof=["source-parses"])
    yield "fix", lambda r: dict(r, params={"x": {"y": 1}})
    yield "detection", lambda r: dict(r, predicates=[])
    yield "detection", lambda r: dict(r, capability=dict(r["capability"], type="bogus"))
    yield "detection", lambda r: dict(r, capability={k: v for k, v in r["capability"].items() if k != "rule_id"})
    yield "detection", lambda r: dict(r, predicates=[{"type": "module-imported"}])
    yield "detection", lambda r: dict(r, predicates=[{"type": "exact-callee", "module": "x"}])


@pytest.mark.parametrize("index", range(len(list(_mutations()))))
def test_json_schema_and_validator_agree_on_rejections(index):
    kind, fn = list(_mutations())[index]
    r = fn(copy.deepcopy(KINDS[kind]()))
    validator = jsonschema.Draft202012Validator(schema.load_schema(kind))
    assert list(validator.iter_errors(r)), "JSON schema should reject"
    assert schema.semantic_errors(r), "hand-written validator should reject"
    assert schema.validate(r)


def test_schema_files_are_packaged_data_next_to_the_package():
    for name in schema.SCHEMA_FILES.values():
        assert (Path(schema.__file__).resolve().parent.parent / "schemas" / name).is_file()


def test_validation_never_raises_on_hostile_input():
    for junk in (None, 5, [], {"schema_version": 2}, {"schema_version": 2, "kind": "exploit"},
                 {"schema_version": 2, "kind": "fix", "applicability": [], "operator": {}},
                 {"schema_version": 2, "kind": "detection", "capability": [], "predicates": 3}):
        assert isinstance(schema.validate(junk), list)


def test_validation_errors_never_echo_private_values():
    secrets = ["https://private.example/x?token=abc", "/home/alice/app.py", "AKIAIOSFODNN7EXAMPLE", "acme/webapp", "10.1.2.3"]
    for secret in secrets:
        for recipe in (
            mutate(exploit_recipe(), operators=["use-native-route", secret]),
            mutate(exploit_recipe(), oracle_family=secret),
            mutate(exploit_recipe(), preconditions=[secret]),
            mutate(fix_recipe(), operator=secret),
            mutate(fix_recipe(), params={"x": secret}),
            mutate(fix_recipe(), params={secret: 1}),
            mutate(detection_recipe(), capability=dict(detection_recipe()["capability"], callee=secret)),
            mutate(exploit_recipe(), applicability=dict(exploit_recipe()["applicability"], **{"class": secret})),
        ):
            errs = schema.validate(recipe)
            from pyspector.evolve import privacy
            assert errs or privacy.lint_recipe(recipe)      # a valid identifier is caught by the privacy lint instead
            assert secret not in " | ".join(errs), (secret, errs)


# ---- inert transformation fix recipes ----------------------------------------------------------

def test_a_transformation_recipe_is_inert_guidance_without_an_operator():
    r = transformation_recipe()
    assert schema.is_transformation_fix(r) and not schema.is_transformation_fix(fix_recipe())
    assert "operator" not in r and "params" not in r
    assert schema.validate(mutate(r, maturity="quarantined", quarantine={"reasons": ["false-match"]})) == []
    for token in ids.FIX_TRANSFORMATIONS:
        app = dict(r["applicability"], **{"class": ids.FIX_TRANSFORMATION_CLASSES[token][0]})
        assert schema.validate(mutate(r, transformation=token, applicability=app)) == [], token


@pytest.mark.parametrize("change,needle", [
    (dict(operator="shell-free-argument-execution"), "not both"),
    (dict(params={"keep_shell": False}), "params require an operator"),
    (dict(maturity="candidate"), "inert"),
    (dict(maturity="stable"), "inert"),
    (dict(transformation="bound-query-parameters"), "does not fix class"),
    (dict(transformation="rewrite-anything"), "not an allowed transformation"),
])
def test_a_transformation_recipe_cannot_carry_an_operator_params_or_an_executable_maturity(change, needle):
    bad = mutate(transformation_recipe(), **change)
    assert has(errors_of(bad), needle), errors_of(bad)
    validator = jsonschema.Draft202012Validator(schema.load_schema("fix"))
    assert list(validator.iter_errors(bad)), "JSON schema should reject"


def test_the_fix_schema_lists_the_transformations_and_their_classes():
    fx = schema.load_schema("fix")
    assert _enum(fx["properties"]["transformation"]) == list(ids.FIX_TRANSFORMATIONS)
    pinned = {}
    for rule in fx["allOf"]:
        token = rule["if"].get("properties", {}).get("transformation", {}).get("const")
        if token:
            pinned[token] = rule["then"]["properties"]["applicability"]["properties"]["class"]["enum"]
    assert pinned == {t: list(c) for t, c in ids.FIX_TRANSFORMATION_CLASSES.items()}
    assert set(ids.FIX_TRANSFORMATION_CLASSES) == set(ids.FIX_TRANSFORMATIONS)
    assert all(set(c) <= ids.RECIPE_CLASS_SET for c in ids.FIX_TRANSFORMATION_CLASSES.values())
    assert not ids.FIX_TRANSFORMATION_SET & ids.FIX_OPERATOR_SET
