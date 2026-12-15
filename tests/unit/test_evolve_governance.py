import copy
import json

import pytest

from pyspector.evolve import governance as gov
from pyspector.evolve import privacy, schema
from pyspector.evolve.canonical import canonical_id
from pyspector.evolve.stats import OutcomeEvent
from test_evolve_samples import (
    DROP, attestation, detection_recipe, exploit_recipe, fix_recipe, full_bundle, mutate, passing_event,
    transformation_recipe,
)

FACTORIES = {"exploit": exploit_recipe, "fix": fix_recipe, "detection": detection_recipe}


def bundle_for(recipe, **kw):
    return full_bundle(recipe, **kw)


@pytest.mark.parametrize("kind", ["exploit", "fix", "detection"])
def test_full_evidence_earns_stable(kind):
    r = FACTORIES[kind](maturity="stable")
    res = gov.compute_maturity(r, bundle_for(r))
    assert res.earned == "stable" and res.effective == "stable" and res.executable
    assert all(res.gates[g] for g in gov.GATE_NAMES), res.gates
    assert res.reasons == []
    assert res.summary.independent_shapes == 3 and res.summary.holdout_passes == 1


@pytest.mark.parametrize("kind", ["exploit", "fix", "detection"])
@pytest.mark.parametrize("claimed", ["stable", "candidate"])
def test_forged_maturity_without_evidence_is_demoted(kind, claimed):
    r = FACTORIES[kind](maturity=claimed)
    for evidence in (None, [], gov.EvidenceBundle()):
        res = gov.compute_maturity(r, evidence)
        assert res.claimed == claimed and res.effective == "guidance" and not res.executable
        assert gov.R_NOT_EARNED in res.reasons
        assert gov.effective_maturity(r, evidence) == "guidance"


def test_forged_gates_and_stats_in_json_do_not_bypass_review_binding():
    r = exploit_recipe(maturity="stable")
    forged = mutate(r, maturity="stable",
                    gates={"peer_reviewed": True, "review_sha256": "ab" * 32, "positive_fixtures": 3, "negative_fixtures": 3, "holdout_passed": True},
                    stats={"matched": 9, "attempted": 9, "sink_reached": 9, "oracle_verified": 9, "independent_shapes": 5})
    res = gov.compute_maturity(forged)
    assert res.effective == "guidance" and not res.gates["peer_review_bound"]
    assert "attestation-not-bound-to-artifact" in res.peer_review_errors


def test_candidate_claim_with_stable_evidence_is_capped_and_promotion_pending():
    r = exploit_recipe(maturity="candidate")
    res = gov.compute_maturity(r, bundle_for(r))
    assert res.earned == "stable" and res.effective == "candidate" and gov.R_PENDING in res.reasons


def test_guidance_claim_stays_guidance_even_with_stable_evidence():
    r = exploit_recipe(maturity="guidance")
    res = gov.compute_maturity(r, bundle_for(r))
    assert res.earned == "stable" and res.effective == "guidance"


# ---- every gate -----------------------------------------------------------------------------

def test_missing_fixtures_blocks_candidate():
    r = exploit_recipe()
    for pos, neg in ((0, 1), (1, 0), (0, 0)):
        res = gov.compute_maturity(r, bundle_for(r, positive_fixtures=pos, negative_fixtures=neg))
        assert res.earned == "guidance" and not res.gates["fixtures_present"] and gov.R_FIXTURES in res.reasons


@pytest.mark.parametrize("breaker,error", [
    (lambda r: None, "attestation-missing"),
    (lambda r: attestation(r, approved=False), "attestation-not-approved"),
    (lambda r: attestation(r, recipe_sha256="0" * 64), "attestation-not-bound-to-artifact"),
    (lambda r: attestation(r, schema_version=2), "attestation-schema-version"),
    (lambda r: attestation(r, policy="other"), "attestation-policy"),
    (lambda r: attestation(r, reviewer={}), "attestation-reviewer-missing"),
    (lambda r: attestation(r, reviewer={"id": ""}), "attestation-reviewer-missing"),
    (lambda r: attestation(r, checks={"privacy": True}), "attestation-checks-incomplete"),
    (lambda r: attestation(r, checks={k: (k != "proof_gates") for k in gov.ATTESTATION_CHECKS}), "attestation-checks-incomplete"),
    (lambda r: "not-a-mapping", "attestation-missing"),
])
def test_peer_review_must_be_approved_and_bound_to_the_artifact(breaker, error):
    r = exploit_recipe()
    res = gov.compute_maturity(r, bundle_for(r, attestation=breaker(r)))
    assert res.earned == "guidance" and not res.gates["peer_review_bound"]
    assert error in res.peer_review_errors and gov.R_REVIEW in res.reasons


def test_attestation_bound_to_an_edited_recipe_is_rejected():
    r = exploit_recipe()
    att = attestation(r)
    edited = mutate(r, operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    res = gov.compute_maturity(edited, bundle_for(edited, attestation=att))
    assert not res.gates["peer_review_bound"]
    assert gov.attestation_errors(att, gov.artifact_sha256(edited)) == ["attestation-not-bound-to-artifact"]
    assert gov.attestation_errors(att, gov.artifact_sha256(r)) == []


def test_artifact_sha_ignores_maturity_gates_stats():
    r = exploit_recipe()
    assert gov.artifact_sha256(mutate(r, maturity="stable", stats={"attempted": 3}, gates={"peer_reviewed": False})) == gov.artifact_sha256(r)


def test_no_positive_proof_blocks_candidate():
    r = exploit_recipe()
    b = bundle_for(r, events=[OutcomeEvent(recipe_id=r["id"], kind="exploit", label="negative", repository="n", matched=True)])
    res = gov.compute_maturity(r, b)
    assert res.earned == "guidance" and gov.R_NO_PROOF in res.reasons
    # a sink hit without the oracle is not a proof
    half = bundle_for(r, events=[OutcomeEvent(recipe_id=r["id"], kind="exploit", repository="a", repository_shape="s", sink_reached=True)])
    assert gov.compute_maturity(r, half).earned == "guidance"


def test_one_positive_proof_earns_candidate_only():
    r = exploit_recipe()
    b = bundle_for(r, events=[passing_event(r, "repo-a", "shape-1")])
    res = gov.compute_maturity(r, b)
    assert res.earned == "candidate" and {gov.R_SHAPES, gov.R_HOLDOUT} <= set(res.reasons)


def test_repeated_runs_of_one_repository_are_not_independent():
    r = exploit_recipe()
    events = [passing_event(r, "repo-a", "shape-1", run_id="r%d" % i) for i in range(5)] + [passing_event(r, "repo-c", "shape-1", partition="holdout")]
    res = gov.compute_maturity(r, bundle_for(r, events=events))
    assert res.summary.independent_shapes == 1 and res.earned == "candidate" and gov.R_SHAPES in res.reasons


def test_two_repositories_with_the_same_shape_are_not_independent():
    r = exploit_recipe()
    events = [passing_event(r, "repo-a", "s"), passing_event(r, "repo-b", "s"), passing_event(r, "repo-c", "s", partition="holdout")]
    assert gov.compute_maturity(r, bundle_for(r, events=events)).earned == "candidate"


def test_two_shapes_needs_two_repositories():
    r = exploit_recipe()
    events = [passing_event(r, "repo-a", "s1"), passing_event(r, "repo-a", "s2"), passing_event(r, "repo-c", "s3", partition="holdout")]
    res = gov.compute_maturity(r, bundle_for(r, events=events))
    assert res.summary.independent_shapes == 2     # a-s1 and c-s3 (matching)
    events = [passing_event(r, "repo-a", "s1"), passing_event(r, "repo-a", "s2")]
    res = gov.compute_maturity(r, bundle_for(r, events=events))
    assert res.summary.independent_shapes == 1 and res.earned == "candidate"


def test_holdout_is_required_and_must_be_a_fresh_repository():
    r = exploit_recipe()
    no_holdout = [passing_event(r, "repo-a", "s1"), passing_event(r, "repo-b", "s2")]
    res = gov.compute_maturity(r, bundle_for(r, events=no_holdout))
    assert res.earned == "candidate" and gov.R_HOLDOUT in res.reasons and not res.gates["holdout_passed"]
    reused = no_holdout + [passing_event(r, "repo-a", "s3", partition="holdout")]
    res = gov.compute_maturity(r, bundle_for(r, events=reused))
    assert not res.gates["holdout_passed"] and res.earned == "candidate"
    fresh = no_holdout + [passing_event(r, "repo-z", "s3", partition="holdout")]
    assert gov.compute_maturity(r, bundle_for(r, events=fresh)).earned == "stable"


def test_holdout_failure_does_not_count_as_holdout_pass():
    r = exploit_recipe()
    failing = OutcomeEvent(recipe_id=r["id"], kind="exploit", repository="repo-z", repository_shape="s3", partition="holdout",
                           label="positive", attempted=True, rejected="proof")
    events = [passing_event(r, "repo-a", "s1"), passing_event(r, "repo-b", "s2"), failing]
    assert gov.compute_maturity(r, bundle_for(r, events=events)).earned == "candidate"


def test_events_of_other_recipes_are_ignored():
    r = exploit_recipe()
    other = fix_recipe()
    b = bundle_for(r)
    b.events = list(b.events) + [passing_event(other, "x", "y")]
    assert gov.compute_maturity(r, b).summary.events == 4


# ---- quarantine ------------------------------------------------------------------------------

@pytest.mark.parametrize("event_kwargs,reason", [
    (dict(false_match=True), gov.R_FALSE_MATCH),
    (dict(reviewed_false_positive=True, sink_reached=True, oracle_verified=True), gov.R_FALSE_MATCH),
    (dict(regression=True), gov.R_REGRESSION),
    (dict(benign_regression=True), gov.R_REGRESSION),
    (dict(unsafe=True), gov.R_UNSAFE),
])
def test_bad_events_quarantine_even_with_stable_evidence(event_kwargs, reason):
    r = exploit_recipe(maturity="stable")
    b = bundle_for(r)
    b.events = list(b.events) + [OutcomeEvent(recipe_id=r["id"], kind="exploit", repository="repo-x", **event_kwargs)]
    res = gov.compute_maturity(r, b)
    assert res.earned == res.effective == "quarantined" and reason in res.reasons and not res.executable
    assert not res.gates["no_false_match"]


def test_negative_fixture_that_succeeds_quarantines():
    r = exploit_recipe(maturity="candidate")
    b = bundle_for(r)
    b.events = list(b.events) + [passing_event(r, "repo-neg", "s", label="negative")]
    res = gov.compute_maturity(r, b)
    assert res.effective == "quarantined" and gov.R_NEGATIVE in res.reasons
    published = OutcomeEvent(recipe_id=r["id"], kind="exploit", label="negative", repository="q", matched=True, published=True)
    b2 = bundle_for(r)
    b2.events = list(b2.events) + [published]
    assert gov.compute_maturity(r, b2).effective == "quarantined"


def test_stable_regression_quarantines_the_new_recipe():
    r = exploit_recipe(maturity="stable")
    res = gov.compute_maturity(r, bundle_for(r, stable_regressions=["abcdef0123456789"]))
    assert res.effective == "quarantined" and gov.R_STABLE_REG in res.reasons and not res.gates["no_stable_regression"]


def test_a_reviewed_false_positive_without_success_claim_is_neutral():
    r = exploit_recipe()
    b = bundle_for(r)
    b.events = list(b.events) + [OutcomeEvent(recipe_id=r["id"], kind="exploit", repository="fp", matched=True, reviewed_false_positive=True)]
    assert gov.compute_maturity(r, b).earned == "stable"


def test_reviewed_false_positive_does_not_count_as_positive_proof():
    r = exploit_recipe()
    fp_only = bundle_for(r, events=[passing_event(r, "a", "s", reviewed_false_positive=True)])
    res = gov.compute_maturity(r, fp_only)
    assert res.summary.positive_passes == 0


def test_invalid_recipe_is_quarantined():
    r = exploit_recipe()
    broken = dict(r, operators=["bogus"])
    res = gov.compute_maturity(broken, bundle_for(broken))
    assert res.effective == "quarantined" and gov.R_SCHEMA in res.reasons and not res.gates["schema_valid"]


def test_privacy_violation_is_quarantined():
    r = mutate(fix_recipe(), params={"target": "https://private.example/x"})
    res = gov.compute_maturity(r, bundle_for(r))
    assert res.effective == "quarantined" and gov.R_PRIVACY in res.reasons and not res.gates["privacy_clean"]


def test_quarantine_is_sticky_until_explicitly_released():
    r = exploit_recipe(maturity="quarantined")
    res = gov.compute_maturity(r, bundle_for(r))
    assert res.effective == "quarantined" and res.reasons == [gov.R_STICKY]
    q = mutate(exploit_recipe(), quarantine={"reasons": ["false-match"], "events": 1})
    assert gov.compute_maturity(q, bundle_for(q)).effective == "quarantined"
    released = gov.compute_maturity(r, bundle_for(r, release_quarantine=True))
    assert released.effective == "guidance" and released.reasons == [gov.R_RELEASED]
    # a release cannot hide a fresh quarantine trigger
    b = bundle_for(r, release_quarantine=True)
    b.events = list(b.events) + [OutcomeEvent(recipe_id=r["id"], kind="exploit", false_match=True)]
    assert gov.compute_maturity(r, b).effective == "quarantined"


def test_v1_and_unknown_versions_never_execute():
    v1 = {"schema_version": 1, "id": "b36bc982634e80e4", "class": "ssrf", "sink": "fetch", "deterministic": True, "maturity": "stable"}
    res = gov.compute_maturity(v1, [passing_event(exploit_recipe(), "a", "b")])
    assert res.effective == "guidance" and not res.executable and res.reasons == [gov.R_GUIDANCE_ONLY]
    future = dict(exploit_recipe(maturity="stable"), schema_version=3)
    assert gov.compute_maturity(future, bundle_for(exploit_recipe())).effective == "guidance"


def test_compute_maturity_is_deterministic():
    r = exploit_recipe()
    b = bundle_for(r)
    assert gov.compute_maturity(r, b).to_dict() == gov.compute_maturity(r, copy.deepcopy(b)).to_dict()


def test_bad_evidence_type_raises():
    with pytest.raises(TypeError):
        gov.compute_maturity(exploit_recipe(), "events")
    with pytest.raises(TypeError):
        gov.compute_maturity("recipe")


def test_dict_events_are_accepted():
    r = exploit_recipe()
    events = [e.to_dict() for e in bundle_for(r).events]
    b = gov.EvidenceBundle(events=events, positive_fixtures=1, negative_fixtures=1, attestation=attestation(r))
    assert gov.compute_maturity(r, b).earned == "stable"
    assert gov.compute_maturity(r, events).earned == "guidance"      # list-only evidence: no review, no fixtures


# ---- decisions / persisted state -------------------------------------------------------------

def test_promotion_moves_one_level_at_a_time():
    r = exploit_recipe(maturity="guidance")
    d = gov.evaluate_promotion(r, bundle_for(r))
    assert (d.action, d.from_maturity, d.to_maturity, d.earned_maturity) == ("promote", "guidance", "candidate", "stable")
    c = mutate(r, maturity="candidate")
    d2 = gov.evaluate_promotion(c, bundle_for(c))
    assert (d2.action, d2.to_maturity) == ("promote", "stable")
    s = mutate(r, maturity="stable")
    d3 = gov.evaluate_promotion(s, bundle_for(s))
    assert (d3.action, d3.to_maturity) == ("hold", "stable")


def test_decision_demote_quarantine_release_and_hold():
    stable = exploit_recipe(maturity="stable")
    d = gov.evaluate_promotion(stable)
    assert (d.action, d.to_maturity) == ("demote", "guidance") and gov.R_NOT_EARNED in d.reasons
    bad = bundle_for(stable, stable_regressions=["x"])
    d = gov.evaluate_promotion(stable, bad)
    assert (d.action, d.to_maturity) == ("quarantine", "quarantined") and gov.R_STABLE_REG in d.reasons
    q = exploit_recipe(maturity="quarantined")
    assert gov.evaluate_promotion(q, bundle_for(q)).action == "hold"
    d = gov.evaluate_promotion(q, bundle_for(q, release_quarantine=True))
    assert (d.action, d.to_maturity) == ("release", "guidance")
    d = gov.evaluate_promotion(exploit_recipe(maturity="guidance"))
    assert d.action == "hold" and d.to_maturity == "guidance"


def test_decision_is_machine_readable():
    r = exploit_recipe()
    d = gov.evaluate_promotion(r, bundle_for(r, positive_fixtures=0)).to_dict()
    json.dumps(d)
    assert d["reasons"] and set(d["gates"]) == set(gov.GATE_NAMES) and d["recipe_sha256"] == gov.artifact_sha256(r)


@pytest.mark.parametrize("kind", ["exploit", "fix", "detection"])
def test_updated_recipe_round_trips_to_runtime_stable(kind):
    r = FACTORIES[kind](maturity="candidate")
    b = bundle_for(r)
    d = gov.evaluate_promotion(r, b)
    assert d.to_maturity == "stable"
    out = gov.updated_recipe(r, b, d)
    assert out["id"] == r["id"] == canonical_id(out)
    assert schema.validate(out) == [] and privacy.lint_recipe(out) == []
    assert out["maturity"] == "stable" and out["gates"]["peer_reviewed"] and out["gates"]["review_sha256"] == gov.artifact_sha256(r)
    assert out["gates"]["holdout_passed"] is True
    # runtime: no raw events, only the persisted aggregates - the recipe is still stable
    res = gov.compute_maturity(out)
    assert res.effective == "stable", res.to_dict()
    # idempotent
    again = gov.updated_recipe(out, b, gov.evaluate_promotion(out, b))
    assert again == out


def test_updated_recipe_contains_only_aggregates():
    r = exploit_recipe(maturity="guidance")
    b = bundle_for(r)
    out = gov.updated_recipe(r, b)
    blob = json.dumps(out)
    for private in ("repo-a", "repo-b", "repo-c", "repo-n", "shape-1", "reviewer-1"):
        assert private not in blob
    assert out["maturity"] == "candidate"
    assert out["stats"]["oracle_verified"] == 3 and out["stats"]["independent_shapes"] == 3


def test_editing_a_reviewed_recipe_demotes_it_at_runtime():
    r = exploit_recipe(maturity="candidate")
    b = bundle_for(r)
    out = gov.updated_recipe(r, b, gov.evaluate_promotion(r, b))
    assert gov.effective_maturity(out) == "stable"
    edited = copy.deepcopy(out)
    edited["operators"] = ["use-native-route", "encode-as-json", "select-oracle-family"]
    edited["id"] = canonical_id(edited)
    assert gov.effective_maturity(edited) == "guidance"
    # claimed maturity cannot be raised by hand either
    lowered = mutate(out, gates=dict(out["gates"], review_sha256=None, peer_reviewed=False))
    assert gov.effective_maturity(lowered) == "guidance"


def test_updated_recipe_quarantines_with_reason_codes():
    r = exploit_recipe(maturity="stable")
    b = bundle_for(r, stable_regressions=["abcdef0123456789"])
    out = gov.updated_recipe(r, b)
    assert out["maturity"] == "quarantined" and out["quarantine"]["reasons"] == [gov.R_STABLE_REG]
    assert schema.validate(out) == []
    assert gov.effective_maturity(out) == "quarantined"
    released = gov.updated_recipe(out, gov.EvidenceBundle(events=[], release_quarantine=True))
    assert released["maturity"] == "guidance" and "quarantine" not in released


def test_runtime_quarantine_from_persisted_regressions():
    r = exploit_recipe(maturity="stable")
    b = bundle_for(r)
    out = gov.updated_recipe(mutate(r, maturity="candidate"), b)
    assert gov.effective_maturity(out) == "stable"
    poisoned = copy.deepcopy(out)
    poisoned["stats"]["false_matches"] = 1
    assert gov.effective_maturity(poisoned) == "quarantined"
    poisoned = copy.deepcopy(out)
    poisoned["stats"]["regressions"] = 2
    assert gov.effective_maturity(poisoned) == "quarantined"


def test_constraints_gate():
    r = mutate(exploit_recipe(), preconditions=DROP, negative_constraints=DROP)
    res = gov.compute_maturity(r, bundle_for(r))
    assert not res.gates["constraints_present"] and res.earned == "guidance" and gov.R_CONSTRAINTS in res.reasons


def test_repository_partition_is_deterministic_and_case_insensitive():
    a = gov.repository_partition("Org/Repo", seed="s", holdout_percent=30)
    assert a == gov.repository_partition("org/repo", seed="s", holdout_percent=30)
    assert a in ("train", "holdout")
    parts = {gov.repository_partition("repo-%d" % i, seed="seed", holdout_percent=25) for i in range(200)}
    assert parts == {"train", "holdout"}
    share = sum(gov.repository_partition("repo-%d" % i, seed="seed", holdout_percent=25) == "holdout" for i in range(2000)) / 2000.0
    assert 0.18 < share < 0.32
    with pytest.raises(ValueError):
        gov.repository_partition("x", seed="s", holdout_percent=0)
    with pytest.raises(ValueError):
        gov.repository_partition("x", seed="s", holdout_percent=100)


def test_a_transformation_recipe_stays_guidance_whatever_its_evidence():
    """The abstraction of a proven model-written change names no operator: every gate can pass and nothing becomes
    executable."""
    r = transformation_recipe()
    res = gov.compute_maturity(r, bundle_for(r))
    assert all(res.gates[g] for g in gov.GATE_NAMES), res.gates
    assert res.earned == "guidance" and res.effective == "guidance" and not res.executable
    assert gov.R_INERT in res.reasons
    decision = gov.evaluate_promotion(r, bundle_for(r))
    assert decision.action == "hold" and decision.to_maturity == "guidance"
    out = gov.updated_recipe(r, bundle_for(r), decision)
    assert out["maturity"] == "guidance" and schema.validate(out) == [] and privacy.lint_recipe(out) == []
    assert gov.compute_maturity(out).effective == "guidance"
    forged = mutate(r, maturity="stable")
    assert gov.compute_maturity(forged, bundle_for(forged)).effective == "quarantined"     # an invalid claim
