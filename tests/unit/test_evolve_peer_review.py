"""Deterministic peer review: approvals, every blocking class of finding, forged evidence, fixture runners."""
import copy
import json
import shutil

import pytest

from pyspector.evolve import attestation as att
from pyspector.evolve import peer_review as pr
from pyspector.evolve.canonical import canonical_sha256, with_id
from pyspector.evolve.peer_review import FixtureSpec, ReviewEvidence
from pyspector.evolve.stats import OutcomeEvent
from test_evolve_samples import (DROP, detection_recipe, exploit_recipe, fix_recipe, mutate, sanitizer_detection_recipe,
                                 transformation_recipe)
from test_fix_support import FIXTURES, line_of, make_descriptor

SUCCESS = {"exploit": "verified", "fix": "proven", "detection": "detected"}


@pytest.fixture(autouse=True)
def no_ambient_key(monkeypatch):
    monkeypatch.delenv(att.KEY_ENV, raising=False)
    monkeypatch.delenv(att.KEY_FILE_ENV, raising=False)


def good_fix(**over):
    kw = dict(params={"reject_leading_dash": True},
              proof=["exploit-reproduced-before", "source-parses", "existing-tests-pass", "original-exploit-blocked",
                     "benign-control-preserved", "negative-control-preserved", "restore-reproduces-exploit"])
    kw.update(over)
    return fix_recipe(**kw)


def fixtures_for(recipe, pos=1, neg=1, **over):
    sha = canonical_sha256(recipe)
    items = [FixtureSpec("p%d" % i, "positive", "recorded", {"recipe_sha256": sha, "outcome": SUCCESS[recipe["kind"]]})
             for i in range(pos)]
    items += [FixtureSpec("n%d" % i, "negative", "recorded", {"recipe_sha256": sha, "outcome": "not-reproduced"})
              for i in range(neg)]
    return items


def evidence_for(*recipes, **over):
    ev = ReviewEvidence(fixtures={r["id"]: fixtures_for(r) for r in recipes})
    for k, v in over.items():
        setattr(ev, k, v)
    return ev


def codes(report, severity="blocking"):
    return sorted({f.code for f in report.findings if f.severity == severity})


# --------------------------------------------------------------------------------------------
# approval
# --------------------------------------------------------------------------------------------

def test_clean_exploit_and_fix_are_approved_with_a_bound_attestation():
    recipes = [exploit_recipe(), good_fix()]
    report = pr.review(recipes, evidence_for(*recipes), base_manifest_sha256="b" * 64)
    assert report.decision == "approve", [f.to_dict() for f in report.blocking]
    assert report.blocking == [] and report.approved
    assert all(c["passed"] for c in report.checks) and {c["name"] for c in report.checks} == set(pr.CHECK_NAMES)
    a = report.attestation
    assert a["decision"] == "approve" and a["base_manifest_sha256"] == "b" * 64
    assert att.verify_attestation(a, recipes, base_manifest_sha256="b" * 64).ok
    assert att.fixture_counts(a) == {r["id"]: (1, 1) for r in recipes}
    assert report.fixture_counts == att.fixture_counts(a)


def test_review_accepts_a_staged_set_object():
    class Staged:
        recipes = [exploit_recipe()]
        base_manifest_sha256 = "c" * 64

    report = pr.review(Staged(), evidence_for(*Staged.recipes))
    assert report.approved and report.attestation["base_manifest_sha256"] == "c" * 64


def test_detection_recipe_with_structural_predicate_and_public_callee():
    r = detection_recipe()
    assert pr.review([r], evidence_for(r)).decision == "reject"          # taskrunner is not a public module
    assert "callee-not-public" in codes(pr.review([r], evidence_for(r)))
    ok = pr.review([r], evidence_for(r), public_modules=["taskrunner"])
    assert ok.approved, [f.to_dict() for f in ok.blocking]
    stdlib = detection_recipe(capability={"type": "sink", "callee": "subprocess.run", "call_shape": "function",
                                          "argument_index": 0, "rule_id": "PY102"})
    assert pr.review([stdlib], evidence_for(stdlib)).approved


def test_deterministic_report():
    recipes = [exploit_recipe(), good_fix()]
    a = pr.review(recipes, evidence_for(*recipes), now=1000.0).to_dict()
    b = pr.review(list(reversed(recipes)), evidence_for(*recipes), now=1000.0).to_dict()
    assert a == b


# --------------------------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------------------------

def test_missing_fixtures_need_work_and_attestation_rejects():
    r = exploit_recipe()
    for ev in (ReviewEvidence(), ReviewEvidence(fixtures={r["id"]: fixtures_for(r, neg=0)}),
               ReviewEvidence(fixtures={r["id"]: fixtures_for(r, pos=0)})):
        report = pr.review([r], ev)
        assert report.decision == "needs-work" and "fixtures-missing" in codes(report)
        assert report.attestation["decision"] == "reject"
        assert not att.verify_attestation(report.attestation, [r]).ok


def test_failing_positive_fixture_blocks_and_negative_match_rejects():
    r = exploit_recipe()
    sha = canonical_sha256(r)
    bad_pos = fixtures_for(r) + [FixtureSpec("p-bad", "positive", "recorded", {"recipe_sha256": sha, "outcome": "not-reproduced"})]
    report = pr.review([r], ReviewEvidence(fixtures={r["id"]: bad_pos}))
    assert report.decision == "needs-work" and "fixture-failed" in codes(report)
    bad_neg = fixtures_for(r) + [FixtureSpec("n-bad", "negative", "recorded", {"recipe_sha256": sha, "outcome": "verified"})]
    report = pr.review([r], ReviewEvidence(fixtures={r["id"]: bad_neg}))
    assert report.decision == "reject" and "negative-fixture-matched" in codes(report)


def test_fixture_evidence_for_another_recipe_version_does_not_count():
    r = exploit_recipe()
    other = exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])
    ev = ReviewEvidence(fixtures={r["id"]: fixtures_for(other)})
    report = pr.review([r], ev)
    assert report.decision == "needs-work" and "fixtures-missing" in codes(report)


def test_unknown_outcomes_and_polarity_never_pass():
    r = exploit_recipe()
    sha = canonical_sha256(r)
    runner = pr.RecordedEvidenceRunner()
    assert not runner.run(r, FixtureSpec("x", "negative", "recorded", {"recipe_sha256": sha, "outcome": "inconclusive"})).passed
    assert not runner.run(r, FixtureSpec("x", "negative", "recorded", {"recipe_sha256": sha})).passed
    assert not runner.run(r, FixtureSpec("x", "weird", "recorded", {"recipe_sha256": sha, "outcome": "verified"})).passed
    assert not pr.DefaultFixtureRunner().run(r, FixtureSpec("x", "positive", "mystery", {})).passed


def test_runner_exception_counts_as_failure():
    class Boom:
        def run(self, recipe, fixture):
            raise RuntimeError("boom")

    r = exploit_recipe()
    report = pr.review([r], evidence_for(r), runner=Boom())
    assert "fixture-failed" in codes(report) and report.fixture_counts[r["id"]] == (0, 0)


def test_fixture_counts_come_from_the_runner_not_from_claims():
    r = exploit_recipe(gates={"positive_fixtures": 9, "negative_fixtures": 9})
    report = pr.review([r], evidence_for(r))
    assert report.decision == "reject" and "gates-inflated" in codes(report)
    assert report.fixture_counts[r["id"]] == (1, 1)


# --------------------------------------------------------------------------------------------
# schema / privacy / id / operators / constraints / proof gates
# --------------------------------------------------------------------------------------------

def test_schema_invalid_and_non_canonical_id_reject():
    r = exploit_recipe()
    bad = mutate(r, operators=["use-native-route", "rm-rf", "select-oracle-family"])
    report = pr.review([bad], evidence_for(bad))
    assert report.decision == "reject" and {"schema-invalid", "operator-not-allowlisted"} <= set(codes(report))
    wrong_id = dict(r, id="0" * 16)
    report = pr.review([wrong_id], ReviewEvidence())
    assert report.decision == "reject" and "id-not-canonical" in codes(report)


def test_privacy_violations_reject_and_do_not_echo_values():
    r = exploit_recipe()
    leaky = dict(r, **{"SENTINELkey": ["x"]})
    report = pr.review([leaky], evidence_for(leaky))
    assert report.decision == "reject"
    assert "SENTINEL" not in json.dumps(report.to_dict())
    clean = exploit_recipe()
    terms = pr.review([clean], evidence_for(clean), private_terms=["canary-file"])
    assert terms.decision == "reject" and "privacy-violation" in codes(terms)


def test_operator_allowlist_class_and_registry_params():
    bad_op = mutate(good_fix(), operator="evil-operator")
    assert "operator-not-allowlisted" in codes(pr.review([bad_op], evidence_for(bad_op)))
    wrong_class = mutate(good_fix(), operator="parameterized-sql-query")
    assert "operator-class-mismatch" in codes(pr.review([wrong_class], evidence_for(wrong_class)))
    bad_params = good_fix(params={"not_a_real_param": True})
    report = pr.review([bad_params], evidence_for(bad_params))
    assert report.decision == "reject" and "params-invalid" in codes(report)


def test_a_transformation_recipe_is_reviewed_against_its_closed_vocabulary():
    r = transformation_recipe()
    report = pr.review([r], evidence_for(r))
    assert report.decision == "approve", [f.to_dict() for f in report.blocking]
    wrong_class = mutate(r, applicability=dict(r["applicability"], **{"class": "path-traversal"}))
    assert "operator-class-mismatch" in codes(pr.review([wrong_class], evidence_for(wrong_class)))
    with_params = mutate(r, params={"keep_shell": False})
    assert "params-invalid" in codes(pr.review([with_params], evidence_for(with_params)))
    unknown = mutate(r, transformation="rewrite-anything")
    assert pr.review([unknown], evidence_for(unknown)).decision == "reject"
    # an app fixture can never materialize it: there is no operator to run
    assert pr.EngineFixtureRunner()._fix(r, FIXTURES, make_descriptor()) is False


def test_unregistered_fix_operator_needs_work(monkeypatch):
    class Empty:
        def __contains__(self, op):
            return False

    monkeypatch.setattr(pr, "_fix_registry", lambda: Empty())
    r = good_fix()
    report = pr.review([r], evidence_for(r))
    assert report.decision == "needs-work" and codes(report) == ["operator-unregistered"]


def test_preconditions_and_negative_constraints_are_both_required():
    r = exploit_recipe(preconditions=[])
    assert "preconditions-missing" in codes(pr.review([r], evidence_for(r)))
    r2 = exploit_recipe(negative_constraints=DROP)
    report = pr.review([r2], evidence_for(r2))
    assert report.decision == "needs-work" and "negative-constraints-missing" in codes(report)
    f = good_fix(negative_constraints=[])
    assert pr.review([f], evidence_for(f)).decision in ("needs-work", "reject")
    assert not pr.review([f], evidence_for(f)).approved


def test_detection_without_structural_predicate_is_refused():
    r = detection_recipe(predicates=[{"type": "exact-callee"}])
    report = pr.review([r], evidence_for(r), public_modules=["taskrunner"])
    assert not report.approved and {"predicates-not-structural", "schema-invalid"} & set(codes(report))


def test_required_proof_gates_cannot_be_dropped():
    r = exploit_recipe(controls=["oracle-observed", "negative-control"])
    report = pr.review([r], evidence_for(r))
    assert report.decision == "reject" and "proof-gates-missing" in codes(report)
    f = good_fix(proof=["source-parses", "original-exploit-blocked"])
    assert "proof-gates-missing" in codes(pr.review([f], evidence_for(f)))


def test_weakened_proof_versus_comparable_recipe_is_rejected():
    strong = exploit_recipe(controls=["planned-sink-marker", "oracle-observed", "negative-control", "legitimate-control"])
    weak = exploit_recipe()                                   # same applicability/operators, fewer gates
    assert strong["id"] != weak["id"]
    report = pr.review([weak], evidence_for(weak), existing=[strong])
    assert report.decision == "reject" and "proof-gates-weakened" in codes(report)
    # the stronger recipe is fine against the weaker existing one
    assert pr.review([strong], evidence_for(strong), existing=[weak]).approved
    # and so is the weak one against an unrelated recipe
    other = exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"],
                           controls=["planned-sink-marker", "oracle-observed", "negative-control", "legitimate-control"])
    assert pr.review([weak], evidence_for(weak), existing=[other]).approved


# --------------------------------------------------------------------------------------------
# applicability / abstraction
# --------------------------------------------------------------------------------------------

def test_catch_all_and_inconsistent_applicability():
    f = fix_recipe(applicability={"class": "command-injection", "sink_family": "os-system"},
                   params={"reject_leading_dash": True})
    report = pr.review([f], evidence_for(f))
    assert "applicability-too-broad" in codes(report) and report.decision == "needs-work"
    e = exploit_recipe(applicability=dict(exploit_recipe()["applicability"], flow_shape="unknown"))
    assert "applicability-too-broad" in codes(pr.review([e], evidence_for(e)))
    inconsistent = exploit_recipe(applicability=dict(exploit_recipe()["applicability"], source_kind="http-header"))
    assert "applicability-inconsistent" in codes(pr.review([inconsistent], evidence_for(inconsistent)))
    cli = exploit_recipe(applicability=dict(exploit_recipe()["applicability"], source_kind="cli", entry_shape=None))
    assert "exploit-not-request-driven" in codes(pr.review([cli], evidence_for(cli)))


def test_overspecific_identifiers_are_blocked():
    noisy = detection_recipe(capability={"type": "sink", "callee": "mylib.handler_a1b2c3d4e5f6", "call_shape": "function",
                                         "argument_index": 0, "rule_id": "PY102"})
    report = pr.review([noisy], evidence_for(noisy), public_modules=["mylib"])
    assert report.decision == "reject" and "overspecific-identifier" in codes(report)
    deep = detection_recipe(capability={"type": "sink", "callee": "a.b.c.d.e.f", "call_shape": "function",
                                        "argument_index": 0, "rule_id": "PY102"})
    assert "overspecific-identifier" in codes(pr.review([deep], evidence_for(deep), public_modules=["a"]))
    family = exploit_recipe(applicability=dict(exploit_recipe()["applicability"], sink_family="tenant-1234567"))
    assert "overspecific-identifier" in codes(pr.review([family], evidence_for(family)))


def test_uncatalogued_sink_family_blocks_exploit_and_fix_recipes_and_only_warns_for_detection():
    # (was: only a warning for every kind - a free-form family name is an open channel for customer identifiers)
    r = exploit_recipe(applicability=dict(exploit_recipe()["applicability"], sink_family="homegrown-runner"))
    report = pr.review([r], evidence_for(r))
    assert not report.approved and "sink-family-uncatalogued" in codes(report)
    d = detection_recipe()
    assert "sink-family-uncatalogued" in codes(pr.review([d], evidence_for(d), public_modules=["taskrunner"]), "warning")


# --------------------------------------------------------------------------------------------
# stats / maturity (forged evidence)
# --------------------------------------------------------------------------------------------

def passing(recipe, repo, shape, partition="train"):
    return OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], repository=repo, repository_shape=shape,
                        partition=partition, label="positive", sink_reached=True, oracle_verified=True, duration_s=1.0)


def test_forged_maturity_is_rejected():
    for claim in ("candidate", "stable"):
        r = exploit_recipe(maturity=claim)
        report = pr.review([r], evidence_for(r))
        assert report.decision == "reject" and "maturity-forged" in codes(report), claim
    honest = exploit_recipe(maturity="guidance")
    assert pr.review([honest], evidence_for(honest)).approved


def test_candidate_claim_is_allowed_only_with_earned_evidence():
    r = exploit_recipe(maturity="candidate")
    ev = evidence_for(r)
    ev.events = [passing(r, "repo-a", "shape-1")]
    report = pr.review([r], ev)
    assert report.approved, [f.to_dict() for f in report.blocking]
    s = exploit_recipe(maturity="stable")
    ev2 = evidence_for(s)
    ev2.events = [passing(s, "repo-a", "shape-1")]                  # one shape, no holdout: not stable
    assert "maturity-forged" in codes(pr.review([s], ev2))
    ev3 = evidence_for(s)
    ev3.events = [passing(s, "repo-a", "shape-1"), passing(s, "repo-b", "shape-2"),
                  passing(s, "repo-c", "shape-3", partition="holdout")]
    assert pr.review([s], ev3).approved


def test_stats_and_evidence_may_not_exceed_events():
    forged = exploit_recipe(stats={"matched": 50, "attempted": 50, "sink_reached": 50, "oracle_verified": 50})
    report = pr.review([forged], evidence_for(forged))
    assert report.decision == "reject" and "stats-inconsistent" in codes(report)
    claim = exploit_recipe(evidence={"events": 10, "positive_passes": 10})
    assert "stats-inconsistent" in codes(pr.review([claim], evidence_for(claim)))
    honest = exploit_recipe(stats={"matched": 1, "attempted": 1, "sink_reached": 1, "oracle_verified": 1})
    ev = evidence_for(honest)
    ev.events = [passing(honest, "repo-a", "shape-1")]
    assert pr.review([honest], ev).approved
    # re-staging an existing recipe may keep the stats the live corpus already has
    assert pr.review([honest], evidence_for(honest), existing=[honest]).approved


def test_forged_review_and_holdout_gates():
    r = exploit_recipe(gates={"peer_reviewed": True, "review_sha256": "e" * 64})
    assert "gates-inflated" in codes(pr.review([r], evidence_for(r)))
    h = exploit_recipe(gates={"holdout_passed": True})
    assert "gates-inflated" in codes(pr.review([h], evidence_for(h)))


def test_negative_events_trigger_quarantine_rejection():
    r = exploit_recipe()
    ev = evidence_for(r)
    ev.events = [OutcomeEvent(recipe_id=r["id"], kind="exploit", label="negative", repository="repo-n", matched=True,
                              attempted=True, sink_reached=True, oracle_verified=True)]
    report = pr.review([r], ev)
    assert report.decision == "reject" and "evidence-quarantine-trigger" in codes(report)


def test_staged_quarantined_recipe_is_a_warning_not_a_forgery():
    r = exploit_recipe(maturity="quarantined", quarantine={"reasons": ["manual"], "events": 0})
    report = pr.review([r], evidence_for(r))
    assert "staged-recipe-quarantined" in codes(report, "warning") and "maturity-forged" not in codes(report)


# --------------------------------------------------------------------------------------------
# set-level
# --------------------------------------------------------------------------------------------

def test_empty_and_duplicate_sets_never_approve():
    report = pr.review([], ReviewEvidence())
    assert report.decision == "needs-work" and report.attestation["decision"] == "reject"
    r = exploit_recipe()
    report = pr.review([r, copy.deepcopy(r)], evidence_for(r))
    assert report.decision == "reject" and "duplicate-recipe" in codes(report)


def test_one_bad_recipe_rejects_the_whole_set_and_never_yields_an_approving_attestation():
    good, bad = exploit_recipe(), exploit_recipe(maturity="stable", operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])
    report = pr.review([good, bad], evidence_for(good, bad))
    assert report.decision == "reject"
    assert report.attestation["decision"] == "reject"
    assert not att.verify_attestation(report.attestation, [good, bad]).ok
    assert not att.verify_attestation(report.attestation, [good]).ok


def test_signed_when_a_key_is_configured(monkeypatch):
    monkeypatch.setenv(att.KEY_ENV, "review-key")
    r = exploit_recipe()
    report = pr.review([r], evidence_for(r))
    assert "signature" in report.attestation and att.verify_attestation(report.attestation, [r]).signed


def test_coerce_evidence_variants():
    assert pr.coerce_evidence(None).events == []
    ev = pr.coerce_evidence({"events": [{"recipe_id": "a" * 16}], "fixtures": {"a" * 16: [
        {"name": "n", "polarity": "positive", "kind": "recorded", "data": {"outcome": "verified"}}]},
        "stable_regressions": ["x"], "release_quarantine": ["y"]})
    assert ev.fixtures["a" * 16][0].polarity == "positive" and ev.stable_regressions == ["x"]
    assert ReviewEvidence.from_dict(ev.to_dict()).to_dict() == ev.to_dict()
    assert pr.coerce_evidence([{"recipe_id": "a" * 16}]).events
    with pytest.raises(TypeError):
        pr.coerce_evidence(42)


# --------------------------------------------------------------------------------------------
# engine fixture runner
# --------------------------------------------------------------------------------------------

def descriptor_dict_for(project):
    src = (project / "app.py").read_text()
    return make_descriptor("app.py", line_of(src, "os.system("), "os.system").to_dict()


def test_engine_runner_fix_recipe_on_real_fixture_apps(tmp_path):
    good, unfixable = tmp_path / "good", tmp_path / "unfixable"
    shutil.copytree(FIXTURES / "cmdi_project", good)
    shutil.copytree(FIXTURES / "unfixable_project", unfixable)
    recipe = good_fix()
    runner = pr.EngineFixtureRunner()
    pos = FixtureSpec("good", "positive", "app", {"app_dir": str(good), "descriptor": descriptor_dict_for(good)})
    neg = FixtureSpec("unfixable", "negative", "app", {"app_dir": str(unfixable), "descriptor": descriptor_dict_for(unfixable)})
    assert runner.run(recipe, pos).passed
    assert runner.run(recipe, neg).passed                                # the operator refuses: the recipe must not "succeed"
    assert not runner.run(recipe, FixtureSpec("wrong", "positive", "app",
                                              {"app_dir": str(unfixable), "descriptor": descriptor_dict_for(unfixable)})).passed
    assert not runner.run(recipe, FixtureSpec("wrong", "negative", "app",
                                              {"app_dir": str(good), "descriptor": descriptor_dict_for(good)})).passed
    # full review through the default runner mixes recorded and app fixtures
    ev = ReviewEvidence(fixtures={recipe["id"]: [pos, neg]})
    report = pr.review([recipe], ev)
    assert report.approved, [f.to_dict() for f in report.blocking]


def test_engine_runner_exploit_recipe_uses_the_verification_engine(tmp_path):
    seen = {}

    class FakeResult:
        def __init__(self, outcome):
            self.outcome = outcome

        def proof_errors(self):
            return []

    class FakeEngine:
        def __init__(self, app_dir, options, book):
            seen["hint"] = book.exploit_hints(make_descriptor(), None)[0]
            seen["candidate_ok"] = options.use_candidate_recipes
            self.outcome = "verified" if "vuln" in str(app_dir) else "not-reproduced"

        def verify(self, descriptors):
            return {descriptors[0].finding_id: FakeResult(self.outcome)}

    runner = pr.EngineFixtureRunner(engine_factory=lambda d, o, b: FakeEngine(d, o, b))
    recipe = exploit_recipe()
    desc = make_descriptor().to_dict()
    pos = FixtureSpec("p", "positive", "app", {"app_dir": str(tmp_path / "vuln"), "descriptor": desc})
    neg = FixtureSpec("n", "negative", "app", {"app_dir": str(tmp_path / "safe"), "descriptor": desc})
    assert runner.run(recipe, pos).passed and runner.run(recipe, neg).passed
    assert seen["hint"].recipe_id == recipe["id"] and seen["hint"].operators == recipe["operators"]
    assert seen["hint"].oracle_family == "canary-file" and seen["candidate_ok"] is True
    assert not runner.run(recipe, FixtureSpec("p", "positive", "app", {"app_dir": str(tmp_path / "safe"), "descriptor": desc})).passed
    assert not runner.run(detection_recipe(), pos).passed                 # detection fixtures are recorded-only
    assert not runner.run(recipe, FixtureSpec("bad", "positive", "app", {})).passed
