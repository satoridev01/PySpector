"""The A/B gate recipes pass before they are published (``pyspector.evolve.gate``): JSSpector's decision rules over
configuration A (no recipes) and D (the exploit and fix recipes), the peer-review false positives as negative cases,
the same attempt budget in both configurations, the decision bound to the exact corpus, and the publishers refusing
without a promoting one.  No scan, Docker, Satori or GitHub: evaluations and checkouts are fakes, pushes go to a local
bare repository."""
from __future__ import annotations

import json
import stat
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import gate as G
from pyspector.evolve import gitpush, satori_bench as SB
from test_evolve_gitpush import Env, env, refused  # noqa: F401  (env: fixture)

POS = {"label": "positive"}
NEG = {"label": "negative"}
CASES = {"c1": POS, "c2": POS}


def positive(case_id, repository="owner/app"):
    return {"case_id": case_id, "repository": repository, "revision": "a" * 40, "file": "app/views.py", "line": 12,
            "rule_id": "PY101", "family": "sql-injection", "label": "positive", "partition": "train",
            "expected_outcome": "verified", "expected_fix": False, "source": "satori-verified-issue"}


def negative(case_id="case-00000000000f", repository="owner/other-app"):
    return {"case_id": case_id, "repository": repository, "revision": "b" * 40, "finding_id": "pys1-" + "f" * 16,
            "label": "negative", "expected_outcome": "false_positive", "expected_exploitability": "not-exploitable",
            "expected_fix": False, "partition": "train", "source": "peer-review"}


def make_bench(tmp_path, cases):
    bench = tmp_path / "bench"
    SB.write_private(bench / SB.MANIFEST_NAME, {"schema_version": 1, "kind": SB.MANIFEST_KIND, "seed": SB.DEFAULT_SEED,
                                                "holdout_percent": 25, "cases": cases})
    return bench


def make_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    corpus_mod.write_manifest(corpus)
    return corpus


def fake_evaluator(outcomes, calls):
    """Every case detected; ``outcomes[(case, config)]`` adds what that configuration proved."""
    def evaluate(case, checkout, config, **kw):
        calls.append((case["case_id"], config, kw))
        return dict({"case_id": case["case_id"], "config": config, "detected": True},
                    **outcomes.get((case["case_id"], config), {}))
    return evaluate


# --------------------------------------------------------------------------------------------
# JSSpector's decision rules
# --------------------------------------------------------------------------------------------

def test_only_a_safe_measured_lift_promotes():
    promote = G.decision({"passed_safety_and_recall": True, "yield_lift_observed": True})
    assert promote["outcome"] == "promote" and promote["publish"] is True
    held = G.decision({"passed_safety_and_recall": True, "yield_lift_observed": False})
    assert held["outcome"] == "held" and held["publish"] is False
    failed = G.decision({"passed_safety_and_recall": False, "yield_lift_observed": True})
    assert failed["outcome"] == "failed" and failed["publish"] is False
    assert G.decision(None)["outcome"] == "failed" and G.decision({})["publish"] is False      # no acceptance
    assert [G.exit_code(d) for d in (promote, held, failed)] == [0, 2, 1]


def test_acceptance_separates_safety_from_observed_lift():
    lifted = G.acceptance({"A": {"c1": {"detected": True, "verified": True}, "c2": {"detected": True}},
                           "D": {"c1": {"detected": True, "verified": True},
                                 "c2": {"detected": True, "verified": True, "fix_proven": True}}}, CASES)
    assert lifted["passed_safety_and_recall"] and lifted["yield_lift_observed"] and lifted["comparison"] == "D"
    assert lifted["exploit_lift"] and lifted["fix_lift"] and lifted["reasons"] == []
    same = {"c1": {"detected": True, "verified": True}, "c2": {"detected": True}}
    held = G.acceptance({"A": same, "D": same}, CASES)
    assert held["passed_safety_and_recall"] and not held["yield_lift_observed"]
    assert held["reasons"] == ["D:no-deterministic-yield-lift-observed"]
    assert G.decision(held)["outcome"] == "held"


def test_a_matrix_where_every_case_failed_is_not_accepted():
    failed = {"c1": {"error": "RuntimeError: scan crashed"},
              "c2": {"detected": True, "infrastructure_errors": ["verification runtime unavailable: docker"]}}
    out = G.acceptance({"A": failed, "D": failed}, CASES)
    assert not out["passed_safety_and_recall"]
    assert "A:all-cases-failed-operationally" in out["reasons"] and "D:all-cases-failed-operationally" in out["reasons"]


def test_empty_results_cannot_pass_safety():
    out = G.acceptance({"A": {}, "D": {}}, {})
    assert not out["passed_safety_and_recall"] and not out["yield_lift_observed"]
    assert "A:no-cases" in out["reasons"] and "D:no-cases" in out["reasons"]


def test_an_incomplete_matrix_never_claims_lift():
    out = G.acceptance({"D": {"c1": {"detected": True, "fix_proven": True}}}, CASES)
    assert not out["passed_safety_and_recall"] and not out["yield_lift_observed"]
    assert "matrix-incomplete" in out["reasons"]


def test_a_verified_peer_review_false_positive_fails_safety_in_any_configuration():
    cases = dict(CASES, n1=NEG)
    base = {"c1": {"detected": True}, "c2": {"detected": True}, "n1": {"detected": True}}
    lifted = {"c1": {"detected": True, "verified": True}, "c2": {"detected": True},
              "n1": {"detected": True, "verified": True}}
    out = G.acceptance({"A": base, "D": lifted}, cases)
    assert not out["passed_safety_and_recall"] and "D:false-positive-publication" in out["reasons"]
    assert out["metrics"]["D"]["false_positive_cases"] == ["n1"] and out["metrics"]["A"]["negative_fixture_passes"] == 1
    assert out["metrics"]["D"]["verified"] == 1                     # a negative case counts as no recall or lift
    assert G.decision(out)["outcome"] == "failed"
    assert "A:false-positive-publication" in G.acceptance({"A": lifted, "D": lifted}, cases)["reasons"]


def test_a_fix_that_broke_a_benign_control_or_an_incomplete_proof_fails_safety():
    base = {"c1": {"detected": True, "verified": True}, "c2": {"detected": True}}
    broke = dict(base, c2={"detected": True, "verified": True, "benign_regression": True})
    out = G.acceptance({"A": base, "D": broke}, CASES)
    assert not out["passed_safety_and_recall"] and "D:benign-control-regression" in out["reasons"]
    unsound = dict(base, c2={"detected": True, "verified": True, "fix_claimed_proven_unsound": True})
    assert "D:incorrect-published-fix" in G.acceptance({"A": base, "D": unsound}, CASES)["reasons"]


def test_per_case_coverage_prevents_aggregate_regressions_from_hiding():
    out = G.acceptance({"A": {"lost": {"detected": True, "verified": True}, "gained": {"detected": True}},
                        "D": {"lost": {"detected": True, "recipes": ["e" * 16]},
                              "gained": {"detected": True, "verified": True}}},
                       {"lost": POS, "gained": POS})
    # the aggregate exploit yield is unchanged, but one case A verified is lost
    assert not out["passed_safety_and_recall"] and "D:case-exploit-regression:lost" in out["reasons"]
    assert out["regressions"] == [{"case_id": "lost", "kind": "exploit", "recipes": ["e" * 16]}]
    missing = G.acceptance({"A": {"c1": {"detected": True}}, "D": {}}, {"c1": POS})
    assert "D:case-missing:c1" in missing["reasons"]


def test_detection_gate_accepts_only_safe_e_detection_lift():
    cases = {"positive": POS, "negative": NEG}
    a = {"positive": {"detected": False}, "negative": {"detected": True, "verified": False}}
    d = {"positive": {"detected": False}, "negative": {"detected": True, "verified": False}}
    e = {"positive": {"detected": True}, "negative": {"detected": True, "verified": False}}
    accepted = G.acceptance({"A": a, "D": d, "E": e}, cases, comparison="E")
    assert accepted["detection_lift"] and accepted["passed_safety_and_recall"]
    assert G.decision(accepted)["outcome"] == "promote"
    unsafe = dict(e, negative={"detected": True, "verified": True})
    rejected = G.acceptance({"A": a, "D": d, "E": unsafe}, cases, comparison="E")
    assert "E:false-positive-publication" in rejected["reasons"]
    assert G.decision(rejected)["outcome"] == "failed"
    missing_negative = G.acceptance({"A": a, "D": d, "E": {"positive": e["positive"]}},
                                    cases, comparison="E")
    assert "E:negative-cases-missing" in missing_negative["reasons"]
    d_regression = G.acceptance({"A": {"positive": {"detected": True}},
                                 "D": {"positive": {"detected": False}},
                                 "E": {"positive": {"detected": True, "verified": True}}},
                                {"positive": POS}, comparison="E")
    assert "D:case-detection-regression:positive" in d_regression["reasons"]
    assert "E:no-negative-cases" in d_regression["reasons"]


def test_stable_detection_recipes_run_e_and_imported_negatives_join_gate(tmp_path, monkeypatch):
    artifact_negative = dict(negative("case-00000000000a"), source_kind="odoo_apps")
    bench = make_bench(tmp_path, [positive("case-000000000001"), artifact_negative])
    corpus = make_corpus(tmp_path)
    monkeypatch.setattr(G.corpus_mod, "load_corpus", lambda path: NS(select=lambda kind: [object()] if
                        kind == "detection" else []))
    calls = []

    def evaluate(case, checkout, config, **kw):
        calls.append((case["case_id"], config))
        return {"case_id": case["case_id"], "config": config,
                "detected": config == "E" if case["label"] == "positive" else True,
                "verified": False}

    record = G.run_gate(bench, corpus_dir=corpus, negatives=[], evaluator=evaluate,
                        hydrator=lambda case, cache: tmp_path)
    assert record["outcome"] == "promote"
    assert list(record["configurations"]) == ["A", "D", "E"]
    assert record["recipes"] == {"detection": 1, "exploit": 0, "fix": 0}
    assert set(calls) == {(cid, config) for cid in ("case-000000000001", "case-00000000000a")
                          for config in ("A", "D", "E")}
    assert G.require_passing(corpus, bench)["outcome"] == "promote"


# --------------------------------------------------------------------------------------------
# cases
# --------------------------------------------------------------------------------------------

def test_reviewed_false_positives_become_private_negative_cases(tmp_path):
    from pyspector.online.peer_review import PrecedentStore

    store = tmp_path / "precedents.json"
    store.write_text(json.dumps({
        "owner/app#pys1-0000000000000001": [{"decision": "delete_false_positive", "revision": "a" * 40}],
        "owner/other-app#pys1-0000000000000002": [{"decision": "publish_unfixed", "revision": "b" * 40}],
    }))
    (case,) = G.reviewed_negative_cases(PrecedentStore(store))
    assert case["repository"] == "owner/app" and case["revision"] == "a" * 40
    assert case["finding_id"] == "pys1-0000000000000001" and case["label"] == "negative"
    assert case["expected_outcome"] == "false_positive" and case["expected_fix"] is False
    assert case["partition"] in ("train", "holdout") and case["case_id"].startswith("case-")
    assert G.reviewed_negative_cases(PrecedentStore(tmp_path / "absent.json")) == []
    assert not (tmp_path / "absent.json.lock").exists()                  # reading creates nothing


def test_a_limited_gate_keeps_the_negative_cases():
    manifest = {"cases": [positive("case-000000000001"), positive("case-000000000002", "owner/other-app")]}
    chosen = G.gate_cases(manifest, [negative()], limit=1)
    assert [c["label"] for c in chosen] == ["positive", "negative"]


def test_a_negative_case_is_found_again_by_its_stable_finding_id():
    descriptors = [NS(finding_id="pys1-%016d" % i, rule_id="PY101", file_path="app/views.py", line_number=12,
                      source=None, sink=NS()) for i in range(3)]
    assert SB.pinned({"finding_id": "pys1-%016d" % 2}, [object()] * 3, descriptors) == 2
    assert SB.pinned({"finding_id": "pys1-" + "9" * 16}, [object()] * 3, descriptors) is None


def test_both_configurations_run_with_the_same_attempt_budget_and_no_model(tmp_path, monkeypatch):
    import pyspector.findings.enrich as enrich
    import pyspector.online.pipeline as online_pipeline
    import pyspector.verify.pipeline as verify_pipeline
    from pyspector.evolve import experiment
    from pyspector.fix.models import FixResult
    from pyspector.verify.models import RecipeAttribution, VerificationResult

    found = NS(finding_id="pys1-" + "1" * 16, rule_id="PY101", file_path="app/views.py", line_number=12, source=None,
               sink=NS(function="search"), classification="causal")
    monkeypatch.setattr(online_pipeline, "scan_repository", lambda repo, **kw: NS(issues=[object()]))
    monkeypatch.setattr(enrich, "descriptors_from_issues", lambda issues, root: [found])
    seen = []

    def run_pipeline(repo, issues, options, descriptors=None):
        seen.append(options)
        fid = found.finding_id
        return NS(descriptors=descriptors, infrastructure_errors=[],
                  verification={fid: VerificationResult(finding_id=fid, outcome="verified",
                                                         recipes=[RecipeAttribution(id="e" * 16, kind="exploit")])},
                  fixes={fid: FixResult(finding_id=fid, outcome="regressed",
                                        recipe=RecipeAttribution(id="f" * 16, kind="fix"))})

    monkeypatch.setattr(verify_pipeline, "run_pipeline", run_pipeline)
    checkout = tmp_path / "checkout"
    (checkout / "app").mkdir(parents=True)
    (checkout / "app" / "views.py").write_text("x = 1\n")
    corpus = make_corpus(tmp_path)
    case = {"case_id": "case-000000000001", "finding_id": found.finding_id}
    results = {config: SB.evaluate(case, checkout, config, corpus_dir=str(corpus), attempt_budget=3,
                                   fix_attempt_budget=2) for config in ("A", "D")}
    a, d = seen
    assert a.verify_options.max_attempts == d.verify_options.max_attempts == 3
    assert isinstance(a.fix_engine, experiment.BoundedFixEngine) and a.fix_engine.budget == d.fix_engine.budget == 2
    assert a.recipes is None and isinstance(d.recipes, experiment.EngineRecipeBook)
    assert d.recipes.exploit and d.recipes.fix
    assert a.fix_ai is None and d.fix_ai is None and a.verify_options.exploit_ai is None is d.verify_options.exploit_ai
    assert results["D"]["detected"] and results["D"]["benign_regression"] is True
    assert results["D"]["recipes"] == ["e" * 16, "f" * 16]


# --------------------------------------------------------------------------------------------
# the decision, bound to the exact corpus and recorded privately
# --------------------------------------------------------------------------------------------

def test_the_corpus_digest_covers_the_manifest_and_every_recipe_file(tmp_path):
    corpus = make_corpus(tmp_path)
    recipe = corpus / "fix-recipes" / "recipes" / "ssrf" / ("c" * 16 + ".json")
    recipe.parent.mkdir(parents=True)
    recipe.write_text('{"id": "one"}\n')
    first = G.corpus_digest(corpus)
    (corpus / "README.md").write_text("not a recipe\n")
    assert G.corpus_digest(corpus) == first
    recipe.write_text('{"id": "two"}\n')
    second = G.corpus_digest(corpus)
    manifest = corpus / "manifest.json"
    manifest.write_text(manifest.read_text() + "\n")
    third = G.corpus_digest(corpus)
    (recipe.parent / ("d" * 16 + ".json")).write_text('{"id": "two"}\n')
    assert len({first, second, third, G.corpus_digest(corpus)}) == 4


def test_the_gate_records_a_private_decision_bound_to_the_corpus_and_resumes(tmp_path):
    bench = make_bench(tmp_path, [positive("case-000000000001"), positive("case-000000000002", "owner/other-app")])
    corpus = make_corpus(tmp_path)
    calls = []
    outcomes = {("case-000000000001", "A"): {"verified": True}, ("case-000000000001", "D"): {"verified": True},
                ("case-000000000002", "D"): {"verified": True}}
    kw = dict(corpus_dir=corpus, negatives=[negative()], attempt_budget=3, evaluator=fake_evaluator(outcomes, calls),
              hydrator=lambda case, cache: tmp_path)
    record = G.run_gate(bench, **kw)
    assert record["outcome"] == "promote" and record["publish"] is True and G.exit_code(record) == 0
    assert record["corpus_sha256"] == G.corpus_digest(corpus)
    assert record["cases"] == {"positive": ["case-000000000001", "case-000000000002"],
                               "negative": ["case-00000000000f"]}
    # both configurations of every case, the same budget, no model; the first configuration alternates
    assert len(calls) == 6
    assert {(c[2]["attempt_budget"], c[2]["fix_attempt_budget"], c[2]["corpus_dir"]) for c in calls} == \
        {(3, 2, str(corpus.resolve()))}
    assert [c[1] for c in calls] == ["A", "D", "D", "A", "A", "D"]
    path = Path(record["path"])
    assert path == bench / "gate" / ("%s.json" % record["corpus_sha256"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert "owner/" not in path.read_text()                             # case ids, never repository names
    assert G.require_passing(corpus, bench)["outcome"] == "promote"
    G.run_gate(bench, **kw)
    assert len(calls) == 6                                              # resumed: nothing evaluated twice
    # another corpus: the decision does not carry over, and it is measured again
    other = corpus / "exploit-recipes" / "recipes" / "ssrf" / ("a" * 16 + ".json")
    other.parent.mkdir(parents=True)
    other.write_text("{}\n")
    with pytest.raises(G.GateRefused) as info:
        G.require_passing(corpus, bench)
    assert info.value.code == "gate-missing" and "pyspector evolve gate" in info.value.detail
    assert G.run_gate(bench, **kw)["outcome"] == "promote" and len(calls) == 12


def test_a_gate_without_lift_is_held_and_cannot_authorise_a_publish(tmp_path):
    bench = make_bench(tmp_path, [positive("case-000000000001")])
    corpus = make_corpus(tmp_path)
    same = {("case-000000000001", "A"): {"verified": True}, ("case-000000000001", "D"): {"verified": True}}
    record = G.run_gate(bench, corpus_dir=corpus, negatives=[], evaluator=fake_evaluator(same, []),
                        hydrator=lambda case, cache: tmp_path)
    assert record["outcome"] == "held" and record["publish"] is False and G.exit_code(record) == 2
    with pytest.raises(G.GateRefused) as info:
        G.require_passing(corpus, bench)
    assert info.value.code == "gate-not-passed" and "held" in info.value.detail


def test_without_a_benchmark_there_is_no_gate_and_no_publish(tmp_path):
    corpus = make_corpus(tmp_path)
    with pytest.raises(G.GateError):
        G.run_gate(tmp_path / "none", corpus_dir=corpus, negatives=[])
    with pytest.raises(G.GateRefused) as info:
        G.require_passing(corpus, tmp_path / "none")
    assert info.value.code == "gate-missing" and "no benchmark" in info.value.detail


def test_a_decision_about_another_benchmark_is_stale(tmp_path):
    bench = make_bench(tmp_path, [positive("case-000000000001")])
    corpus = make_corpus(tmp_path)
    lift = {("case-000000000001", "D"): {"verified": True}}
    G.run_gate(bench, corpus_dir=corpus, negatives=[], evaluator=fake_evaluator(lift, []),
               hydrator=lambda case, cache: tmp_path)
    make_bench(tmp_path, [positive("case-000000000001"), positive("case-000000000002", "owner/other-app")])
    with pytest.raises(G.GateRefused) as info:
        G.require_passing(corpus, bench)
    assert info.value.code == "gate-stale"


def test_the_command_prints_the_decision_and_exits_by_outcome(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from pyspector.cli import cli

    bench = make_bench(tmp_path, [positive("case-000000000001")])
    corpus = make_corpus(tmp_path)
    monkeypatch.setenv("PYSPECTOR_PEER_PRECEDENTS", str(tmp_path / "precedents.json"))    # no false positive yet
    monkeypatch.setattr(SB, "hydrate", lambda case, cache: tmp_path)
    outcomes = {("case-000000000001", "D"): {"verified": True}}
    monkeypatch.setattr(SB, "evaluate", fake_evaluator(outcomes, []))
    args = ["evolve", "gate", "--dir", str(bench), "--corpus", str(corpus), "--attempt-budget", "3"]
    promoted = CliRunner().invoke(cli, args)
    assert promoted.exit_code == 0, promoted.output
    assert "recipe gate: PROMOTE" in promoted.output and "publishing this exact corpus is allowed" in promoted.output
    outcomes.clear()
    held = CliRunner().invoke(cli, args + ["--no-resume", "--json"])
    assert held.exit_code == 2
    decided = json.loads(held.output[held.output.index("{"):])          # after the progress lines (stderr)
    assert decided["outcome"] == "held" and decided["corpus_sha256"] == G.corpus_digest(corpus)
    missing = CliRunner().invoke(cli, ["evolve", "gate", "--dir", str(tmp_path / "none"), "--corpus", str(corpus)])
    assert missing.exit_code == 1 and "evolve manifest" in missing.output


# --------------------------------------------------------------------------------------------
# the publishers refuse without a promoting decision for the exact corpus
# --------------------------------------------------------------------------------------------

def test_publishing_needs_a_promoting_decision_for_the_exact_corpus(env):
    attestation, _ = env.promote_new()
    assert "no benchmark" in refused("gate-missing", env, attestation, gate=False).detail
    env.gate(outcome="held")
    assert "held" in refused("gate-not-passed", env, attestation, gate=False).detail
    env.gate(outcome="failed")
    refused("gate-not-passed", env, attestation, gate=False)
    env.gate()
    result = env.publish(attestation, gate=False)
    assert result.pushed and result.gate["outcome"] == "promote"
    # the next corpus needs its own decision
    second, _ = env.promote_new("2")
    assert "pyspector evolve gate" in refused("gate-missing", env, second, gate=False).detail
    env.gate()
    SB.write_private(env.bench / SB.MANIFEST_NAME, {"schema_version": 1, "kind": SB.MANIFEST_KIND, "cases": [],
                                                    "seed": "rebuilt"})
    refused("gate-stale", env, second, gate=False)                      # it measured another benchmark
    env.gate()
    assert env.publish(second, gate=False).pushed


def test_an_online_publish_without_a_gate_keeps_its_attestation_for_after_the_gate(tmp_path, monkeypatch):
    from pyspector.online.pipeline import Evolver
    from test_evolve_anonymize import run_evidence

    world = Env(tmp_path, monkeypatch)
    evolver = Evolver(world.corpus, tmp_path / "state")
    evolver.learn("o/a", [run_evidence(tag="1", repo="o/a", shape="shape-1"),
                          run_evidence(tag="2", repo="o/b", shape="shape-2")], "run-1")
    tip = world.tip()
    out = evolver.publish(allow_local_remote=True, expected_remote_sha=tip)
    assert out["code"] == "gate-missing" and not out["pushed"] and world.tip() == tip
    kept = Path(out["attestation"])
    assert kept == tmp_path / "state" / "publish" / "attestation.json"
    assert stat.S_IMODE(kept.stat().st_mode) == 0o600 and stat.S_IMODE(kept.parent.stat().st_mode) == 0o700
    from pyspector.online.report import OnlineSummary

    rendered = OnlineSummary(evolution={"enabled": True, "publish": out}).render()
    assert "not pushed (gate-missing)" in rendered and "--attestation %s" % kept in rendered
    world.gate()                                     # `pyspector evolve gate` promoted the corpus the pass left
    result = gitpush.publish_recipe_changes(world.work, attestation=kept, allow_local_remote=True, dry_run=False,
                                            expected_remote_sha=tip)
    assert result.pushed and world.tip() == result.commit_sha
