"""Acceptance checks on the PACKAGED recipe corpus (``src/pyspector/corpus``): PLAN "No private run data enters
the public corpus", "Stable recipes do not regress the upstream PySpector test suite" (this file is part of
that suite and pins the scanner side of it) and the consistency of what the seeding command wrote.

Everything runs against the files shipped in the package, never against a copy."""
from __future__ import annotations

import ast
import json
import os
import tempfile
import warnings
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pytest

from pyspector._rust_core import run_scan
from pyspector.cli import AstEncoder
from pyspector.config import apply_detection_recipes, get_default_rules
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import governance, operator_ids as ids, privacy, regressions, schema
from pyspector.evolve.benchmark import default_benchmark_path, load_benchmark
from pyspector.evolve.canonical import has_canonical_id

REPO = Path(__file__).resolve().parent.parent.parent
CORPUS = corpus_mod.packaged_corpus_dir()
RUST_FIXTURES = REPO / "tests" / "fixtures" / "rust_regression"

GROUPS: Dict[str, List[str]] = {
    "flask": ["flask_app.py"],
    "fastapi": ["fastapi_app.py"],
    "aiohttp": ["aiohttp_app.py"],
    "django": ["django_views.py", "django_cbv.py", "drf_views.py", "django_urls.py"],
}


@pytest.fixture(scope="module")
def packaged() -> corpus_mod.Corpus:
    return corpus_mod.load_corpus(CORPUS)


def all_recipes(packaged):
    return packaged.all()


# --------------------------------------------------------------------------------------------
# privacy, schema, identity, manifest
# --------------------------------------------------------------------------------------------

def test_the_packaged_corpus_is_the_one_the_loader_defaults_to():
    assert corpus_mod.default_corpus_dir() == CORPUS or corpus_mod.CORPUS_ENV in os.environ
    assert (CORPUS / "manifest.json").is_file()


def test_the_privacy_lint_of_the_whole_corpus_is_clean():
    assert privacy.lint_corpus(CORPUS) == {}


def test_every_recipe_validates_against_the_v2_schema_and_loads_clean(packaged):
    assert not packaged.errors and not packaged.manifest_errors
    assert packaged.validate() == {}
    for item in all_recipes(packaged):
        assert item.status == schema.STATUS_V2, item.id
        assert schema.validate(item.recipe) == [], item.id
        assert item.privacy == [] and item.errors == [], item.id


def test_canonical_ids_match_content_and_file_names(packaged):
    assert len(packaged) == sum(1 for _ in CORPUS.rglob("*.json")) - 1                  # every file is a recipe
    for item in all_recipes(packaged):
        assert has_canonical_id(item.recipe), item.id
        assert item.path is not None and item.path.stem == item.id
        assert item.path == corpus_mod.recipe_path(CORPUS, item.recipe)                  # canonical storage location
        assert item.kind == item.recipe["kind"] and item.path.parts[-4] == corpus_mod.KIND_DIRS[item.kind]


def test_the_manifest_is_consistent_with_the_files(packaged):
    assert corpus_mod.verify_manifest(packaged) == []
    manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    listed = {rid for kind in manifest["recipes"].values() for rid in kind}
    assert listed == {item.id for item in all_recipes(packaged)}
    assert manifest["schema_version"] == ids.SCHEMA_VERSION


def test_no_recipe_claims_more_than_the_evidence_supports(packaged):
    for item in all_recipes(packaged):
        result = governance.compute_maturity(item.recipe)
        claimed, earned = ids.MATURITY_RANK.get(result.claimed, -1), ids.MATURITY_RANK.get(result.earned, -1)
        assert result.earned != "quarantined", (item.id, result.reasons)
        assert claimed <= earned, (item.id, result.claimed, result.earned, result.reasons)
        assert result.effective == item.recipe["maturity"] == item.effective_maturity, item.id
        assert governance.R_NOT_EARNED not in result.reasons, item.id


def test_stable_recipes_carry_the_full_evidence_of_every_gate(packaged):
    stable = [i for i in all_recipes(packaged) if i.effective_maturity == "stable"]
    for item in stable:
        gates = governance.compute_maturity(item.recipe).gates
        assert all(gates[name] for name in governance.GATE_NAMES), (item.id, gates)
        recipe = item.recipe
        assert recipe["gates"]["peer_reviewed"] is True and recipe["gates"]["holdout_passed"] is True
        assert recipe["gates"]["positive_fixtures"] >= 1 and recipe["gates"]["negative_fixtures"] >= 1
        assert recipe["stats"]["independent_shapes"] >= governance.MIN_STABLE_SHAPES
        assert recipe["stats"].get("regressions", 0) == 0 and recipe["stats"].get("false_matches", 0) == 0
        assert "quarantine" not in recipe
    assert {i.effective_maturity for i in all_recipes(packaged)} <= {"stable", "candidate", "guidance"}


def test_recipes_only_use_allowlisted_operators_and_typed_parameters(packaged):
    from pyspector.fix.registry import default_registry

    registry = default_registry()
    for item in all_recipes(packaged):
        recipe = item.recipe
        if item.kind == "exploit":
            assert set(recipe["operators"]) <= ids.EXPLOIT_OPERATOR_SET, item.id
        elif item.kind == "fix" and schema.is_transformation_fix(recipe):
            # the abstraction of a proven model-written change: a closed-vocabulary kind, inert guidance forever
            assert recipe["transformation"] in ids.FIX_TRANSFORMATION_SET, item.id
            assert recipe["applicability"]["class"] in ids.FIX_TRANSFORMATION_CLASSES[recipe["transformation"]]
            assert "params" not in recipe and item.effective_maturity == "guidance", item.id
        elif item.kind == "fix":
            assert recipe["operator"] in ids.FIX_OPERATOR_SET
            registry.validate_params(recipe["operator"], dict(recipe.get("params") or {}))
            assert (recipe["applicability"]["class"] in ids.FIX_OPERATOR_CLASSES[recipe["operator"]])


# --------------------------------------------------------------------------------------------
# the corpus and the benchmark's derivation record
# --------------------------------------------------------------------------------------------

def test_no_recipe_is_recorded_as_derived_from_a_holdout_repository_of_the_benchmark(packaged):
    """The seeded recipes record the benchmark repositories they came from, all of them train.  A recipe
    learned by ``pyspector online`` came from repositories outside the benchmark: its derivation stays in
    the run's private manifest, and its holdout evidence is the run's own (checked for stable recipes by
    test_stable_recipes_carry_the_full_evidence_of_every_gate)."""
    bench = load_benchmark(default_benchmark_path())
    train = {r.repository_token for r in bench.by_partition("train")}
    recorded = {item.id: bench.manifest.derived_from[item.id] for item in all_recipes(packaged)
                if item.id in bench.manifest.derived_from}
    assert recorded, "the seeded recipes record their derivation in the benchmark manifest"
    for rid, tokens in recorded.items():
        assert tokens, "recipe %s has an empty derivation in the benchmark manifest" % rid
        assert set(tokens) <= train, "recipe %s was derived from a holdout repository" % rid
    assert regressions.check_leakage(bench.manifest, {}) == []


# --------------------------------------------------------------------------------------------
# a default scan with the seeded corpus is the scan without it (except documented detection recipes)
# --------------------------------------------------------------------------------------------

def _encode(src: str) -> str:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore")
        return json.dumps(ast.parse(src), cls=AstEncoder)


def scan(group: str, rules: str) -> Set[Tuple[str, str, int]]:
    data = []
    for name in GROUPS[group]:
        content = (RUST_FIXTURES / name).read_text(encoding="utf-8")
        data.append({"file_path": name, "content": content, "ast_json": _encode(content)})
    with tempfile.TemporaryDirectory(prefix="pys_acc_") as root:
        return {(i.file_path, i.rule_id, i.line_number) for i in run_scan(root, rules, {"exclude": []}, data)}


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_a_default_scan_with_the_seeded_corpus_finds_what_an_empty_corpus_finds(group, packaged, tmp_path):
    empty = tmp_path / "empty-corpus"
    empty.mkdir()
    base_rules, empty_fragment = apply_detection_recipes(get_default_rules(), True, empty)
    assert not empty_fragment.entries                                      # the baseline: an empty corpus compiles to nothing
    seeded_rules, fragment = apply_detection_recipes(get_default_rules(), True, CORPUS)
    stable_detection = {i.id for i in packaged.select("detection")}
    if not stable_detection:
        assert not fragment.entries and seeded_rules == base_rules         # byte-identical ruleset
    base, seeded = scan(group, base_rules), scan(group, seeded_rules)
    assert base <= seeded, "a recipe removed a finding: %s" % sorted(base - seeded)
    extra = seeded - base
    if extra:
        # an extra finding is only legitimate when a stable detection recipe produced it
        assert stable_detection, sorted(extra)
    else:
        assert seeded == base


# --------------------------------------------------------------------------------------------
# the default production wiring accepts the packaged recipes (regression: the engine used to crash on corpus hints)
# --------------------------------------------------------------------------------------------

def test_the_default_recipe_book_feeds_the_verification_engine_without_crashing(packaged):
    from pyspector.verify.pipeline import load_recipe_book
    from pyspector.verify.planning import StrategyHint, usable_hints
    from pyspector.verify.recipes_runtime import validate_operators

    from test_evolve_samples import descriptor

    book = load_recipe_book(True)
    assert book is not None
    exploit = [i for i in packaged.select("exploit")]
    assert exploit, "the seeded corpus holds a stable exploit recipe"
    d = descriptor(flow_shape="concat")
    raw = book.exploit_hints(d, "flask")
    assert raw and all(h.recipe_id in {i.id for i in exploit} for h in raw)          # corpus hints (no .priority)
    usable, rejected = usable_hints(raw)                                             # what the engine does first
    assert usable and not rejected and all(isinstance(h, StrategyHint) for h in usable)
    for hint in usable:
        validate_operators(hint.operators)
        assert hint.maturity == "stable"
        if "select-oracle-family" in hint.operators:
            assert hint.params["select-oracle-family"]["family"]                     # the operator carries its parameter
    # a finding only gets the exploit recipes of its own class
    classes = {i.id: i.recipe["applicability"]["class"] for i in exploit}
    assert all(classes[h.recipe_id] == "command-injection" for h in raw)
    ssrf = book.exploit_hints(descriptor(family="ssrf", sink_family="http-client"), "flask")
    assert all(classes[h.recipe_id] == "ssrf" for h in ssrf)
    assert not {h.recipe_id for h in ssrf} & {h.recipe_id for h in raw}
