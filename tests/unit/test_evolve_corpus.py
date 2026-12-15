import ast
import json
import warnings
from pathlib import Path

import pytest
import toml

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import governance, operator_ids as ids, privacy, schema, stats
from pyspector.evolve.canonical import canonical_sha256
from pyspector.evolve.corpus import (
    Corpus, CorpusError, DetectionFragment, ExploitHint, FixCandidate, RecipeBook, apply_fragment,
    compile_detection_fragment, default_corpus_dir, load_corpus, packaged_corpus_dir, save_recipe, write_manifest,
)
from test_evolve_samples import (
    DROP, descriptor, detection_recipe, exploit_recipe, fix_recipe, full_bundle, mutate, sanitizer_detection_recipe,
    source_detection_recipe, transformation_recipe,
)


def stable(recipe):
    """The recipe as promotion would persist it with full evidence (runtime-effective stable)."""
    cand = mutate(recipe, maturity="candidate")
    b = full_bundle(cand)
    out = governance.updated_recipe(cand, b, governance.evaluate_promotion(cand, b))
    assert governance.effective_maturity(out) == "stable"
    return out


def candidate(recipe):
    cand = mutate(recipe, maturity="guidance")
    b = full_bundle(cand, events=[full_bundle(cand).events[0]])           # one proof, no holdout/shapes
    out = governance.updated_recipe(cand, b, governance.evaluate_promotion(cand, b))
    assert governance.effective_maturity(out) == "candidate"
    return out


def quarantined(recipe):
    q = mutate(recipe, maturity="quarantined")
    out = governance.updated_recipe(q, governance.EvidenceBundle())
    assert out["maturity"] == "quarantined"
    return out


def seed(tmp_path, recipes):
    for r in recipes:
        save_recipe(tmp_path, r)
    return tmp_path


# ---- locations ------------------------------------------------------------------------------

def test_packaged_corpus_is_seeded_and_healthy():
    """The packaged corpus holds the recipes ``pyspector.evolve.seed`` derived (tests/unit/test_corpus_acceptance.py
    pins what they must satisfy); here only the loader-level health that never depended on the content."""
    c = load_corpus(packaged_corpus_dir())
    assert c.errors == [] and c.manifest_errors == [] and c.validate() == {}
    assert (packaged_corpus_dir() / "README.md").is_file()
    manifest = json.loads((packaged_corpus_dir() / "manifest.json").read_text())
    assert manifest["schema_version"] == 2 and set(manifest["recipes"]) == {"detection", "exploit", "fix"}
    assert {rid for kind in manifest["recipes"].values() for rid in kind} == {x.id for x in c.all()}
    assert privacy.lint_corpus(packaged_corpus_dir()) == {}


def test_default_directory_and_env_override(monkeypatch, tmp_path):
    monkeypatch.delenv(corpus_mod.CORPUS_ENV, raising=False)
    assert default_corpus_dir() == packaged_corpus_dir()
    monkeypatch.setenv(corpus_mod.CORPUS_ENV, str(tmp_path))
    assert default_corpus_dir() == tmp_path
    monkeypatch.setenv(corpus_mod.CORPUS_ENV, "  ")
    assert default_corpus_dir() == packaged_corpus_dir()
    monkeypatch.setenv(corpus_mod.CORPUS_ENV, str(tmp_path))
    r = stable(exploit_recipe())
    save_recipe(tmp_path, r)
    assert [x.id for x in load_corpus().all("exploit")] == [r["id"]]
    assert r["id"] not in [x.id for x in load_corpus(packaged_corpus_dir()).all()]       # the override is not the package


def test_missing_directory_is_an_empty_corpus(tmp_path):
    c = load_corpus(tmp_path / "does-not-exist")
    assert len(c) == 0 and c.errors == [] and c.validate() == {}


# ---- save / load round trip -----------------------------------------------------------------

def test_save_load_round_trip_and_layout(tmp_path):
    e, f, d = stable(exploit_recipe()), stable(fix_recipe()), stable(detection_recipe())
    paths = [save_recipe(tmp_path, r) for r in (e, f, d)]
    assert [p.relative_to(tmp_path).as_posix() for p in paths] == [
        "exploit-recipes/recipes/command-injection/%s.json" % e["id"],
        "fix-recipes/recipes/command-injection/%s.json" % f["id"],
        "detection-recipes/recipes/command-injection/%s.json" % d["id"],
    ]
    c = load_corpus(tmp_path)
    assert len(c) == 3 and c.errors == [] and c.manifest_errors == [] and c.validate() == {}
    assert c.get("exploit", e["id"]).recipe == e and c.get("fix", f["id"]).recipe == f
    assert c.find(d["id"]).kind == "detection" and c.find("0" * 16) is None
    assert c.index_by_class("exploit") == {"command-injection": [c.get("exploit", e["id"])]}
    assert c.counts()["exploit"] == {"guidance": 0, "candidate": 0, "stable": 1, "quarantined": 0}
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert manifest["recipes"]["exploit"] == {e["id"]: canonical_sha256(e)}
    assert not (tmp_path / "manifest.json").read_text().count("/home")


def test_save_overwrites_the_same_recipe_with_a_new_state(tmp_path):
    r = candidate(exploit_recipe())
    save_recipe(tmp_path, r)
    s = stable(exploit_recipe())
    save_recipe(tmp_path, s)
    c = load_corpus(tmp_path)
    assert len(c) == 1 and c.all()[0].effective_maturity == "stable" and c.manifest_errors == []


def test_save_refuses_invalid_and_private_recipes(tmp_path):
    with pytest.raises(CorpusError):
        save_recipe(tmp_path, dict(exploit_recipe(), operators=["bogus"]))
    with pytest.raises(CorpusError):
        save_recipe(tmp_path, {"schema_version": 1, "id": "b36bc982634e80e4", "class": "ssrf"})
    leaky = mutate(fix_recipe(), params={"target": "pys0123456789abcdef"})
    assert schema.validate(leaky) == []
    with pytest.raises(CorpusError) as exc:
        save_recipe(tmp_path, leaky)
    assert "privacy" in str(exc.value) and "pys0123456789abcdef" not in str(exc.value)
    url = mutate(fix_recipe(), params={"target": "https://private.example/x"})
    with pytest.raises(CorpusError) as exc:
        save_recipe(tmp_path, url)
    assert "private.example" not in str(exc.value)
    assert list(tmp_path.rglob("*.json")) == []


def test_recipe_path_validates_inputs(tmp_path):
    with pytest.raises(CorpusError):
        corpus_mod.recipe_path(tmp_path, {"kind": "rewrite"})
    with pytest.raises(CorpusError):
        corpus_mod.recipe_path(tmp_path, {"kind": "fix", "applicability": {"class": "../../etc"}, "id": "0" * 16})
    with pytest.raises(CorpusError):
        corpus_mod.recipe_path(tmp_path, {"kind": "fix", "applicability": {"class": "ssrf"}, "id": "short"})


# ---- bad files -------------------------------------------------------------------------------

def test_bad_files_are_recorded_never_selected(tmp_path):
    good = stable(exploit_recipe())
    seed(tmp_path, [good])
    base = tmp_path / "exploit-recipes" / "recipes" / "command-injection"
    (base / "broken.json").write_text("{nope")
    (base / "list.json").write_text("[1]")
    (base / "wrongkind.json").write_text(json.dumps(dict(fix_recipe())))
    forged = dict(good, operators=["bogus"])                       # id no longer canonical, operator not allowlisted
    (base / "ffffffffffffffff.json").write_text(json.dumps(dict(forged, id="ffffffffffffffff")))
    dup = tmp_path / "exploit-recipes" / "recipes" / "ssrf"
    dup.mkdir(parents=True)
    (dup / (good["id"] + ".json")).write_text(json.dumps(good))
    c = load_corpus(tmp_path)
    assert any("unparseable" in e for e in c.errors) and any("not a JSON object" in e for e in c.errors)
    assert any("does not match its corpus directory" in e for e in c.errors) and any("duplicate id" in e for e in c.errors)
    ids_selected = [r.id for r in c.select("exploit")]
    assert ids_selected == [good["id"]]                              # the forged recipe is never usable
    assert c.validate()                                              # but the problems are reported
    forged_loaded = c.get("exploit", "ffffffffffffffff")
    assert forged_loaded.effective_maturity == "quarantined" and not forged_loaded.valid


def test_manifest_detects_tampering(tmp_path):
    r = stable(exploit_recipe())
    seed(tmp_path, [r])
    tampered = dict(r, stats=dict(r["stats"], oracle_verified=99))      # stats are not in the digest ...
    (tmp_path / "exploit-recipes" / "recipes" / "command-injection" / (r["id"] + ".json")).write_text(json.dumps(tampered))
    assert load_corpus(tmp_path).manifest_errors == []
    semantic = dict(r, operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    (tmp_path / "exploit-recipes" / "recipes" / "command-injection" / (r["id"] + ".json")).write_text(json.dumps(semantic))
    errs = load_corpus(tmp_path).manifest_errors
    assert any("does not match its manifest digest" in e for e in errs)
    (tmp_path / "manifest.json").unlink()
    assert load_corpus(tmp_path).manifest_errors == ["manifest.json is missing"]
    (tmp_path / "manifest.json").write_text("{bad")
    assert load_corpus(tmp_path).manifest_errors == ["manifest.json is unparseable"]


def test_manifest_lists_missing_and_unlisted_recipes(tmp_path):
    a, b = stable(exploit_recipe()), stable(fix_recipe())
    seed(tmp_path, [a])
    save_recipe(tmp_path, b, update_manifest=False)
    errs = load_corpus(tmp_path).manifest_errors
    assert errs == ["fix recipe %s is not in the manifest" % b["id"]]
    write_manifest(tmp_path)
    assert load_corpus(tmp_path).manifest_errors == []
    (tmp_path / "exploit-recipes" / "recipes" / "command-injection" / (a["id"] + ".json")).unlink()
    assert any("missing exploit recipe" in e for e in load_corpus(tmp_path).manifest_errors)


def test_non_canonical_location_is_reported(tmp_path):
    r = stable(exploit_recipe())
    wrong = tmp_path / "exploit-recipes" / "recipes" / "ssrf"
    wrong.mkdir(parents=True)
    (wrong / (r["id"] + ".json")).write_text(json.dumps(r))
    problems = load_corpus(tmp_path).validate()
    assert any("non-canonical path" in p for v in problems.values() for p in v)


# ---- selection by maturity -------------------------------------------------------------------

def test_selection_by_calculated_maturity(tmp_path):
    g = exploit_recipe(operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    c_ = candidate(exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"]))
    s_ = stable(exploit_recipe())
    q_ = quarantined(exploit_recipe(operators=["use-native-route", "encode-as-form", "select-oracle-family"]))
    forged = exploit_recipe(operators=["use-native-route", "encode-as-base64", "select-oracle-family"], maturity="stable")
    seed(tmp_path, [g, c_, s_, q_, forged])
    c = load_corpus(tmp_path)
    assert c.counts()["exploit"] == {"guidance": 2, "candidate": 1, "stable": 1, "quarantined": 1}
    assert {r.id for r in c.select("exploit")} == {s_["id"]}
    assert {r.id for r in c.select("exploit", include_candidates=True)} == {s_["id"], c_["id"]}
    assert {r.id for r in c.select("exploit", include_guidance=True)} == {s_["id"], g["id"], forged["id"]}
    assert q_["id"] not in {r.id for r in c.select("exploit", include_candidates=True, include_guidance=True)}
    assert forged["id"] not in {r.id for r in c.select("exploit", include_candidates=True)}        # forged claim is demoted
    assert c.select("fix") == [] and c.select("detection") == []


def test_v1_documents_are_guidance_only_and_never_selected(tmp_path):
    v1 = {"schema_version": 1, "id": "b36bc982634e80e4", "class": "ssrf", "sink": "fetch", "source_kind": "http",
          "route_guidance": False, "sibling_names": [], "oracle_profile": "ssrf-allowlist-bypass", "deterministic": True, "proven": 5}
    base = tmp_path / "exploit-recipes" / "recipes" / "ssrf"
    base.mkdir(parents=True)
    (base / "b36bc982634e80e4.json").write_text(json.dumps(v1))
    write_manifest(tmp_path)
    c = load_corpus(tmp_path)
    assert c.manifest_errors == []
    assert len(c) == 1 and c.get("exploit", "b36bc982634e80e4").effective_maturity == "guidance"
    assert [r.id for r in c.legacy()] == ["b36bc982634e80e4"]
    assert c.select("exploit", include_candidates=True, include_guidance=True) == []
    assert RecipeBook(c, include_candidates=True).exploit_hints(descriptor()) == []
    assert c.validate()


# ---- RecipeBook ------------------------------------------------------------------------------

def make_book(tmp_path, recipes, **kw):
    seed(tmp_path, recipes)
    return RecipeBook(load_corpus(tmp_path), **kw)


def test_exploit_hints_for_stable_recipes_only_by_default(tmp_path):
    s_, c_, g_ = stable(exploit_recipe()), candidate(exploit_recipe(operators=["use-native-route", "move-entry-to-body", "select-oracle-family"])), \
        exploit_recipe(operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    book = make_book(tmp_path, [s_, c_, g_])
    hints = book.exploit_hints(descriptor(), "flask")
    assert [h.recipe_id for h in hints] == [s_["id"]]
    h = hints[0]
    assert isinstance(h, ExploitHint) and h.maturity == "stable" and h.kind == "exploit"
    assert h.operators == s_["operators"]
    assert h.params["oracle_family"] == "canary-file" and h.params["controls"] == s_["controls"]
    assert json.dumps(h.to_dict())
    trusted = RecipeBook(book.corpus, include_candidates=True).exploit_hints(descriptor())
    assert [x.maturity for x in trusted] == ["stable", "candidate"]                # stable ranks first
    guidance = book.guidance_hints(descriptor())
    assert [x.recipe_id for x in guidance["exploit"]] == [g_["id"]] and guidance["exploit"][0].maturity == "guidance"


def test_exploit_hints_respect_matching_and_framework(tmp_path):
    book = make_book(tmp_path, [stable(exploit_recipe())])
    assert book.exploit_hints(descriptor(family="ssrf")) == []
    assert book.exploit_hints(descriptor(), "django") == []                           # explicit framework overrides
    assert len(book.exploit_hints(descriptor(), "flask")) == 1
    assert book.exploit_hints(descriptor(), target_count=2) == []                      # ambiguity: not materialised


def test_ambiguous_target_is_offered_only_as_guidance(tmp_path):
    g = exploit_recipe(operators=["use-native-route", "encode-as-json", "select-oracle-family"])
    book = make_book(tmp_path, [stable(exploit_recipe()), g])
    assert book.exploit_hints(descriptor(), target_count=3) == []
    assert [x.recipe_id for x in book.guidance_hints(descriptor(), target_count=3)["exploit"]] == [g["id"]]


def test_fix_candidates(tmp_path):
    f = stable(fix_recipe())
    book = make_book(tmp_path, [f, candidate(fix_recipe(operator="shell-free-argument-execution", params={"argv_style": "shlex"}))])
    out = book.fix_candidates(descriptor())
    assert [c.recipe_id for c in out] == [f["id"]]
    c = out[0]
    assert isinstance(c, FixCandidate) and c.operator == "shell-free-argument-execution" and c.maturity == "stable"
    assert c.params == {"argv_style": "list", "keep_shell": False}
    assert c.deferred_preconditions == ["constant-command-skeleton"] and c.deferred_negative_constraints == ["argument-is-sanitized"]
    assert json.dumps(c.to_dict())
    assert len(RecipeBook(book.corpus, include_candidates=True).fix_candidates(descriptor())) == 2
    assert book.fix_candidates(descriptor(family="sql-injection")) == []
    assert book.fix_candidates(descriptor(), target_count=2) == []


def test_a_transformation_recipe_is_offered_as_guidance_and_never_as_a_fix_candidate(tmp_path):
    r = transformation_recipe()
    book = make_book(tmp_path, [r], include_candidates=True)
    assert book.corpus.validate() == {} and book.corpus.select("fix", include_candidates=True) == []
    assert book.fix_candidates(descriptor()) == []
    (hint,) = book.guidance_hints(descriptor())["fix"]
    assert hint.recipe_id == r["id"] and hint.maturity == "guidance"
    assert hint.operator == "" and hint.transformation == "shell-quoted-argument" and hint.params == {}
    assert hint.to_dict()["transformation"] == "shell-quoted-argument"


def test_negative_constraints_keep_recipes_away_from_unsafe_contexts(tmp_path):
    from pyspector.findings.model import AuthContext, EntryContext, RouteContext

    book = make_book(tmp_path, [stable(exploit_recipe())])
    auth = EntryContext(framework="flask", route=RouteContext(path="/x", methods=["GET"]), authentication=AuthContext(required=True))
    assert book.exploit_hints(descriptor(entry=auth)) == []


def test_ranking_prefers_recipes_with_better_observed_outcomes(tmp_path):
    a = stable(exploit_recipe(operators=["use-native-route", "move-entry-to-query", "select-oracle-family"]))
    b = stable(exploit_recipe(operators=["use-native-route", "encode-as-form", "select-oracle-family"]))
    book = make_book(tmp_path, [a, b])
    first = [h.recipe_id for h in book.exploit_hints(descriptor())]
    assert sorted(first) == sorted([a["id"], b["id"]])
    worse, better = (a["id"], b["id"]) if first[0] == a["id"] else (b["id"], a["id"])
    for _ in range(6):
        book.record_outcome(better, oracle_verified=True, duration_s=1.0)
        book.record_outcome(worse, attempted=True, rejected="proof", duration_s=30.0)
    ranked = [h.recipe_id for h in book.exploit_hints(descriptor())]
    assert ranked[0] == better
    assert ranked == [h.recipe_id for h in book.exploit_hints(descriptor())]            # deterministic


def test_record_outcome_builds_anonymous_events(tmp_path):
    f = stable(fix_recipe())
    book = make_book(tmp_path, [f])
    ev = book.record_outcome(f["id"], fix_proven=True, duration_s=3.0)
    assert ev.kind == "fix" and ev.fix_proven
    assert book.record_outcome("0" * 16, attempted=True).kind == "exploit"
    assert book.record_outcome("0" * 16, kind="detection", detected=True).kind == "detection"
    with pytest.raises(ValueError):
        book.record_outcome(f["id"], kind="rewrite")
    agg = book.stats()
    assert agg[f["id"]].fix_proven == 1 and agg[f["id"]].fix_materialized == 1
    assert schema.validate(mutate(fix_recipe(), stats=agg[f["id"]].to_dict())) == []
    book.record_outcome(f["id"], fix_proven=True, reviewed_false_positive=True)
    assert book.stats()[f["id"]].fix_proven == 1                                        # FP never counts


def test_recipe_book_with_event_store_file(tmp_path):
    store = stats.StatsStore(tmp_path / "state" / "events.jsonl")
    f = stable(fix_recipe())
    book = make_book(tmp_path / "c", [f], store=store)
    book.record_outcome(f["id"], fix_proven=True)
    assert len(stats.StatsStore(tmp_path / "state" / "events.jsonl").events) == 1


def test_default_book_uses_the_default_corpus(monkeypatch, tmp_path):
    monkeypatch.setenv(corpus_mod.CORPUS_ENV, str(tmp_path))
    save_recipe(tmp_path, stable(exploit_recipe()))
    assert len(RecipeBook().exploit_hints(descriptor())) == 1
    monkeypatch.delenv(corpus_mod.CORPUS_ENV)
    assert RecipeBook().exploit_hints(descriptor()) == []


# ---- detection fragment ----------------------------------------------------------------------

def test_empty_corpus_compiles_to_the_empty_fragment(tmp_path):
    frag = compile_detection_fragment(load_corpus(tmp_path))
    assert isinstance(frag, DetectionFragment) and frag.toml == "" and not frag and str(frag) == ""
    assert frag.entries == [] and frag.guards == [] and frag.skipped == []
    assert compile_detection_fragment([]).toml == ""
    assert compile_detection_fragment(load_corpus(packaged_corpus_dir())).toml == ""
    base = "[[rule]]\nid = \"X\"\n"
    assert apply_fragment(base, frag) is base and apply_fragment(base, "") is base


def test_fragment_parses_with_toml_and_is_deterministic(tmp_path):
    recipes = [stable(detection_recipe()), stable(source_detection_recipe()), stable(sanitizer_detection_recipe())]
    seed(tmp_path, recipes)
    frag = compile_detection_fragment(load_corpus(tmp_path))
    data = toml.loads(frag.toml)
    assert set(data) == {"taint_source", "taint_sink", "taint_sanitizer"}
    sink = data["taint_sink"][0]
    assert sink == {"id": "SKR-%s" % recipes[0]["id"], "vulnerability_id": "PY102", "description": sink["description"],
                    "function_call": "taskrunner.run_command", "vulnerable_parameter_index": 0, "is_method": False}
    assert data["taint_source"][0]["function_call"] == "webkit.query_param" and data["taint_source"][0]["taint_target"] == "return"
    assert data["taint_sanitizer"][0]["transforms_to"] == "ShellSanitized"
    assert frag.toml == compile_detection_fragment(load_corpus(tmp_path)).toml
    assert frag.toml == compile_detection_fragment(list(reversed(recipes))).toml        # input order is irrelevant
    assert [e["table"] for e in frag.entries] == ["taint_source", "taint_sink", "taint_sanitizer"] or len(frag.entries) == 3
    assert apply_fragment("# base\n", frag).startswith("# base\n\n# pyspector recipe fragment")
    toml.loads(apply_fragment(Path(corpus_mod.__file__).resolve().parent.parent.joinpath("rules", "built-in-rules.toml").read_text(), frag))


def test_sink_variants_compile_to_the_right_ruleset_keys():
    base = detection_recipe()
    def build(cap_over, preds, drop=()):
        cap = {k: v for k, v in base["capability"].items() if k not in drop}
        cap.update(cap_over)
        return stable(mutate(base, capability=cap, predicates=preds))
    kw = build({"argument_keyword": "command"}, [{"type": "keyword-argument"}], drop=("argument_index",))
    recv = build({"receiver": True, "call_shape": "method", "triggers_on": "shell_injectable"}, [{"type": "receiver-tainted"}], drop=("argument_index",))
    out = toml.loads(compile_detection_fragment([kw, recv]).toml)["taint_sink"]
    by_id = {s["id"]: s for s in out}
    assert by_id["SKR-" + kw["id"]]["vulnerable_keyword"] == "command" and "vulnerable_parameter_index" not in by_id["SKR-" + kw["id"]]
    r = by_id["SKR-" + recv["id"]]
    assert r["vulnerable_receiver"] is True and r["is_method"] is True and r["triggers_on"] == "shell_injectable"


def test_only_runtime_effective_recipes_compile():
    g = detection_recipe()
    forged = detection_recipe(maturity="stable")
    c = candidate(detection_recipe(capability=dict(detection_recipe()["capability"], callee="taskrunner.other")))
    s = stable(detection_recipe(capability=dict(detection_recipe()["capability"], callee="taskrunner.third")))
    q = quarantined(detection_recipe(capability=dict(detection_recipe()["capability"], callee="taskrunner.fourth")))
    frag = compile_detection_fragment([g, forged, c, s, q])
    assert [e["recipe_id"] for e in frag.entries] == [s["id"]]
    with_c = compile_detection_fragment([g, forged, c, s, q], include_candidates=True)
    assert {e["recipe_id"] for e in with_c.entries} == {s["id"], c["id"]}
    assert "taskrunner.fourth" not in with_c.toml


def test_invalid_or_non_detection_recipes_never_compile():
    s = stable(detection_recipe())
    broken = dict(s, predicates=[{"type": "exact-callee"}])               # API name alone
    assert compile_detection_fragment([broken]).toml == ""
    assert compile_detection_fragment([stable(exploit_recipe()), stable(fix_recipe()), "x", 3]).toml == ""


def test_structural_predicate_is_enforced_at_compile_time_even_for_corpus_loaded_data(tmp_path, monkeypatch):
    s = stable(detection_recipe())
    # simulate a corpus whose validation was bypassed: compile still refuses an API-name-only sink
    monkeypatch.setattr(corpus_mod, "_structural_ok", lambda recipe: False)
    frag = compile_detection_fragment([s])
    assert frag.toml == "" and frag.skipped == [(s["id"], "no-structural-predicate")]


def test_sink_with_unknown_rule_is_skipped():
    s = stable(detection_recipe())
    frag = compile_detection_fragment([s], known_rule_ids=["OTHER"])
    assert frag.toml == "" and frag.skipped == [(s["id"], "unknown-rule-id")]
    assert "PY102" in corpus_mod.builtin_rule_ids()


def test_guards_and_propagators_are_data_not_rules():
    guard = stable(detection_recipe(capability={"type": "guard", "guard_kind": "allowlist-membership"}, predicates=[{"type": "dominates-sink"}]))
    prop = stable(detection_recipe(capability={"type": "propagator", "callee": "util.passthrough", "from_argument": 0, "to": "return"},
                                   predicates=[{"type": "argument-flows-to-return"}]))
    frag = compile_detection_fragment([guard, prop])
    assert frag.toml == ""
    assert frag.guards == [{"recipe_id": guard["id"], "class": "command-injection", "sink_family": "task-runner",
                            "guard_kind": "allowlist-membership", "callee": None}]
    assert frag.skipped == [(prop["id"], "propagators-have-no-ruleset-representation")]


# ---- scans -----------------------------------------------------------------------------------

SCAN_CODE = '''import taskrunner
from webkit import query_param


def view():
    value = query_param("cmd")
    taskrunner.run_command(value)
    return "ok"
'''


def run(rules_toml, code=SCAN_CODE):
    import tempfile

    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder

    with tempfile.TemporaryDirectory() as root:
        (Path(root) / "app.py").write_text(code)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast_json = json.dumps(ast.parse(code), cls=AstEncoder)
        files = [{"file_path": "app.py", "content": code, "ast_json": ast_json}]
        issues = run_scan(root, rules_toml, {"exclude": []}, files)
        return [(i.rule_id, i.file_path, i.line_number, i.code, str(i.severity), i.get_fingerprint()) for i in issues]


def test_default_scan_with_an_empty_corpus_is_byte_identical(tmp_path, monkeypatch):
    from pyspector.config import get_default_rules

    monkeypatch.setenv(corpus_mod.CORPUS_ENV, str(tmp_path))
    rules = get_default_rules()
    fragment = compile_detection_fragment()                 # default corpus == the empty directory
    assert fragment.toml == ""
    extended = apply_fragment(rules, fragment)
    assert extended == rules and extended.encode() == rules.encode()
    handler = "from flask import Flask, request\nimport os\n\napp = Flask(__name__)\n\n\n@app.route('/p')\ndef p():\n    os.system(request.args.get('h'))\n    return 'ok'\n"
    assert run(rules, handler) == run(extended, handler)
    assert run(rules, handler)                              # the fixture really produces findings


def test_stable_detection_recipes_add_findings_candidates_and_guidance_do_not(tmp_path):
    from pyspector.config import get_default_rules

    rules = get_default_rules()
    baseline = run(rules)
    assert baseline == []
    sink, source = stable(detection_recipe()), stable(source_detection_recipe())
    seed(tmp_path, [sink, source, candidate(detection_recipe(capability=dict(detection_recipe()["capability"], callee="taskrunner.cand")))])
    c = load_corpus(tmp_path)
    after = run(apply_fragment(rules, compile_detection_fragment(c)))
    assert [(r[0], r[2]) for r in after] == [("PY102", 7)]
    only_sink = run(apply_fragment(rules, compile_detection_fragment([sink])))
    assert only_sink == []                                  # the sink alone sees no tainted argument: no false alarm
    # candidates are inert unless the run is trusted
    cand_code = SCAN_CODE.replace("run_command", "cand")
    assert run(apply_fragment(rules, compile_detection_fragment(c)), cand_code) == []
    trusted = run(apply_fragment(rules, compile_detection_fragment(c, include_candidates=True)), cand_code)
    assert [r[0] for r in trusted] == ["PY102"]
    # quarantined recipes are never compiled
    q = quarantined(detection_recipe(capability=dict(detection_recipe()["capability"], callee="taskrunner.cand")))
    assert compile_detection_fragment([q], include_candidates=True).toml == ""


def test_a_sanitizer_recipe_suppresses_the_shell_finding():
    from pyspector.config import get_default_rules

    rules = get_default_rules()
    cap = dict(detection_recipe()["capability"], triggers_on="shell_injectable")
    sink, source, san = stable(detection_recipe(capability=cap)), stable(source_detection_recipe()), stable(sanitizer_detection_recipe())
    code = SCAN_CODE.replace('    value = query_param("cmd")\n', '    value = query_param("cmd")\n    value = taskrunner.quote_arg(value)\n')
    assert "quote_arg" in code
    extended = apply_fragment(rules, compile_detection_fragment([sink, source]))
    assert [r[0] for r in run(extended, code)] == ["PY102"]
    with_san = apply_fragment(rules, compile_detection_fragment([sink, source, san]))
    assert run(with_san, code) == []


# ---- the acceptance test over the packaged corpus --------------------------------------------

def test_packaged_corpus_passes_every_check():
    c = load_corpus(packaged_corpus_dir())
    assert c.validate() == {}
    assert privacy.lint_corpus(packaged_corpus_dir()) == {}
    for item in c.all():
        assert item.valid and item.status == schema.STATUS_V2
        assert governance.effective_maturity(item.recipe) == item.effective_maturity
