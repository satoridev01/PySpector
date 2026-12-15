"""The ``recipes`` click group: validate, lint, show, stats, stage, review, promote, publish."""
import copy
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from pyspector.evolve import attestation as att
from pyspector.evolve import anonymize, corpus as corpus_mod
from pyspector.evolve import promote as promote_mod
from pyspector.evolve.canonical import canonical_sha256, dump_recipe
from pyspector.evolve.cli import recipes
from test_evolve_anonymize import run_evidence
from test_evolve_gitpush import CORPUS, Env
from test_evolve_promote import candidates, review_evidence
from test_evolve_samples import exploit_recipe, fix_recipe, mutate


@pytest.fixture(autouse=True)
def no_ambient(monkeypatch):
    monkeypatch.delenv(att.KEY_ENV, raising=False)
    monkeypatch.delenv(att.KEY_FILE_ENV, raising=False)
    monkeypatch.delenv(corpus_mod.CORPUS_ENV, raising=False)


def run(*args, **kw):
    return CliRunner().invoke(recipes, [str(a) for a in args], catch_exceptions=False, **kw)


def parse(result):
    return json.loads(result.output)


@pytest.fixture()
def live(tmp_path):
    root = tmp_path / "corpus"
    corpus_mod.write_manifest(root)
    return root


@pytest.fixture()
def filled(live):
    for r in (exploit_recipe(), fix_recipe(params={"reject_leading_dash": True})):
        corpus_mod.save_recipe(live, r)
    return live


# --------------------------------------------------------------------------------------------
def test_validate_ok_and_json(filled):
    res = run("--corpus", filled, "--json", "validate")
    assert res.exit_code == 0
    doc = parse(res)
    assert doc["ok"] and doc["recipes"] == 2 and doc["problems"] == {}
    plain = run("validate", filled)
    assert plain.exit_code == 0 and "2 recipe(s)" in plain.output and "ok" in plain.output


def test_validate_empty_corpus_is_ok(live):
    assert run("validate", live).exit_code == 0


def test_validate_fails_on_corrupt_recipe_and_manifest_drift(filled):
    target = next(p for p in filled.rglob("*.json") if p.name != "manifest.json")
    doc = json.loads(target.read_text())
    doc["operator" if doc["kind"] == "fix" else "operators"] = "rm-rf" if doc["kind"] == "fix" else ["rm-rf"]
    target.write_text(json.dumps(doc))
    res = run("--json", "validate", filled)
    assert res.exit_code == 1 and not parse(res)["ok"] and parse(res)["problems"]
    human = run("validate", filled)
    assert human.exit_code == 1 and "problem" in human.output
    extra = filled / "exploit-recipes" / "recipes" / "ssti"
    extra.mkdir(parents=True)
    (extra / ("a" * 16 + ".json")).write_text("{broken")
    assert run("validate", filled).exit_code == 1


def test_corpus_option_works_before_and_after_the_subcommand(filled):
    a = run("--corpus", filled, "--json", "stats")
    b = run("stats", "--corpus", filled, "--json")
    assert a.exit_code == b.exit_code == 0 and parse(a) == parse(b) and parse(a)["recipes"] == 2


def test_default_corpus_is_the_packaged_one(monkeypatch, filled):
    monkeypatch.setenv(corpus_mod.CORPUS_ENV, str(filled))
    assert parse(run("--json", "stats"))["recipes"] == 2


def test_lint_flags_privacy_violations(filled):
    assert run("lint", filled).exit_code == 0
    leaky = filled / "exploit-recipes" / "recipes" / "command-injection" / ("b" * 16 + ".json")
    leaky.write_text(json.dumps({"schema_version": 2, "kind": "exploit", "id": "b" * 16, "route": "/secret/path",
                                 "operators": ["use-native-route"], "note": "see https://internal.example.com/x"}))
    res = run("--json", "lint", filled)
    assert res.exit_code == 1
    doc = parse(res)
    assert not doc["ok"] and any(v["code"] == "forbidden-key" for vs in doc["violations"].values() for v in vs)
    assert "secret/path" not in res.output and "internal.example" not in res.output
    assert run("lint", filled).exit_code == 1


def test_show_by_id_and_prefix_with_calculated_maturity(live):
    r = exploit_recipe(maturity="stable")                              # a claim, not earned
    corpus_mod.save_recipe(live, r)
    res = run("--corpus", live, "--json", "show", r["id"])
    assert res.exit_code == 0
    doc = parse(res)
    assert doc["recipe"]["id"] == r["id"] and doc["maturity"]["claimed"] == "stable" and doc["maturity"]["effective"] == "guidance"
    assert run("--corpus", live, "show", r["id"][:6]).exit_code == 0
    assert "calculated maturity: guidance" in run("--corpus", live, "show", r["id"]).output
    assert run("--corpus", live, "show", "ffffffffffffffff").exit_code == 1
    assert run("--corpus", live, "show", "ab").exit_code == 1            # prefixes need >= 4 characters
    for other in (exploit_recipe(operators=["use-native-route", "encode-as-json", "select-oracle-family"]),
                  exploit_recipe(operators=["use-native-route", "encode-as-form", "select-oracle-family"])):
        corpus_mod.save_recipe(live, other)
    ids_ = sorted(i.id for i in corpus_mod.load_corpus(live).all())
    common = ""
    for a, b in zip(ids_[0], ids_[1]):
        if a != b:
            break
        common += a
    if len(common) >= 4:
        assert run("--corpus", live, "show", common).exit_code == 1       # ambiguous


def test_stats_with_events_file(filled, tmp_path):
    rid = next(iter(corpus_mod.load_corpus(filled).all("exploit"))).id
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"recipe_id": rid, "kind": "exploit", "attempted": True, "sink_reached": True,
                                  "oracle_verified": True}) + "\n\n{bad json\n")
    doc = parse(run("--corpus", filled, "--json", "stats", "--events", events))
    assert doc["events"][rid]["oracle_verified"] == 1 and doc["counts"]["exploit"]["guidance"] == 1
    assert run("--corpus", filled, "stats", "--events", tmp_path / "missing.jsonl").exit_code == 1


# --------------------------------------------------------------------------------------------
# stage / review / promote
# --------------------------------------------------------------------------------------------

def write_inputs(tmp_path, cands, **kw):
    evidence = review_evidence(cands, **kw)
    cfile, efile = tmp_path / "candidates.json", tmp_path / "evidence.json"
    cfile.write_text(json.dumps({"candidates": [{"recipe": c.recipe} for c in cands]}))
    efile.write_text(json.dumps(evidence.to_dict()))
    return cfile, efile


def test_stage_review_promote_pipeline(live, tmp_path):
    cands = candidates()
    cfile, efile = write_inputs(tmp_path, cands)
    staging = tmp_path / "stage"
    res = run("--corpus", live, "--json", "stage", "--candidates", cfile, "--staging", staging)
    assert res.exit_code == 0 and sorted(parse(res)["staged"]) == sorted(c.id for c in cands)
    before = corpus_mod.load_corpus(live)
    assert len(before) == 0                                              # staging never writes the corpus
    rev = run("--corpus", live, "--json", "review", "--staging", staging, "--evidence", efile)
    assert rev.exit_code == 0, rev.output
    assert parse(rev)["decision"] == "approve" and (staging / "attestation.json").exists() and (staging / "review.json").exists()
    prom = run("--corpus", live, "--json", "promote", "--staging", staging, "--evidence", efile)
    assert prom.exit_code == 0, prom.output
    assert {w["maturity"] for w in parse(prom)["written"]} == {"candidate"}
    assert corpus_mod.load_corpus(live).validate() == {}
    assert run("--corpus", live, "validate").exit_code == 0
    # a second promote with the same (now stale) attestation is refused and changes nothing
    snapshot = {p: p.read_bytes() for p in live.rglob("*.json")}
    again = run("--corpus", live, "--json", "promote", "--staging", staging, "--evidence", efile)
    assert again.exit_code == 1 and "stale-base-manifest" in parse(again)["reasons"]
    assert {p: p.read_bytes() for p in live.rglob("*.json")} == snapshot


def test_review_exit_codes_follow_the_decision(live, tmp_path):
    cands = candidates()
    cfile, efile = write_inputs(tmp_path, cands, neg=0)                    # no negative fixtures
    staging = tmp_path / "stage"
    assert run("--corpus", live, "stage", "--candidates", cfile, "--staging", staging).exit_code == 0
    rev = run("--corpus", live, "--json", "review", "--staging", staging, "--evidence", efile)
    assert rev.exit_code == 1 and parse(rev)["decision"] == "needs-work"
    assert parse(rev)["attestation"]["decision"] == "reject"
    prom = run("--corpus", live, "--json", "promote", "--staging", staging, "--evidence", efile)
    assert prom.exit_code == 1 and "attestation-not-approved" in parse(prom)["reasons"]
    assert len(corpus_mod.load_corpus(live)) == 0
    # private terms flow through to the privacy check
    cfile2, efile2 = write_inputs(tmp_path, cands)
    staging2 = tmp_path / "stage2"
    run("--corpus", live, "stage", "--candidates", cfile2, "--staging", staging2)
    rev2 = run("--corpus", live, "--json", "review", "--staging", staging2, "--evidence", efile2, "--private-term", "canary-file")
    assert rev2.exit_code == 1 and parse(rev2)["decision"] == "reject"


def test_promote_refuses_a_tampered_staging_directory(live, tmp_path):
    cands = candidates()
    cfile, efile = write_inputs(tmp_path, cands)
    staging = tmp_path / "stage"
    run("--corpus", live, "stage", "--candidates", cfile, "--staging", staging)
    assert run("--corpus", live, "review", "--staging", staging, "--evidence", efile).exit_code == 0
    victim = next((staging / "recipes").rglob("*.json"))
    doc = json.loads(victim.read_text())
    doc["negative_constraints"] = ["authentication-required"] if doc["kind"] == "exploit" else ["argument-is-sanitized"]
    victim.write_text(dump_recipe(doc))                                   # edited after review, same file name
    res = run("--corpus", live, "--json", "promote", "--staging", staging, "--evidence", efile)
    assert res.exit_code == 1 and any("sha" in r or "mismatch" in r for r in parse(res)["reasons"])
    assert len(corpus_mod.load_corpus(live)) == 0
    tampered = json.loads((staging / "attestation.json").read_text())
    tampered["decision"] = "approve"
    tampered["artifact_sha256"] = "0" * 64
    (staging / "attestation.json").write_text(json.dumps(tampered))
    assert run("--corpus", live, "promote", "--staging", staging, "--evidence", efile).exit_code == 1


def test_stage_handles_bad_input(live, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    assert run("--corpus", live, "stage", "--candidates", bad, "--staging", tmp_path / "s1").exit_code == 1
    bad.write_text(json.dumps({"candidates": "x"}))
    assert run("--corpus", live, "stage", "--candidates", bad, "--staging", tmp_path / "s2").exit_code == 1
    bad.write_text(json.dumps([{"schema_version": 2, "kind": "exploit"}]))
    res = run("--corpus", live, "--json", "stage", "--candidates", bad, "--staging", tmp_path / "s3")
    assert res.exit_code == 1 and parse(res)["rejected"][0]["reason"] == "schema-invalid"
    inside = run("--corpus", live, "stage", "--candidates", bad, "--staging", live / "inside")
    assert inside.exit_code == 1
    not_staging = tmp_path / "nothing"
    not_staging.mkdir()
    assert run("--corpus", live, "review", "--staging", not_staging).exit_code == 1
    assert run("--corpus", live, "promote", "--staging", not_staging).exit_code == 1


def test_promote_never_pushes_and_has_no_remote_options():
    names = {p.name for p in recipes.commands["promote"].params}
    assert not {"remote", "branch", "dry_run", "repo_dir"} & names


# --------------------------------------------------------------------------------------------
# publish
# --------------------------------------------------------------------------------------------

def test_publish_is_a_separate_guarded_dry_run_by_default(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch)
    monkeypatch.setenv("PYSPECTOR_ALLOW_LOCAL_REMOTE", "1")      # the test-only flag needs this explicit opt-in
    attestation, recipes_ = env.promote_new()
    afile = tmp_path / "att.json"
    afile.write_text(att.dump_attestation(attestation))
    head = env.head()
    base = ["--json", "publish", "--repo", env.work, "--attestation", afile]
    ungated = run(*base, "--allow-local-remote")                          # no benchmark, no gate: no publish
    assert ungated.exit_code == 1 and parse(ungated)["code"] == "gate-missing"
    env.gate()
    res = run(*base, "--allow-local-remote")
    assert res.exit_code == 0 and parse(res)["dry_run"] and parse(res)["commit_sha"] is None and env.head() == head
    refused_url = run(*base)                                              # local remote without the testing switch
    assert refused_url.exit_code == 1 and parse(refused_url)["code"] == "remote-url"
    for flag, code in (("--local-only", "local-only"), ("--no-evolve", "no-evolve")):
        r = run(*base, "--no-dry-run", "--allow-local-remote", flag)
        assert r.exit_code == 1 and parse(r)["code"] == code
    assert env.head() == head and env.tip() == head
    wrong = run(*base, "--allow-local-remote", "--branch", "main")
    assert wrong.exit_code == 1 and parse(wrong)["code"] == "branch-not-allowed"
    real = run(*base, "--no-dry-run", "--allow-local-remote")
    assert real.exit_code == 0 and parse(real)["pushed"] and env.tip() == parse(real)["commit_sha"] != head
    human = run("publish", "--repo", env.work, "--attestation", afile, "--allow-local-remote")
    assert human.exit_code == 1 and "no-changes" in human.output
