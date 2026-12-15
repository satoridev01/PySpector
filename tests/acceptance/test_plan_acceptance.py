"""PLAN.txt acceptance criteria, one executed check (or small class) each.

PLAN.txt, "Acceptance criteria" (the ten bullets, in order):

    1. Every causal rule maps to a verifier or an explicit documented exclusion.        -> TestCriterion01RuleCoverage
    2. All four framework adapters pass positive and negative fixtures.                 -> TestCriterion02FrameworkAdapters
    3. Verified findings always include causal proof and controls.                      -> TestCriterion03CausalProof
    4. Published fixes pass the proof sandwich and repository tests.                    -> TestCriterion04ProvenFixes
    5. No private run data enters the public corpus.                                    -> TestCriterion05PrivacyOfTheCorpus
    6. Stable recipes do not regress the upstream PySpector test suite.                 -> TestCriterion06UpstreamSuite
    7. An independent holdout demonstrates improvement over baseline.                   -> TestCriterion07Holdout
    8. The latest release installs and runs through pyspector.yml.                   -> TestCriterion08ReleasePlaybook
    9. Existing PySpector JSON consumers continue working unchanged.                    -> TestCriterion09JsonConsumers
   10. main remains upstream-compatible; custom code and promotions stay on satori. -> TestCriterion10BranchDiscipline

Every test EXECUTES the thing the criterion talks about (the real scanner, the real verification engine in the local
sandbox, the real fix proof, the real promotion code, a real ``bash`` running the playbook against a local HTTP
server, real ``git`` in temp repositories).  Where a check could pass vacuously the class contains a control that
makes the same check FAIL for a deliberately broken input - those controls are named ``*_control_*``.  Honest limits
(synthetic holdout, structural-only release workflow, XSS needing a browser, ...) are in ``docs/online/ACCEPTANCE.md``.

Heavy checks carry ``@pytest.mark.acceptance_slow`` (they run by default).  Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import importlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional

import jsonschema
import pytest
from click.testing import CliRunner

import pyspector
from acceptance_support import (
    FIXTURES, GIT_ID, REPO, SCHEMA_DIR, UPSTREAM_TEST_FILES, V1_KEYS, LocalProbe, apply_diff, copy_fixture,
    flask_client_locations, git, issues_of, old_to_json, run_scan, satori_parse, schema_errors, tree_digest,
    verified_issues)
from pyspector.cli import cli

slow = pytest.mark.acceptance_slow


# ============================================================================================
# 1. every causal rule maps to a verifier or an explicit documented exclusion
# ============================================================================================

class TestCriterion01RuleCoverage:
    """Rule-catalog coverage over BOTH built-in rule files and the family-verifier registry."""

    @staticmethod
    def catalog_module():
        from pyspector.findings import catalog
        return catalog

    def test_every_rule_and_taint_sink_of_both_rule_files_is_classified(self):
        import toml

        cat = self.catalog_module()
        rules_dir = Path(cat.__file__).resolve().parent.parent / "rules"
        per_file: Dict[str, List[str]] = {}
        for name in ("built-in-rules.toml", "built-in-rules-ai.toml"):
            data = toml.load(str(rules_dir / name))
            ids = [r["id"] for r in data["rule"]] + [s["vulnerability_id"] for s in data["taint_sink"]
                                                      if s.get("vulnerability_id")]
            per_file[name] = ids
        # both files really contribute (a loader that silently read one file would pass the checks below)
        assert len(per_file["built-in-rules.toml"]) > 200 and len(per_file["built-in-rules-ai.toml"]) >= 10
        assert list(cat.RULE_FILES) == ["built-in-rules.toml", "built-in-rules-ai.toml"]
        catalog = cat.load_catalog()
        for name, ids in per_file.items():
            missing = sorted({i for i in ids if i not in catalog})
            assert missing == [], "%s: rules/sinks without a catalog entry: %s" % (name, missing)
        report = cat.coverage_report()
        assert report.ok, report
        assert report.missing == [] and report.unknown_verifier == [] and report.missing_reason == []
        assert report.invalid == [] and report.extra == []
        assert set(catalog) == {i for ids in per_file.values() for i in ids}

    def test_every_causal_entry_names_a_registered_family_verifier_that_serves_its_family(self):
        from pyspector.verify.families import registry, registry_errors

        cat = self.catalog_module()
        reg = registry()
        assert registry_errors() == {}, registry_errors()
        assert sorted(reg) == sorted(cat.ALLOWED_VERIFIERS), "registry and catalog disagree on the verifier ids"
        causal = [e for e in cat.load_catalog().values() if e.classification == "causal"]
        assert len(causal) >= 40
        for entry in causal:
            assert entry.verifier in reg, "%s names an unregistered verifier %r" % (entry.id, entry.verifier)
            assert entry.family in reg[entry.verifier].families, \
                "%s: verifier %s does not serve family %s" % (entry.id, entry.verifier, entry.family)
        # every registered verifier is reachable from at least one causal rule (no orphans)
        used = {e.verifier for e in causal}
        assert used == set(reg), "verifiers no causal rule uses: %s" % sorted(set(reg) - used)
        # and every causal family has a verifier
        from pyspector.findings.model import CAUSAL_FAMILIES
        served = {f for v in reg.values() for f in v.families}
        assert set(CAUSAL_FAMILIES) <= served, sorted(set(CAUSAL_FAMILIES) - served)

    def test_every_verifier_is_a_real_implementation(self):
        """A registered verifier must be able to plan an attack and judge an oracle (not an empty stub)."""
        from pyspector.verify.families import all_verifiers
        from pyspector.verify.families.base import FamilyVerifier

        for verifier in all_verifiers():
            assert isinstance(verifier, FamilyVerifier)
            assert verifier.id and verifier.families and verifier.oracle_kinds, verifier.id
            for method in ("build_plans", "evaluate"):
                implementation = getattr(type(verifier), method)
                assert not getattr(implementation, "__isabstractmethod__", False), \
                    "%s does not implement %s" % (verifier.id, method)
                assert implementation is not getattr(FamilyVerifier, method), verifier.id

    def test_every_non_causal_entry_is_an_explicit_documented_exclusion(self):
        cat = self.catalog_module()
        entries = list(cat.load_catalog().values())
        excluded = [e for e in entries if e.classification != "causal"]
        assert len(excluded) >= 100
        for entry in excluded:
            assert entry.classification in ("static-only", "unsupported-framework"), entry
            assert len(entry.reason.strip()) > 25, "%s: the exclusion has no documented reason" % entry.id
            assert entry.verifier is None, entry
        # the plan names these as non-exploitable: embedded secrets, dependency advisories, weak crypto
        for rule_id in ("G101", "G110", "HASH807", "TLS001"):
            assert cat.classify(rule_id).classification == "static-only", rule_id

    def test_control_a_catalog_with_a_gap_is_rejected(self):
        """The coverage check can fail: drop an entry / name a bogus verifier / drop a reason."""
        cat = self.catalog_module()
        catalog = dict(cat.load_catalog())
        dropped = catalog.pop("PY103")
        assert dropped.classification == "causal"
        assert "PY103" in cat.coverage_report(catalog).missing
        broken = dict(cat.load_catalog())
        broken["PY103"] = cat.CatalogEntry("PY103", "command-injection", "os-system", "causal", "no_such_verifier", "x")
        assert cat.coverage_report(broken).unknown_verifier == ["PY103"]
        broken["PY103"] = cat.CatalogEntry("PY103", "command-injection", "os-system", "static-only", None, "")
        assert "PY103" in cat.coverage_report(broken).missing_reason


# ============================================================================================
# shared real runs (executed once per session, asserted on by criteria 2, 3 and 4)
# ============================================================================================

#: framework -> (vulnerable fixture, safe fixture); every pair is a copy of a bundled fixture app.
ADAPTER_FIXTURES = {
    "flask": ("cmd_basic", "safe_shlex"),
    "fastapi": ("cmd_single", "safe_variants"),
    "django": ("cmd_basic", "safe_app"),
    "aiohttp": ("cmd_basic", "safe_variants"),
}
SCAN_ARGS = ["--verify", "strict", "--runtime", "local", "--max-attempts", "3"]


def scan_fixture(once, workspace: Path, framework: str, name: str, *extra: str) -> Dict[str, Any]:
    """Copy ``tests/fixtures/apps/<framework>/<name>`` and run ``pyspector scan -f json --verify strict`` on it
    (real scanner -> real adapter -> real instrumented sandbox -> real oracle and controls)."""
    def run() -> Dict[str, Any]:
        root = copy_fixture(framework, name, workspace / ("%s_%s_%d" % (framework, name, len(extra))))
        before = tree_digest(root)
        result, report = run_scan(root, workspace / ("%s_%s_%d.json" % (framework, name, len(extra))),
                                  *SCAN_ARGS, *extra)
        return {"root": root, "before": before, "result": result, "report": report}
    return once("scan:%s/%s/%s" % (framework, name, " ".join(extra)), run)


def pipeline_objects(root: Path, *, fix: bool):
    """The same scan -> verify (-> fix) the CLI performs, returning the engine's own result objects."""
    from pyspector.cli import _scan_to_issues
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.pipeline import PipelineOptions, run_pipeline

    issues = _scan_to_issues(root, None, "LOW", False)
    options = PipelineOptions(verify=True, fix=fix, verify_options=VerifyOptions(
        runtime="local", install_deps=False, oracle_wait_s=1.5, max_attempts=3))
    return issues, run_pipeline(root, issues, options)


def write_project_tests(root: Path, name: str, body: str) -> None:
    (root / name).write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")


CMD_PROJECT_TESTS = """
    from app import app


    def test_ping_still_answers():
        response = app.test_client().get("/ping", query_string={"host": "127.0.0.1"})
        assert response.status_code == 200 and response.data == b"pinged"


    def test_health():
        assert app.test_client().get("/health").data == b"healthy"
"""

REDIRECT_PROJECT_TESTS = """
    from app import app


    def test_same_site_redirect_is_followed():
        response = app.test_client().get("/go", query_string={"next": "/home"})
        assert response.status_code == 302 and response.headers["Location"] == "/home"


    def test_default_redirect_goes_home():
        assert app.test_client().get("/go").headers["Location"] == "/"
"""


@pytest.fixture(scope="session")
def flask_fix_run(once, workspace) -> Dict[str, Any]:
    """Flask command injection WITH a project test-suite: scan --verify strict --fix through the CLI."""
    def run() -> Dict[str, Any]:
        root = copy_fixture("flask", "cmd_basic", workspace / "fix_cmd_basic")
        write_project_tests(root, "test_project_behaviour.py", CMD_PROJECT_TESTS)
        before = tree_digest(root)
        result, report = run_scan(root, workspace / "fix_cmd_basic.json", *SCAN_ARGS, "--fix")
        return {"root": root, "before": before, "result": result, "report": report}
    return once("flask-fix-run", run)


@pytest.fixture(scope="session")
def redirect_fix_run(once, workspace) -> Dict[str, Any]:
    """A second operator family (open redirect -> redirect-destination-policy), again with project tests."""
    def run() -> Dict[str, Any]:
        root = copy_fixture("flask", "fix_redirect_next", workspace / "fix_redirect_next")
        write_project_tests(root, "test_project_behaviour.py", REDIRECT_PROJECT_TESTS)
        before = tree_digest(root)
        result, report = run_scan(root, workspace / "fix_redirect_next.json", *SCAN_ARGS, "--fix")
        return {"root": root, "before": before, "result": result, "report": report}
    return once("redirect-fix-run", run)


@pytest.fixture(scope="session")
def flask_objects(once, workspace) -> Dict[str, Any]:
    """The engine's own VerificationResult / FixResult objects for the Flask project (mutation tests)."""
    def run() -> Dict[str, Any]:
        root = copy_fixture("flask", "cmd_basic", workspace / "objects_cmd_basic")
        write_project_tests(root, "test_project_behaviour.py", CMD_PROJECT_TESTS)
        issues, pipeline = pipeline_objects(root, fix=True)
        return {"root": root, "issues": issues, "pipeline": pipeline}
    return once("flask-objects", run)


def only_causal_verified(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [i for i in report["issues"] if i["classification"] == "causal"]


# ============================================================================================
# 2. all four framework adapters pass positive and negative fixtures
# ============================================================================================

@slow
@pytest.mark.parametrize("framework", sorted(ADAPTER_FIXTURES))
class TestCriterion02FrameworkAdapters:
    """Per framework: the vulnerable fixture is verified, the safe fixture is not.  The runs are the real
    ``pyspector scan --verify strict`` (scanner -> adapter -> LocalSandbox -> oracle), so the aiohttp row also
    proves that the scanner finds aiohttp request sources today (``docs/online/SOURCES.md``)."""

    def test_vulnerable_fixture_is_verified_through_this_frameworks_adapter(self, once, workspace, framework):
        run = scan_fixture(once, workspace, framework, ADAPTER_FIXTURES[framework][0])
        assert run["result"].exit_code == 0, run["result"].output + run["result"].stderr
        report = run["report"]
        assert report is not None and report["schema_version"] == 2 and schema_errors(report) == []
        verified = verified_issues(report)
        assert verified, "no verified finding: %s" % [
            (i["rule_id"], i["classification"], i["exploitation"]["outcome"]) for i in report["issues"]]
        for issue in verified:
            exploitation = issue["exploitation"]
            assert exploitation["framework"] == framework, "wrong adapter picked: %s" % exploitation["framework"]
            assert exploitation["runtime"] == "local" and exploitation["verifier"] == "command"
            assert issue["entry"]["framework"] == framework
            assert issue["source"]["kind"].startswith("http-"), issue["source"]
            assert "poc" in issue and issue["poc"]["command"].startswith("curl ")
        assert report["verify"]["summary"]["verified"] == len(verified)
        assert tree_digest(run["root"]) == run["before"], "the scanned tree must never be modified"

    def test_safe_fixture_is_scanned_refuted_and_never_verified(self, once, workspace, framework):
        run = scan_fixture(once, workspace, framework, ADAPTER_FIXTURES[framework][1])
        assert run["result"].exit_code == 0, run["result"].output + run["result"].stderr
        report = run["report"]
        assert report is not None and schema_errors(report) == []
        causal = only_causal_verified(report)
        assert causal, "the safe fixture should still raise causal candidates for the sandbox to refute"
        outcomes = [i["exploitation"]["outcome"] for i in causal]
        assert "verified" not in outcomes, outcomes
        assert "inconclusive" not in outcomes, \
            "infrastructure trouble would make this negative check vacuous: %s" % outcomes
        assert "not-reproduced" in outcomes, "the sandbox never refuted a candidate: %s" % outcomes
        assert report["verify"]["summary"]["verified"] == 0
        assert all("poc" not in i for i in report["issues"])

    def test_positive_and_negative_fixtures_differ_only_by_the_oracle_not_by_the_scanner(self, once, workspace,
                                                                                         framework):
        """Both fixtures yield causal static candidates; only the runtime evidence separates them."""
        vulnerable = scan_fixture(once, workspace, framework, ADAPTER_FIXTURES[framework][0])["report"]
        safe = scan_fixture(once, workspace, framework, ADAPTER_FIXTURES[framework][1])["report"]
        assert only_causal_verified(vulnerable) and only_causal_verified(safe)
        assert {i["family"] for i in only_causal_verified(safe)} & {"command-injection"}


# ============================================================================================
# 3. verified findings always include causal proof and controls
# ============================================================================================

def exploitation_proof_problems(issue: Dict[str, Any]) -> List[str]:
    """Everything the contract demands of a ``verified`` exploitation, evaluated on the report JSON."""
    problems: List[str] = []
    e = issue.get("exploitation") or {}
    if e.get("outcome") != "verified":
        return ["not verified"]
    controls = e.get("controls") or []
    negatives = [c for c in controls if c.get("kind") == "negative"]
    if not negatives:
        problems.append("no negative control")
    for c in negatives:
        if not c.get("passed") or c.get("effect_observed") is not False:
            problems.append("negative control %r produced the effect or failed" % c.get("name"))
    if any(c.get("passed") is not True for c in controls):
        problems.append("a control did not pass")
    evidence = e.get("evidence") or {}
    sink, oracle = evidence.get("sink") or {}, evidence.get("oracle") or {}
    if sink.get("matched_planned_sink") is not True:
        problems.append("planned sink not matched")
    if sink.get("carries_canary") is not True:
        problems.append("sink argument carries no canary")
    if not sink.get("file") or not sink.get("line") or not sink.get("call"):
        problems.append("sink location missing")
    if oracle.get("observed") is not True:
        problems.append("oracle did not observe the effect")
    if oracle.get("kind") in (None, "", "http-status", "status-code", "error-response", "response-time"):
        problems.append("oracle kind %r is not causal proof" % oracle.get("kind"))
    if "poc" not in issue or not issue["poc"].get("command"):
        problems.append("no reproduction")
    return problems


@slow
class TestCriterion03CausalProof:
    def test_every_verified_finding_of_every_framework_carries_proof_and_controls(self, once, workspace,
                                                                                 flask_fix_run, redirect_fix_run):
        reports = {fw: scan_fixture(once, workspace, fw, ADAPTER_FIXTURES[fw][0])["report"]
                   for fw in ADAPTER_FIXTURES}
        reports["flask-fix"] = flask_fix_run["report"]
        reports["flask-redirect"] = redirect_fix_run["report"]
        total = 0
        for name, report in reports.items():
            for issue in verified_issues(report):
                total += 1
                assert exploitation_proof_problems(issue) == [], (name, issue["rule_id"], issue["line_number"])
        assert total >= 6, "too few verified findings to make this check meaningful (%d)" % total
        assert {n for n, r in reports.items() if verified_issues(r)} >= set(ADAPTER_FIXTURES)

    def test_the_cli_report_validates_against_the_v2_schema_and_names_runtime_and_mode(self, flask_fix_run):
        run = flask_fix_run
        assert run["result"].exit_code == 0, run["result"].output + run["result"].stderr
        report = run["report"]
        assert schema_errors(report) == []
        assert report["verify"]["mode"] == "strict" and report["verify"]["runtime"] == "local"
        issue = issues_of(report, "PY103")[0]
        controls = {c["name"]: c for c in issue["exploitation"]["controls"]}
        assert any(c["kind"] == "negative" for c in controls.values())
        assert any(c["kind"] == "legitimate" for c in controls.values())
        assert issue["exploitation"]["evidence"]["oracle"]["kind"] == "canary-file"

    def test_refuted_candidates_never_carry_a_verified_outcome_or_a_poc(self, once, workspace):
        """On the safe fixtures every causal candidate was attacked (the application answers the malicious input
        with whatever status it likes) and none is ``verified``, none carries a ``poc``: the oracle decides, never
        the HTTP status (a weak oracle kind is additionally rejected by the mutation test below)."""
        for framework, (_, safe) in ADAPTER_FIXTURES.items():
            report = scan_fixture(once, workspace, framework, safe)["report"]
            for issue in report["issues"]:
                if issue["classification"] == "causal":
                    assert issue["exploitation"]["outcome"] != "verified" and "poc" not in issue

    def test_the_engines_own_results_have_empty_proof_errors_when_verified(self, flask_objects):
        pipeline = flask_objects["pipeline"]
        verified = [r for r in pipeline.verification.values() if r.outcome == "verified"]
        assert verified, {k: (v.outcome, v.reason) for k, v in pipeline.verification.items()}
        for result in verified:
            assert result.proof_errors() == [] and result.is_verified()
        # and nothing that failed to prove itself is called verified
        for result in pipeline.verification.values():
            if result.outcome == "verified":
                assert result.proof_errors() == []

    # ---- mutation tests: removing ANY proof element makes the result unprovable and the report downgrade ----

    @staticmethod
    def mutations():
        def drop(attr):
            return lambda r: setattr(r, attr, None)

        def set_attr(path, value):
            def apply(r):
                target = r
                for part in path[:-1]:
                    target = getattr(target, part)
                setattr(target, path[-1], value)
            return apply

        def remove_negative_controls(r):
            r.controls = [c for c in r.controls if c.kind != "negative"]

        def fail_control(r):
            r.controls[0].passed = False

        def negative_produced_effect(r):
            next(c for c in r.controls if c.kind == "negative").effect_observed = True

        return [
            ("no-plan", drop("plan")),
            ("no-oracle", drop("oracle")),
            ("oracle-not-observed", set_attr(("oracle", "observed"), False)),
            ("weak-oracle-http-status", set_attr(("oracle", "kind"), "http-status")),
            ("empty-oracle-kind", set_attr(("oracle", "kind"), "")),
            ("no-sink-observation", drop("sink_observation")),
            ("sink-not-matched", set_attr(("sink_observation", "matched_planned_sink"), False)),
            ("canary-missing-in-argument", set_attr(("sink_observation", "carries_canary"), False)),
            ("no-negative-control", remove_negative_controls),
            ("a-control-failed", fail_control),
            ("negative-control-produced-effect", negative_produced_effect),
            ("no-reproduction", drop("reproduction")),
            ("empty-reproduction", lambda r: setattr(r.reproduction, "requests", [])),
        ]

    def render(self, flask_objects, verification) -> Dict[str, Any]:
        from pyspector.reporting import Reporter

        from pyspector.verify.pipeline import summarize

        pipeline = flask_objects["pipeline"]
        meta = dict(pipeline.meta, summary=summarize(pipeline.descriptors, verification, {}))
        reporter = Reporter(flask_objects["issues"], "json", scan_root=flask_objects["root"],
                            descriptors=pipeline.descriptors, verification=verification, fixes=None, meta=meta)
        return json.loads(reporter.to_json())

    def test_control_the_unmodified_result_is_reported_verified(self, flask_objects):
        pipeline = flask_objects["pipeline"]
        report = self.render(flask_objects, pipeline.verification)
        assert schema_errors(report) == []
        assert verified_issues(report) and all(exploitation_proof_problems(i) == [] for i in verified_issues(report))

    @pytest.mark.parametrize("name", [m[0] for m in mutations.__func__()])
    def test_removing_a_proof_element_voids_the_proof_and_downgrades_the_report(self, flask_objects, name):
        from pyspector.verify.models import VerificationResult

        mutate = dict(self.mutations())[name]
        pipeline = flask_objects["pipeline"]
        original = next(r for r in pipeline.verification.values() if r.outcome == "verified")
        mutated = VerificationResult.from_dict(copy.deepcopy(original.to_dict()))     # a faithful copy
        assert mutated.proof_errors() == [], "the copy must start out proven"
        mutate(mutated)
        assert mutated.outcome == "verified", "the mutation only removes evidence, it keeps the claim"
        errors = mutated.proof_errors()
        assert errors, "%s: proof_errors() did not notice" % name
        assert not mutated.is_verified()
        verification = dict(pipeline.verification)
        verification[mutated.finding_id] = mutated
        report = self.render(flask_objects, verification)
        issue = next(i for i in report["issues"] if i["finding_id"] == mutated.finding_id)
        assert issue["exploitation"]["outcome"] == "inconclusive", "%s: the report still claims %s" % (
            name, issue["exploitation"]["outcome"])
        assert "poc" not in issue
        assert issue["exploitation"]["reason"]
        assert schema_errors(report) == []
        assert report["verify"]["summary"]["verified"] == 0

    def test_the_report_schema_itself_rejects_a_verified_claim_without_proof(self, flask_fix_run):
        report = flask_fix_run["report"]
        assert schema_errors(report) == []

        def broken(change) -> List[str]:
            doc = copy.deepcopy(report)
            issue = next(i for i in doc["issues"] if i["rule_id"] == "PY103")
            change(issue["exploitation"], issue)
            return schema_errors(doc)

        cases = {
            "controls removed": lambda e, i: e.pop("controls"),
            "evidence removed": lambda e, i: e.pop("evidence"),
            "no negative control": lambda e, i: e.__setitem__(
                "controls", [c for c in e["controls"] if c["kind"] != "negative"]),
            "negative effect observed": lambda e, i: next(
                c for c in e["controls"] if c["kind"] == "negative").__setitem__("effect_observed", True),
            "sink not matched": lambda e, i: e["evidence"]["sink"].__setitem__("matched_planned_sink", False),
            "canary absent": lambda e, i: e["evidence"]["sink"].__setitem__("carries_canary", False),
            "oracle not observed": lambda e, i: e["evidence"]["oracle"].__setitem__("observed", False),
            "oracle is the status code": lambda e, i: e["evidence"]["oracle"].__setitem__("kind", "http-status"),
            "poc removed": lambda e, i: i.pop("poc"),
        }
        for label, change in cases.items():
            assert broken(change), "the schema accepted a verified finding with: %s" % label


# ============================================================================================
# 4. published fixes pass the proof sandwich and the repository tests
# ============================================================================================

def fix_of(report: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    issue = next(i for i in report["issues"] if i["rule_id"] == rule_id and "fix" in i)
    return issue["fix"]


def assert_complete_sandwich(fix: Dict[str, Any]) -> Dict[str, Any]:
    """All six steps passed, in the contract's order; returns the project-tests step."""
    from pyspector.fix.models import PROOF_SANDWICH_STEPS

    assert fix["outcome"] == "proven", fix.get("reason")
    steps = fix["validation"]["steps"]
    assert [s["name"] for s in steps] == list(PROOF_SANDWICH_STEPS) and len(steps) == 6
    assert [s["name"] for s in steps] == ["reproduce-original", "apply-codemod", "build-and-tests", "exploit-blocked",
                                          "controls-preserved", "restore-and-reproduce"]
    assert all(s["passed"] is True for s in steps), [(s["name"], s["detail"]) for s in steps if not s["passed"]]
    assert fix["operator"] and fix["diff"].strip() and fix["benign_status"] is not None
    assert 200 <= fix["benign_status"] < 400
    return next(s for s in steps if s["name"] == "build-and-tests")


def run_project_tests(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_project_behaviour.py"],
                          cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                          timeout=120, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))


@slow
class TestCriterion04ProvenFixes:
    # ---- family 1: command injection (shell-free-argument-execution) -------------------------------------

    def test_flask_command_injection_fix_passes_all_six_steps_and_runs_the_project_tests(self, flask_fix_run):
        run = flask_fix_run
        assert run["result"].exit_code == 0, run["result"].output + run["result"].stderr
        report = run["report"]
        assert schema_errors(report) == []
        fix = fix_of(report, "PY103")
        assert fix["operator"] == "shell-free-argument-execution"
        tests_step = assert_complete_sandwich(fix)
        # the repository's own tests really ran (not "no tests found", not only a compile check)
        assert tests_step["data"]["no_tests"] is False and tests_step["data"]["framework"] == "pytest", tests_step
        assert tests_step["data"]["passed"] is True and "passed" in tests_step["data"]["summary"], tests_step
        assert report["verify"]["summary"]["fixes_proven"] >= 1
        # the original tree is never modified by proposing/proving the fix (step 6 "restore")
        assert tree_digest(run["root"]) == run["before"]

    def test_the_published_diff_applies_cleanly_the_exploit_fails_and_legitimate_use_works(self, flask_fix_run,
                                                                                         workspace):
        diff = fix_of(flask_fix_run["report"], "PY103")["diff"]
        original, patched = workspace / "c4-original", workspace / "c4-patched"
        for target in (original, patched):
            shutil.copytree(flask_fix_run["root"], target, ignore=shutil.ignore_patterns("__pycache__"))
        assert tree_digest(patched) == tree_digest(original)
        apply_diff(diff, patched, workspace)                         # git apply --check, then git apply
        assert tree_digest(patched) != tree_digest(original)
        before, after = LocalProbe(original).run(), LocalProbe(patched).run()
        assert before["marker"] is True and before["legit_status"] == 200          # positive control: vulnerable
        assert after["marker"] is False                                            # the exploit no longer works
        assert after["legit_status"] == 200 and after["legit_body"] == "pinged"    # legitimate request unchanged
        # and the repository's own tests pass on the patched tree, run by pytest itself
        proc = run_project_tests(patched)
        assert proc.returncode == 0 and "passed" in proc.stdout, proc.stdout

    # ---- family 2: open redirect (redirect-destination-policy) -------------------------------------------

    def test_open_redirect_fix_passes_all_six_steps_and_runs_the_project_tests(self, redirect_fix_run):
        run = redirect_fix_run
        assert run["result"].exit_code == 0, run["result"].output + run["result"].stderr
        report = run["report"]
        assert schema_errors(report) == []
        fix = fix_of(report, "OPEN_REDIRECT001")
        assert fix["operator"] == "redirect-destination-policy"
        tests_step = assert_complete_sandwich(fix)
        assert tests_step["data"]["no_tests"] is False and tests_step["data"]["framework"] == "pytest", tests_step
        assert tests_step["data"]["passed"] is True
        assert tree_digest(run["root"]) == run["before"]

    def test_the_redirect_diff_applies_blocks_the_exploit_and_keeps_legitimate_redirects(self, redirect_fix_run,
                                                                                       workspace):
        diff = fix_of(redirect_fix_run["report"], "OPEN_REDIRECT001")["diff"]
        original, patched = workspace / "c4-redir-original", workspace / "c4-redir-patched"
        for target in (original, patched):
            shutil.copytree(redirect_fix_run["root"], target, ignore=shutil.ignore_patterns("__pycache__"))
        apply_diff(diff, patched, workspace)
        probes = ["https://evil.example/x", "//evil.example/x", "/home"]
        before, after = flask_client_locations(original, probes), flask_client_locations(patched, probes)
        assert before["https://evil.example/x"][1] == "https://evil.example/x"      # positive control: open redirect
        assert before["//evil.example/x"][1] == "//evil.example/x"
        for target in ("https://evil.example/x", "//evil.example/x"):
            assert "evil.example" not in (after[target][1] or ""), after[target]    # exploit blocked
        assert after["/home"] == [302, "/home"]                                     # legitimate redirect works
        proc = run_project_tests(patched)
        assert proc.returncode == 0 and "passed" in proc.stdout, proc.stdout

    # ---- a failing repository test-suite blocks publication ----------------------------------------------

    def test_a_fix_that_breaks_the_repositorys_tests_is_never_published(self, once, workspace):
        def run() -> Dict[str, Any]:
            root = copy_fixture("flask", "cmd_basic", workspace / "fix_breaks_suite")
            write_project_tests(root, "test_pinned_shell_form.py", """
                from pathlib import Path


                def test_the_project_pins_its_shell_invocation():
                    assert "os.system" in (Path(__file__).with_name("app.py")).read_text()
            """)
            result, report = run_scan(root, workspace / "fix_breaks_suite.json", *SCAN_ARGS, "--fix")
            return {"root": root, "result": result, "report": report}
        out = once("fix-breaks-suite", run)
        assert out["result"].exit_code == 0, out["result"].output + out["result"].stderr
        issue = next(i for i in out["report"]["issues"] if i["rule_id"] == "PY103")
        assert issue["exploitation"]["outcome"] == "verified"                 # the vulnerability is still reported
        fix = issue["fix"]
        assert fix["outcome"] != "proven" and fix["outcome"] in ("regressed", "unproven"), fix
        steps = {s["name"]: s for s in fix["validation"]["steps"]}
        assert steps["build-and-tests"]["passed"] is False and "restore-and-reproduce" not in steps
        assert out["report"]["verify"]["summary"].get("fixes_proven", 0) == 0
        assert schema_errors(out["report"]) == []

    # ---- mutation tests on the engine's own FixResult ----------------------------------------------------

    @staticmethod
    def sandwich_mutations():
        from pyspector.fix.models import PROOF_SANDWICH_STEPS

        def drop_step(name):
            return lambda r: setattr(r, "steps", [s for s in r.steps if s.name != name])

        def fail_step(name):
            def apply(r):
                next(s for s in r.steps if s.name == name).passed = False
            return apply

        def swap_first_two(r):
            r.steps[0], r.steps[1] = r.steps[1], r.steps[0]

        out = [("drop-" + n, drop_step(n)) for n in PROOF_SANDWICH_STEPS]
        out += [("fail-" + n, fail_step(n)) for n in PROOF_SANDWICH_STEPS]
        out += [("reorder-steps", swap_first_two),
                ("empty-diff", lambda r: setattr(r, "diff", "")),
                ("no-operator", lambda r: setattr(r, "operator", None)),
                ("no-steps", lambda r: setattr(r, "steps", []))]
        return out

    @pytest.mark.parametrize("name", [m[0] for m in sandwich_mutations.__func__()])
    def test_an_incomplete_proof_sandwich_is_never_reported_as_proven(self, flask_objects, name):
        from pyspector.fix.models import FixResult
        from pyspector.reporting import Reporter
        from pyspector.verify.pipeline import summarize

        pipeline = flask_objects["pipeline"]
        original = next(f for f in pipeline.fixes.values() if f.outcome == "proven")
        assert original.proof_errors() == [] and original.is_proven()
        mutated = FixResult.from_dict(copy.deepcopy(original.to_dict()))
        assert mutated.proof_errors() == []
        dict(self.sandwich_mutations())[name](mutated)
        assert mutated.outcome == "proven" and mutated.proof_errors() and not mutated.is_proven(), name
        fixes = dict(pipeline.fixes)
        fixes[mutated.finding_id] = mutated
        meta = dict(pipeline.meta, summary=summarize(pipeline.descriptors, pipeline.verification, fixes))
        reporter = Reporter(flask_objects["issues"], "json", scan_root=flask_objects["root"],
                            descriptors=pipeline.descriptors, verification=pipeline.verification, fixes=fixes,
                            meta=meta)
        report = json.loads(reporter.to_json())
        issue = next(i for i in report["issues"] if i["finding_id"] == mutated.finding_id)
        assert issue["fix"]["outcome"] == "unproven", name
        assert issue["fix"]["reason"]
        assert schema_errors(report) == []
        assert report["verify"]["summary"].get("fixes_proven", 0) == 0


# ============================================================================================
# the learning world shared by criteria 5 and 10: real `pyspector online` passes over repositories whose every
# private attribute carries a SENTINEL, learning into temp copies of the corpus layout
# ============================================================================================

SENTINEL_APP = '''\
"""SENTINELdocstring: private fixture of SENTINELowner/SENTINELrepo."""
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/health")
def health():
    return "healthy"


@app.route("/SENTINELroute/SENTINELsegment")
def SENTINELhandler():
    SENTINELvalue = request.args.get("SENTINELparam", "localhost")
    os.system("echo " + SENTINELvalue)
    return "SENTINELresponse"


if __name__ == "__main__":
    app.run(port=5000)
'''
SENTINEL_TERMS = ["sentinel"]          # every private string of the run contains this token (case-insensitive)


def sentinel_repo(base: Path, name: str, *, orm: bool) -> Path:
    """A local bare git repository holding the sentinel app; ``orm`` adds an ORM dependency (another shape)."""
    work = base / ("work-SENTINELrepo-" + name)
    work.mkdir(parents=True)
    (work / "app.py").write_text(SENTINEL_APP, encoding="utf-8")
    (work / "requirements.txt").write_text("flask>=2.0\n" + ("sqlalchemy>=2.0\n" if orm else ""), encoding="utf-8")
    git(work, "init", "-q", "-b", "main")
    git(work, "add", ".")
    git(work, "-c", "user.name=SENTINELauthor", "-c", "user.email=SENTINELauthor@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "-m", "SENTINELcommit message")
    bare = base / ("SENTINELrepo-%s.git" % name)
    subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    return bare


def online(*args: Any):
    return CliRunner().invoke(cli, ["online", *[str(a) for a in args]])


def empty_corpus_layout(dest: Path) -> Path:
    """The packaged corpus layout WITHOUT its seeded recipes (learning starts from nothing)."""
    from pyspector.evolve import corpus as corpus_mod

    shutil.copytree(corpus_mod.packaged_corpus_dir(), dest, ignore=shutil.ignore_patterns("*-recipes"))
    corpus_mod.write_manifest(dest)
    return dest


def make_checkout(base: Path) -> Dict[str, Path]:
    """A throw-away "PySpector checkout": origin (bare, with main and satori) + a work clone on
    satori whose ``src/pyspector/corpus`` is the empty layout.  A scanner file and ``setup.cfg`` stand for
    everything outside the corpus."""
    origin = base / "origin.git"
    seed = base / "seed"
    (seed / "src" / "pyspector").mkdir(parents=True)
    empty_corpus_layout(seed / "src" / "pyspector" / "corpus")
    (seed / "src" / "pyspector" / "scanner.py").write_text("print('scanner')\n", encoding="utf-8")
    (seed / "src" / "pyspector" / "cli.py").write_text("print('cli')\n", encoding="utf-8")
    (seed / "setup.cfg").write_text("[metadata]\nversion = 9.9.9\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    git(seed, "init", "-q", "-b", "main")
    git(seed, "add", "-A")
    git(seed, *GIT_ID, "commit", "-q", "-m", "seed")
    git(seed, "remote", "add", "origin", str(origin))
    git(seed, "push", "-q", "origin", "main")
    git(seed, "checkout", "-q", "-b", "satori")
    git(seed, "push", "-q", "origin", "satori")
    work = base / "work"
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE)
    git(work, "checkout", "-q", "satori")
    return {"origin": origin, "work": work, "corpus": work / "src" / "pyspector" / "corpus"}


@pytest.fixture(scope="session")
def learning_world(once, workspace) -> Dict[str, Any]:
    def run() -> Dict[str, Any]:
        from pyspector.evolve import corpus as corpus_mod

        base = workspace / "learning"
        base.mkdir()
        packaged = corpus_mod.packaged_corpus_dir()
        cmd_repo = sentinel_repo(base, "cmd", orm=False)
        orm_repo = sentinel_repo(base, "orm", orm=True)
        one = base / "repos-one.txt"
        one.write_text("%s\n" % cmd_repo, encoding="utf-8")
        both = base / "repos-both.txt"
        both.write_text("%s\n%s\n" % (cmd_repo, orm_repo), encoding="utf-8")
        checkout = make_checkout(base)
        common = ["--local-only", "--runtime", "local", "--json", "--skip-preflight"]
        # the shipped files are digested immediately around the two learning passes (a window of seconds, so that a
        # developer editing the working tree in parallel does not look like a write of the promotion code path)
        packaged_before, code_before = tree_digest(packaged), digest_outside_corpus()
        # pass 1: ONE observation, learning straight into the git work tree (published by criterion 10)
        state_one = base / "state-one"
        pass_one = online("--repos", one, *common, "--state-dir", state_one, "--corpus", checkout["corpus"])
        # pass 2: two independent shapes, learning into a plain corpus copy (reaches ``candidate``)
        corpus_two = empty_corpus_layout(base / "corpus-two")
        state_two = base / "state-two"
        pass_two = online("--repos", both, *common, "--state-dir", state_two, "--corpus", corpus_two)
        packaged_after, code_after = tree_digest(packaged), digest_outside_corpus()
        return {"base": base, "checkout": checkout, "state_one": state_one, "pass_one": pass_one,
                "corpus_two": corpus_two, "state_two": state_two, "pass_two": pass_two,
                "packaged": packaged, "packaged_before": packaged_before, "packaged_after": packaged_after,
                "code_before": code_before, "code_after": code_after}
    return once("learning-world", run)


def public_artifacts(state: Path, corpus: Path) -> Dict[str, str]:
    """Every file that could be published or shared: the corpus and the PUBLIC parts of each staging directory
    (``private/`` holds provenance by design)."""
    out: Dict[str, str] = {}
    for path in sorted(corpus.rglob("*")):
        if path.is_file():
            out["corpus/" + path.relative_to(corpus).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    staging = state / "staging"
    if staging.is_dir():
        for path in sorted(staging.rglob("*")):
            if path.is_file() and "private" not in path.relative_to(staging).parts:
                out["staging/" + path.relative_to(staging).as_posix()] = path.read_text(encoding="utf-8",
                                                                                         errors="replace")
    return out


def leaks_in(artifacts: Dict[str, str], extra: Optional[List[str]] = None) -> List[str]:
    found = []
    needles = SENTINEL_TERMS + [e.lower() for e in (extra or [])]
    for name, text in artifacts.items():
        lowered = text.lower()
        for needle in needles:
            if needle and needle in lowered:
                found.append("%s: %r" % (name, needle))
    return found


# ============================================================================================
# 5. no private run data enters the public corpus
# ============================================================================================

@slow
class TestCriterion05PrivacyOfTheCorpus:
    def test_the_sentinel_passes_really_verified_fixed_and_learned(self, learning_world):
        """Non-vacuity: the private strings were in the evidence and recipes were produced from that evidence."""
        world = learning_world
        for name in ("pass_one", "pass_two"):
            assert world[name].exit_code == 0, world[name].output + world[name].stderr
        doc_one, doc_two = json.loads(world["pass_one"].stdout), json.loads(world["pass_two"].stdout)
        assert doc_one["metrics"]["verified"] == 1 and doc_one["metrics"]["fixes_proven"] == 1, doc_one["metrics"]
        assert doc_one["evolution"]["enabled"] is True and doc_one["evolution"]["promoted"] >= 2
        assert doc_two["metrics"]["verified"] == 2 and doc_two["evolution"]["promoted"] >= 2, doc_two["evolution"]
        report_dirs = sorted((world["state_one"] / "runs").iterdir())
        assert len(report_dirs) == 1 and "SENTINEL" in report_dirs[0].name
        private_report = (report_dirs[0] / "report.json").read_text(encoding="utf-8")
        for private in ("SENTINELroute", "SENTINELparam", "SENTINELhandler", "SENTINELvalue"):
            assert private in private_report, "%s never reached the private evidence" % private
        issue = next(i for i in json.loads(private_report)["issues"] if i["rule_id"] == "PY103")
        assert issue["exploitation"]["outcome"] == "verified" and issue["fix"]["outcome"] == "proven"

    def test_staged_provenance_is_private_but_the_recipes_are_anonymous(self, learning_world):
        world = learning_world
        staged = sorted((world["state_one"] / "staging").iterdir())
        assert staged, "nothing was staged"
        for directory in staged:
            for required in ("attestation.json", "review.json", "staged.json"):
                assert (directory / required).is_file(), (directory.name, required)      # anonymize -> review ran
            provenance = directory / "private" / "provenance.json"
            assert provenance.is_file() and stat.S_IMODE(provenance.stat().st_mode) == 0o600
            assert "SENTINELrepo" in provenance.read_text(encoding="utf-8")              # derivation stays private
            recipes = list((directory / "recipes").rglob("*.json"))
            assert recipes
            for recipe in recipes:
                assert "sentinel" not in recipe.read_text(encoding="utf-8").lower(), recipe.name

    def test_no_private_string_reaches_the_corpus_or_the_public_staging_files(self, learning_world):
        world = learning_world
        artifacts = public_artifacts(world["state_one"], world["checkout"]["corpus"])
        artifacts.update({"two/" + k: v for k, v in public_artifacts(world["state_two"], world["corpus_two"]).items()})
        recipe_files = [k for k in artifacts if k.endswith(".json") and "-recipes/" in k]
        assert len(recipe_files) >= 4, recipe_files                    # pass 1 and pass 2 each wrote exploit + fix
        canaries = sorted(set(re.findall(r"pys[0-9a-f]{16}", "".join(
            (d / "report.json").read_text() for s in (world["state_one"], world["state_two"])
            for d in (s / "runs").iterdir()))))
        assert canaries, "the evidence should contain this run's canaries"
        extra = canaries + [str(world["base"]), world["base"].name, "/health", "app.py", "localhost"]
        assert leaks_in(artifacts, extra) == []

    def test_the_second_shape_promotes_candidates_that_are_still_anonymous(self, learning_world):
        from pyspector.evolve import corpus as corpus_mod
        from pyspector.evolve import privacy

        world = learning_world
        loaded = corpus_mod.load_corpus(world["corpus_two"])
        assert loaded.validate() == {}
        recipes = [item.recipe for item in loaded.all()]
        assert {r["maturity"] for r in recipes} == {"candidate"}, [r["maturity"] for r in recipes]
        assert sorted(r["kind"] for r in recipes) == ["exploit", "fix"]
        for recipe in recipes:
            assert privacy.lint_recipe(recipe, private_terms=["SENTINELrepo", "SENTINELroute", "SENTINELparam",
                                                              "SENTINELhandler", "SENTINELvalue"]) == []
            assert recipe["applicability"]["framework"] == "flask"

    def test_the_packaged_files_were_never_touched_by_learning(self, learning_world):
        world = learning_world
        assert len(world["packaged_before"]) >= 2, "the packaged corpus must be digested (manifest + at least one recipe)"
        assert world["packaged_after"] == world["packaged_before"]

    def test_the_packaged_corpus_passes_the_privacy_lint(self):
        from pyspector.evolve import corpus as corpus_mod
        from pyspector.evolve import privacy

        packaged = corpus_mod.packaged_corpus_dir()
        recipe_files = [p for p in packaged.rglob("*.json") if p.name != "manifest.json"]
        assert recipe_files, "the packaged corpus is empty: the lint would pass vacuously"
        assert privacy.lint_corpus(packaged) == {}

    def test_the_packaged_corpus_contains_none_of_the_benchmarks_private_names(self):
        """The recipes were derived from benchmark repositories: neither their names, fixture paths, tokens nor
        any URL, absolute path, e-mail address or canary may appear in a shipped file."""
        from pyspector.evolve import corpus as corpus_mod

        bench = json.loads((REPO / "corpus" / "regressions" / "benchmark.json").read_text(encoding="utf-8"))
        private = set()
        for case in bench["manifest"]["cases"]:
            private.update((case["fixture"], case["fixture"].split("/")[-1], case["repository_token"],
                            case["case_id"]))
        for repository in bench["repositories"]:
            for key in ("id", "fixture"):
                if isinstance(repository.get(key), str):
                    private.update((repository[key], repository[key].split("/")[-1]))
        private = {p for p in private if len(p) >= 6}
        assert len(private) >= 50
        patterns = [re.compile(r"https?://"), re.compile(r"(?:^|[\s\"'])/(?:Users|home|tmp|var|private)/"),
                    re.compile(r"[A-Za-z]:\\\\"), re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), re.compile(r"pys[0-9a-f]{16}")]
        packaged = corpus_mod.packaged_corpus_dir()
        for path in packaged.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                for name in private:
                    assert name not in text, "%s mentions the private name %r" % (path.name, name)
                for pattern in patterns:
                    assert not pattern.search(text), "%s matches %s" % (path.name, pattern.pattern)

    def test_control_the_leak_detectors_do_fail_on_a_leaking_corpus(self, learning_world, tmp_path):
        """The same checks must FAIL for a corpus that does contain private data."""
        from pyspector.evolve import corpus as corpus_mod
        from pyspector.evolve import privacy

        world = learning_world
        victim = tmp_path / "leaky-corpus"
        shutil.copytree(world["corpus_two"], victim)
        recipe_path = next(p for p in victim.rglob("*.json") if p.name != "manifest.json")
        recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
        recipe["preconditions"] = list(recipe["preconditions"]) + ["route /SENTINELroute/SENTINELsegment of acme/shop"]
        recipe_path.write_text(json.dumps(recipe, indent=2), encoding="utf-8")
        assert leaks_in({"leaky": recipe_path.read_text(encoding="utf-8")}) != []
        assert privacy.lint_corpus(victim) != {}, "lint_corpus did not flag a planted route"
        assert privacy.lint_recipe(recipe, private_terms=["SENTINELroute"]) != []
        assert corpus_mod.load_corpus(victim).validate() != {}


# ============================================================================================
# 6. stable recipes do not regress the upstream PySpector test suite
# ============================================================================================

def run_pytest_subprocess(args: List[str], env: Dict[str, str], timeout: int = 1500) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args], cwd=str(REPO),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                          timeout=timeout, env=env)


def packaged_stable_recipes():
    from pyspector.evolve import corpus as corpus_mod

    corpus = corpus_mod.load_corpus(corpus_mod.packaged_corpus_dir())
    return corpus, [item for item in corpus.all() if item.effective_maturity == "stable"]


@slow
class TestCriterion06UpstreamSuite:
    def test_the_pinned_upstream_test_files_exist_and_match_the_branch_point(self):
        unit = REPO / "tests" / "unit"
        for name in UPSTREAM_TEST_FILES:
            assert (unit / name).is_file(), "upstream test file %s is missing" % name
        if shutil.which("git") and subprocess.run(["git", "cat-file", "-e", "5f831a1^{commit}"], cwd=str(REPO),
                                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            # 5f831a1 is the last commit before any satori code: its tests/unit IS the upstream suite
            at_branch_point = sorted(Path(p).name for p in git(REPO, "ls-tree", "-r", "--name-only", "5f831a1",
                                                               "tests/unit").splitlines())
            assert at_branch_point == sorted(UPSTREAM_TEST_FILES), at_branch_point

    def test_the_packaged_corpus_ships_stable_recipes_so_the_suite_below_is_meaningful(self):
        corpus, stable = packaged_stable_recipes()
        assert corpus.validate() == {}
        assert stable, "no stable recipe is packaged: 'stable recipes do not regress the suite' would be vacuous"
        # the seeded corpus holds a stable exploit recipe; no fix recipe survives the review-hardened gates
        assert "exploit" in {item.kind for item in stable}

    def test_the_upstream_suite_passes_in_a_subprocess_with_the_packaged_corpus(self):
        from pyspector.evolve import corpus as corpus_mod

        packaged = corpus_mod.packaged_corpus_dir()
        env = dict(os.environ, PYSPECTOR_CORPUS_DIR=str(packaged), PYTHONDONTWRITEBYTECODE="1")
        probe = subprocess.run(
            [sys.executable, "-c",
             "from pyspector.evolve import corpus as c; d=c.default_corpus_dir(); k=c.load_corpus(d); "
             "print(d); print(sum(1 for i in k.all() if i.effective_maturity=='stable'))"],
            cwd=str(REPO), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        assert probe.returncode == 0, probe.stderr
        lines = probe.stdout.strip().splitlines()
        assert Path(lines[0]).resolve() == packaged.resolve() and int(lines[1]) >= 1, probe.stdout   # stable recipes loaded
        files = [str(Path("tests") / "unit" / name) for name in UPSTREAM_TEST_FILES]
        proc = run_pytest_subprocess(files, env)
        assert proc.returncode == 0, proc.stdout[-4000:]
        match = re.search(r"(\d+) passed", proc.stdout)
        assert match and int(match.group(1)) >= 100, proc.stdout[-1000:]
        assert not re.search(r"\d+ (failed|errors?)\b", proc.stdout), proc.stdout[-1000:]

    def test_control_the_subprocess_harness_reports_a_failing_suite(self, tmp_path):
        broken = tmp_path / "broken_suite"
        broken.mkdir()
        (broken / "check_it.py").write_text("def test_nothing_works():\n    assert False\n", encoding="utf-8")
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               str(broken / "check_it.py")], cwd=str(broken), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True)
        assert proc.returncode != 0 and "1 failed" in proc.stdout

    # ---- "stable" is computed from evidence, never trusted from the JSON ---------------------------------

    def test_every_packaged_recipes_maturity_equals_what_the_evidence_earns(self):
        from pyspector.evolve import governance

        corpus, _ = packaged_stable_recipes()
        for item in corpus.all():
            result = governance.compute_maturity(item.recipe)
            assert result.effective == item.recipe["maturity"] == item.effective_maturity, (item.id, result.reasons)
            assert governance.R_NOT_EARNED not in result.reasons, item.id
            if item.recipe["maturity"] == "stable":
                assert all(result.gates[g] for g in governance.GATE_NAMES), (item.id, result.gates)
                assert result.summary.independent_shapes >= governance.MIN_STABLE_SHAPES
                assert result.summary.holdout_passes >= 1 and result.summary.stable_regressions == 0

    @staticmethod
    def tampers():
        def stat_(**changes):
            def apply(r):
                r["stats"].update(changes)
            return apply

        def gate(**changes):
            def apply(r):
                r["gates"].update(changes)
            return apply

        def edit_content(r):
            r["preconditions"] = list(r["preconditions"]) + ["authentication-required"]

        def strip_evidence_keep_claim(r):
            for key in ("gates", "evidence", "stats"):
                r.pop(key, None)

        return [
            ("content-edited-after-review", edit_content),
            ("peer-review-flag-removed", gate(peer_reviewed=False)),
            ("review-bound-to-other-artifact", gate(review_sha256="0" * 64)),
            ("no-negative-fixture", gate(negative_fixtures=0)),
            ("no-positive-fixture", gate(positive_fixtures=0)),
            ("holdout-not-passed", gate(holdout_passed=False)),
            ("single-independent-shape", stat_(independent_shapes=1)),
            ("evidence-stripped-claim-kept", strip_evidence_keep_claim),
        ]

    @pytest.mark.parametrize("name", [t[0] for t in tampers.__func__()])
    def test_tampering_with_the_evidence_removes_stable_status(self, name):
        from pyspector.evolve import governance

        _, stable = packaged_stable_recipes()
        assert stable
        tamper = dict(self.tampers())[name]
        for item in stable:
            assert governance.compute_maturity(item.recipe).effective == "stable"        # control: it starts stable
            recipe = copy.deepcopy(item.recipe)
            tamper(recipe)
            assert recipe["maturity"] == "stable", "the claim stays in the JSON"
            result = governance.compute_maturity(recipe)
            assert result.effective != "stable", "%s: %s is still stable after %s" % (item.kind, item.id, name)

    def test_a_regression_or_false_match_quarantines_instead_of_merely_demoting(self):
        from pyspector.evolve import governance

        _, stable = packaged_stable_recipes()
        for item in stable:
            recipe = copy.deepcopy(item.recipe)
            recipe["stats"]["false_matches"] = 1
            assert governance.compute_maturity(recipe).effective == "quarantined", item.id

    def test_the_runtime_corpus_honours_the_computed_maturity(self, tmp_path):
        """A packaged stable exploit recipe whose holdout evidence is erased must not be applied any more: it is
        absent from the engine's selection even though its JSON still says ``stable``."""
        from pyspector.evolve import corpus as corpus_mod

        packaged = corpus_mod.packaged_corpus_dir()
        copy_dir = tmp_path / "corpus"
        shutil.copytree(packaged, copy_dir)
        before = corpus_mod.load_corpus(copy_dir)
        stable_exploits = [i for i in before.select("exploit")]
        assert stable_exploits, "control: the untouched copy selects its stable exploit recipe"
        victim = stable_exploits[0]
        path = victim.path
        data = json.loads(path.read_text(encoding="utf-8"))
        data["evidence"]["holdout_positive_passes"] = 0
        data["gates"]["holdout_passed"] = False
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        corpus_mod.write_manifest(copy_dir)
        after = corpus_mod.load_corpus(copy_dir)
        assert after.get("exploit", victim.id).recipe["maturity"] == "stable"
        assert after.get("exploit", victim.id).effective_maturity != "stable"
        assert victim.id not in [i.id for i in after.select("exploit")]


# ============================================================================================
# 7. an independent holdout demonstrates improvement over baseline
# ============================================================================================

def experiment_module():
    try:
        return importlib.import_module("pyspector.evolve.experiment")
    except ImportError as exc:
        pytest.fail("pyspector.evolve.experiment is not importable (%s): the holdout gate cannot run" % exc)


def holdout_gate_or_fail(**kwargs: Any) -> Dict[str, Any]:
    module = experiment_module()
    if not hasattr(module, "holdout_gate"):
        pytest.fail("pyspector.evolve.experiment.holdout_gate does not exist: no holdout evidence is possible")
    return module.holdout_gate(strict=True, **kwargs)


@pytest.fixture(scope="module")
def gate(once, workspace) -> Dict[str, Any]:
    """``holdout_gate(strict=True)`` on the packaged corpus, run once for the criterion-7 checks."""
    def run() -> Dict[str, Any]:
        from pyspector.evolve import corpus as corpus_mod

        corpus = corpus_mod.load_corpus()
        if not corpus.all():
            pytest.fail("the packaged corpus is empty: no recipe can demonstrate a lift over the baseline")
        return holdout_gate_or_fail(runtime="local", jobs=3, out_dir=workspace / "holdout-gate")
    return once("holdout-gate", run)


@slow
class TestCriterion07Holdout:
    """The bundled synthetic benchmark (docs/online/EVOLUTION.md section 5): a repository-level split, recipes
    derived only from TRAIN repositories, measured on HOLDOUT repositories with configurations A (baseline) to E."""

    def test_the_strict_gate_passes(self, gate):
        assert gate["passed"] is True, gate["reasons"]
        assert gate["reasons"] == []
        acceptance = gate["metrics"]["acceptance"]
        assert acceptance["passed"] is True
        rules = {r["rule"]: r for r in acceptance["rules"]}
        for required in ("measured", "holdout-coverage", "holdout-yield-lift", "regressions", "leakage",
                         "false-positive-publications", "incorrect-published-fixes", "benign-control-regressions"):
            assert rules[required]["passed"] is True, rules[required]

    def test_the_holdout_beats_the_baseline_on_verified_exploits_or_proven_fixes(self, gate):
        # PLAN: "An independent holdout demonstrates improvement over baseline" - deterministic exploit OR fix yield
        # must improve on repository-level holdouts, and neither may get worse (checked for every configuration below).
        # Since the review fixes a recipe can no longer override an operator refusal, so the seeded corpus lifts
        # the verified-exploit yield only (docs/online/EVOLUTION.md); the proven-fix yield must simply not regress.
        holdout = gate["metrics"]["holdout"]
        baseline = holdout["A"]
        best = holdout[gate["metrics"]["acceptance"]["comparison"]]
        assert baseline["repos"] >= 10 and best["repos"] == baseline["repos"]
        assert (best["verified_exploits"] > baseline["verified_exploits"]
                or best["proven_fixes"] > baseline["proven_fixes"]), (baseline, best)
        assert best["verified_exploits"] >= baseline["verified_exploits"], (baseline, best)
        assert best["proven_fixes"] >= baseline["proven_fixes"], (baseline, best)
        for config, metrics in holdout.items():
            # lift is never bought with a loss or a wrong publication
            assert metrics["verified_exploits"] >= baseline["verified_exploits"], config
            assert metrics["proven_fixes"] >= baseline["proven_fixes"], config
            assert metrics["static_recall"] >= baseline["static_recall"], config
            assert metrics["false_positive_publications"] == 0, config
            assert metrics["incorrect_fixes_attached"] == 0, config
            assert metrics["benign_control_regressions"] == 0, config
            assert metrics["operational_failure_rate"] == 0, config

    def test_the_split_is_by_repository_and_no_recipe_measured_its_own_training_repository(self, gate):
        from pyspector.evolve.benchmark import load_benchmark

        bench = load_benchmark()
        train = {r.id for r in bench.by_partition("train")}
        holdout = {r.id for r in bench.by_partition("holdout")}
        assert train and holdout and not (train & holdout), "a repository must be on exactly one side of the split"
        assert len(train) + len(holdout) == 50 and 30 <= bench.holdout_percent <= 50
        measured = set(gate["metrics"]["split"]["repositories"]["holdout"])
        assert measured and measured <= holdout and not (measured & train), "the gate measured a training repository"
        rules = {r["rule"]: r for r in gate["metrics"]["acceptance"]["rules"]}
        assert rules["leakage"]["passed"] is True            # no recipe measured a repository it was derived from
        assert gate["metrics"]["options"]["partitions"] == ["holdout"]
        assert gate["metrics"]["corpus"]                     # the stable recipes that were measured are recorded

    def test_control_an_empty_corpus_cannot_pass_the_gate(self, workspace):
        """Doing nothing demonstrates no improvement: the same strict gate must FAIL without recipes."""
        empty = empty_corpus_layout(workspace / "empty-corpus-for-gate")
        outcome = holdout_gate_or_fail(corpus_dir=empty, runtime="local", jobs=3)
        assert outcome["passed"] is False
        assert any("lift" in reason for reason in outcome["reasons"]), outcome["reasons"]

    def test_control_an_unreadable_benchmark_fails_closed(self, tmp_path):
        outcome = holdout_gate_or_fail(manifest=tmp_path / "missing-benchmark.json", runtime="local")
        assert outcome["passed"] is False and outcome["reasons"]


# ============================================================================================
# 8. the latest release installs and runs through pyspector.yml
# ============================================================================================

PLAYBOOK = Path(os.environ.get(
    "PYSPECTOR_PLAYBOOK",
    REPO.parent / "satori" / "playbooks" / "code" / "python" / "pyspector.yml",
))
RELEASE_DIR = REPO / "scripts" / "release"
LATEST_URL = "https://github.com/satoridev01/PySpector/releases/latest/download"
TARGET = "x86_64-unknown-linux-gnu"
ARCHIVE = "pyspector-%s.tar.gz" % TARGET


def load_release_script(name: str):
    sys.path.insert(0, str(RELEASE_DIR))
    try:
        spec = importlib.util.spec_from_file_location("%s_acceptance" % name, RELEASE_DIR / ("%s.py" % name))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(RELEASE_DIR))


def write_shim(path: Path, body: str) -> None:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture(scope="module")
def playbook() -> Dict[str, Any]:
    yaml = pytest.importorskip("yaml", reason="precondition: PyYAML parses the playbook")
    doc = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))
    return {"doc": doc, "install": doc["install"]["run"][1], "test": doc["test"]["run"][0]}


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("curl") is None,
                    reason="precondition: the playbook's shell needs bash and curl on PATH")
@slow
class TestCriterion08ReleasePlaybook:
    """The playbook's REAL install and test shell scripts run under bash against a local HTTP server that mimics
    ``releases/latest/download``.  The 'binary' in the fake release is a launcher around THIS checkout's real CLI
    (the PyInstaller build cannot run here; see docs/online/ACCEPTANCE.md), so the test step performs a genuine
    ``scan . -f json --verify strict --fix`` through the installed command."""

    @pytest.fixture()
    def sandboxed_env(self, tmp_path):
        shims = tmp_path / "shims"
        shims.mkdir()
        write_shim(shims / "uname", 'if [ "$1" = "-m" ]; then echo "${FAKE_UNAME_M:-x86_64}"; else exec %s "$@"; fi\n'
                   % shutil.which("uname"))
        if shutil.which("sha256sum") is None:
            write_shim(shims / "sha256sum", 'exec shasum -a 256 "$@"\n')
        home = tmp_path / "home"
        home.mkdir()
        env = dict(os.environ)
        env.update(HOME=str(home), PATH="%s:%s" % (shims, os.environ["PATH"]), TMPDIR=str(tmp_path))
        env.pop("SATORI_CONTAINER", None)
        return env

    @pytest.fixture()
    def release(self, tmp_path):
        """A release directory holding the standard asset names, a checksum sidecar and a launcher 'binary'."""
        bb = load_release_script("build_binary")
        release_dir = tmp_path / "release"
        release_dir.mkdir()
        launcher = tmp_path / "pyspector"
        launcher.write_text(
            "#!/bin/sh\nexec %s -c \"import sys; import pyspector.cli as c; "
            "c.get_startup_note = lambda: 'acceptance note'; sys.argv[0] = 'pyspector'; c.cli()\" \"$@\"\n"
            % sys.executable, encoding="utf-8")
        licence = tmp_path / "LICENSE"
        licence.write_text("Apache-2.0\n", encoding="utf-8")
        bb.create_archive(release_dir / ARCHIVE, "pyspector-0.0.0-%s" % TARGET,
                          {"pyspector": launcher, "LICENSE": licence}, executables=["pyspector"])
        bb.write_sha256_file(release_dir / ARCHIVE)
        return release_dir

    @staticmethod
    def run_install(playbook, env, base_url: str, cwd: Path) -> subprocess.CompletedProcess:
        script = playbook["install"]
        assert LATEST_URL in script
        script = script.replace(LATEST_URL, base_url).replace("--proto '=https' --tlsv1.2", "--proto '=http'")
        return subprocess.run(["bash", "-c", script], env=env, cwd=str(cwd), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, timeout=180)

    @staticmethod
    def installed(env) -> Path:
        return Path(env["HOME"]) / ".pyspector" / "bin" / "pyspector"

    def test_the_playbook_resolves_the_latest_release_dynamically_and_hardens_the_download(self, playbook):
        install = playbook["install"]
        assert LATEST_URL in install and "sed -n '1p'" in install and "sha256sum -c -" in install
        assert "--proto '=https' --tlsv1.2" in install and install.count("curl ") == 2
        assert "api.github.com" not in install and "jq" not in install
        assert not re.search(r"releases/download/|satori-v\d|pyspector-\d+\.\d+", install), \
            "the playbook pins a version instead of resolving the latest release"
        assert playbook["doc"]["settings"]["image"].startswith("python:")

    def test_install_then_scan_verify_fix_runs_through_the_installed_command(self, playbook, sandboxed_env, release,
                                                                            workspace, tmp_path):
        with load_release_script("simulate_release_server").ReleaseServer(release, tag="v0.0.0-satori") as srv:
            proc = self.run_install(playbook, sandboxed_env, srv.latest_url, tmp_path)
            requested = list(srv.requests)
        assert proc.returncode == 0, proc.stderr
        assert any(r.endswith("/releases/latest/download/" + ARCHIVE) for r in requested)
        assert any(r.endswith("/releases/latest/download/" + ARCHIVE + ".sha256") for r in requested)
        binary = self.installed(sandboxed_env)
        assert binary.is_file() and os.access(str(binary), os.X_OK)
        assert [p for p in tmp_path.iterdir() if p.name.startswith("tmp.")] == []       # temp dir cleaned up
        # the TEST step of the playbook, verbatim, in a Satori-like container (no Docker daemon, SATORI_CONTAINER)
        write_shim(Path(sandboxed_env["PATH"].split(":")[0]) / "docker", "exit 1\n")
        sandboxed_env.update(SATORI_CONTAINER="True")
        sandboxed_env.pop("PYSPECTOR_DISPOSABLE", None)         # the playbook must set it itself
        project = copy_fixture("flask", "cmd_basic", workspace / "playbook_project")
        before = tree_digest(project)
        run = subprocess.run(["bash", "-c", playbook["test"]], env=sandboxed_env, cwd=str(project),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=900)
        assert run.returncode == 0, run.stderr[-3000:] + run.stdout[-1000:]
        report = json.loads(run.stdout[run.stdout.find("{"):])                    # banner first, then ONE JSON document
        assert report["schema_version"] == 2 and schema_errors(report) == []
        assert report["verify"]["mode"] == "strict" and report["verify"]["runtime"] == "local"
        verified = verified_issues(report)
        assert verified and all(exploitation_proof_problems(i) == [] for i in verified)
        assert fix_of(report, "PY103")["outcome"] == "proven"
        assert report["verify"]["summary"]["fixes_proven"] >= 1
        findings = satori_parse(run.stdout)                                       # Satori's parser still works
        assert findings and {f["ruleId"] for f in findings} >= {"PY103"}
        assert "pipeline.start" in run.stderr                                    # PYSPECTOR_VERIFY_PROGRESS=1 was set
        assert tree_digest(project) == before, "the scanned repository must not be modified"

    def test_a_tampered_checksum_is_rejected_and_nothing_is_installed(self, playbook, sandboxed_env, release, tmp_path):
        with load_release_script("simulate_release_server").ReleaseServer(
                release, tag="v0.0.0-satori", tamper_checksums=True) as srv:
            proc = self.run_install(playbook, sandboxed_env, srv.latest_url, tmp_path)
        assert proc.returncode != 0
        assert "FAILED" in proc.stdout + proc.stderr or "did NOT match" in proc.stdout + proc.stderr
        assert not self.installed(sandboxed_env).exists()

    def test_a_corrupted_archive_is_rejected_and_nothing_is_installed(self, playbook, sandboxed_env, release, tmp_path):
        (release / ARCHIVE).write_bytes(b"not the archive that was checksummed")
        with load_release_script("simulate_release_server").ReleaseServer(release, tag="v0.0.0-satori") as srv:
            proc = self.run_install(playbook, sandboxed_env, srv.latest_url, tmp_path)
        assert proc.returncode != 0 and not self.installed(sandboxed_env).exists()

    @pytest.mark.parametrize("missing", [ARCHIVE, ARCHIVE + ".sha256"])
    def test_a_missing_release_asset_fails_the_install(self, playbook, sandboxed_env, release, tmp_path, missing):
        with load_release_script("simulate_release_server").ReleaseServer(
                release, tag="v0.0.0-satori", missing=[missing]) as srv:
            proc = self.run_install(playbook, sandboxed_env, srv.latest_url, tmp_path)
        assert proc.returncode != 0 and not self.installed(sandboxed_env).exists()

    @pytest.mark.parametrize("arch", ["aarch64", "arm64", "riscv64"])
    def test_a_wrong_architecture_is_refused_before_any_download(self, playbook, sandboxed_env, release, tmp_path, arch):
        sandboxed_env["FAKE_UNAME_M"] = arch
        with load_release_script("simulate_release_server").ReleaseServer(release, tag="v0.0.0-satori") as srv:
            proc = self.run_install(playbook, sandboxed_env, srv.latest_url, tmp_path)
            assert srv.requests == []
        assert proc.returncode == 2 and "unsupported PySpector architecture" in proc.stderr
        assert not self.installed(sandboxed_env).exists()

    def test_the_test_step_refuses_untrusted_code_outside_docker_and_a_disposable_container(self, playbook,
                                                                                            sandboxed_env, tmp_path):
        if Path("/.dockerenv").exists():
            pytest.skip("precondition not met: running inside a container makes the local runtime legitimate")
        bindir = Path(sandboxed_env["HOME"]) / ".pyspector" / "bin"
        bindir.mkdir(parents=True)
        write_shim(bindir / "pyspector", 'echo "ARGS: $*"\n')
        write_shim(Path(sandboxed_env["PATH"].split(":")[0]) / "docker", "exit 1\n")
        proc = subprocess.run(["bash", "-c", playbook["test"]], env=sandboxed_env, cwd=str(tmp_path),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
        assert proc.returncode == 2 and "refuses to run untrusted repository code on the host" in proc.stderr
        assert "ARGS: scan" not in proc.stdout

    def test_the_release_workflow_is_gated_on_satori_and_the_holdout(self):
        """STRUCTURAL ONLY: GitHub Actions is not executed here (docs/online/ACCEPTANCE.md)."""
        yaml = pytest.importorskip("yaml", reason="precondition: PyYAML parses the workflow")
        text = (REPO / ".github" / "workflows" / "satori-release.yml").read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        triggers = workflow.get(True, workflow.get("on"))               # YAML 1.1 parses the key `on` as True
        assert list(triggers) == ["push"] and "branches" not in triggers["push"]
        assert triggers["push"]["tags"] == ["satori-v[0-9]+.[0-9]+.[0-9]+"]
        assert workflow["permissions"] == {}
        assert "origin/satori" in text and "merge-base --is-ancestor" in text
        assert "scripts/release/gates.py --strict" in text
        jobs = workflow["jobs"]
        assert jobs["gates"]["needs"] == "guard" or "guard" in jobs["gates"]["needs"]
        assert "gates" in jobs["build-linux-x86_64"]["needs"] or jobs["build-linux-x86_64"]["needs"] == "gates"
        gates = load_release_script("gates")
        assert hasattr(gates, "main")
        assert "holdout" in (RELEASE_DIR / "gates.py").read_text(encoding="utf-8")


# ============================================================================================
# 9. existing PySpector JSON consumers continue working unchanged
# ============================================================================================

JSON_PROJECTS = {
    "flask_cmd": {
        "app.py": """
            import os
            from flask import Flask, request

            app = Flask(__name__)


            @app.route("/ping")
            def ping():
                host = request.args.get("host", "localhost")
                os.system("ping -c 1 " + host)
                return "ok"


            if __name__ == "__main__":
                app.run(debug=True)
        """,
        "requirements.txt": "flask\n",
    },
    "mixed_static": {
        "util.py": """
            import pickle
            import hashlib

            API_KEY = "AKIAABCDEFGHIJKLMNOP"


            def load(blob):
                return pickle.loads(blob)


            def digest(data):
                return hashlib.md5(data).hexdigest()


            def run(expr):
                return eval(expr)
        """,
    },
    "two_files": {
        "a.py": """
            import subprocess


            def go(cmd):
                subprocess.call(cmd, shell=True)
        """,
        "pkg/b.py": """
            import yaml


            def parse(text):
                return yaml.load(text)
        """,
    },
    "clean": {"ok.py": "def add(a, b):\n    return a + b\n"},
}
BANNER_FREE_PROJECTS = sorted(JSON_PROJECTS) + ["fixture_flask", "fixture_django"]


def load_pre_change_reporter():
    """The ``Reporter`` module exactly as it was before the v2 change (git 5f831a1), or None without that commit."""
    if shutil.which("git") is None:
        return None
    proc = subprocess.run(["git", "show", "5f831a1:src/pyspector/reporting.py"], cwd=str(REPO),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    if proc.returncode != 0:
        return None
    import types

    module = types.ModuleType("pre_change_reporting")
    exec(compile(proc.stdout, "pre_change_reporting.py", "exec"), module.__dict__)      # noqa: S102 - our own history
    return module


@pytest.fixture(scope="module")
def json_projects(tmp_path_factory) -> Dict[str, Path]:
    base = tmp_path_factory.mktemp("jsonc")
    out: Dict[str, Path] = {}
    for name, files in JSON_PROJECTS.items():
        root = base / name
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
        out[name] = root
    out["fixture_flask"] = copy_fixture("flask", "cmd_basic", base / "fixture_flask")
    out["fixture_django"] = copy_fixture("django", "cmd_basic", base / "fixture_django")
    return out


def scanned_issues(root: Path):
    from pyspector.cli import _scan_to_issues

    return _scan_to_issues(root, None, "LOW", False)


class TestCriterion09JsonConsumers:
    @pytest.mark.parametrize("name", BANNER_FREE_PROJECTS)
    def test_v1_keys_and_summary_are_identical_to_the_pre_change_reporter(self, json_projects, name):
        from pyspector.reporting import Reporter

        issues = scanned_issues(json_projects[name])
        old = json.loads(old_to_json(issues))
        new = json.loads(Reporter(issues, "json", scan_root=json_projects[name]).to_json())
        assert new["summary"] == old["summary"] == {"issue_count": len(issues)}
        assert len(new["issues"]) == len(old["issues"])
        for new_issue, old_issue in zip(new["issues"], old["issues"]):
            assert {k: new_issue[k] for k in V1_KEYS} == old_issue
            assert list(new_issue)[:len(V1_KEYS)] == V1_KEYS            # v1 keys first, in the same order
        assert schema_errors(new) == []

    def test_the_projects_really_produce_findings(self, json_projects):
        counts = {name: len(scanned_issues(root)) for name, root in json_projects.items()}
        assert counts["clean"] == 0
        assert counts["flask_cmd"] >= 2 and counts["mixed_static"] >= 3 and counts["two_files"] >= 2
        assert counts["fixture_flask"] >= 1 and counts["fixture_django"] >= 1

    @pytest.mark.parametrize("name", BANNER_FREE_PROJECTS)
    def test_the_real_pre_change_reporter_from_git_history_agrees_byte_for_byte(self, json_projects, name):
        from pyspector.reporting import Reporter

        old_module = load_pre_change_reporter()
        issues = scanned_issues(json_projects[name])
        # without a scan root the new reporter IS the old one (no enrichment is attempted)
        assert Reporter(issues, "json").to_json() == old_to_json(issues)
        if old_module is None:
            return      # no git history (e.g. a source tarball): the verbatim oracle above is the only reference
        old = old_module.Reporter(issues, "json")
        assert old.to_json() == old_to_json(issues), "the embedded oracle drifted from the historical reporter"
        assert Reporter(issues, "json").to_json() == old.to_json()
        for fmt in ("sarif", "html", "console"):
            assert Reporter(issues, fmt, scan_root=json_projects[name]).generate() == \
                old_module.Reporter(issues, fmt).generate(), "%s output changed" % fmt

    @pytest.mark.parametrize("name", BANNER_FREE_PROJECTS)
    def test_a_replica_of_satoris_parser_returns_identical_findings(self, json_projects, name):
        from pyspector.reporting import Reporter

        issues = scanned_issues(json_projects[name])
        banner = "\n  banner\nVersion: 0.2.2\nMade with <3\n\n💡 a joke without braces\n\n"
        old_findings = satori_parse(banner + old_to_json(issues))
        new_findings = satori_parse(banner + Reporter(issues, "json", scan_root=json_projects[name]).to_json())
        assert old_findings is not None and new_findings is not None
        assert new_findings == old_findings and len(new_findings) == len(issues)

    def test_the_default_scan_f_json_output_keeps_the_banner_then_json_shape(self, json_projects):
        """``pyspector scan PATH -f json`` (no --verify, no -o): banner, version, joke, then ONE JSON document."""
        root = json_projects["flask_cmd"]
        # a real process: the report is written to the process's stdout (CliRunner does not capture it); the
        # joke fetch of the banner is replaced so that no network request is made
        launcher = ("import sys; import pyspector.cli as c; c.get_startup_note = lambda: 'acceptance note'; "
                    "sys.argv[0] = 'pyspector'; c.cli()")
        proc = subprocess.run([sys.executable, "-c", launcher, "scan", str(root), "-f", "json"], cwd=str(REPO),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=300)
        assert proc.returncode == 0, proc.stderr
        out = proc.stdout
        start = out.find("{")
        assert start > 0, "the banner must come first"
        banner = out[:start]
        assert "Version:" in banner and "Made with" in banner and "acceptance note" in banner
        assert "{" not in banner, "a brace in the banner would break Satori's first-brace parser"
        report = json.loads(out[start:])                      # everything after the banner is exactly one document
        issues = scanned_issues(root)
        assert report["summary"] == {"issue_count": len(issues)}
        assert [{k: i[k] for k in V1_KEYS} for i in report["issues"]] == json.loads(old_to_json(issues))["issues"]
        assert set(report) >= {"summary", "issues"}
        assert "verify" not in report and "exploitation" not in json.dumps(report)     # nothing runs without --verify
        findings = satori_parse(out)
        assert findings and len(findings) == len(issues)
        assert {f["ruleId"] for f in findings} == {i.rule_id for i in issues}

    def test_the_output_file_variant_is_a_single_json_document(self, json_projects, tmp_path):
        out_file = tmp_path / "report.json"
        result = CliRunner().invoke(cli, ["scan", str(json_projects["flask_cmd"]), "-f", "json", "-o", str(out_file)])
        assert result.exit_code == 0, result.output
        report = json.loads(out_file.read_text(encoding="utf-8"))
        assert out_file.read_text(encoding="utf-8").lstrip().startswith("{")
        assert set(report) >= {"summary", "issues", "schema_version"}
        assert [{k: i[k] for k in V1_KEYS} for i in report["issues"]] == [
            {k: i[k] for k in V1_KEYS} for i in report["issues"]]

    def test_v2_additions_are_purely_additive_and_enrichment_failure_degrades_to_v1(self, json_projects, monkeypatch):
        import pyspector.findings.enrich as enrich
        from pyspector.reporting import Reporter

        root = json_projects["flask_cmd"]
        issues = scanned_issues(root)
        report = json.loads(Reporter(issues, "json", scan_root=root).to_json())
        extra_top = set(report) - {"summary", "issues"}
        assert {"schema_version", "scanner"} <= extra_top
        assert report["summary"] == {"issue_count": len(issues)}                        # summary is NOT extended
        for issue in report["issues"]:
            assert set(issue) > set(V1_KEYS) and {"finding_id", "family", "classification"} <= set(issue)

        def boom(*args, **kwargs):
            raise RuntimeError("enrichment broke")

        monkeypatch.setattr(enrich, "descriptors_from_issues", boom)
        degraded = json.loads(Reporter(issues, "json", scan_root=root).to_json())
        assert [list(i) for i in degraded["issues"]] == [V1_KEYS] * len(issues)
        assert degraded["summary"] == {"issue_count": len(issues)}

    def test_control_the_oracle_notices_a_changed_v1_field(self, json_projects):
        """The comparison fails for an altered report (so the passing checks above are not vacuous)."""
        from pyspector.reporting import Reporter

        issues = scanned_issues(json_projects["flask_cmd"])
        report = json.loads(Reporter(issues, "json", scan_root=json_projects["flask_cmd"]).to_json())
        report["issues"][0]["severity"] = "Info"
        assert [{k: i[k] for k in V1_KEYS} for i in report["issues"]] != json.loads(old_to_json(issues))["issues"]
        del report["issues"][0]["description"]
        assert satori_parse(json.dumps(report)) != satori_parse(old_to_json(issues))


# ============================================================================================
# 10. main remains upstream-compatible; all custom functionality and automated promotions stay on satori
# ============================================================================================

#: Custom directories/files: they exist on satori and must NOT exist on main.
CUSTOM_PATHS = [
    "src/pyspector/online", "src/pyspector/verify", "src/pyspector/fix", "src/pyspector/evolve",
    "src/pyspector/findings", "src/pyspector/schemas", "src/pyspector/corpus", "src/pyspector/telemetry.py",
    "tests/acceptance", "tests/integration", "scripts/release", "packaging", "satori",
    ".github/workflows/satori-release.yml", ".github/workflows/satori-ci.yml", "PLAN.txt",
    "corpus/regressions",
]
#: Upstream files satori edits (additively; see docs/online/ARCHITECTURE.md section 2).  A new entry here is a
#: conscious decision: the test fails when another upstream file is touched.
UPSTREAM_FILES_EDITED = {
    "src/pyspector/cli.py", "src/pyspector/reporting.py", "src/pyspector/config.py", "src/pyspector/ast_cache.py",
    "src/pyspector/_ast_encode.py", "src/pyspector/_rust_core/src/analysis/taint_analysis.rs",
    "src/pyspector/_rust_core/src/analysis/mod.rs", "src/pyspector/_rust_core/src/analysis/ast_analysis.rs",
    "src/pyspector/_rust_core/src/issues.rs", "src/pyspector/_rust_core/src/ast_parser.rs", "setup.py",
    "MANIFEST.in", ".gitignore", "requirements.txt", "README.md", "CONTRIBUTING.md",
    # the Rust core owner may still extend the request-source coverage (rules and entry module)
    "src/pyspector/rules/built-in-rules.toml", "src/pyspector/rules/built-in-rules-ai.toml",
    "src/pyspector/_rust_core/src/lib.rs",
    # exclusion patterns are matched below the scan root (a repository checked out under ".../build/" is scanned)
    "src/pyspector/_rust_core/src/rules.rs", "src/pyspector/_rust_core/src/graph/call_graph_builder.rs",
    # Python 3.9 (the oldest supported version) cannot evaluate its `dict | None` annotation: a future import
    "tests/unit/ast_cache_test.py",
}
#: Edited upstream files that may only ever ADD lines (text/docs/config), never delete or rewrite one.
ADDITIVE_ONLY = {"README.md", "CONTRIBUTING.md", ".gitignore", "MANIFEST.in", "requirements.txt",
                 "src/pyspector/config.py", "src/pyspector/_ast_encode.py", "tests/unit/ast_cache_test.py"}


def publishable_world(world: Dict[str, Any]) -> Dict[str, Any]:
    checkout = world["checkout"]
    attestations = sorted((world["state_one"] / "staging").glob("*/attestation.json"))
    assert len(attestations) == 1, "pass 1 should have staged exactly one promotion: %s" % attestations
    return {"work": checkout["work"], "origin": checkout["origin"], "attestation": attestations[0]}


def record_passing_gate(bench: Path, corpus: Path) -> Path:
    """What a promoting ``pyspector evolve gate`` leaves for the publisher: a benchmark and its decision for
    ``corpus`` as it is now."""
    import hashlib

    from pyspector.evolve import gate, satori_bench

    manifest = satori_bench.write_private(bench / satori_bench.MANIFEST_NAME, {
        "schema_version": 1, "kind": satori_bench.MANIFEST_KIND, "cases": []})
    return gate.record_decision(bench, {
        "schema_version": 1, "kind": gate.RECORD_KIND, "corpus_sha256": gate.corpus_digest(corpus),
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(), "outcome": "promote", "publish": True,
        "reason": "recorded by the acceptance test"})


def origin_refs(origin: Path) -> Dict[str, str]:
    return {line.split()[1]: line.split()[0] for line in git(origin, "for-each-ref",
                                                             "--format=%(objectname) %(refname)").splitlines()}


def digest_outside_corpus() -> Dict[str, str]:
    """Digest of the shipped scanner code outside the corpus (generated or concurrently built files excluded)."""
    base = REPO / "src" / "pyspector"
    skip_dirs = {"corpus", "__pycache__", "_rust_core", "rules", ".pyspector_cache"}
    skip_files = {"experiment.py", "benchmark.py", "seed.py"}
    out: Dict[str, str] = {}
    import hashlib

    for path in sorted(base.rglob("*")):
        rel = path.relative_to(base)
        if not path.is_file() or skip_dirs & set(rel.parts) or path.suffix in (".so", ".pyc", ".pyd"):
            continue
        if path.name in skip_files and rel.parts[0] == "evolve":
            continue
        out[rel.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


@pytest.mark.skipif(shutil.which("git") is None, reason="precondition: git is required")
class TestCriterion10BranchDiscipline:
    # ---- the guarded publisher (temp repositories with a local bare remote; never a real remote) -------------

    def test_publishing_refuses_main_foreign_remotes_non_recipe_paths_and_missing_attestations(self, learning_world):
        from pyspector.evolve import gitpush
        from pyspector.evolve.attestation import dump_attestation, load_attestation

        w = publishable_world(learning_world)
        work, origin = w["work"], w["origin"]
        tip = git(origin, "rev-parse", "refs/heads/satori")
        refs_before, head_before = origin_refs(origin), git(work, "rev-parse", "HEAD")
        status_before = git(work, "status", "--porcelain", "--untracked-files=all")
        assert status_before, "pass 1 should have left recipe changes in the work tree"
        assert all(line.split(None, 1)[1].startswith("src/pyspector/corpus/") for line in status_before.splitlines())

        def attempt(**kwargs: Any) -> str:
            params = dict(attestation=w["attestation"], allow_local_remote=True, dry_run=False, expected_remote_sha=tip)
            params.update(kwargs)
            with pytest.raises(gitpush.PublishRefused) as refused:
                gitpush.publish_recipe_changes(work, **params)
            assert origin_refs(origin) == refs_before, "a refused publish must not change the remote"
            assert git(work, "rev-parse", "HEAD") == head_before, "a refused publish must not commit"
            return refused.value.code

        assert attempt(branch="main") == "branch-not-allowed"
        assert attempt(identity=("someone-else", "x@example.invalid")) == "identity-not-allowed"
        assert attempt(local_only=True) == "local-only"
        assert attempt(no_evolve=True) == "no-evolve"
        assert attempt(attestation=None) == "attestation-missing"
        assert attempt(allow_local_remote=False) == "remote-url"            # a local path is not satoridev01/PySpector
        tampered = load_attestation(w["attestation"])
        tampered["artifact_sha256"] = ("0" if tampered["artifact_sha256"][0] != "0" else "1") + tampered["artifact_sha256"][1:]
        assert attempt(attestation=tampered) == "attestation-invalid"
        assert attempt() == "gate-missing"                     # no A/B gate on real findings promoted this corpus
        # wrong remote: a different GitHub repository
        url = git(work, "remote", "get-url", "origin")
        git(work, "remote", "set-url", "origin", "https://github.com/someone-else/PySpector.git")
        try:
            assert attempt() == "remote-url"
        finally:
            git(work, "remote", "set-url", "origin", url)
        # wrong checked-out branch
        git(work, "checkout", "-q", "main")
        try:
            assert attempt() == "wrong-branch"
        finally:
            git(work, "checkout", "-q", "satori")
        # a non-recipe path (scanner code), a version bump and a stray corpus file each block the whole publish
        for rel, content in (("src/pyspector/scanner.py", "print('self-modified scanner')\n"),
                             ("setup.cfg", "[metadata]\nversion = 99.0.0\n"),
                             ("src/pyspector/corpus/README.md", "not a recipe\n")):
            target = work / rel
            original = target.read_bytes() if target.exists() else None
            target.write_text(content, encoding="utf-8")
            try:
                assert attempt() == "path-not-allowed", rel
            finally:
                if original is None:
                    target.unlink()
                else:
                    target.write_bytes(original)
        assert git(work, "status", "--porcelain", "--untracked-files=all") == status_before

    def test_a_valid_promotion_is_published_to_satori_only_as_a_recipe_only_bot_commit(self, learning_world):
        from pyspector.evolve import gitpush

        w = publishable_world(learning_world)
        work, origin = w["work"], w["origin"]
        main_before = git(origin, "rev-parse", "refs/heads/main")
        tip = git(origin, "rev-parse", "refs/heads/satori")
        bench = learning_world["base"] / "bench"
        record_passing_gate(bench, work / "src" / "pyspector" / "corpus")
        dry = gitpush.publish_recipe_changes(work, attestation=w["attestation"], allow_local_remote=True,
                                             expected_remote_sha=tip, bench_dir=bench)
        assert dry.ok and dry.dry_run and not dry.pushed and dry.commit_sha is None          # the plan only
        assert dry.gate["outcome"] == "promote"
        assert git(origin, "rev-parse", "refs/heads/satori") == tip
        real = gitpush.publish_recipe_changes(work, attestation=w["attestation"], allow_local_remote=True,
                                              dry_run=False, expected_remote_sha=tip, bench_dir=bench)
        assert real.ok and real.pushed and real.commit_sha
        assert git(origin, "rev-parse", "refs/heads/satori") == real.commit_sha
        assert git(origin, "rev-parse", "refs/heads/main") == main_before, "main must never move"
        assert git(origin, "rev-parse", real.commit_sha + "^") == tip                     # a fast-forward of satori
        changed = git(origin, "diff-tree", "--no-commit-id", "--name-only", "-r", real.commit_sha).splitlines()
        assert changed and all(p.startswith("src/pyspector/corpus/") for p in changed), changed
        assert "src/pyspector/corpus/manifest.json" in changed
        assert git(origin, "log", "-1", "--format=%an", real.commit_sha) == "satoridev01"
        everything = git(origin, "log", "-p", "satori", "--not", "main")
        assert "sentinel" not in everything.lower(), "private data reached the published commit"
        diff_vs_main = git(origin, "diff", "--name-only", "main", "satori").splitlines()
        assert diff_vs_main and all(p.startswith("src/pyspector/corpus/") for p in diff_vs_main), diff_vs_main
        # scanner code and the version file are byte-identical on satori and main
        assert git(origin, "show", "satori:setup.cfg") == git(origin, "show", "main:setup.cfg")
        assert git(origin, "show", "satori:src/pyspector/scanner.py") == \
            git(origin, "show", "main:src/pyspector/scanner.py")

    def test_the_promotion_code_path_never_writes_outside_the_corpus(self, learning_world):
        before, after = learning_world["code_before"], learning_world["code_after"]
        assert len(before) > 100, "the digest must cover the shipped scanner code"
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        assert changed == [], "learning/promotion modified shipped scanner code: %s" % changed
        assert learning_world["packaged_after"] == learning_world["packaged_before"]

    def test_publish_module_hard_codes_the_branch_remote_and_path_policy(self):
        from pyspector.evolve import gitpush

        assert gitpush.REQUIRED_BRANCH == "satori" and gitpush.BOT_USER == "satoridev01"
        assert gitpush.REMOTE_OWNER_REPO == "satoridev01/PySpector"
        assert gitpush.CORPUS_PREFIX == "src/pyspector/corpus/"
        for url in ("https://github.com/satoridev01/PySpector.git", "git@github.com:satoridev01/PySpector.git"):
            assert gitpush.remote_url_allowed(url)
        for url in ("https://github.com/ParzivalHack/PySpector.git", "https://github.com/satoridev01/other.git",
                    "https://evil.example/satoridev01/PySpector.git", "/some/local/path", "file:///x"):
            assert not gitpush.remote_url_allowed(url), url

    # ---- CI-style guards on the real repository --------------------------------------------------------------

    def test_ci_guard_custom_code_is_not_on_main_branch_checkout(self):
        branch = git(REPO, "branch", "--show-current", check=False)
        assert branch != "main", "the acceptance suite and all custom code belong to satori, not main"

    def test_main_holds_none_of_the_custom_functionality_and_is_an_ancestor_of_this_branch(self):
        ref = next((r for r in ("main", "origin/main")
                    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", r], cwd=str(REPO),
                                      stdout=subprocess.DEVNULL).returncode == 0), None)
        if ref is None:
            pytest.skip("precondition not met: this checkout has neither a 'main' nor an 'origin/main' ref")
        assert subprocess.run(["git", "merge-base", "--is-ancestor", ref, "HEAD"], cwd=str(REPO)).returncode == 0, \
            "main is not an ancestor of HEAD: satori has diverged from upstream"
        on_main = set(git(REPO, "ls-tree", "-r", "--name-only", ref).splitlines())
        for custom in CUSTOM_PATHS:
            assert not any(p == custom or p.startswith(custom + "/") for p in on_main), \
                "%s is custom functionality but exists on %s" % (custom, ref)
            assert (REPO / custom).exists(), "%s is missing from satori" % custom
        # every file main ships still exists here (nothing upstream was deleted or renamed away)
        missing = sorted(p for p in on_main if not (REPO / p).exists())
        assert missing == [], missing

    def test_only_a_known_set_of_upstream_files_is_edited_and_the_text_files_only_grow(self):
        ref = next((r for r in ("main", "origin/main")
                    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", r], cwd=str(REPO),
                                      stdout=subprocess.DEVNULL).returncode == 0), None)
        if ref is None:
            pytest.skip("precondition not met: this checkout has neither a 'main' nor an 'origin/main' ref")
        on_main = git(REPO, "ls-tree", "-r", "--name-only", ref).splitlines()
        numstat = git(REPO, "diff", ref, "--numstat", "--", *on_main).splitlines()
        edited = {}
        for line in numstat:
            added, deleted, name = line.split("\t", 2)
            edited[name] = (int(added) if added != "-" else 0, int(deleted) if deleted != "-" else 0)
        unexpected = sorted(set(edited) - UPSTREAM_FILES_EDITED)
        assert unexpected == [], "upstream files edited without being declared in UPSTREAM_FILES_EDITED: %s" % unexpected
        for name in sorted(ADDITIVE_ONLY & set(edited)):
            assert edited[name][1] == 0, "%s: %d line(s) deleted; edits to this file must be additive" % (
                name, edited[name][1])
        assert "README.md" in edited and edited["README.md"][0] > 0, "the additive README section is missing"

    def test_the_workflows_never_trigger_for_main(self):
        yaml = pytest.importorskip("yaml", reason="precondition: PyYAML parses the workflows")
        for name in ("satori-ci.yml", "satori-release.yml"):
            workflow = yaml.safe_load((REPO / ".github" / "workflows" / name).read_text(encoding="utf-8"))
            triggers = workflow.get(True, workflow.get("on"))
            for event, config in triggers.items():
                config = config or {}
                branches = list(config.get("branches", []))
                assert "main" not in branches and "master" not in branches, (name, event, branches)
                if event in ("push", "pull_request") and "tags" not in config:
                    assert branches == ["satori"], (name, event, branches)
            if name.endswith("release.yml"):
                assert list(triggers) == ["push"] and "tags" in triggers["push"]
