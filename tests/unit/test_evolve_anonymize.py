"""Evidence -> anonymous candidate recipes: structure, determinism, clustering and LEAK tests.

Also hosts the shared run-evidence builders used by the other I2a tests (``run_evidence``)."""
import copy
import json

import pytest

from pyspector.evolve import anonymize, matching, privacy, schema
from pyspector.evolve.anonymize import CapabilityGap, RunEvidence
from pyspector.findings.model import (
    ArgumentInfo, AuthContext, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo,
    SourceInfo, TraceStep,
)
from pyspector.fix import diffing
from pyspector.fix.models import PROOF_SANDWICH_STEPS, FixResult, ProofStep
from pyspector.verify.models import (
    ControlResult, ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, ProbeObservation, RecipeAttribution,
    RequestSpec, Reproduction, SinkTarget, VerificationResult,
)

SENTINEL = {
    "repo": "SENTINELrepoalpha", "owner": "SENTINELownerbeta", "file": "SENTINELdir/SENTINELfile.py",
    "route": "/SENTINELroute/SENTINELgamma", "param": "SENTINELparamdelta", "payload": "SENTINELpayload;SENTINELepsilon",
    "canary": "SENTINELcanaryzeta0123456789", "response": "SENTINELresponse SENTINELtexteta",
    "ident": "SENTINELidentTheta", "email": "SENTINELmail@SENTINELhost.example", "token": "SENTINELtokeniota9f8e7d6c",
}


def descriptor(**over):
    kw = dict(
        finding_id="pys1-0123456789abcdef", fingerprint="f" * 40, rule_id="PY102",
        family="command-injection", sink_family="os-system", classification="causal", verifier="command",
        sink=SinkInfo(call="os.system", location=Location("app.py", 10, 4, 10, 40),
                      argument=ArgumentInfo(index=0, expression="host"), function="ping"),
        source=SourceInfo(expression="request.args.get('host')", kind="http-query", name="host"),
        entry=EntryContext(framework="flask", route=RouteContext(path="/ping", methods=["GET"], handler="ping"),
                           authentication=AuthContext(required=False)),
        required_inputs=[InputSpec(name="host", location="query", role="tainted"),
                         InputSpec(name="mode", location="query", required=True, role="sibling")],
        request_encoding="query", flow_shape="direct",
    )
    kw.update(over)
    return FindingDescriptor(**kw)


def verification(desc, *, operators=("use-native-route", "move-entry-to-query"), role="accelerated", tag="x"):
    sink = SinkTarget(sink_id="sink-" + tag, file=desc.sink.location.file, line=desc.sink.location.line,
                      call=desc.sink.call, function=desc.sink.function)
    req = RequestSpec(method="GET", path="/ping", query={"host": ["127.0.0.1;touch /tmp/canary-" + tag]})
    plan = ExploitPlan(
        plan_id="plan-" + tag, finding_id=desc.finding_id, family=desc.family, verifier="command", framework="flask",
        sink=sink, request=req,
        controls=[ControlSpec(name="negative-control", kind="negative", request=req),
                  ControlSpec(name="legit", kind="legitimate", request=req)],
        oracle=OracleSpec(kind="canary-file", params={"path": "/sandbox/canary-" + tag}),
        operators=list(operators), shape={"entry_shape": "query-field"})
    return VerificationResult(
        finding_id=desc.finding_id, outcome="verified", verifier="command", framework="flask", runtime="docker",
        plan=plan,
        controls=[ControlResult(name="negative-control", kind="negative", passed=True),
                  ControlResult(name="legit", kind="legitimate", passed=True)],
        sink_observation=ProbeObservation(sink_id=sink.sink_id, file=sink.file, line=sink.line, call=sink.call,
                                          matched_planned_sink=True, carries_canary=True, argument_digest="d" * 64),
        oracle=OracleEvidence(kind="canary-file", observed=True, detail="marker present"),
        reproduction=Reproduction(requests=[req], curl=["curl 'http://x/ping?host=a'"]),
        recipes=[RecipeAttribution(id="0123456789abcdef", kind="exploit", role=role)] if role else [],
        timing={"total_s": 4.0})


def proven_fix(desc, *, operator="shell-free-argument-execution", params=None):
    steps = [ProofStep(name=n, passed=True) for n in PROOF_SANDWICH_STEPS]
    return FixResult(finding_id=desc.finding_id, outcome="proven", operator=operator,
                     params={"reject_leading_dash": True} if params is None else params,
                     file="app.py", files=["app.py"], diff="--- a/app.py\n+++ b/app.py\n@@\n-os.system(x)\n+run(argv)\n",
                     steps=steps, benign_status=200)


def run_evidence(*, repo="owner-a/repo-a", shape="shape-1", partition="train", fix=True, tag="x", **over):
    desc = over.pop("desc", None) or descriptor()
    ev = RunEvidence(descriptor=desc, verification=verification(desc, tag=tag), fix=proven_fix(desc) if fix else None,
                     repository_shape=shape, framework="flask", repository=repo, partition=partition, run_id="run-" + tag)
    for key, value in over.items():
        setattr(ev, key, value)
    return ev


def by_kind(result, kind):
    return [c for c in result.candidates if c.kind == kind]


# --------------------------------------------------------------------------------------------
# structure
# --------------------------------------------------------------------------------------------

def test_exploit_and_fix_candidates_are_valid_guidance():
    result = anonymize.anonymize_run(run_evidence())
    kinds = sorted(c.kind for c in result.candidates)
    assert kinds == ["exploit", "fix"], result.skipped
    for cand in result.candidates:
        r = cand.recipe
        assert r["maturity"] == "guidance" and schema.validate(r) == [] and privacy.lint_recipe(r) == []
        assert r["id"] == cand.id and "gates" not in r and "stats" not in r


def test_exploit_recipe_content():
    cand = by_kind(anonymize.anonymize_run(run_evidence()), "exploit")[0]
    r = cand.recipe
    assert r["applicability"] == {"class": "command-injection", "sink_family": "os-system", "source_kind": "http-query",
                                  "entry_shape": "query-field", "flow_shape": "direct", "framework": "flask"}
    assert r["operators"] == ["use-native-route", "move-entry-to-query", "select-oracle-family"]
    assert r["oracle_family"] == "canary-file"
    assert {"planned-sink-marker", "oracle-observed", "negative-control", "legitimate-control"} <= set(r["controls"])
    # operators that changed the outcome vs native
    assert cand.operator_roles["use-native-route"] == "native"
    assert cand.operator_roles["move-entry-to-query"] == "accelerated"
    assert "source-is-request-driven" in r["preconditions"] and "route-resolved" in r["preconditions"]
    assert r["negative_constraints"]


def test_native_only_success_marks_every_operator_native():
    ev = run_evidence()
    ev.verification.recipes = []
    cand = by_kind(anonymize.anonymize_run(ev), "exploit")[0]
    assert set(cand.operator_roles.values()) == {"native"}


def test_enabled_role_wins_over_accelerated():
    ev = run_evidence()
    ev.verification.recipes = [RecipeAttribution(id="a" * 16, kind="exploit", role="accelerated"),
                               RecipeAttribution(id="b" * 16, kind="exploit", role="enabled")]
    cand = by_kind(anonymize.anonymize_run(ev), "exploit")[0]
    assert cand.operator_roles["move-entry-to-query"] == "enabled"


def test_recipe_matches_its_own_finding():
    ev = run_evidence()
    facts = matching.facts_from_descriptor(ev.descriptor, framework="flask")
    for cand in anonymize.anonymize_run(ev).candidates:
        assert matching.match_recipe(cand.recipe, facts).matched, cand.kind


def test_fix_recipe_content_and_param_abstraction():
    ev = run_evidence()
    ev.fix.params = {"reject_leading_dash": True, "argv_name": "SECRETNAME", "path": "/etc/passwd", "n": 99999}
    cand = by_kind(anonymize.anonymize_run(ev), "fix")[0]
    r = cand.recipe
    assert r["operator"] == "shell-free-argument-execution"
    assert r["params"] == {"reject_leading_dash": True}
    assert {"original-exploit-blocked", "benign-control-preserved", "existing-tests-pass"} <= set(r["proof"])
    assert "constant-command-skeleton" in r["preconditions"] and r["negative_constraints"]
    assert "SECRETNAME" not in json.dumps(r) and "passwd" not in json.dumps(r)


def test_operator_generated_code_sharing_param_words_is_not_a_leak():
    """The shell-free operator injects a helper whose docstring says "wait status ... os.system()": those
    words are the operator's own, and match its public parameter name, so the fix recipe is kept."""
    ev = run_evidence()
    ev.fix.params = {"reject_leading_dash": True, "preserve_os_system_status": True}
    ev.fix.diff = ("--- a/app.py\n+++ b/app.py\n@@\n+def _run_without_shell(argv):\n"
                   '+    """Run argv without a shell; return the wait status os.system() would."""\n'
                   "-os.system(x)\n+_run_without_shell(argv)\n")
    result = anonymize.anonymize_run(ev)
    assert ("fix", "private-term-leak") not in result.skipped
    r = by_kind(result, "fix")[0].recipe
    assert r["params"] == {"preserve_os_system_status": True, "reject_leading_dash": True}


def test_abstract_params_keeps_only_roles():
    out = anonymize.abstract_params("shell-free-argument-execution",
                                    {"reject_leading_dash": False, "x": "free text", "y": ["a", "b"], "z": 7})
    assert out == {"reject_leading_dash": False}


def test_fix_proof_gates_only_for_passed_steps():
    ev = run_evidence()
    ev.fix.steps[2].passed = False           # build-and-tests failed -> not proven
    result = anonymize.anonymize_run(ev)
    assert ("fix", "not-proven") in result.skipped and not by_kind(result, "fix")


def test_unverified_or_unproven_evidence_yields_nothing():
    ev = run_evidence()
    ev.verification.outcome = "not-reproduced"
    ev.fix.outcome = "unproven"
    result = anonymize.anonymize_run(ev)
    assert result.candidates == []
    assert ("exploit", "not-verified") in result.skipped and ("fix", "not-proven") in result.skipped


def test_verified_claim_without_complete_proof_is_not_trusted():
    ev = run_evidence()
    ev.verification.sink_observation.carries_canary = False
    assert not by_kind(anonymize.anonymize_run(ev), "exploit")


def test_non_request_driven_and_unknown_flow_are_skipped():
    d = descriptor(source=SourceInfo(expression="sys.argv[1]", kind="cli", name="x"))
    ev = run_evidence(desc=d)
    assert ("exploit", "not-request-driven") in anonymize.anonymize_run(ev).skipped
    d2 = descriptor(flow_shape="unknown")
    ev2 = run_evidence(desc=d2)
    skipped = anonymize.anonymize_run(ev2).skipped
    assert ("exploit", "flow-shape-unknown") in skipped and ("fix", "flow-shape-unknown") in skipped


def test_uncatalogued_sink_family_is_never_copied():
    d = descriptor(sink_family="SENTINELsinkfamily")
    result = anonymize.anonymize_run(run_evidence(desc=d))
    assert result.candidates == []
    assert ("exploit", "sink-family-uncatalogued") in result.skipped


def test_operator_not_allowlisted_is_skipped():
    ev = run_evidence()
    ev.fix.operator = "rm-rf-everything"
    assert ("fix", "operator-not-allowlisted") in anonymize.anonymize_run(ev).skipped
    ev2 = run_evidence()
    ev2.fix.operator = "parameterized-sql-query"          # allowlisted but cannot fix command injection
    assert ("fix", "operator-class-mismatch") in anonymize.anonymize_run(ev2).skipped


def test_deterministic():
    a = anonymize.anonymize_runs([run_evidence(tag="1"), run_evidence(tag="2", repo="o/b", shape="shape-2")])
    b = anonymize.anonymize_runs([run_evidence(tag="2", repo="o/b", shape="shape-2"), run_evidence(tag="1")])
    assert [c.recipe for c in a.candidates] == [c.recipe for c in b.candidates]
    assert [c.id for c in a.candidates] == sorted([c.id for c in a.candidates], key=lambda i: (
        next(x for x in a.candidates if x.id == i).kind, next(x for x in a.candidates if x.id == i).signature, i))


def test_events_are_anonymous_and_consistent():
    cand = by_kind(anonymize.anonymize_run(run_evidence()), "exploit")[0]
    ev = cand.events[0]
    assert ev.recipe_id == cand.id and ev.oracle_verified and ev.sink_reached and ev.passed("exploit")
    assert ev.repository == "owner-a/repo-a" and ev.partition == "train" and ev.repository_shape == "shape-1"
    assert ev.applicability["class"] == "command-injection"
    # nothing private in the recipe itself
    assert "owner-a" not in json.dumps(cand.recipe)


# --------------------------------------------------------------------------------------------
# detection recipes
# --------------------------------------------------------------------------------------------

def sink_gap(**over):
    kw = dict(type="sink", callee="subprocess.run", call_shape="function", argument_index=0, rule_id="PY102",
              predicates=[{"type": "argument-position"}])
    kw.update(over)
    return CapabilityGap(**kw)


def test_detection_recipe_needs_structural_predicate_and_public_callee():
    ev = run_evidence(gaps=[sink_gap()])
    result = anonymize.anonymize_run(ev)
    det = by_kind(result, "detection")
    assert len(det) == 1 and det[0].recipe["capability"]["callee"] == "subprocess.run"
    assert {"type": "exact-callee"} in det[0].recipe["predicates"]
    assert det[0].events[0].detected

    # an API name alone is never enough
    for bad in (sink_gap(predicates=[{"type": "exact-callee"}]), sink_gap(predicates=[])):
        res = anonymize.anonymize_run(run_evidence(gaps=[bad]))
        assert not by_kind(res, "detection") and ("detection", "no-structural-predicate") in res.skipped


def test_detection_internal_callee_is_refused_unless_declared_public():
    gap = sink_gap(callee="acmecorp_internal.run_job")
    assert ("detection", "callee-not-public") in anonymize.anonymize_run(run_evidence(gaps=[gap])).skipped
    res = anonymize.anonymize_run(run_evidence(gaps=[gap]), public_modules=["acmecorp_internal"])
    assert by_kind(res, "detection")


def test_detection_requires_runtime_evidence():
    ev = run_evidence(gaps=[sink_gap()], fix=False)
    ev.verification.outcome = "not-reproduced"
    res = anonymize.anonymize_run(ev)
    assert ("detection", "no-runtime-evidence") in res.skipped


def test_detection_source_sanitizer_propagator_guard():
    gaps = [
        CapabilityGap(type="source", callee="flask.request.args", predicates=[{"type": "returns-request-value"}]),
        CapabilityGap(type="sanitizer", callee="shlex.quote", transforms_to="ShellSanitized",
                      predicates=[{"type": "return-value-is-sanitized"}]),
        CapabilityGap(type="propagator", callee="os.path.join", from_argument=0, to="return",
                      predicates=[{"type": "argument-flows-to-return"}]),
        CapabilityGap(type="guard", callee="os.path.commonpath", guard_kind="canonical-prefix-check",
                      predicates=[{"type": "dominates-sink"}]),
    ]
    result = anonymize.anonymize_run(run_evidence(gaps=gaps))
    assert sorted(c.recipe["capability"]["type"] for c in by_kind(result, "detection")) == [
        "guard", "propagator", "sanitizer", "source"], result.skipped


# --------------------------------------------------------------------------------------------
# LEAK tests
# --------------------------------------------------------------------------------------------

def sentinel_evidence():
    S = SENTINEL
    d = descriptor(
        finding_id="pys1-" + "a" * 16, fingerprint=S["token"], file_path=S["file"], code="os.system(%s)" % S["ident"],
        description="found %s in %s" % (S["response"], S["repo"]),
        sink=SinkInfo(call="os.system", location=Location(S["file"], 10, 4, 10, 40),
                      argument=ArgumentInfo(index=0, expression=S["ident"], location=Location(S["file"], 10, 14)),
                      function=S["ident"] + "func"),
        source=SourceInfo(expression="request.args.get('%s')" % S["param"], kind="http-query", name=S["param"],
                          location=Location(S["file"], 9)),
        trace=[TraceStep(kind="source", location=Location(S["file"], 9), expression=S["ident"], function=S["ident"]),
               TraceStep(kind="sink", location=Location(S["file"], 10), expression=S["canary"])],
        entry=EntryContext(framework="flask",
                           route=RouteContext(path=S["route"], methods=["GET"], handler=S["ident"] + "handler",
                                              module=S["ident"] + "mod", decorators=["app.route('%s')" % S["route"]]),
                           authentication=AuthContext(required=False, mechanisms=[S["token"]], evidence=[S["email"]])),
        required_inputs=[InputSpec(name=S["param"], location="query", role="tainted", default=S["canary"]),
                         InputSpec(name=S["param"] + "sib", location="query", required=True, role="sibling")],
    )
    ev = run_evidence(desc=d, repo="%s/%s" % (S["owner"], S["repo"]), shape="shape-1",
                      facts={"internal": S["ident"], "email": S["email"]}, run_id=S["token"])
    v = ev.verification
    req = RequestSpec(method="POST", path=S["route"], query={S["param"]: [S["payload"]]},
                      headers={"X-" + S["token"]: S["token"]}, cookies={S["param"]: S["canary"]},
                      body=S["response"], json={S["param"]: S["payload"]})
    v.plan.request = req
    v.plan.sink.file, v.plan.sink.function, v.plan.sink.sink_id = S["file"], S["ident"], S["ident"]
    v.plan.oracle = OracleSpec(kind="canary-file", params={"canary": S["canary"], "path": S["file"]})
    v.plan.controls = [ControlSpec(name="negative-control", kind="negative", request=req)]
    v.sink_observation.file = S["file"]
    v.oracle.detail = S["response"]
    v.oracle.data = {"body": S["response"], "email": S["email"]}
    v.reproduction = Reproduction(requests=[req], curl=["curl -H 'Authorization: %s' http://%s" % (S["token"], S["owner"])])
    ev.fix.file = S["file"]
    ev.fix.files = [S["file"]]
    ev.fix.diff = "--- a/%s\n+++ b/%s\n-os.system(%s)\n+run_%s(%s)\n" % (S["file"], S["file"], S["ident"], S["ident"], S["ident"])
    ev.fix.params = {"reject_leading_dash": True, "name": S["ident"], "token": S["token"]}
    ev.gaps = [CapabilityGap(type="sink", callee=S["ident"] + ".run", argument_index=0, rule_id="PY102",
                             predicates=[{"type": "argument-position"}, {"type": "module-imported", "module": S["ident"]}],
                             sink_family=S["ident"])]
    return ev


def all_text(recipes):
    return json.dumps(recipes, sort_keys=True)


def test_leak_sentinels_never_survive_in_recipes_or_keys():
    ev = sentinel_evidence()
    result = anonymize.anonymize_run(ev)
    assert {c.kind for c in result.candidates} == {"exploit", "fix"}      # the useful recipes are still produced
    blob = all_text([c.recipe for c in result.candidates])
    for name, value in SENTINEL.items():
        for part in value.replace(";", " ").replace("/", " ").replace("@", " ").split():
            assert part.lower() not in blob.lower(), "%s leaked via %r" % (name, part)
    assert "sentinel" not in blob.lower()
    # the internal detection callee is refused, not copied
    assert ("detection", "callee-not-public") in result.skipped


def test_leak_check_catches_a_planted_term():
    ev = run_evidence()
    cand = by_kind(anonymize.anonymize_run(ev), "exploit")[0]
    bad = copy.deepcopy(cand.recipe)
    bad["oracle_family"] = "canary-file"
    terms = ["canary-file-SENTINELxyz", "SENTINELxyz"]
    assert anonymize.leaked_terms(bad, terms) == []
    bad["SENTINELxyz"] = []
    assert anonymize.leaked_terms(bad, terms) == [1]               # even as a key
    # short tokens only match as whole tokens; vocabulary words are never leaks
    assert anonymize.leaked_terms(cand.recipe, ["query", "direct", "flask", "http-query"]) == []


def test_sentinel_via_public_vocabulary_fields_is_dropped():
    ev = sentinel_evidence()
    ev.descriptor.sink_family = SENTINEL["ident"]
    result = anonymize.anonymize_run(ev)
    assert result.candidates == [] or "SENTINEL" not in all_text(result.recipes()).upper()


def test_private_terms_cover_every_private_field():
    terms = set(anonymize.private_terms_of(sentinel_evidence()))
    for value in SENTINEL.values():
        assert value in terms or any(value.startswith(t) or t in value for t in terms), value
    assert SENTINEL["repo"] in terms and SENTINEL["canary"] in terms and SENTINEL["param"] in terms


# --------------------------------------------------------------------------------------------
# clustering
# --------------------------------------------------------------------------------------------

def test_clustering_merges_same_signature_across_repositories():
    runs = [run_evidence(tag="1", repo="o/a", shape="shape-1"), run_evidence(tag="2", repo="o/b", shape="shape-2"),
            run_evidence(tag="3", repo="o/c", shape="shape-2", partition="holdout")]
    result = anonymize.anonymize_runs(runs)
    exploits = by_kind(result, "exploit")
    assert len(exploits) == 1
    c = exploits[0]
    assert c.observations == 3 and c.shape_counts == {"shape-1": 1, "shape-2": 2}
    assert c.derived_from == ["o/a", "o/b", "o/c"]
    assert len(c.events) == 3 and {e.recipe_id for e in c.events} == {c.id}
    assert schema.validate(c.recipe) == []


def test_clustering_keeps_different_signatures_apart():
    other = descriptor(source=SourceInfo(expression="request.form['host']", kind="http-form", name="host"),
                       request_encoding="form")
    runs = [run_evidence(tag="1"), run_evidence(tag="2", desc=other, repo="o/b")]
    result = anonymize.anonymize_runs(runs)
    assert len(by_kind(result, "exploit")) == 2


def test_anti_unification_intersects_constraints():
    a = run_evidence(tag="1", repo="o/a")
    d2 = descriptor(entry=EntryContext(framework="flask", route=RouteContext(path="/x", methods=["GET"], handler="h"),
                                       authentication=AuthContext(required=True)))
    b = run_evidence(tag="2", repo="o/b", desc=d2)
    merged = by_kind(anonymize.anonymize_runs([a, b]), "exploit")[0].recipe
    single = by_kind(anonymize.anonymize_run(a), "exploit")[0].recipe
    assert "authentication-not-required" in single["preconditions"]
    assert "authentication-not-required" not in merged["preconditions"]       # only what held for both
    assert "authentication-required" not in merged["negative_constraints"]    # it did not hold for b
    assert schema.validate(merged) == []


def test_repository_shape_is_structural_and_anonymous():
    s1 = anonymize.repository_shape("flask", {"orm": "sqlalchemy", "blueprints": True, "name": "SENTINELrepo"})
    s2 = anonymize.repository_shape("flask", {"orm": "sqlalchemy", "blueprints": True, "name": "other"})
    s3 = anonymize.repository_shape("flask", {"orm": "peewee", "blueprints": True})
    assert s1 == s2 != s3 and s1.startswith("shape-") and "SENTINEL" not in s1


def test_review_terms_allow_operator_parameter_names_but_keep_repository_terms():
    from pyspector.online.pipeline import _review_terms

    ev = run_evidence()
    ev.fix.diff = ("--- a/app.py\n+++ b/app.py\n@@\n"
                   '+    """return the wait status os.system() would"""\n-handle_secretadminpanel(x)\n')
    recipe = {"applicability": {"sink_family": "command-execution"},
              "params": {"preserve_os_system_status": True}}
    terms = _review_terms([ev], [recipe])
    assert "status" not in terms and "system" not in terms
    assert "handle_secretadminpanel" in terms


def test_review_terms_leave_out_words_the_recipes_hold_only_inside_vocabulary_tokens():
    from pyspector.online.pipeline import _review_terms

    ev = run_evidence()
    ev.fix.diff = ("--- a/app.py\n+++ b/app.py\n@@\n+    # Confine the target below its base directory\n"
                   "-handle_secretadminpanel(x)\n")
    recipe = {"applicability": {"sink_family": "open"}, "transformation": "resolved-path-confined-to-base"}
    terms = _review_terms([ev], [recipe])
    assert "Confine" not in terms and "handle_secretadminpanel" in terms
    assert privacy.lint_recipe(recipe, private_terms=terms) == []
    assert "Confine" in _review_terms([ev], [dict(recipe, confineextra=1)])     # also outside a token: kept


# --------------------------------------------------------------------------------------------
# fixes the AI fix lane wrote
# --------------------------------------------------------------------------------------------

PING_BEFORE = 'import os\n\n\ndef ping(host):\n    return os.system("ping -c 1 " + host)\n'
PING_QUOTED = PING_BEFORE.replace('"ping -c 1 " + host', '"ping -c 1 " + shlex.quote(host)').replace(
    "import os\n", "import os\nimport shlex\n")
RUN_BEFORE = ("import subprocess\n\n\ndef run(cmd):\n"
              "    return subprocess.run(cmd, shell=True, capture_output=True).stdout\n")
RUN_ARGV = RUN_BEFORE.replace("subprocess.run(cmd, shell=True,", "subprocess.run(shlex.split(cmd), shell=False,") \
    .replace("import subprocess\n", "import shlex\nimport subprocess\n")
READ_BEFORE = ("import os\n\nBASE = 'files'\n\n\ndef read(name):\n"
               "    with open(os.path.join(BASE, name)) as fh:\n        return fh.read()\n")
READ_CONFINED = READ_BEFORE.replace(
    "    with open(os.path.join(BASE, name)) as fh:",
    "    # Resolve the target and confine it below its base directory\n"
    "    base = os.path.realpath(BASE)\n    target = os.path.realpath(os.path.join(base, name))\n"
    "    if os.path.commonpath([base, target]) != base:\n        raise PermissionError(name)\n"
    "    with open(target) as fh:")


def model_fix(desc, *, before=PING_BEFORE, after=PING_QUOTED, lane="llm", **ai):
    fix = proven_fix(desc, operator=lane, params={})
    fix.diff = diffing.unified_diff(before, after, "app.py")
    fix.ai = dict(ai)
    return fix


def test_a_model_fix_an_operator_would_have_written_is_that_operators_evidence():
    ev = run_evidence()
    ev.fix = model_fix(ev.descriptor, recognized={"operator": "shell-free-argument-execution",
                                                  "params": {"reject_leading_dash": True}})
    (cand,) = by_kind(anonymize.anonymize_run(ev), "fix")
    (operator_cand,) = by_kind(anonymize.anonymize_run(run_evidence()), "fix")
    assert cand.recipe == operator_cand.recipe and cand.recipe["operator"] == "shell-free-argument-execution"
    assert cand.events[0].fix_proven and cand.events[0].recipe_id == cand.id


def test_an_unrecognized_model_fix_becomes_inert_guidance_naming_its_transformation(tmp_path):
    from click.testing import CliRunner

    from pyspector.evolve import corpus as corpus_mod
    from pyspector.evolve.cli import recipes

    ev = run_evidence()
    ev.fix = model_fix(ev.descriptor)
    (cand,) = by_kind(anonymize.anonymize_run(ev), "fix")
    r = cand.recipe
    assert r["transformation"] == "shell-quoted-argument" and "operator" not in r and "params" not in r
    assert r["maturity"] == "guidance" and r["applicability"] == {
        "class": "command-injection", "sink_family": "os-system", "source_kind": "http-query", "flow_shape": "direct",
        "framework": "flask"}
    assert {"original-exploit-blocked", "benign-control-preserved", "restore-reproduces-exploit"} <= set(r["proof"])
    assert "source-is-request-driven" in r["preconditions"] and r["negative_constraints"]
    assert schema.validate(r) == [] and privacy.lint_recipe(r) == []
    blob = json.dumps(r)
    for private in ("shlex", "ping", "host", "app.py", "os.system", "count"):
        assert private not in blob, private
    assert cand.events[0].fix_proven and cand.events[0].recipe_id == r["id"]
    assert matching.match_recipe(r, matching.facts_from_descriptor(ev.descriptor, framework="flask")).matched
    corpus_dir = tmp_path / "corpus"
    corpus_mod.save_recipe(corpus_dir, r)
    for command in ("validate", "lint"):                   # `pyspector recipes validate|lint DIR`
        assert CliRunner().invoke(recipes, [command, str(corpus_dir)]).exit_code == 0, command


def test_a_comment_word_inside_a_vocabulary_token_is_not_a_leak():
    """The change comments "... confine it ...": a word inside ``resolved-path-confined-to-base``, never copied."""
    d = descriptor(family="path-traversal", sink_family="open",
                   sink=SinkInfo(call="open", location=Location("app.py", 7, 9, 7, 40),
                                 argument=ArgumentInfo(index=0, expression="name"), function="read"))
    ev = run_evidence(desc=d)
    ev.fix = model_fix(d, before=READ_BEFORE, after=READ_CONFINED)
    result = anonymize.anonymize_run(ev)
    assert ("fix", "private-term-leak") not in result.skipped
    (cand,) = by_kind(result, "fix")
    assert cand.recipe["transformation"] == "resolved-path-confined-to-base"
    terms = anonymize.private_terms_of(ev)
    assert "confine" in terms                                           # private, yet only inside a vocabulary token
    assert anonymize.leaked_terms(cand.recipe, terms) == []
    planted = dict(cand.recipe, applicability=dict(cand.recipe["applicability"], sink_family="confine-x"))
    assert anonymize.leaked_terms(planted, terms)                       # the same word in a free value is a leak


def test_a_model_fix_of_no_known_kind_and_a_replayed_fix_teach_no_fix_recipe():
    ev = run_evidence()
    guard = PING_BEFORE.replace("    return os.system", "    if not host.isalnum():\n        return 1\n"
                                                       "    return os.system")
    ev.fix = model_fix(ev.descriptor, after=guard)
    result = anonymize.anonymize_run(ev)
    assert by_kind(result, "fix") == [] and ("fix", "transformation-unrecognized") in result.skipped
    ev.fix = model_fix(ev.descriptor, lane="replay")
    result = anonymize.anonymize_run(ev)
    assert by_kind(result, "fix") == [] and ("fix", "replayed-fix") in result.skipped
    assert by_kind(result, "exploit")                                   # the exploit is still learned


def test_observations_of_one_transformation_cluster_and_other_kinds_stay_apart():
    runs = []
    for tag, repo, shape, before, after in (("1", "o/a", "shape-1", PING_BEFORE, PING_QUOTED),
                                            ("2", "o/b", "shape-2", PING_BEFORE, PING_QUOTED),
                                            ("3", "o/c", "shape-3", RUN_BEFORE, RUN_ARGV)):
        ev = run_evidence(tag=tag, repo=repo, shape=shape)
        ev.fix = model_fix(ev.descriptor, before=before, after=after)
        runs.append(ev)
    fixes = by_kind(anonymize.anonymize_runs(runs), "fix")
    assert sorted(c.recipe["transformation"] for c in fixes) == ["argument-list-without-shell", "shell-quoted-argument"]
    quoted = next(c for c in fixes if c.recipe["transformation"] == "shell-quoted-argument")
    assert quoted.observations == 2 and quoted.shape_counts == {"shape-1": 1, "shape-2": 1}
    assert sorted(quoted.derived_from) == ["o/a", "o/b"] and schema.validate(quoted.recipe) == []
