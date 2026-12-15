"""Shared recipe builders for the evolve tests (contains no tests of its own)."""
import copy

from pyspector.evolve.canonical import with_id


def exploit_recipe(**over):
    recipe = {
        "schema_version": 2,
        "kind": "exploit",
        "applicability": {
            "class": "command-injection",
            "sink_family": "os-system",
            "source_kind": "http",
            "entry_shape": "query-field",
            "flow_shape": "direct",
            "framework": "flask",
        },
        "operators": ["use-native-route", "move-entry-to-query", "select-oracle-family"],
        "oracle_family": "canary-file",
        "controls": ["planned-sink-marker", "oracle-observed", "negative-control"],
        "preconditions": ["route-resolved", "argument-is-directly-tainted"],
        "negative_constraints": ["authentication-required"],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def fix_recipe(**over):
    recipe = {
        "schema_version": 2,
        "kind": "fix",
        "applicability": {
            "class": "command-injection",
            "sink_family": "os-system",
            "source_kind": "http",
            "flow_shape": "direct",
        },
        "operator": "shell-free-argument-execution",
        "params": {"argv_style": "list", "keep_shell": False},
        "preconditions": ["argument-is-directly-tainted", "constant-command-skeleton"],
        "negative_constraints": ["argument-is-sanitized"],
        "proof": ["source-parses", "original-exploit-blocked", "benign-control-preserved"],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def transformation_recipe(**over):
    """An inert guidance fix recipe: the kind of transformation of a proven model-written change, no operator."""
    recipe = {
        "schema_version": 2,
        "kind": "fix",
        "applicability": {
            "class": "command-injection",
            "sink_family": "os-system",
            "source_kind": "http-query",
            "flow_shape": "direct",
            "framework": "flask",
        },
        "transformation": "shell-quoted-argument",
        "preconditions": ["argument-is-directly-tainted", "source-is-request-driven"],
        "negative_constraints": ["authentication-required"],
        "proof": ["source-parses", "original-exploit-blocked", "benign-control-preserved"],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def detection_recipe(**over):
    recipe = {
        "schema_version": 2,
        "kind": "detection",
        "applicability": {"class": "command-injection", "sink_family": "task-runner"},
        "capability": {
            "type": "sink",
            "callee": "taskrunner.run_command",
            "call_shape": "function",
            "argument_index": 0,
            "rule_id": "PY102",
        },
        "predicates": [{"type": "exact-callee"}, {"type": "argument-position"}],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def source_detection_recipe(**over):
    recipe = {
        "schema_version": 2,
        "kind": "detection",
        "applicability": {"class": "command-injection", "sink_family": "task-runner", "source_kind": "http-query"},
        "capability": {"type": "source", "callee": "webkit.query_param"},
        "predicates": [{"type": "exact-callee"}, {"type": "returns-request-value"}],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def sanitizer_detection_recipe(**over):
    recipe = {
        "schema_version": 2,
        "kind": "detection",
        "applicability": {"class": "command-injection", "sink_family": "task-runner"},
        "capability": {"type": "sanitizer", "callee": "taskrunner.quote_arg", "transforms_to": "ShellSanitized"},
        "predicates": [{"type": "exact-callee"}, {"type": "return-value-is-sanitized"}],
        "maturity": "guidance",
    }
    return _finish(recipe, over)


def _finish(recipe, over):
    recipe = copy.deepcopy(recipe)
    for key, value in over.items():
        if value is _DROP:
            recipe.pop(key, None)
        else:
            recipe[key] = value
    return with_id(recipe)


_DROP = object()
DROP = _DROP


def mutate(recipe, **over):
    """Copy of a finished recipe with fields overridden (id recomputed unless ``id`` is given)."""
    out = copy.deepcopy(recipe)
    keep_id = "id" in over
    for key, value in over.items():
        if value is _DROP:
            out.pop(key, None)
        else:
            out[key] = value
    return out if keep_id else with_id(out)


KINDS = {"exploit": exploit_recipe, "fix": fix_recipe, "detection": detection_recipe}


# --------------------------------------------------------------------------------------------
# governance / matching helpers
# --------------------------------------------------------------------------------------------
from pyspector.evolve import governance  # noqa: E402
from pyspector.evolve.stats import OutcomeEvent  # noqa: E402
from pyspector.findings.model import (  # noqa: E402
    ArgumentInfo, AuthContext, EntryContext, FindingDescriptor, InputSpec, Location, RouteContext, SinkInfo, SourceInfo,
)


def attestation(recipe, **over):
    att = {
        "schema_version": 1,
        "policy": governance.ATTESTATION_POLICY,
        "approved": True,
        "recipe_sha256": governance.artifact_sha256(recipe),
        "reviewer": {"id": "reviewer-1"},
        "checks": {name: True for name in governance.ATTESTATION_CHECKS},
    }
    att.update(over)
    return att


def passing_event(recipe, repo, shape, partition="train", label="positive", **over):
    kind = recipe["kind"]
    flags = {"exploit": {"sink_reached": True, "oracle_verified": True},
             "fix": {"fix_materialized": True, "fix_proven": True},
             "detection": {"detected": True}}[kind]
    data = dict(recipe_id=recipe["id"], kind=kind, repository=repo, repository_shape=shape, partition=partition,
                label=label, duration_s=2.0, **flags)
    data.update(over)
    return OutcomeEvent(**data)


def full_bundle(recipe, **over):
    """Evidence that earns ``stable``: three repositories / shapes, a holdout pass, fixtures, review."""
    events = [
        passing_event(recipe, "repo-a", "shape-1"),
        passing_event(recipe, "repo-b", "shape-2"),
        passing_event(recipe, "repo-c", "shape-3", partition="holdout"),
        OutcomeEvent(recipe_id=recipe["id"], kind=recipe["kind"], label="negative", repository="repo-n",
                     matched=True, rejected="precondition"),
    ]
    bundle = governance.EvidenceBundle(events=events, positive_fixtures=1, negative_fixtures=1,
                                       attestation=attestation(recipe))
    for key, value in over.items():
        setattr(bundle, key, value)
    return bundle


def descriptor(**over):
    """A request-driven command-injection finding in a Flask handler (``os.system(request.args['host'])``)."""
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
