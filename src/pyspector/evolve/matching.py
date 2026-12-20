"""Applicability matching of recipes against findings, in ordered stages.

Stages (:data:`STAGES`), each of which must pass before the next is consulted:

1. ``class``                - vulnerability class equality;
2. ``family``               - normalised sink family equality and source-kind compatibility;
3. ``shape``                - entry shape and flow shape;
4. ``framework``            - framework (aliases such as starlette -> fastapi are normalised);
5. ``preconditions``        - semantic preconditions evaluated from the finding descriptor;
6. ``negative-constraints`` - the recipe does NOT apply when a negative constraint holds;
7. ``target``               - a unique target: exactly one candidate sink site and a resolved sink call.

Invariants:

* **Normalised equality, never substring.** ``os-system`` does not match ``os-system-popen`` and a
  callee ``system`` does not match ``os.system`` (:func:`sink_family_equal`, :func:`callee_equal`).
* **Ambiguity or an unresolved target means "not materialised".** The recipe still *matches* (it may be
  offered as guidance to the bounded planner) but ``MatchResult.materializable`` is False.
* Preconditions/negative constraints the descriptor cannot decide (the vocabulary entries in
  ``DEFERRED_*``) are never assumed to hold: they are returned in ``deferred_*`` for the consuming
  operator to prove against the code.
* Absent applicability fields are wildcards; a non-v2 document never matches (guidance only).
* Pure and deterministic; descriptors are only read.

Python 3.9 compatible.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from pyspector.evolve import operator_ids as ids
from pyspector.evolve import schema
from pyspector.findings.identity import normalize_call
from pyspector.findings.model import FRAMEWORK_ALIASES, HTTP_SOURCE_KINDS, FindingDescriptor

STAGES: Tuple[str, ...] = (
    "class", "family", "shape", "framework", "preconditions", "negative-constraints", "target",
)

_SOURCE_ENTRY = {
    "http-query": "query-field",
    "http-form": "form-field",
    "http-json": "json-field",
    "http-header": "header-field",
    "http-cookie": "cookie-field",
    "http-path": "path-field",
    "http-file": "multipart-field",
}
_ENCODING_ENTRY = {
    "query": "query-field",
    "form": "form-field",
    "json": "json-field",
    "multipart": "multipart-field",
    "path": "path-field",
    "header": "header-field",
    "cookie": "cookie-field",
    "body": "raw-body",
}


def normalize_token(value: Any) -> str:
    """Lower-case kebab form of a family/shape token (``"OS_System"`` -> ``"os-system"``)."""
    if value is None:
        return ""
    return re.sub(r"[\s_]+", "-", str(value).strip().lower()).strip("-")


def sink_family_equal(a: Any, b: Any) -> bool:
    """Normalised equality of two sink families (never substring containment)."""
    left, right = normalize_token(a), normalize_token(b)
    return bool(left) and left == right


def callee_equal(a: Any, b: Any) -> bool:
    """Normalised equality of two call names (whitespace, ``await`` and trailing ``()`` ignored)."""
    left, right = normalize_call(a), normalize_call(b)
    return bool(left) and left == right


def normalize_framework(name: Any) -> Optional[str]:
    token = normalize_token(name)
    if not token:
        return None
    return FRAMEWORK_ALIASES.get(token, token)


# --------------------------------------------------------------------------------------------
# Facts
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class MatchFacts:
    """Everything matching needs to know about one finding (derived from a descriptor)."""

    family: str
    sink_family: str
    source_kind: str
    entry_shape: Optional[str]
    flow_shape: str
    framework: Optional[str]
    sink_call: str = ""
    argument_index: Optional[int] = None
    argument_keyword: Optional[str] = None
    receiver: bool = False
    route_resolved: bool = False
    route_methods_known: bool = False
    auth_required: Optional[bool] = None
    has_required_siblings: bool = False
    tainted_input_named: bool = False
    target_count: int = 1

    @property
    def request_driven(self) -> bool:
        return self.source_kind in HTTP_SOURCE_KINDS


def entry_shape_of(descriptor: FindingDescriptor) -> Optional[str]:
    """How the attacker-controlled value enters the handler, or ``None`` when not request-driven."""
    source = descriptor.source
    if source is None or source.kind not in HTTP_SOURCE_KINDS:
        return None
    if source.kind in _SOURCE_ENTRY:
        return _SOURCE_ENTRY[source.kind]
    encoding = descriptor.request_encoding
    if source.kind == "http-body":
        return "json-body" if encoding == "json" else "raw-body"
    return _ENCODING_ENTRY.get(encoding)


def facts_from_descriptor(descriptor: FindingDescriptor, *, framework: Optional[str] = None, target_count: int = 1) -> MatchFacts:
    """Derive :class:`MatchFacts`.  ``framework`` overrides the descriptor's (adapter-confirmed) value;
    ``target_count`` is the number of structurally matching sink sites in the target scope."""
    route = descriptor.entry.route
    arg = descriptor.sink.argument
    source = descriptor.source
    named = bool(source and source.name) or any(i.role == "tainted" and i.name for i in descriptor.required_inputs)
    return MatchFacts(
        family=normalize_token(descriptor.family),
        sink_family=normalize_token(descriptor.sink_family),
        source_kind=source.kind if source is not None else "unknown",
        entry_shape=entry_shape_of(descriptor),
        flow_shape=normalize_token(descriptor.flow_shape) or "unknown",
        framework=normalize_framework(framework) if framework else descriptor.normalized_framework,
        sink_call=normalize_call(descriptor.sink.call),
        argument_index=arg.index,
        argument_keyword=arg.keyword,
        receiver=bool(arg.receiver),
        route_resolved=bool(route and route.path),
        route_methods_known=bool(route and route.methods),
        auth_required=descriptor.entry.authentication.required,
        has_required_siblings=any(i.role == "sibling" and i.required for i in descriptor.required_inputs),
        tainted_input_named=named,
        target_count=int(target_count),
    )


# --------------------------------------------------------------------------------------------
# Predicate evaluators
# --------------------------------------------------------------------------------------------

PRECONDITION_EVALUATORS: Dict[str, Callable[[MatchFacts], bool]] = {
    "argument-is-directly-tainted": lambda f: f.flow_shape == "direct",
    "source-is-request-driven": lambda f: f.request_driven,
    "route-resolved": lambda f: f.route_resolved,
    "route-methods-known": lambda f: f.route_methods_known,
    "authentication-not-required": lambda f: f.auth_required is False,
    "handler-has-required-siblings": lambda f: f.has_required_siblings,
    "tainted-input-named": lambda f: f.tainted_input_named,
    "sink-argument-positional": lambda f: f.argument_index is not None,
    "sink-argument-keyword": lambda f: f.argument_keyword is not None,
    "sink-receiver-is-tainted": lambda f: f.receiver,
    "framework-detected": lambda f: f.framework in ids.RECIPE_FRAMEWORKS,
    "sink-call-resolved": lambda f: bool(f.sink_call),
}
NEGATIVE_EVALUATORS: Dict[str, Callable[[MatchFacts], bool]] = {
    "authentication-required": lambda f: f.auth_required is True,
    "source-is-cli-or-env": lambda f: f.source_kind in ("cli", "env", "file"),
    "flow-is-wrapper-call": lambda f: f.flow_shape == "wrapper-call",
    "flow-is-container-element": lambda f: f.flow_shape == "container-element",
    "flow-shape-unknown": lambda f: f.flow_shape == "unknown",
    "route-unresolved": lambda f: not f.route_resolved,
    "framework-unknown": lambda f: f.framework not in ids.RECIPE_FRAMEWORKS,
}


# --------------------------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------------------------

@dataclass
class MatchResult:
    recipe_id: str
    matched: bool
    failed_stage: Optional[str] = None          # a STAGES entry, or "schema" for guidance-only documents
    reason: str = ""
    materializable: bool = False                # matched AND unique, resolved target
    ambiguous: bool = False
    specificity: int = 0                        # number of constrained applicability fields + constraints
    deferred_preconditions: Tuple[str, ...] = ()
    deferred_negative_constraints: Tuple[str, ...] = ()
    stages_passed: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recipe_id": self.recipe_id, "matched": self.matched, "failed_stage": self.failed_stage,
            "reason": self.reason, "materializable": self.materializable, "ambiguous": self.ambiguous,
            "specificity": self.specificity, "deferred_preconditions": list(self.deferred_preconditions),
            "deferred_negative_constraints": list(self.deferred_negative_constraints),
            "stages_passed": list(self.stages_passed),
        }


def specificity(recipe: Mapping[str, Any]) -> int:
    """How constrained a recipe is: set applicability fields plus stated (negative) constraints."""
    app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
    count = sum(1 for k in schema.APPLICABILITY_FIELDS if app.get(k))
    count += len(recipe.get("preconditions") or []) + len(recipe.get("negative_constraints") or [])
    return count


def _source_kind_matches(recipe_kind: Any, fact_kind: str) -> bool:
    if recipe_kind is None:
        return True
    if recipe_kind == "http":
        return fact_kind in HTTP_SOURCE_KINDS
    return normalize_token(recipe_kind) == normalize_token(fact_kind)


def match_recipe(recipe: Mapping[str, Any], facts: MatchFacts) -> MatchResult:
    """Run the ordered stages for one recipe.  Never raises on malformed recipes (no match)."""
    rid = str(recipe.get("id", "")) if isinstance(recipe, Mapping) else ""
    if not isinstance(recipe, Mapping) or schema.schema_status(recipe) != schema.STATUS_V2:
        return MatchResult(rid, False, "schema", "guidance-only-schema")
    app = recipe.get("applicability")
    if not isinstance(app, Mapping):
        return MatchResult(rid, False, "class", "no-applicability")
    spec = specificity(recipe)
    passed: List[str] = []

    def fail(stage: str, reason: str) -> MatchResult:
        return MatchResult(rid, False, stage, reason, specificity=spec, stages_passed=tuple(passed))

    # 1 class
    if normalize_token(app.get("class")) != facts.family or not facts.family:
        return fail("class", "class-mismatch")
    passed.append("class")
    # 2 family
    if not sink_family_equal(app.get("sink_family"), facts.sink_family):
        return fail("family", "sink-family-mismatch")
    if not _source_kind_matches(app.get("source_kind"), facts.source_kind):
        return fail("family", "source-kind-mismatch")
    passed.append("family")
    # 3 shape
    entry = app.get("entry_shape")
    if entry is not None and normalize_token(entry) != (facts.entry_shape or ""):
        return fail("shape", "entry-shape-mismatch")
    flow = app.get("flow_shape")
    if flow is not None and normalize_token(flow) != facts.flow_shape:
        return fail("shape", "flow-shape-mismatch")
    passed.append("shape")
    # 4 framework
    fw = app.get("framework")
    if fw is not None and normalize_framework(fw) != facts.framework:
        return fail("framework", "framework-mismatch")
    passed.append("framework")
    # 5 preconditions
    deferred_pre: List[str] = []
    for name in sorted(set(recipe.get("preconditions") or [])):
        evaluator = PRECONDITION_EVALUATORS.get(name)
        if evaluator is None:
            if name in ids.DEFERRED_PRECONDITIONS:
                deferred_pre.append(name)
                continue
            return fail("preconditions", "unknown-precondition")
        if not evaluator(facts):
            return fail("preconditions", "precondition-failed:%s" % name)
    passed.append("preconditions")
    # 6 negative constraints
    deferred_neg: List[str] = []
    for name in sorted(set(recipe.get("negative_constraints") or [])):
        evaluator = NEGATIVE_EVALUATORS.get(name)
        if evaluator is None:
            if name in ids.DEFERRED_NEGATIVE_CONSTRAINTS:
                deferred_neg.append(name)
                continue
            return fail("negative-constraints", "unknown-negative-constraint")
        if evaluator(facts):
            return fail("negative-constraints", "negative-constraint-holds:%s" % name)
    passed.append("negative-constraints")
    # 7 target
    ambiguous = facts.target_count != 1
    unresolved = not facts.sink_call
    passed.append("target")
    reason = "ambiguous-target" if ambiguous else ("unresolved-target" if unresolved else "matched")
    return MatchResult(
        rid, True, None, reason, materializable=not ambiguous and not unresolved, ambiguous=ambiguous,
        specificity=spec, deferred_preconditions=tuple(deferred_pre),
        deferred_negative_constraints=tuple(deferred_neg), stages_passed=tuple(passed),
    )


def match_recipes(recipes: Iterable[Mapping[str, Any]], facts: MatchFacts) -> List[Tuple[Mapping[str, Any], MatchResult]]:
    """All recipes that match ``facts``, most specific first (ties broken by id) - deterministic."""
    hits = []
    for recipe in recipes:
        result = match_recipe(recipe, facts)
        if result.matched:
            hits.append((recipe, result))
    hits.sort(key=lambda pair: (-pair[1].specificity, pair[1].recipe_id))
    return hits
