"""Private run evidence -> anonymous, reusable candidate recipes.

A *successful run* (a verified exploit and/or a proven fix, plus the static capability gaps it
exposed) is converted into schema-v2 recipes that carry **structure only**.  What a recipe may say is
limited to closed vocabularies (:mod:`pyspector.evolve.operator_ids`) and catalogued names:

* exploit recipe - applicability (class, sink family, source kind, entry shape, flow shape, framework),
  the allowlisted operators actually used (and, as private metadata, which of them *changed the
  outcome* - ``enabled``/``accelerated`` - versus ``native``), the oracle family and controls;
* fix recipe - operator id + typed parameters abstracted to booleans/small integers/enum tokens,
  preconditions and negative constraints (operator knowledge + facts of the finding), proof gates
  achieved by the proof sandwich.  A fix the AI fix lane wrote credits the allowlisted operator it is
  equivalent to (``FixResult.ai["recognized"]``, :func:`pyspector.fix.ai_fix.recognize_operator`);
  otherwise it becomes an inert guidance recipe naming the kind of ``transformation`` it made
  (:func:`pyspector.fix.transformations.classify`) instead of an operator - never the change itself.
  A replayed fix (``replay``) was learned when it was first proven and teaches nothing new;
* detection recipe - only for an evidenced missing source/sink/propagator/sanitizer/guard capability
  that carries a **structural** predicate, and only for callees of public modules; never an API name
  alone.

Invariants

* Output is always ``maturity: guidance`` (the first verified observation is never executable) with a
  canonical id, schema-valid and privacy-clean; anything that would not validate is *skipped with a
  reason code*, never emitted.
* Payloads, routes, paths, parameter names, canaries, responses, repository names, identifiers and
  e-mails are never read into a recipe: every value is taken from a vocabulary, the rule catalog or a
  public-module allowlist.  As defence in depth every candidate is checked against the private terms
  of the evidence (:func:`leaked_terms`) and dropped if any survives.
* Private provenance (repository ids, anonymous repository shapes, run/finding ids) lives only in
  :class:`Candidate` metadata and in the :class:`~pyspector.evolve.stats.OutcomeEvent` objects, never
  in the recipe.
* Deterministic: same evidence, same candidates, same ids, same order.

Clustering (:func:`cluster_candidates`) groups candidates by kind + applicability signature + the
operator/capability content and *anti-unifies* observations of one signature: preconditions and
negative constraints become the intersection (only what held for every observation), controls/proof
gates the intersection plus the mandatory ones, with repository-shape counts kept as metadata.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from pyspector.evolve import matching, operator_ids as ids, privacy, schema
from pyspector.evolve.canonical import with_id
from pyspector.evolve.peer_review import is_public_module
from pyspector.evolve.stats import OutcomeEvent, applicability_signature
from pyspector.findings.model import FindingDescriptor
from pyspector.fix.models import FixResult
from pyspector.verify.models import VerificationResult

__all__ = [
    "RunEvidence", "CapabilityGap", "Candidate", "AnonymizeResult", "anonymize_run", "anonymize_runs",
    "cluster_candidates", "leaked_terms", "private_terms_of", "repository_shape", "abstract_params",
    "FIX_OPERATOR_CONSTRAINTS", "NATIVE_OPERATORS",
]

#: Exploit operators that merely express the native plan (never "changed the outcome").
NATIVE_OPERATORS = frozenset({"use-native-route"})
_ROLE_RANK = {"native": 0, "accelerated": 1, "enabled": 2}

#: Deferred preconditions / negative constraints each fix operator knows how to confirm itself.  An
#: operator class may override with ``preconditions`` / ``negative_constraints`` attributes.
FIX_OPERATOR_CONSTRAINTS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "shell-free-argument-execution": (("constant-command-skeleton", "argument-is-sole-dynamic-part"),
                                      ("shell-metacharacters-already-quoted", "argument-is-sanitized")),
    "fixed-template-with-context": (("template-is-constant", "parameters-bindable"),
                                    ("argument-is-sanitized", "sink-in-dead-code")),
    "safe-parse-instead-of-eval": (("value-type-inferable",), ("argument-type-coerced", "argument-is-sanitized")),
    "parameterized-sql-query": (("query-skeleton-is-constant", "parameters-bindable"),
                                ("argument-is-sanitized", "existing-validation-present")),
    "orm-field-allowlist": (("allowlist-derivable-from-code",), ("value-is-allowlisted", "existing-validation-present")),
    "canonical-root-confinement": (("base-directory-in-scope",), ("argument-is-constant-guarded", "guard-dominates-sink")),
    "ssrf-destination-policy": (("existing-fallback-in-scope",), ("value-is-allowlisted", "guard-dominates-sink")),
    "redirect-destination-policy": (("existing-fallback-in-scope",), ("value-is-allowlisted", "guard-dominates-sink")),
    "context-aware-escaping": (("tests-discoverable",), ("argument-is-sanitized", "existing-validation-present")),
    "normalize-log-crlf": (("argument-is-sole-dynamic-part",), ("argument-is-sanitized",)),
    "dynamic-attribute-allowlist": (("allowlist-derivable-from-code",), ("value-is-allowlisted", "guard-dominates-sink")),
    "framework-password-hashing": (("hash-api-available",), ("existing-validation-present",)),
    "safe-deserialization": (("value-type-inferable",), ("existing-validation-present",)),
    "import-allowlist": (("import-table-derivable",), ("value-is-allowlisted", "guard-dominates-sink")),
    "safe-format-values": (("argument-is-sole-dynamic-part",), ("argument-is-sanitized",)),
}

_STEP_GATES = {
    "reproduce-original": ("exploit-reproduced-before",),
    "apply-codemod": ("source-parses",),
    "build-and-tests": ("existing-tests-pass",),
    "exploit-blocked": ("original-exploit-blocked",),
    "controls-preserved": ("benign-control-preserved", "negative-control-preserved"),
    "restore-and-reproduce": ("restore-reproduces-exploit",),
}
_ENTRY_OPERATOR = {
    "query-field": "move-entry-to-query", "form-field": "move-entry-to-body", "json-field": "move-entry-to-body",
    "json-body": "move-entry-to-body", "multipart-field": "move-entry-to-body", "raw-body": "move-entry-to-body",
    "path-field": "move-entry-to-path", "header-field": "move-entry-to-header",
}


# --------------------------------------------------------------------------------------------
# inputs / outputs
# --------------------------------------------------------------------------------------------

@dataclass
class CapabilityGap:
    """A static-analysis capability a verified run showed to be missing.

    ``callee`` is a dotted *public* API name; ``predicates`` are ``{"type": ..., "module"?: ...}``
    dictionaries and must include at least one STRUCTURAL predicate for ``type``."""

    type: str                                        # source | sink | propagator | sanitizer | guard
    callee: Optional[str] = None
    call_shape: Optional[str] = None
    predicates: List[Dict[str, Any]] = field(default_factory=list)
    argument_index: Optional[int] = None
    argument_keyword: Optional[str] = None
    receiver: bool = False
    rule_id: Optional[str] = None
    triggers_on: Optional[str] = None
    transforms_to: Optional[str] = None
    from_argument: Optional[int] = None
    to: Optional[str] = None
    guard_kind: Optional[str] = None
    sink_family: Optional[str] = None


@dataclass
class RunEvidence:
    """Everything one successful run knows (all of it private except what the builders extract)."""

    descriptor: FindingDescriptor
    verification: Optional[VerificationResult] = None
    fix: Optional[FixResult] = None
    repository_shape: Optional[str] = None           # anonymous structural signature (see repository_shape())
    framework: Optional[str] = None                  # adapter-confirmed framework
    facts: Mapping[str, Any] = field(default_factory=dict)   # extra framework facts (only used for private terms)
    gaps: Sequence[CapabilityGap] = ()
    repository: Optional[str] = None                 # PRIVATE: used for provenance/partition only
    partition: Optional[str] = None                  # PRIVATE: train | holdout
    run_id: Optional[str] = None


@dataclass
class Candidate:
    """A candidate recipe plus its private, non-public metadata."""

    recipe: Dict[str, Any]
    kind: str
    observations: int = 1
    shape_counts: Dict[str, int] = field(default_factory=dict)
    derived_from: List[str] = field(default_factory=list)          # PRIVATE repository ids
    operator_roles: Dict[str, str] = field(default_factory=dict)   # exploit: operator -> native|accelerated|enabled
    events: List[OutcomeEvent] = field(default_factory=list)       # anonymous-by-construction evidence events

    @property
    def id(self) -> str:
        return str(self.recipe.get("id", ""))

    @property
    def signature(self) -> str:
        return self.kind + "|" + applicability_signature(self.recipe.get("applicability"))

    def to_private_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "observations": self.observations,
                "shape_counts": dict(sorted(self.shape_counts.items())), "derived_from": sorted(self.derived_from),
                "operator_roles": dict(sorted(self.operator_roles.items()))}


@dataclass
class AnonymizeResult:
    candidates: List[Candidate] = field(default_factory=list)
    skipped: List[Tuple[str, str]] = field(default_factory=list)    # (kind, reason code)

    def recipes(self) -> List[Dict[str, Any]]:
        return [c.recipe for c in self.candidates]


# --------------------------------------------------------------------------------------------
# vocabulary / private terms
# --------------------------------------------------------------------------------------------

def _vocab_strings() -> Iterator[str]:
    for name in dir(ids):
        value = getattr(ids, name)
        if isinstance(value, (tuple, frozenset, list)):
            for item in value:
                if isinstance(item, str):
                    yield item
        elif isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str):
                    yield key
                if isinstance(item, str):
                    yield item
                elif isinstance(item, (tuple, list)):
                    for sub in item:
                        if isinstance(sub, str):
                            yield sub
    for name in schema.allowed_keys("exploit") + schema.allowed_keys("fix") + schema.allowed_keys("detection"):
        yield name
    for name in privacy.KNOWN_KEYS:
        yield name


def _words(text: str) -> List[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text.casefold()) if w]


def _build_vocab_words() -> frozenset:
    words: Set[str] = set()
    for item in _vocab_strings():
        words.add(item.casefold())
        words.update(_words(item))
    return frozenset(words)


_VOCAB_WORDS = _build_vocab_words()
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")


def _catalog_sink_families() -> Set[str]:
    try:
        from pyspector.findings import catalog

        return {e.sink_family for e in catalog.load_catalog().values()}
    except Exception:  # pragma: no cover - catalog unavailable
        return set()


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 12:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            for s in _strings(item, depth + 1):
                yield s
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            for s in _strings(item, depth + 1):
                yield s


def private_terms_of(ev: RunEvidence) -> List[str]:
    """Run-specific strings that must never appear in a recipe (only *private* fields are collected,
    so vocabulary words that happen to occur in the evidence are not mistaken for leaks)."""
    d = ev.descriptor
    raw: List[Any] = [d.finding_id, d.fingerprint, d.file_path, d.code, d.description, ev.repository, ev.run_id,
                      ev.repository_shape, d.sink.location.file, d.sink.function, d.sink.argument.expression,
                      d.sink.argument.keyword]
    if d.source is not None:
        raw += [d.source.expression, d.source.name, d.source.location.file if d.source.location else None]
    for step in d.trace:
        raw += [step.location.file, step.expression, step.function, step.note]
    route = d.entry.route
    if route is not None:
        raw += [route.path, route.handler, route.handler_qualname, route.module] + list(route.decorators)
    raw += list(d.entry.authentication.mechanisms) + list(d.entry.authentication.evidence)
    for spec in d.required_inputs:
        raw += [spec.name, spec.default, spec.type_hint]
    v = ev.verification
    if v is not None:
        raw += [v.finding_id, v.reason, v.runtime]
        if v.plan is not None:
            plan = v.plan
            raw += [plan.plan_id, plan.sink.file, plan.sink.function, plan.sink.sink_id]
            raw += list(_strings(plan.request.to_dict()))
            for req in plan.setup:
                raw += list(_strings(req.to_dict()))
            for control in plan.controls:
                raw += list(_strings(control.request.to_dict()))
            raw += list(_strings(plan.oracle.params))
        for attempt in v.attempts:
            raw += [attempt.error, attempt.strategy]
        if v.oracle is not None:
            raw += [v.oracle.detail] + list(_strings(v.oracle.data))
        if v.sink_observation is not None:
            raw += [v.sink_observation.file, v.sink_observation.argument_digest]
        if v.reproduction is not None:
            raw += list(_strings(v.reproduction.to_dict()))
    f = ev.fix
    if f is not None:
        raw += [f.finding_id, f.file, f.reason, f.diff] + list(f.files)
        for line in f.diff.splitlines():
            raw.append(line[1:].strip() if line[:1] in "+-" else line.strip())
    raw += list(_strings(ev.facts))
    terms: Set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            continue
        text = item.strip()
        terms.add(text)
        terms.update(_IDENT.findall(text))
    return sorted(t for t in terms if len(t) >= 3)


_VOCAB_TOKENS = frozenset(s.casefold() for s in _vocab_strings())


def free_strings(recipe: Mapping[str, Any], *, allowed: Iterable[str] = ()) -> List[str]:
    """The keys and string values of ``recipe`` that are not closed-vocabulary tokens (or ``allowed`` public names):
    the only places a private term could have entered.  A term found only inside a vocabulary token (a word such as
    ``confine`` inside ``resolved-path-confined-to-base``) came from the code, not from the evidence."""
    skip = set(_VOCAB_TOKENS) | {a.casefold() for a in allowed}
    return [s for s in _strings(recipe) if s.casefold() not in skip]


def leaked_terms(recipe: Mapping[str, Any], terms: Iterable[str], *, allowed: Iterable[str] = ()) -> List[int]:
    """Indices (into the sorted ``terms`` list order given) of private terms found in ``recipe``.

    Vocabulary words (and ``allowed`` words, e.g. catalogued sink-family words) are never leaks.  Terms
    of >= 6 characters match as substrings of the recipe's keys and values outside closed-vocabulary
    tokens (:func:`free_strings`); shorter terms only as whole tokens."""
    allowed = list(allowed)
    text = "\n".join(free_strings(recipe, allowed=allowed)).casefold()
    tokens = set(_words(text))
    ignore = set(_VOCAB_WORDS) | {a.casefold() for a in allowed}
    for a in list(ignore):
        ignore.update(_words(a))
    found: List[int] = []
    for index, term in enumerate(terms):
        folded = term.casefold()
        if len(folded) < 3 or folded in ignore or set(_words(folded)) <= ignore:
            continue
        if (len(folded) >= 6 and folded in text) or folded in tokens:
            found.append(index)
    return found


# --------------------------------------------------------------------------------------------
# repository shape
# --------------------------------------------------------------------------------------------

_SHAPE_KEYS = ("framework", "orm", "database", "app_factory", "blueprints", "async", "class_based_views", "package_layout",
               "python_minor", "auth_style", "odoo_layout", "odoo_routes", "odoo_models",
               "odoo_cross_addon", "odoo_dependencies")


def repository_shape(framework: Optional[str], facts: Optional[Mapping[str, Any]] = None) -> str:
    """Anonymous structural signature of a repository: a short hash of vocabulary-like facts only
    (booleans, small ints and short lowercase tokens under :data:`_SHAPE_KEYS`).  Two repositories
    with the same structure share a shape; the name, layout and contents never enter."""
    parts: List[str] = ["framework=%s" % (matching.normalize_framework(framework) or "none")]
    for key in _SHAPE_KEYS[1:]:
        value = (facts or {}).get(key)
        if isinstance(value, bool):
            parts.append("%s=%s" % (key, "1" if value else "0"))
        elif isinstance(value, int) and 0 <= value < 1000:
            parts.append("%s=%d" % (key, value))
        elif isinstance(value, str) and re.match(r"^[a-z][a-z0-9_-]{0,23}$", value):
            parts.append("%s=%s" % (key, value))
    return "shape-" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


# --------------------------------------------------------------------------------------------
# builders
# --------------------------------------------------------------------------------------------

def _framework_of(ev: RunEvidence) -> Optional[str]:
    for name in (ev.framework, ev.verification.framework if ev.verification else None, ev.descriptor.entry.framework):
        fw = matching.normalize_framework(name) if name else None
        if fw in ids.RECIPE_FRAMEWORKS:
            return fw
    return None


def _base_applicability(ev: RunEvidence, families: Set[str]) -> Tuple[Optional[Dict[str, Any]], str]:
    d = ev.descriptor
    if d.family not in ids.RECIPE_CLASS_SET:
        return None, "family-not-a-recipe-class"
    if families and d.sink_family not in families:
        return None, "sink-family-uncatalogued"
    app: Dict[str, Any] = {"class": d.family, "sink_family": d.sink_family}
    source_kind = d.source.kind if d.source is not None else None
    if source_kind in ids.RECIPE_SOURCE_KINDS and source_kind != "unknown":
        app["source_kind"] = source_kind
    flow = matching.normalize_token(d.flow_shape)
    if flow in ids.FLOW_SHAPE_SET and flow != "unknown":
        app["flow_shape"] = flow
    fw = _framework_of(ev)
    if fw:
        app["framework"] = fw
    return app, ""


def _descriptor_constraints(ev: RunEvidence, *, exploit: bool) -> Tuple[List[str], List[str]]:
    facts = matching.facts_from_descriptor(ev.descriptor, framework=_framework_of(ev))
    pre: List[str] = []
    if facts.request_driven:
        pre.append("source-is-request-driven")
    if facts.flow_shape == "direct":
        pre.append("argument-is-directly-tainted")
    if exploit:
        if facts.route_resolved:
            pre.append("route-resolved")
        if facts.auth_required is False:
            pre.append("authentication-not-required")
        if facts.has_required_siblings:
            pre.append("handler-has-required-siblings")
        if facts.framework in ids.RECIPE_FRAMEWORKS:
            pre.append("framework-detected")
    else:
        if facts.argument_index is not None:
            pre.append("sink-argument-positional")
        if facts.argument_keyword is not None:
            pre.append("sink-argument-keyword")
        if facts.receiver:
            pre.append("sink-receiver-is-tainted")
        if facts.sink_call:
            pre.append("sink-call-resolved")
    neg = [name for name in ids.DESCRIPTOR_NEGATIVE_CONSTRAINTS if not matching.NEGATIVE_EVALUATORS[name](facts)]
    return pre, neg


def _dedupe_by_category(operators: Sequence[str]) -> List[str]:
    chosen: Dict[str, str] = {}
    order: List[str] = []
    for op in operators:
        cat = ids.EXPLOIT_OPERATOR_CATEGORIES[op]
        if cat in chosen and cat not in ids.MULTI_VALUE_CATEGORIES:
            if op != chosen[cat]:
                order.remove(chosen[cat])
            else:
                continue
        chosen[cat] = op
        order.append(op)
    return order


def _event_base(ev: RunEvidence, recipe: Mapping[str, Any], **flags: Any) -> OutcomeEvent:
    timing = ev.verification.timing if ev.verification is not None else {}
    return OutcomeEvent(
        recipe_id=str(recipe["id"]), kind=str(recipe["kind"]), repository_shape=ev.repository_shape,
        applicability={k: str(v) for k, v in recipe["applicability"].items()}, repository=ev.repository,
        partition=ev.partition if ev.partition in ("train", "holdout") else None, label="positive",
        run_id=ev.run_id, finding_id=ev.descriptor.finding_id,
        duration_s=float(timing.get("total_s", 0.0) or 0.0), **flags)


def _finish(ev: RunEvidence, recipe: Dict[str, Any], terms: Sequence[str], skipped: List[Tuple[str, str]],
            families: Set[str], extra_allowed: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
    kind = str(recipe["kind"])
    recipe = with_id(recipe)
    errors = schema.validate(recipe)
    if errors:
        skipped.append((kind, "schema-invalid"))
        return None
    if privacy.lint_recipe(recipe):
        skipped.append((kind, "privacy-violation"))
        return None
    allowed = [str(recipe["applicability"].get("sink_family", ""))] + list(extra_allowed)    # catalogued / public names
    if leaked_terms(recipe, terms, allowed=allowed):
        skipped.append((kind, "private-term-leak"))
        return None
    return recipe


def _exploit_candidate(ev: RunEvidence, terms: Sequence[str], families: Set[str],
                       skipped: List[Tuple[str, str]]) -> Optional[Candidate]:
    v = ev.verification
    if v is None or v.outcome != "verified" or v.proof_errors():
        skipped.append(("exploit", "not-verified"))
        return None
    app, why = _base_applicability(ev, families)
    if app is None:
        skipped.append(("exploit", why))
        return None
    entry = matching.entry_shape_of(ev.descriptor)
    source_kind = app.get("source_kind")
    if entry is None or source_kind is None or source_kind not in ids.HTTP_SOURCE_KIND_NAMES:
        skipped.append(("exploit", "not-request-driven"))
        return None
    if "flow_shape" not in app:
        skipped.append(("exploit", "flow-shape-unknown"))
        return None
    app["entry_shape"] = entry
    used = [op for op in (v.plan.operators if v.plan else []) if ids.is_exploit_operator(op)]
    attribution = {a.role for a in v.recipes if a.kind == "exploit"}
    changed = "enabled" if "enabled" in attribution else "accelerated" if "accelerated" in attribution else "native"
    roles = {op: ("native" if op in NATIVE_OPERATORS else changed) for op in used}
    oracle = None
    for candidate in ((v.plan.oracle.kind if v.plan else None), (v.oracle.kind if v.oracle else None)):
        if candidate in ids.ORACLE_FAMILY_SET and candidate != "native":
            oracle = candidate
            break
    operators = [op for op in used if op not in ("select-oracle-family", "select-payload-family")]
    payload = None
    if "select-payload-family" in used:
        payload = ev.descriptor.family if ev.descriptor.family in ids.PAYLOAD_FAMILY_SET else "native"
        operators.append("select-payload-family")
    if oracle:
        operators.append("select-oracle-family")
        roles.setdefault("select-oracle-family", "native")
    if not operators:
        operators = ["use-native-route"]
        roles["use-native-route"] = "native"
    operators = _dedupe_by_category(operators)
    roles = {op: roles.get(op, "native") for op in operators}
    controls = set(ids.EXPLOIT_REQUIRED_CONTROLS)
    for control in v.controls:
        if not control.passed:
            continue
        if control.kind == "legitimate":
            controls.add("legitimate-control")
        if control.name in ids.EXPLOIT_CONTROLS:
            controls.add(control.name)
    pre, neg = _descriptor_constraints(ev, exploit=True)
    recipe: Dict[str, Any] = {
        "schema_version": ids.SCHEMA_VERSION, "kind": "exploit", "applicability": app, "operators": operators,
        "controls": sorted(controls), "preconditions": pre, "negative_constraints": neg, "maturity": "guidance",
    }
    if oracle:
        recipe["oracle_family"] = oracle
    if payload:
        recipe["payload_family"] = payload
    finished = _finish(ev, recipe, terms, skipped, families)
    if finished is None:
        return None
    accelerated = any(r != "native" for r in roles.values())
    event = _event_base(ev, finished, matched=True, attempted=True, sink_reached=True, oracle_verified=True,
                        accelerated=accelerated)
    return _candidate(ev, finished, roles, [event])


def abstract_params(operator: str, params: Mapping[str, Any]) -> Dict[str, Any]:
    """Abstract concrete fix parameters to roles: booleans, small integers and enum tokens only.

    Free-form strings (names, paths, expressions) are dropped; a string survives only when the
    operator's ``param_schema`` declares it in an ``enum``.  The result is validated against the
    registry's ``param_schema`` when importable (invalid -> ``{}`` when that validates, else the caller
    skips the recipe)."""
    schema_props: Mapping[str, Any] = {}
    registry = None
    try:
        from pyspector.fix import registry as registry_mod

        registry = registry_mod.default_registry()
        if operator in registry:
            props = registry.get(operator).param_schema.get("properties", {})
            schema_props = props if isinstance(props, Mapping) else {}
    except Exception:  # pragma: no cover - registry unavailable
        registry = None

    def keep(name: str, value: Any) -> Tuple[bool, Any]:
        if isinstance(value, bool):
            return True, value
        if isinstance(value, int) and -1000 <= value <= 1000:
            return True, value
        if isinstance(value, str):
            enum = schema_props.get(name, {}).get("enum") if isinstance(schema_props.get(name), Mapping) else None
            if enum and value in enum and schema.PARAM_TOKEN_RE.match(value):
                return True, value
        return False, None

    out: Dict[str, Any] = {}
    known = registry is not None and operator in registry
    for name in sorted(params, key=str):
        if not (isinstance(name, str) and schema.PARAM_NAME_RE.match(name)):
            continue
        if known and name not in schema_props:
            continue                      # the operator does not take this parameter
        value = params[name]
        if isinstance(value, list):
            items = [x for ok, x in (keep(name, i) for i in value[:schema.MAX_LIST]) if ok]
            if items:
                out[name] = items
        else:
            ok, kept = keep(name, value)
            if ok:
                out[name] = kept
    if registry is not None and operator in registry:
        try:
            registry.validate_params(operator, dict(out))
        except Exception:
            out = {}
    return out


def _transformation_candidate(ev: RunEvidence, transformation: str, app: Dict[str, Any], gates: Set[str],
                              terms: Sequence[str], families: Set[str],
                              skipped: List[Tuple[str, str]]) -> Optional[Candidate]:
    """The inert guidance recipe of a proven model-written change no operator reproduces: where it applies and the
    kind of transformation it made, from closed vocabularies only."""
    if ev.descriptor.family not in ids.FIX_TRANSFORMATION_CLASSES.get(transformation, ()):
        skipped.append(("fix", "transformation-class-mismatch"))
        return None
    pre, neg = _descriptor_constraints(ev, exploit=False)
    recipe: Dict[str, Any] = {
        "schema_version": ids.SCHEMA_VERSION, "kind": "fix", "applicability": app, "transformation": transformation,
        "preconditions": sorted(set(pre)), "negative_constraints": sorted(set(neg)), "proof": sorted(gates),
        "maturity": "guidance",
    }
    finished = _finish(ev, recipe, terms, skipped, families)
    if finished is None:
        return None
    event = _event_base(ev, finished, matched=True, attempted=True, fix_materialized=True, fix_proven=True)
    return _candidate(ev, finished, {}, [event])


def _fix_candidate(ev: RunEvidence, terms: Sequence[str], families: Set[str],
                   skipped: List[Tuple[str, str]]) -> Optional[Candidate]:
    from pyspector.fix.examples import MODEL_LANES, STRATEGY_REPLAY
    from pyspector.fix.transformations import classify

    f = ev.fix
    if f is None or f.outcome != "proven" or f.proof_errors():
        skipped.append(("fix", "not-proven"))
        return None
    operator = f.operator
    raw_params: Mapping[str, Any] = f.params or {}
    transformation: Optional[str] = None
    if operator == STRATEGY_REPLAY:
        skipped.append(("fix", "replayed-fix"))     # learned when it was first proven
        return None
    if operator in MODEL_LANES:
        recognized = f.ai.get("recognized") if isinstance(f.ai, Mapping) else None
        if isinstance(recognized, Mapping) and ids.is_fix_operator(recognized.get("operator")):
            # the model wrote what an allowlisted operator writes: evidence for that operator's recipe
            operator = recognized["operator"]
            raw_params = recognized.get("params") if isinstance(recognized.get("params"), Mapping) else {}
        else:
            transformation = classify(ev.descriptor.family, f.diff)
            if transformation is None:
                skipped.append(("fix", "transformation-unrecognized"))
                return None
    elif not ids.is_fix_operator(operator):
        skipped.append(("fix", "operator-not-allowlisted"))
        return None
    app, why = _base_applicability(ev, families)
    if app is None:
        skipped.append(("fix", why))
        return None
    if "flow_shape" not in app:
        skipped.append(("fix", "flow-shape-unknown"))
        return None
    gates: Set[str] = set(ids.FIX_REQUIRED_PROOF_GATES)
    for step in f.steps:
        if step.passed:
            gates.update(_STEP_GATES.get(step.name, ()))
    if transformation is not None:
        return _transformation_candidate(ev, transformation, app, gates, terms, families, skipped)
    if ev.descriptor.family not in ids.FIX_OPERATOR_CLASSES[str(operator)]:
        skipped.append(("fix", "operator-class-mismatch"))
        return None
    params = abstract_params(str(operator), raw_params)
    op_pre, op_neg = FIX_OPERATOR_CONSTRAINTS.get(str(operator), ((), ()))
    try:  # an operator may declare its own constraints
        from pyspector.fix import registry as registry_mod

        reg = registry_mod.default_registry()
        if str(operator) in reg:
            op_obj = reg.get(str(operator))
            op_pre = tuple(p for p in getattr(op_obj, "preconditions", op_pre) if p in ids.PRECONDITION_SET) or op_pre
            op_neg = tuple(n for n in getattr(op_obj, "negative_constraints", op_neg)
                           if n in ids.NEGATIVE_CONSTRAINT_SET) or op_neg
    except Exception:
        pass
    pre, neg = _descriptor_constraints(ev, exploit=False)
    recipe: Dict[str, Any] = {
        "schema_version": ids.SCHEMA_VERSION, "kind": "fix", "applicability": app, "operator": operator,
        "preconditions": sorted(set(pre) | set(op_pre)), "negative_constraints": sorted(set(neg) | set(op_neg)),
        "proof": sorted(gates), "maturity": "guidance",
    }
    if params:
        recipe["params"] = params
    # parameter names belong to the operator's public schema; words the operator's own generated code shares
    # with them (e.g. a helper docstring saying "status") are not repository terms
    finished = _finish(ev, recipe, terms, skipped, families, extra_allowed=sorted(params))
    if finished is None:
        return None
    event = _event_base(ev, finished, matched=True, attempted=True, fix_materialized=True, fix_proven=True)
    return _candidate(ev, finished, {}, [event])


def _gap_recipe(ev: RunEvidence, gap: CapabilityGap, families: Set[str], public: Sequence[str]) -> Tuple[Optional[Dict[str, Any]], str]:
    d = ev.descriptor
    if gap.type not in ids.DETECTION_CAPABILITY_SET:
        return None, "capability-not-allowlisted"
    if not gap.callee or not is_public_module(gap.callee, public):
        return None, "callee-not-public"
    structural = ids.STRUCTURAL_PREDICATES_BY_CAPABILITY[gap.type]
    predicates: List[Dict[str, Any]] = []
    for pred in gap.predicates:
        if isinstance(pred, Mapping) and pred.get("type") in ids.DETECTION_PREDICATES:
            clean = {"type": pred["type"]}
            if pred.get("module"):
                clean["module"] = pred["module"]
            if clean not in predicates:
                predicates.append(clean)
    if not any(p["type"] in structural for p in predicates):
        return None, "no-structural-predicate"
    cap: Dict[str, Any] = {"type": gap.type, "callee": gap.callee}
    if gap.call_shape in ids.CALL_SHAPES:
        cap["call_shape"] = gap.call_shape
    if gap.type == "sink":
        if gap.argument_index is not None:
            cap["argument_index"] = gap.argument_index
        elif gap.argument_keyword:
            cap["argument_keyword"] = gap.argument_keyword
        elif gap.receiver:
            cap["receiver"] = True
        if gap.triggers_on in ids.SINK_TRIGGERS:
            cap["triggers_on"] = gap.triggers_on
        if gap.rule_id:
            cap["rule_id"] = gap.rule_id
    elif gap.type == "sanitizer" and gap.transforms_to in ids.SANITIZER_ORIGINS:
        cap["transforms_to"] = gap.transforms_to
    elif gap.type == "propagator":
        cap["from_argument"], cap["to"] = gap.from_argument, gap.to
    elif gap.type == "guard":
        cap["guard_kind"] = gap.guard_kind
    names = {p["type"] for p in predicates}
    if "exact-callee" not in names:
        predicates.append({"type": "exact-callee"})
    slot = {"argument_index": "argument-position", "argument_keyword": "keyword-argument", "receiver": "receiver-tainted"}
    for key, pred_name in slot.items():
        if cap.get(key) is not None and cap.get(key) is not False and pred_name not in names:
            predicates.append({"type": pred_name})
    sink_family = gap.sink_family if gap.sink_family in families else (d.sink_family if d.sink_family in families else d.family)
    app: Dict[str, Any] = {"class": d.family, "sink_family": sink_family}
    if gap.type == "source":
        kind = d.source.kind if d.source is not None else "unknown"
        if kind not in ids.HTTP_SOURCE_KIND_NAMES:
            return None, "source-kind-not-request-driven"
        app["source_kind"] = kind
    recipe: Dict[str, Any] = {"schema_version": ids.SCHEMA_VERSION, "kind": "detection", "applicability": app,
                              "capability": cap, "predicates": predicates, "maturity": "guidance"}
    return recipe, ""


def _detection_candidates(ev: RunEvidence, terms: Sequence[str], families: Set[str], public: Sequence[str],
                          skipped: List[Tuple[str, str]]) -> List[Candidate]:
    out: List[Candidate] = []
    proven = (ev.verification is not None and ev.verification.outcome == "verified" and not ev.verification.proof_errors()) \
        or (ev.fix is not None and ev.fix.outcome == "proven" and not ev.fix.proof_errors())
    for gap in ev.gaps:
        if not proven:
            skipped.append(("detection", "no-runtime-evidence"))
            continue
        if ev.descriptor.family not in ids.RECIPE_CLASS_SET:
            skipped.append(("detection", "family-not-a-recipe-class"))
            continue
        recipe, why = _gap_recipe(ev, gap, families, public)
        if recipe is None:
            skipped.append(("detection", why))
            continue
        finished = _finish(ev, recipe, terms, skipped, families, extra_allowed=[gap.callee or ""])
        if finished is None:
            continue
        event = _event_base(ev, finished, matched=True, detected=True)
        out.append(_candidate(ev, finished, {}, [event]))
    return out


def _candidate(ev: RunEvidence, recipe: Dict[str, Any], roles: Dict[str, str], events: List[OutcomeEvent]) -> Candidate:
    shape = ev.repository_shape or "unknown-shape"
    return Candidate(recipe=recipe, kind=str(recipe["kind"]), observations=1, shape_counts={shape: 1},
                     derived_from=[ev.repository] if ev.repository else [], operator_roles=dict(roles), events=events)


# --------------------------------------------------------------------------------------------
# public entry points
# --------------------------------------------------------------------------------------------

def anonymize_run(ev: RunEvidence, *, public_modules: Sequence[str] = ()) -> AnonymizeResult:
    """Candidates (exploit, fix, detection) derivable from one run; never raises on odd evidence."""
    result = AnonymizeResult()
    families = _catalog_sink_families()
    terms = private_terms_of(ev)
    for build in (_exploit_candidate, _fix_candidate):
        if build is _exploit_candidate and ev.verification is None:
            continue
        if build is _fix_candidate and ev.fix is None:
            continue
        cand = build(ev, terms, families, result.skipped)  # type: ignore[operator]
        if cand is not None:
            result.candidates.append(cand)
    result.candidates.extend(_detection_candidates(ev, terms, families, public_modules, result.skipped))
    return result


def _core_key(c: Candidate) -> str:
    r = c.recipe
    if c.kind == "exploit":
        core: Any = [sorted(r.get("operators", [])), r.get("oracle_family"), r.get("payload_family")]
    elif c.kind == "fix":
        core = [r.get("operator"), r.get("params") or {}]
        if r.get("transformation"):
            core.append(r["transformation"])
    else:
        core = [r.get("capability"), sorted(json.dumps(p, sort_keys=True) for p in r.get("predicates", []))]
    return json.dumps(core, sort_keys=True)


def _merge(group: List[Candidate]) -> Candidate:
    first = group[0]
    if len(group) == 1:
        return first
    recipe = {k: v for k, v in first.recipe.items() if k not in ("id", "preconditions", "negative_constraints",
                                                                  "controls", "proof")}

    def inter(name: str) -> List[str]:
        sets = [set(c.recipe.get(name) or []) for c in group]
        return sorted(set.intersection(*sets))

    pre = inter("preconditions")
    neg = inter("negative_constraints") or ["flow-shape-unknown"]
    if first.kind == "exploit":
        recipe["controls"] = sorted(set(inter("controls")) | set(ids.EXPLOIT_REQUIRED_CONTROLS))
        recipe["preconditions"] = pre or ["source-is-request-driven"]
        recipe["negative_constraints"] = neg
    elif first.kind == "fix":
        recipe["proof"] = sorted(set(inter("proof")) | set(ids.FIX_REQUIRED_PROOF_GATES))
        recipe["preconditions"] = pre or list(FIX_OPERATOR_CONSTRAINTS.get(str(first.recipe.get("operator")), ((), ()))[0])
        recipe["negative_constraints"] = neg
    else:
        if pre:
            recipe["preconditions"] = pre
        if inter("negative_constraints"):
            recipe["negative_constraints"] = inter("negative_constraints")
    merged = with_id(recipe)
    roles: Dict[str, str] = {}
    shapes: Dict[str, int] = {}
    derived: Set[str] = set()
    events: List[OutcomeEvent] = []
    for c in group:
        for op, role in c.operator_roles.items():
            if _ROLE_RANK[role] >= _ROLE_RANK.get(roles.get(op, "native"), 0):
                roles[op] = role
        for shape, n in c.shape_counts.items():
            shapes[shape] = shapes.get(shape, 0) + n
        derived.update(c.derived_from)
        for e in c.events:
            events.append(OutcomeEvent(**{**e.__dict__, "recipe_id": merged["id"]}))
    return Candidate(recipe=merged, kind=first.kind, observations=sum(c.observations for c in group),
                     shape_counts=dict(sorted(shapes.items())), derived_from=sorted(derived), operator_roles=roles,
                     events=events)


def cluster_candidates(candidates: Iterable[Candidate]) -> List[Candidate]:
    """Merge (anti-unify) independent observations of the same signature + operator/capability content.

    The result is sorted by ``(kind, signature, id)``; observation and repository-shape counts are
    summed, ``derived_from`` unioned and the recipe content generalised (intersection of constraints)."""
    groups: Dict[Tuple[str, str, str], List[Candidate]] = {}
    for cand in candidates:
        groups.setdefault((cand.kind, cand.signature, _core_key(cand)), []).append(cand)
    merged = [_merge(groups[k]) for k in sorted(groups)]
    return sorted(merged, key=lambda c: (c.kind, c.signature, c.id))


def anonymize_runs(runs: Iterable[RunEvidence], *, public_modules: Sequence[str] = ()) -> AnonymizeResult:
    """:func:`anonymize_run` over many runs, then :func:`cluster_candidates` over the output."""
    total = AnonymizeResult()
    collected: List[Candidate] = []
    for ev in runs:
        one = anonymize_run(ev, public_modules=public_modules)
        collected.extend(one.candidates)
        total.skipped.extend(one.skipped)
    total.candidates = cluster_candidates(collected)
    return total
