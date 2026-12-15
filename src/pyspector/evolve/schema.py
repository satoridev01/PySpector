"""Recipe schema v2 validation (detection | exploit | fix).

Two cooperating layers, both deterministic and offline:

1. a hand-written validator (:func:`semantic_errors`) that knows every cross-field rule: allowlisted
   operators, operator/class compatibility, closed precondition and negative-constraint vocabularies,
   required proof gates, detection predicate consistency, outcome-counter consistency and the canonical
   id; a fix recipe names an operator, or instead a closed-vocabulary ``transformation`` that keeps it
   inert guidance forever (:func:`is_transformation_fix`);
2. the JSON Schemas shipped in ``pyspector/schemas/recipe-{detection,exploit,fix}-v2.schema.json``
   (:func:`structural_errors`, via ``jsonschema``) which pin the shape of the document.

:func:`validate` returns the merged, de-duplicated, sorted list of error strings (empty = valid).

Invariants:

* Only ``schema_version == 2`` recipes can ever be *executable*.  Version 1 (and absent/unknown)
  versions are readable as **guidance only** (:func:`schema_status`); they are never validated as v2
  and never execute, whatever their ``maturity`` claims.
* Operator ids are matched against the closed allowlists of :mod:`pyspector.evolve.operator_ids`;
  recipe data can never introduce a new operator, capability, control or vocabulary entry.
* Unknown fields are rejected (the recipe is a closed, public, aggregate-only document).
* Passing validation is necessary, not sufficient, for execution: maturity is computed by
  :mod:`pyspector.evolve.governance`, never read from the JSON.

Python 3.9 compatible.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from pyspector.evolve import operator_ids as ids
from pyspector.evolve.canonical import canonical_id

try:  # jsonschema is a declared dependency, but validation must degrade gracefully without it
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover - exercised only in stripped environments
    jsonschema = None  # type: ignore

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
SCHEMA_FILES = {
    "detection": "recipe-detection-v2.schema.json",
    "exploit": "recipe-exploit-v2.schema.json",
    "fix": "recipe-fix-v2.schema.json",
}

TOKEN_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
SINK_FAMILY_RE = TOKEN_RE
PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
PARAM_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
CALLEE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,7}$")
ID_RE = re.compile(r"^[0-9a-f]{16}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
MAX_CALLEE = 96
MAX_LIST = 16

#: Version classification of a document.
STATUS_V2 = "v2"
STATUS_GUIDANCE_ONLY = "guidance-only"

APPLICABILITY_FIELDS = ("class", "sink_family", "source_kind", "entry_shape", "flow_shape", "framework")
GATE_FIELDS = ("peer_reviewed", "review_sha256", "positive_fixtures", "negative_fixtures", "holdout_passed")
EVIDENCE_FIELDS = (
    "events",
    "positive_passes",
    "negative_passes",
    "holdout_positive_passes",
    "independent_repositories",
)
QUARANTINE_FIELDS = ("reasons", "events")

COMMON_STAT_COUNTERS = ("matched", "attempted", "timed_out", "independent_shapes", "regressions", "false_matches")
KIND_STAT_COUNTERS = {
    "exploit": ("sink_reached", "oracle_verified", "accelerated"),
    "fix": ("fix_materialized", "fix_proven"),
    "detection": ("detected",),
}
STAT_FLOATS = ("duration_s", "docker_minutes")

COMMON_KEYS = (
    "schema_version", "kind", "id", "applicability", "maturity", "gates", "stats", "evidence", "quarantine",
    "preconditions", "negative_constraints",
)
KIND_KEYS = {
    "exploit": ("operators", "payload_family", "oracle_family", "controls"),
    "fix": ("operator", "params", "proof", "transformation"),
    "detection": ("capability", "predicates"),
}
#: Maturities an inert transformation fix recipe may claim: nothing can execute it.
INERT_MATURITIES = ("guidance", "quarantined")

CAPABILITY_FIELDS = {
    "source": ("type", "callee", "call_shape"),
    "sink": ("type", "callee", "call_shape", "argument_index", "argument_keyword", "receiver", "triggers_on", "rule_id"),
    "sanitizer": ("type", "callee", "call_shape", "transforms_to"),
    "propagator": ("type", "callee", "call_shape", "from_argument", "to"),
    "guard": ("type", "callee", "call_shape", "guard_kind"),
}

__all__ = [
    "SCHEMA_DIR", "SCHEMA_FILES", "STATUS_V2", "STATUS_GUIDANCE_ONLY",
    "schema_status", "is_v2", "validate", "is_valid", "semantic_errors", "structural_errors",
    "load_schema", "allowed_keys", "is_transformation_fix", "INERT_MATURITIES",
]


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


_SAFE_ECHO_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,47}$")
_HEXISH_RE = re.compile(r"[0-9a-f]{8,}")


def _short(value: Any) -> str:
    """Error-message rendering of a rejected value.  Only vocabulary-looking strings and plain numbers are
    echoed; anything else is described by type and length, so a validation error can never carry a
    URL, path, payload or secret that ended up in a malformed recipe."""
    if isinstance(value, str):
        safe = _SAFE_ECHO_RE.match(value) is not None and _HEXISH_RE.search(value) is None
        return repr(value) if safe else "<str len=%d>" % len(value)
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    return "<%s>" % type(value).__name__


def allowed_keys(kind: str) -> Tuple[str, ...]:
    """Every top-level key a recipe of ``kind`` may carry."""
    return COMMON_KEYS + KIND_KEYS.get(kind, ())


def schema_status(recipe: Mapping[str, Any]) -> str:
    """``"v2"`` for a schema-v2 document, otherwise ``"guidance-only"`` (v1, absent or unknown version).

    A guidance-only document is readable as inert hints and can never execute."""
    return STATUS_V2 if _is_int(recipe.get("schema_version")) and recipe.get("schema_version") == ids.SCHEMA_VERSION else STATUS_GUIDANCE_ONLY


def is_v2(recipe: Mapping[str, Any]) -> bool:
    return schema_status(recipe) == STATUS_V2


@functools.lru_cache(maxsize=None)
def _schema_text(kind: str) -> str:
    return (SCHEMA_DIR / SCHEMA_FILES[kind]).read_text(encoding="utf-8")


def load_schema(kind: str) -> Dict[str, Any]:
    """The JSON Schema document of ``kind`` (a fresh copy)."""
    if kind not in SCHEMA_FILES:
        raise ValueError("unknown recipe kind: %r" % (kind,))
    return json.loads(_schema_text(kind))


@functools.lru_cache(maxsize=None)
def _validator(kind: str) -> Any:
    schema = json.loads(_schema_text(kind))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def _catalog_family(rule_id: str) -> Optional[str]:
    try:
        from pyspector.findings import catalog

        entry = catalog.load_catalog().get(rule_id)
        return entry.family if entry is not None else None
    except Exception:  # pragma: no cover - a missing catalog must not make validation crash
        return None


# --------------------------------------------------------------------------------------------
# hand-written validation
# --------------------------------------------------------------------------------------------

def _closed_object(value: Any, name: str, fields: Sequence[str], errors: List[str]) -> Optional[Mapping[str, Any]]:
    if not isinstance(value, Mapping):
        errors.append("%s must be an object" % name)
        return None
    unknown = sorted(str(k) for k in value if k not in fields)
    if unknown:
        errors.append("%s has unknown fields: %s" % (name, ", ".join(unknown)))
    return value


def _vocab_list(value: Any, name: str, vocab: Sequence[str], errors: List[str], *, required: bool = False,
                min_items: int = 0) -> List[str]:
    """Validate a unique list drawn from a closed vocabulary; returns the valid string members."""
    if value is None:
        if required:
            errors.append("%s is required" % name)
        return []
    if not isinstance(value, list):
        errors.append("%s must be a list" % name)
        return []
    out: List[str] = []
    seen = set()
    for item in value:
        if not isinstance(item, str) or item not in vocab:
            errors.append("%s: %s is not in the allowed vocabulary" % (name, _short(item)))
            continue
        if item in seen:
            errors.append("%s: duplicate entry %s" % (name, item))
            continue
        seen.add(item)
        out.append(item)
    if len(value) > MAX_LIST:
        errors.append("%s has more than %d entries" % (name, MAX_LIST))
    if len(value) < min_items:
        errors.append("%s requires at least %d entr%s" % (name, min_items, "y" if min_items == 1 else "ies"))
    return out


def _check_applicability(recipe: Mapping[str, Any], kind: str, errors: List[str]) -> None:
    app = _closed_object(recipe.get("applicability"), "applicability", APPLICABILITY_FIELDS, errors)
    if app is None:
        return
    cls = app.get("class")
    if cls is None:
        errors.append("applicability.class is required")
    elif cls not in ids.RECIPE_CLASS_SET:
        errors.append("applicability.class: %s is not an allowed class" % _short(cls))
    sink_family = app.get("sink_family")
    if sink_family is None:
        errors.append("applicability.sink_family is required")
    elif not (isinstance(sink_family, str) and len(sink_family) <= 48 and SINK_FAMILY_RE.match(sink_family)):
        errors.append("applicability.sink_family must be a kebab-case family name")
    enum_fields = (
        ("source_kind", ids.RECIPE_SOURCE_KINDS),
        ("entry_shape", ids.ENTRY_SHAPES),
        ("flow_shape", ids.FLOW_SHAPE_NAMES),
        ("framework", ids.RECIPE_FRAMEWORKS),
    )
    for name, vocab in enum_fields:
        value = app.get(name)
        if value is not None and value not in vocab:
            errors.append("applicability.%s: %s is not allowed" % (name, _short(value)))
    required: Tuple[str, ...] = ()
    if kind == "exploit":
        required = ("source_kind", "entry_shape", "flow_shape")
    elif kind == "detection":
        cap = recipe.get("capability")
        if isinstance(cap, Mapping) and cap.get("type") == "source":
            required = ("source_kind",)
    for name in required:
        if app.get(name) is None:
            errors.append("applicability.%s is required for %s recipes" % (name, kind))


def _check_gates(recipe: Mapping[str, Any], errors: List[str]) -> None:
    gates = recipe.get("gates")
    if gates is None:
        return
    gates = _closed_object(gates, "gates", GATE_FIELDS, errors)
    if gates is None:
        return
    for name in ("peer_reviewed", "holdout_passed"):
        if name in gates and not isinstance(gates[name], bool):
            errors.append("gates.%s must be a boolean" % name)
    for name in ("positive_fixtures", "negative_fixtures"):
        if name in gates and not (_is_int(gates[name]) and gates[name] >= 0):
            errors.append("gates.%s must be a non-negative integer" % name)
    sha = gates.get("review_sha256")
    if sha is not None and not (isinstance(sha, str) and SHA256_RE.match(sha)):
        errors.append("gates.review_sha256 must be null or 64 lowercase hex characters")
    if gates.get("peer_reviewed") is True and sha is None:
        errors.append("gates.peer_reviewed requires gates.review_sha256 (the attestation binding)")


def _check_stats(recipe: Mapping[str, Any], kind: str, errors: List[str]) -> None:
    stats = recipe.get("stats")
    if stats is None:
        return
    counters = COMMON_STAT_COUNTERS + KIND_STAT_COUNTERS.get(kind, ())
    fields = counters + STAT_FLOATS + ("rejected",)
    stats = _closed_object(stats, "stats", fields, errors)
    if stats is None:
        return
    for name in counters:
        if name in stats and not (_is_int(stats[name]) and stats[name] >= 0):
            errors.append("stats.%s must be a non-negative integer" % name)
    for name in STAT_FLOATS:
        if name in stats and not (_is_number(stats[name]) and stats[name] >= 0):
            errors.append("stats.%s must be a non-negative number" % name)
    rejected = stats.get("rejected")
    if rejected is not None:
        rej = _closed_object(rejected, "stats.rejected", ids.REJECTION_REASONS, errors)
        if rej is not None:
            for key, count in rej.items():
                if not (_is_int(count) and count >= 0):
                    errors.append("stats.rejected.%s must be a non-negative integer" % key)
    if any(e.startswith("stats.") and "must be" in e for e in errors):
        return

    def g(name: str) -> int:
        return int(stats.get(name, 0))

    if kind == "exploit":
        if not (g("oracle_verified") <= g("sink_reached") <= g("attempted")
                and g("accelerated") <= g("oracle_verified")):
            errors.append("stats: exploit counters are inconsistent (accelerated <= oracle_verified <= sink_reached <= attempted)")
    elif kind == "fix":
        if not g("fix_proven") <= g("fix_materialized") <= g("attempted"):
            errors.append("stats: fix counters are inconsistent (fix_proven <= fix_materialized <= attempted)")
    elif kind == "detection":
        if not g("detected") <= g("matched"):
            errors.append("stats: detection counters are inconsistent (detected <= matched)")
    if g("timed_out") > g("attempted"):
        errors.append("stats: timed_out cannot exceed attempted")


def _check_evidence_and_quarantine(recipe: Mapping[str, Any], errors: List[str]) -> None:
    evidence = recipe.get("evidence")
    if evidence is not None:
        ev = _closed_object(evidence, "evidence", EVIDENCE_FIELDS, errors)
        if ev is not None:
            for key, value in ev.items():
                if not (_is_int(value) and value >= 0):
                    errors.append("evidence.%s must be a non-negative integer" % key)
    quarantine = recipe.get("quarantine")
    if quarantine is not None:
        q = _closed_object(quarantine, "quarantine", QUARANTINE_FIELDS, errors)
        if q is not None:
            reasons = q.get("reasons")
            if not (isinstance(reasons, list) and reasons and len(reasons) <= MAX_LIST
                    and all(isinstance(r, str) and TOKEN_RE.match(r) for r in reasons)):
                errors.append("quarantine.reasons must be a non-empty list of reason codes")
            if "events" in q and not (_is_int(q["events"]) and q["events"] >= 0):
                errors.append("quarantine.events must be a non-negative integer")


def _check_exploit(recipe: Mapping[str, Any], errors: List[str]) -> None:
    operators = recipe.get("operators")
    clean: List[str] = []
    if not isinstance(operators, list):
        errors.append("operators must be a list of allowlisted exploit operator ids")
    else:
        categories: Dict[str, str] = {}
        for op in operators:
            if not isinstance(op, str) or op not in ids.EXPLOIT_OPERATOR_SET:
                errors.append("operators: %s is not an allowlisted exploit operator" % _short(op))
                continue
            if op in clean:
                errors.append("operators: duplicate operator %s" % op)
                continue
            clean.append(op)
            cat = ids.EXPLOIT_OPERATOR_CATEGORIES[op]
            if cat in categories and cat not in ids.MULTI_VALUE_CATEGORIES:
                errors.append("operators: %s and %s are alternatives of the same category (%s)" % (categories[cat], op, cat))
            categories.setdefault(cat, op)
        if not operators:
            errors.append("operators requires at least one allowlisted operator")
        if len(operators) > MAX_LIST:
            errors.append("operators has more than %d entries" % MAX_LIST)
    payload = recipe.get("payload_family")
    if payload is not None and payload not in ids.PAYLOAD_FAMILY_SET:
        errors.append("payload_family: %s is not an allowed payload family" % _short(payload))
    oracle = recipe.get("oracle_family")
    if oracle is not None and oracle not in ids.ORACLE_FAMILY_SET:
        errors.append("oracle_family: %s is not an allowed oracle family" % _short(oracle))
    if payload is not None and "select-payload-family" not in clean:
        errors.append("payload_family requires the select-payload-family operator")
    if payload is None and "select-payload-family" in clean:
        errors.append("select-payload-family requires payload_family")
    if oracle is not None and "select-oracle-family" not in clean:
        errors.append("oracle_family requires the select-oracle-family operator")
    if oracle is None and "select-oracle-family" in clean:
        errors.append("select-oracle-family requires oracle_family")
    controls = _vocab_list(recipe.get("controls"), "controls", ids.EXPLOIT_CONTROLS, errors, required=True)
    for needed in ids.EXPLOIT_REQUIRED_CONTROLS:
        if recipe.get("controls") is not None and isinstance(recipe.get("controls"), list) and needed not in controls:
            errors.append("controls must include %s (a recipe cannot weaken the causal proof)" % needed)


def _check_params(params: Any, errors: List[str]) -> None:
    if params is None:
        return
    if not isinstance(params, Mapping):
        errors.append("params must be an object")
        return
    if len(params) > 16:
        errors.append("params has more than 16 entries")
    for key, value in params.items():
        if not (isinstance(key, str) and PARAM_NAME_RE.match(key)):
            errors.append("params: invalid parameter name %s" % _short(key))
            continue
        items = value if isinstance(value, list) else [value]
        if isinstance(value, list) and len(value) > MAX_LIST:
            errors.append("params.%s has more than %d entries" % (key, MAX_LIST))
        for item in items:
            if isinstance(item, bool):
                continue
            if _is_int(item):
                if not -1000 <= item <= 1000:
                    errors.append("params.%s: integer out of range" % key)
            elif isinstance(item, str):
                if not PARAM_TOKEN_RE.match(item):
                    errors.append("params.%s: only short lowercase tokens are allowed as string values" % key)
            else:
                errors.append("params.%s: unsupported value type" % key)


def is_transformation_fix(recipe: Mapping[str, Any]) -> bool:
    """A fix recipe that names a kind of transformation instead of an operator: inert guidance, never executable."""
    return recipe.get("kind") == "fix" and "transformation" in recipe and recipe.get("operator") is None


def _check_fix(recipe: Mapping[str, Any], errors: List[str]) -> None:
    app = recipe.get("applicability")
    cls = app.get("class") if isinstance(app, Mapping) else None
    if is_transformation_fix(recipe):
        # the abstraction of a proven model-written change: no operator exists to run it, so it carries no
        # parameters and can only ever be guidance (or quarantined)
        transformation = recipe.get("transformation")
        if not ids.is_fix_transformation(transformation):
            errors.append("transformation: %s is not an allowed transformation" % _short(transformation))
        elif cls in ids.RECIPE_CLASS_SET and cls not in ids.FIX_TRANSFORMATION_CLASSES[str(transformation)]:
            errors.append("transformation %s does not fix class %s" % (transformation, cls))
        if "params" in recipe:
            errors.append("params require an operator (a transformation recipe has none)")
        if recipe.get("maturity") not in INERT_MATURITIES:
            errors.append("a transformation recipe is inert: maturity must be guidance (or quarantined)")
    else:
        operator = recipe.get("operator")
        if "transformation" in recipe:
            errors.append("a fix recipe names either an operator or a transformation, not both")
        if not isinstance(operator, str) or operator not in ids.FIX_OPERATOR_SET:
            errors.append("operator: %s is not an allowlisted fix operator" % _short(operator))
        elif cls in ids.RECIPE_CLASS_SET and cls not in ids.FIX_OPERATOR_CLASSES[operator]:
            errors.append("operator %s cannot fix class %s" % (operator, cls))
    _check_params(recipe.get("params"), errors)
    proof = _vocab_list(recipe.get("proof"), "proof", ids.FIX_PROOF_GATES, errors, required=True)
    if isinstance(recipe.get("proof"), list):
        for needed in ids.FIX_REQUIRED_PROOF_GATES:
            if needed not in proof:
                errors.append("proof must include %s (a fix cannot weaken the proof sandwich)" % needed)
    if not recipe.get("preconditions"):
        errors.append("fix recipes require at least one precondition")
    if not recipe.get("negative_constraints"):
        errors.append("fix recipes require at least one negative constraint")


def _check_detection(recipe: Mapping[str, Any], errors: List[str]) -> None:
    cap = recipe.get("capability")
    if not isinstance(cap, Mapping):
        errors.append("capability must be an object")
        return
    ctype = cap.get("type")
    if ctype not in ids.DETECTION_CAPABILITY_SET:
        errors.append("capability.type: %s is not an allowed capability" % _short(ctype))
        return
    _closed_object(cap, "capability", CAPABILITY_FIELDS[str(ctype)], errors)
    callee = cap.get("callee")
    if callee is None:
        if ctype != "guard":
            errors.append("capability.callee is required for %s capabilities" % ctype)
    elif not (isinstance(callee, str) and len(callee) <= MAX_CALLEE and CALLEE_RE.match(callee)):
        errors.append("capability.callee must be a dotted identifier")
    shape = cap.get("call_shape")
    if shape is not None and shape not in ids.CALL_SHAPES:
        errors.append("capability.call_shape: %s is not allowed" % _short(shape))
    if ctype == "sink":
        slots = [n for n, present in (
            ("argument_index", cap.get("argument_index") is not None),
            ("argument_keyword", cap.get("argument_keyword") is not None),
            ("receiver", cap.get("receiver") is True),
        ) if present]
        if len(slots) != 1:
            errors.append("sink capabilities name exactly one of argument_index, argument_keyword, receiver")
        idx = cap.get("argument_index")
        if idx is not None and not (_is_int(idx) and 0 <= idx <= 15):
            errors.append("capability.argument_index must be an integer in 0..15")
        kw = cap.get("argument_keyword")
        if kw is not None and not (isinstance(kw, str) and PARAM_NAME_RE.match(kw)):
            errors.append("capability.argument_keyword must be a lowercase identifier")
        if "receiver" in cap and not isinstance(cap["receiver"], bool):
            errors.append("capability.receiver must be a boolean")
        trig = cap.get("triggers_on")
        if trig is not None and trig not in ids.SINK_TRIGGERS:
            errors.append("capability.triggers_on: %s is not allowed" % _short(trig))
        rule_id = cap.get("rule_id")
        app = recipe.get("applicability")
        cls = app.get("class") if isinstance(app, Mapping) else None
        if not (isinstance(rule_id, str) and RULE_ID_RE.match(rule_id)):
            errors.append("sink capabilities require capability.rule_id (the existing rule the sink reports as)")
        elif cls in ids.RECIPE_CLASS_SET:
            family = _catalog_family(rule_id)
            if family is None:
                errors.append("capability.rule_id is not a catalogued rule")
            elif family != cls:
                errors.append("capability.rule_id belongs to a different vulnerability class")
    elif ctype == "sanitizer":
        if "transforms_to" in cap and cap["transforms_to"] is not None and cap["transforms_to"] not in ids.SANITIZER_ORIGINS:
            errors.append("capability.transforms_to: %s is not allowed" % _short(cap["transforms_to"]))
    elif ctype == "propagator":
        fa = cap.get("from_argument")
        if not (_is_int(fa) and 0 <= fa <= 15):
            errors.append("propagator capabilities require from_argument in 0..15")
        if cap.get("to") not in ("return", "receiver"):
            errors.append("propagator capabilities require to = return | receiver")
    elif ctype == "guard":
        if cap.get("guard_kind") not in ids.GUARD_KINDS:
            errors.append("guard capabilities require an allowed guard_kind")

    predicates = recipe.get("predicates")
    if not isinstance(predicates, list) or not predicates:
        errors.append("predicates must be a non-empty list of structural predicates")
        return
    if len(predicates) > MAX_LIST:
        errors.append("predicates has more than %d entries" % MAX_LIST)
    types: List[str] = []
    for pred in predicates:
        if not isinstance(pred, Mapping):
            errors.append("predicates: every predicate must be an object")
            continue
        unknown = sorted(str(k) for k in pred if k not in ("type", "module"))
        if unknown:
            errors.append("predicates: unknown fields: %s" % ", ".join(unknown))
        ptype = pred.get("type")
        if ptype not in ids.DETECTION_PREDICATES:
            errors.append("predicates: %s is not an allowed predicate" % _short(ptype))
            continue
        types.append(str(ptype))
        module = pred.get("module")
        if ptype == "module-imported":
            if not (isinstance(module, str) and len(module) <= MAX_CALLEE and CALLEE_RE.match(module)):
                errors.append("predicates: module-imported requires a dotted module identifier")
        elif module is not None:
            errors.append("predicates: only module-imported takes a module")
        if ptype == "exact-callee" and callee is None:
            errors.append("predicates: exact-callee requires capability.callee")
        if ptype == "argument-position" and cap.get("argument_index") is None:
            errors.append("predicates: argument-position requires capability.argument_index")
        if ptype == "keyword-argument" and cap.get("argument_keyword") is None:
            errors.append("predicates: keyword-argument requires capability.argument_keyword")
        if ptype == "receiver-tainted" and cap.get("receiver") is not True:
            errors.append("predicates: receiver-tainted requires capability.receiver = true")
    structural = ids.STRUCTURAL_PREDICATES_BY_CAPABILITY[str(ctype)]
    if not any(t in structural for t in types):
        errors.append(
            "a %s capability must state a structural predicate (%s); an API name alone is never enough"
            % (ctype, ", ".join(structural))
        )
    if ctype == "sink":
        slot_pred = {
            "argument_index": "argument-position", "argument_keyword": "keyword-argument", "receiver": "receiver-tainted",
        }
        for slot, pred_name in slot_pred.items():
            present = cap.get(slot) is True if slot == "receiver" else cap.get(slot) is not None
            if present and pred_name not in types:
                errors.append("sink capability states %s but predicates lack %s" % (slot, pred_name))


def semantic_errors(recipe: Any) -> List[str]:
    """Hand-written validation of a **schema-v2** recipe (see module docstring).  Never raises."""
    if not isinstance(recipe, Mapping):
        return ["a recipe must be a JSON object"]
    errors: List[str] = []
    if schema_status(recipe) != STATUS_V2:
        return ["schema_version must be %d (other versions are guidance only and cannot execute)" % ids.SCHEMA_VERSION]
    kind = recipe.get("kind")
    if kind not in ids.RECIPE_KINDS:
        return ["kind must be one of: %s" % ", ".join(ids.RECIPE_KINDS)]
    unknown = sorted(str(k) for k in recipe if k not in allowed_keys(str(kind)))
    if unknown:
        errors.append("unknown fields: %s" % ", ".join(unknown))
    if recipe.get("maturity") not in ids.MATURITIES:
        errors.append("maturity must be one of: %s" % ", ".join(ids.MATURITIES))
    _check_applicability(recipe, str(kind), errors)
    for name, vocab in (("preconditions", ids.PRECONDITIONS), ("negative_constraints", ids.NEGATIVE_CONSTRAINTS)):
        _vocab_list(recipe.get(name), name, vocab, errors)
    if kind == "exploit":
        _check_exploit(recipe, errors)
    elif kind == "fix":
        _check_fix(recipe, errors)
    else:
        _check_detection(recipe, errors)
    _check_gates(recipe, errors)
    _check_stats(recipe, str(kind), errors)
    _check_evidence_and_quarantine(recipe, errors)
    supplied = recipe.get("id")
    if not (isinstance(supplied, str) and ID_RE.match(supplied)):
        errors.append("id must be 16 lowercase hex characters")
    else:
        try:
            expected = canonical_id(recipe)
        except (TypeError, ValueError):
            expected = ""
        if supplied != expected:
            errors.append("id is not canonical; expected %s" % expected)
    return errors


def structural_errors(recipe: Any) -> List[str]:
    """JSON-Schema validation of a schema-v2 recipe (empty when ``jsonschema`` is unavailable)."""
    if jsonschema is None or not isinstance(recipe, Mapping) or schema_status(recipe) != STATUS_V2:
        return []
    kind = recipe.get("kind")
    if kind not in SCHEMA_FILES:
        return []
    try:
        found = sorted(_validator(str(kind)).iter_errors(dict(recipe)), key=lambda e: list(map(str, e.absolute_path)))
    except Exception as exc:  # a non-JSON value inside the recipe
        return ["schema: not representable as JSON (%s)" % type(exc).__name__]
    out = []
    for err in found:
        where = ".".join(str(p) for p in err.absolute_path) or "<root>"
        # never echo err.message: it contains the offending instance
        out.append("schema: %s: violates '%s'" % (where, err.validator))
    return out


def validate(recipe: Any) -> List[str]:
    """All validation errors of ``recipe`` (hand-written + JSON Schema), sorted and de-duplicated.

    A non-v2 document yields exactly one error (it is guidance only).  An empty list means the recipe
    is a well-formed schema-v2 document with a canonical id."""
    errors = semantic_errors(recipe)
    if schema_status(recipe if isinstance(recipe, Mapping) else {}) == STATUS_V2:
        errors = errors + structural_errors(recipe)
    return sorted(set(errors))


def is_valid(recipe: Any) -> bool:
    return not validate(recipe)
