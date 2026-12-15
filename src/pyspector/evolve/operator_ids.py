"""Closed vocabularies and operator allowlists shared by every recipe producer and consumer.

Recipes are *data* that select and parameterise compiled, allowlisted operators; nothing in a recipe
is ever executed.  This module is the single source of truth for every name a recipe may use:

* exploit operators (``verify.recipes_runtime``), fix operators (``fix.operators``) and detection
  capabilities (``evolve.corpus.compile_detection_fragment``);
* the kinds of transformation an inert guidance fix recipe may name (``fix.transformations``);
* payload families, oracle families, proof controls / gates;
* entry shapes, flow shapes, source kinds (reused from :mod:`pyspector.findings.model`);
* the semantic precondition and negative-constraint vocabularies understood by ``evolve.matching``;
* the detection predicate vocabulary.

Invariants:

* Every collection is a tuple (ordered, deterministic) with unique members; ``frozenset`` views are
  provided for membership tests.  Extending a vocabulary is a code change that needs human review -
  recipe data can never add a name.
* An operator id is kebab-case.  Fix operator ids equal the ids registered by ``pyspector.fix.operators``.
* Exploit operators are grouped in categories; a recipe may use at most one operator per category
  (except categories listed in :data:`MULTI_VALUE_CATEGORIES`).

Python 3.9 compatible.
"""
from __future__ import annotations

from typing import Dict, FrozenSet, Tuple

from pyspector.findings.model import (
    CAUSAL_FAMILIES,
    FLOW_SHAPES,
    HTTP_SOURCE_KINDS,
    SOURCE_KINDS,
    SUPPORTED_FRAMEWORKS,
)
from pyspector.verify.models import ORACLE_KINDS

# --------------------------------------------------------------------------------------------
# Recipe kinds / maturity
# --------------------------------------------------------------------------------------------

SCHEMA_VERSION = 2
RECIPE_KINDS: Tuple[str, ...] = ("detection", "exploit", "fix")
#: Lifecycle, ordered by trust (``quarantined`` is outside the order: it disables a recipe).
MATURITIES: Tuple[str, ...] = ("guidance", "candidate", "stable", "quarantined")
MATURITY_RANK: Dict[str, int] = {"guidance": 0, "candidate": 1, "stable": 2}

# --------------------------------------------------------------------------------------------
# Exploit operators
# --------------------------------------------------------------------------------------------

EXPLOIT_OPERATORS: Tuple[str, ...] = (
    "use-native-route",
    "resolve-route-from-entry",
    "infer-required-siblings-from-schema",
    "infer-fixed-guard-values",
    "mint-session-from-discovered-auth-endpoints",
    "move-entry-to-query",
    "move-entry-to-body",
    "move-entry-to-path",
    "move-entry-to-header",
    "encode-as-json",
    "encode-as-form",
    "encode-as-multipart",
    "encode-as-base64",
    "select-payload-family",
    "select-oracle-family",
)

#: operator -> category.  At most one operator per category per recipe (see MULTI_VALUE_CATEGORIES).
EXPLOIT_OPERATOR_CATEGORIES: Dict[str, str] = {
    "use-native-route": "route",
    "resolve-route-from-entry": "route",
    "infer-required-siblings-from-schema": "siblings",
    "infer-fixed-guard-values": "siblings",
    "mint-session-from-discovered-auth-endpoints": "auth",
    "move-entry-to-query": "entry",
    "move-entry-to-body": "entry",
    "move-entry-to-path": "entry",
    "move-entry-to-header": "entry",
    "encode-as-json": "encoding",
    "encode-as-form": "encoding",
    "encode-as-multipart": "encoding",
    "encode-as-base64": "encoding",
    "select-payload-family": "payload",
    "select-oracle-family": "oracle",
}
#: Categories whose operators are complementary rather than alternatives.
MULTI_VALUE_CATEGORIES: FrozenSet[str] = frozenset({"siblings"})

# --------------------------------------------------------------------------------------------
# Fix operators
# --------------------------------------------------------------------------------------------

FIX_OPERATORS: Tuple[str, ...] = (
    "shell-free-argument-execution",
    "fixed-template-with-context",
    "safe-parse-instead-of-eval",
    "parameterized-sql-query",
    "orm-field-allowlist",
    "canonical-root-confinement",
    "ssrf-destination-policy",
    "redirect-destination-policy",
    "context-aware-escaping",
    "normalize-log-crlf",
    "dynamic-attribute-allowlist",
    "framework-password-hashing",
    "safe-deserialization",
    "import-allowlist",
    "safe-format-values",
    "xml-entity-hardening",
    "mass-assignment-allowlist",
)

#: fix operator -> the vulnerability classes (``findings.model.CAUSAL_FAMILIES``) it can address.
FIX_OPERATOR_CLASSES: Dict[str, Tuple[str, ...]] = {
    "shell-free-argument-execution": ("command-injection",),
    "fixed-template-with-context": ("ssti",),
    "safe-parse-instead-of-eval": ("code-injection",),
    "parameterized-sql-query": ("sql-injection",),
    "orm-field-allowlist": ("orm-injection",),
    "canonical-root-confinement": ("path-traversal", "file-operation", "symlink", "cookie-file"),
    "ssrf-destination-policy": ("ssrf",),
    "redirect-destination-policy": ("open-redirect",),
    "context-aware-escaping": ("xss",),
    "normalize-log-crlf": ("log-injection",),
    "xml-entity-hardening": ("xxe",),
    "dynamic-attribute-allowlist": ("dynamic-attribute",),
    "framework-password-hashing": ("plaintext-password",),
    "safe-deserialization": ("deserialization",),
    "import-allowlist": ("dynamic-import",),
    "safe-format-values": ("unsafe-format",),
    "mass-assignment-allowlist": ("mass-assignment",),
}

#: Kinds of transformation of a proven model-written fix that no allowlisted operator reproduces
#: (``pyspector.fix.transformations``).  A fix recipe naming one instead of an operator is an inert guidance
#: abstraction: nothing can execute it, whatever its evidence.
FIX_TRANSFORMATIONS: Tuple[str, ...] = (
    "argument-list-without-shell",
    "shell-quoted-argument",
    "shell-positional-argument",
    "resolved-path-confined-to-base",
    "bound-query-parameters",
    "destination-allowlist",
    "resolved-address-check",
)

#: transformation -> the vulnerability classes it was observed to fix.
FIX_TRANSFORMATION_CLASSES: Dict[str, Tuple[str, ...]] = {
    "argument-list-without-shell": ("command-injection",),
    "shell-quoted-argument": ("command-injection",),
    "shell-positional-argument": ("command-injection",),
    "resolved-path-confined-to-base": ("path-traversal",),
    "bound-query-parameters": ("sql-injection",),
    "destination-allowlist": ("ssrf",),
    "resolved-address-check": ("ssrf",),
}

# --------------------------------------------------------------------------------------------
# Detection capabilities
# --------------------------------------------------------------------------------------------

DETECTION_CAPABILITIES: Tuple[str, ...] = ("source", "sink", "propagator", "sanitizer", "guard")

#: Capabilities that have a representation in the Rust ruleset (``[[taint_source]]`` ...).
COMPILABLE_CAPABILITIES: Tuple[str, ...] = ("source", "sink", "sanitizer")

CALL_SHAPES: Tuple[str, ...] = ("function", "method")
#: Taint origins a sanitizer may transform to (``None`` = fully clears taint).
SANITIZER_ORIGINS: Tuple[str, ...] = ("ShellSanitized", "HtmlSanitized", "SqlSanitized")
#: ``triggers_on`` values of the Rust taint engine.
SINK_TRIGGERS: Tuple[str, ...] = ("all", "shell_injectable", "sql_injectable", "html_injectable", "injectable_only")
GUARD_KINDS: Tuple[str, ...] = (
    "allowlist-membership",
    "canonical-prefix-check",
    "type-check",
    "regex-fullmatch",
    "literal-equality",
    "destination-policy-check",
    "scheme-check",
)

#: Structural predicates of detection recipes.  ``exact-callee`` is a normalised-equality name match
#: and is NEVER sufficient alone: every compilable capability must also state a structural predicate
#: of its own type (:data:`STRUCTURAL_PREDICATES_BY_CAPABILITY`).
DETECTION_PREDICATES: Tuple[str, ...] = (
    "exact-callee",
    "argument-position",
    "keyword-argument",
    "receiver-tainted",
    "module-imported",
    "returns-request-value",
    "call-result-is-tainted",
    "return-value-is-sanitized",
    "argument-flows-to-return",
    "argument-flows-to-receiver",
    "dominates-sink",
    "negated-branch-exits",
)
STRUCTURAL_PREDICATES_BY_CAPABILITY: Dict[str, Tuple[str, ...]] = {
    "source": ("returns-request-value", "call-result-is-tainted", "module-imported"),
    "sink": ("argument-position", "keyword-argument", "receiver-tainted"),
    "sanitizer": ("return-value-is-sanitized", "module-imported"),
    "propagator": ("argument-flows-to-return", "argument-flows-to-receiver"),
    "guard": ("dominates-sink", "negated-branch-exits"),
}

# --------------------------------------------------------------------------------------------
# Families / shapes
# --------------------------------------------------------------------------------------------

#: Vulnerability classes a recipe applies to (same as the finding families that have a verifier).
RECIPE_CLASSES: Tuple[str, ...] = tuple(CAUSAL_FAMILIES)

#: Payload families an exploit recipe may select (the *family* of payload, never a concrete payload).
EXPLOIT_PAYLOAD_FAMILIES: Tuple[str, ...] = ("native",) + tuple(CAUSAL_FAMILIES)
#: Oracle families an exploit recipe may select (``verify.models.ORACLE_KINDS`` plus the native choice).
EXPLOIT_ORACLE_FAMILIES: Tuple[str, ...] = ("native",) + tuple(ORACLE_KINDS)

#: How the attacker-controlled value enters the handler.
ENTRY_SHAPES: Tuple[str, ...] = (
    "query-field",
    "form-field",
    "json-field",
    "json-body",
    "multipart-field",
    "path-field",
    "header-field",
    "cookie-field",
    "raw-body",
)
FLOW_SHAPE_NAMES: Tuple[str, ...] = tuple(FLOW_SHAPES)
#: Recipe source kinds: every finding source kind plus the ``http`` wildcard (any ``http-*`` kind).
RECIPE_SOURCE_KINDS: Tuple[str, ...] = ("http",) + tuple(SOURCE_KINDS)
RECIPE_FRAMEWORKS: Tuple[str, ...] = tuple(SUPPORTED_FRAMEWORKS)
HTTP_SOURCE_KIND_NAMES: Tuple[str, ...] = tuple(HTTP_SOURCE_KINDS)

# --------------------------------------------------------------------------------------------
# Proof gates / controls
# --------------------------------------------------------------------------------------------

#: Controls of an exploit recipe (``controls``).  Every exploit recipe must carry
#: :data:`EXPLOIT_REQUIRED_CONTROLS`: no recipe may weaken the native causal proof.
EXPLOIT_CONTROLS: Tuple[str, ...] = (
    "planned-sink-marker",
    "oracle-observed",
    "negative-control",
    "legitimate-control",
    "missing-target-control",
    "uncalled-marker-control",
    "non-matching-callback-control",
)
EXPLOIT_REQUIRED_CONTROLS: Tuple[str, ...] = ("planned-sink-marker", "oracle-observed", "negative-control")

#: Proof gates of a fix recipe (``proof``); they map onto ``fix.models.PROOF_SANDWICH_STEPS``.
FIX_PROOF_GATES: Tuple[str, ...] = (
    "exploit-reproduced-before",
    "source-parses",
    "existing-tests-pass",
    "original-exploit-blocked",
    "benign-control-preserved",
    "negative-control-preserved",
    "restore-reproduces-exploit",
)
FIX_REQUIRED_PROOF_GATES: Tuple[str, ...] = ("original-exploit-blocked", "benign-control-preserved")

# --------------------------------------------------------------------------------------------
# Preconditions / negative constraints
# --------------------------------------------------------------------------------------------

#: Preconditions ``evolve.matching`` evaluates from the :class:`FindingDescriptor` alone.
DESCRIPTOR_PRECONDITIONS: Tuple[str, ...] = (
    "argument-is-directly-tainted",
    "source-is-request-driven",
    "route-resolved",
    "route-methods-known",
    "authentication-not-required",
    "handler-has-required-siblings",
    "tainted-input-named",
    "sink-argument-positional",
    "sink-argument-keyword",
    "sink-receiver-is-tainted",
    "framework-detected",
    "sink-call-resolved",
)
#: Preconditions only the operator can check against the code (deferred: a recipe that carries one is
#: materialised only when the consuming operator confirms it).
DEFERRED_PRECONDITIONS: Tuple[str, ...] = (
    "route-contract-expects-scalar",
    "constant-command-skeleton",
    "argument-is-sole-dynamic-part",
    "existing-fallback-in-scope",
    "base-directory-in-scope",
    "parameters-bindable",
    "allowlist-derivable-from-code",
    "target-binding-unique",
    "tests-discoverable",
    "value-type-inferable",
    "template-is-constant",
    "query-skeleton-is-constant",
    "import-table-derivable",
    "hash-api-available",
)
PRECONDITIONS: Tuple[str, ...] = DESCRIPTOR_PRECONDITIONS + DEFERRED_PRECONDITIONS

#: Negative constraints evaluated from the descriptor: the recipe does NOT apply when one holds.
DESCRIPTOR_NEGATIVE_CONSTRAINTS: Tuple[str, ...] = (
    "authentication-required",
    "source-is-cli-or-env",
    "flow-is-wrapper-call",
    "flow-is-container-element",
    "flow-shape-unknown",
    "route-unresolved",
    "framework-unknown",
)
DEFERRED_NEGATIVE_CONSTRAINTS: Tuple[str, ...] = (
    "argument-is-sanitized",
    "argument-is-constant-guarded",
    "value-is-allowlisted",
    "existing-validation-present",
    "argument-type-coerced",
    "guard-dominates-sink",
    "sink-in-dead-code",
    "shell-metacharacters-already-quoted",
)
NEGATIVE_CONSTRAINTS: Tuple[str, ...] = DESCRIPTOR_NEGATIVE_CONSTRAINTS + DEFERRED_NEGATIVE_CONSTRAINTS

# --------------------------------------------------------------------------------------------
# Statistics vocabulary
# --------------------------------------------------------------------------------------------

#: Why a matched recipe was rejected (``stats.rejected`` keys).
REJECTION_REASONS: Tuple[str, ...] = (
    "precondition",
    "negative-constraint",
    "ambiguous-target",
    "parse",
    "build",
    "proof",
    "benign-control",
    "tests-failed",
    "unsupported",
)

# --------------------------------------------------------------------------------------------
# frozenset views
# --------------------------------------------------------------------------------------------

EXPLOIT_OPERATOR_SET: FrozenSet[str] = frozenset(EXPLOIT_OPERATORS)
FIX_OPERATOR_SET: FrozenSet[str] = frozenset(FIX_OPERATORS)
FIX_TRANSFORMATION_SET: FrozenSet[str] = frozenset(FIX_TRANSFORMATIONS)
DETECTION_CAPABILITY_SET: FrozenSet[str] = frozenset(DETECTION_CAPABILITIES)
RECIPE_CLASS_SET: FrozenSet[str] = frozenset(RECIPE_CLASSES)
PAYLOAD_FAMILY_SET: FrozenSet[str] = frozenset(EXPLOIT_PAYLOAD_FAMILIES)
ORACLE_FAMILY_SET: FrozenSet[str] = frozenset(EXPLOIT_ORACLE_FAMILIES)
ENTRY_SHAPE_SET: FrozenSet[str] = frozenset(ENTRY_SHAPES)
FLOW_SHAPE_SET: FrozenSet[str] = frozenset(FLOW_SHAPE_NAMES)
PRECONDITION_SET: FrozenSet[str] = frozenset(PRECONDITIONS)
NEGATIVE_CONSTRAINT_SET: FrozenSet[str] = frozenset(NEGATIVE_CONSTRAINTS)


def exploit_operator_category(operator: str) -> str:
    """Category of an exploit operator (``KeyError`` for a name outside the allowlist)."""
    return EXPLOIT_OPERATOR_CATEGORIES[operator]


def is_exploit_operator(name: object) -> bool:
    return isinstance(name, str) and name in EXPLOIT_OPERATOR_SET


def is_fix_operator(name: object) -> bool:
    return isinstance(name, str) and name in FIX_OPERATOR_SET


def is_fix_transformation(name: object) -> bool:
    return isinstance(name, str) and name in FIX_TRANSFORMATION_SET
