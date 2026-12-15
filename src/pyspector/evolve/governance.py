"""Recipe governance: calculated maturity, promotion gates, quarantine.

**Maturity is calculated, never trusted.**  The ``maturity`` field of a recipe JSON is only a *claim*
(a ceiling): :func:`compute_maturity` recomputes what the evidence supports and the effective maturity
is ``min(claimed, earned)``; a recipe claiming ``stable`` without evidence is demoted.

Lifecycle ``guidance -> candidate -> stable -> quarantined``:

* guidance   - inert hint (never executes);
* candidate  - executes only in trusted evolution/experiment runs;
* stable     - executes everywhere;
* quarantined- disabled; **sticky** - only an explicit release (``EvidenceBundle.release_quarantine``)
  returns it to guidance, and every later promotion needs fresh evidence.

A fix recipe that names a kind of ``transformation`` instead of an operator (the abstraction of a proven
model-written change) never earns more than guidance: no operator exists to execute it.

Gates (all machine-readable in :attr:`MaturityResult.gates`):

========================== ====================================================== =========
gate                       meaning                                                needed for
========================== ====================================================== =========
schema_valid               :func:`pyspector.evolve.schema.validate` is clean      candidate
privacy_clean              :func:`pyspector.evolve.privacy.lint_recipe` is clean  candidate
constraints_present        preconditions and/or negative constraints are stated   candidate
fixtures_present           >= 1 positive and >= 1 negative passing fixture        candidate
peer_review_bound          approved attestation bound to the artifact SHA-256     candidate
positive_proof             at least one causal positive pass (>= 2 for stable)    candidate
independent_shapes         >= 2 structurally different repositories (matching)    stable
holdout_passed             a holdout-partition repository passed                  stable
no_stable_regression       no existing stable recipe regressed                    stable
no_false_match             no false match / regression / unsafe event             all (else quarantine)
========================== ====================================================== =========

Two evidence modes, one function: with an :class:`EvidenceBundle` (or a list of events) the gates are
derived from the private events; with ``evidence=None`` (corpus load time, where raw events do not
exist) they are derived from the recipe's persisted aggregates (``gates``/``stats``), and the peer
review only counts when ``gates.review_sha256`` equals the recipe's canonical SHA-256 - editing a
reviewed recipe therefore silently drops it back to guidance.

Invariants: deterministic; v1/unknown schema versions are guidance-only; a quarantine trigger always
wins over an otherwise sufficient promotion; the recipe's ``id`` is never altered.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from pyspector.evolve import operator_ids as ids
from pyspector.evolve import privacy, schema, stats as stats_mod
from pyspector.evolve.canonical import canonical_sha256
from pyspector.evolve.stats import OutcomeEvent

ATTESTATION_POLICY = "pyspector-recipe-governance"
ATTESTATION_SCHEMA = 1
ATTESTATION_CHECKS = ("applicability", "abstraction", "privacy", "preconditions", "proof_gates")

GATE_NAMES = (
    "schema_valid", "privacy_clean", "constraints_present", "fixtures_present", "peer_review_bound",
    "positive_proof", "independent_shapes", "holdout_passed", "no_stable_regression", "no_false_match",
)
MIN_STABLE_SHAPES = 2
MIN_STABLE_PASSES = 2

#: machine-readable reason codes
R_GUIDANCE_ONLY = "guidance-only-schema"
R_SCHEMA = "schema-invalid"
R_PRIVACY = "privacy-violation"
R_CONSTRAINTS = "constraints-missing"
R_FIXTURES = "fixtures-missing"
R_REVIEW = "peer-review-missing-or-unbound"
R_NO_PROOF = "no-positive-proof"
R_SHAPES = "insufficient-independent-shapes"
R_HOLDOUT = "no-holdout-pass"
R_STABLE_REG = "stable-regression"
R_FALSE_MATCH = "false-match"
R_NEGATIVE = "negative-fixture-matched"
R_UNSAFE = "unsafe-behavior"
R_REGRESSION = "regression"
R_NOT_EARNED = "claimed-maturity-not-earned"
R_STICKY = "quarantine-sticky"
R_RELEASED = "quarantine-released"
R_PENDING = "promotion-pending"
R_INERT = "inert-transformation"     # a fix recipe naming a transformation, not an operator: never executable


def artifact_sha256(recipe: Mapping[str, Any]) -> str:
    """The staged-artifact digest that peer-review attestations bind to (canonical content SHA-256)."""
    return canonical_sha256(recipe)


def repository_partition(repository: str, *, seed: str, holdout_percent: int) -> str:
    """Deterministic ``train``/``holdout`` assignment by *repository* (never by finding)."""
    if not 1 <= holdout_percent <= 99:
        raise ValueError("holdout_percent must be between 1 and 99")
    digest = hashlib.sha256(("%s\0%s" % (seed, repository.casefold())).encode("utf-8")).digest()
    return "holdout" if int.from_bytes(digest[:8], "big") % 100 < holdout_percent else "train"


# --------------------------------------------------------------------------------------------
# Peer-review attestation
# --------------------------------------------------------------------------------------------

def attestation_errors(attestation: Optional[Mapping[str, Any]], recipe_sha256: str) -> List[str]:
    """Why ``attestation`` does not justify promotion of the artifact with ``recipe_sha256``.

    Shape: ``{schema_version: 1, policy: "pyspector-recipe-governance", approved: true,
    recipe_sha256: <artifact sha>, reviewer: {id: <non-empty str>}, checks: {applicability,
    abstraction, privacy, preconditions, proof_gates: true}}``."""
    if not isinstance(attestation, Mapping):
        return ["attestation-missing"]
    errors: List[str] = []
    if attestation.get("schema_version") != ATTESTATION_SCHEMA:
        errors.append("attestation-schema-version")
    if attestation.get("policy") != ATTESTATION_POLICY:
        errors.append("attestation-policy")
    if attestation.get("approved") is not True:
        errors.append("attestation-not-approved")
    if attestation.get("recipe_sha256") != recipe_sha256:
        errors.append("attestation-not-bound-to-artifact")
    reviewer = attestation.get("reviewer")
    if not (isinstance(reviewer, Mapping) and isinstance(reviewer.get("id"), str) and reviewer.get("id")):
        errors.append("attestation-reviewer-missing")
    checks = attestation.get("checks")
    if not isinstance(checks, Mapping) or any(checks.get(name) is not True for name in ATTESTATION_CHECKS):
        errors.append("attestation-checks-incomplete")
    return errors


# --------------------------------------------------------------------------------------------
# Evidence / results
# --------------------------------------------------------------------------------------------

@dataclass
class EvidenceBundle:
    """Private evidence for one recipe (never copied into the public recipe except as aggregates).

    ``positive_fixtures`` / ``negative_fixtures`` count deterministic fixtures that currently pass;
    ``stable_regressions`` lists ids of existing stable recipes that regressed in the corpus regression
    run with this recipe present."""

    events: Sequence[Union[OutcomeEvent, Mapping[str, Any]]] = field(default_factory=list)
    positive_fixtures: int = 0
    negative_fixtures: int = 0
    attestation: Optional[Mapping[str, Any]] = None
    stable_regressions: Sequence[str] = field(default_factory=list)
    release_quarantine: bool = False


@dataclass
class EvidenceSummary:
    events: int = 0
    positive_passes: int = 0
    train_passes: int = 0
    holdout_passes: int = 0
    independent_shapes: int = 0
    independent_repositories: int = 0
    positive_fixtures: int = 0
    negative_fixtures: int = 0
    negative_passes: int = 0
    negative_failures: int = 0
    regressions: int = 0
    false_matches: int = 0
    unsafe: int = 0
    stable_regressions: int = 0

    def to_dict(self) -> Dict[str, int]:
        return dict(self.__dict__)


@dataclass
class MaturityResult:
    recipe_id: str
    kind: str
    claimed: str                  # what the JSON says (a ceiling, never trusted)
    earned: str                   # what the evidence supports
    effective: str                # min(claimed, earned); quarantined overrides
    gates: Dict[str, bool]
    reasons: List[str]
    summary: EvidenceSummary
    recipe_sha256: str = ""
    peer_review_errors: List[str] = field(default_factory=list)

    @property
    def executable(self) -> bool:
        """Whether the recipe may be applied by an engine (candidate or stable; mode decides which)."""
        return self.effective in ("candidate", "stable")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recipe_id": self.recipe_id, "kind": self.kind, "claimed": self.claimed, "earned": self.earned,
            "effective": self.effective, "gates": dict(self.gates), "reasons": list(self.reasons),
            "summary": self.summary.to_dict(), "recipe_sha256": self.recipe_sha256,
            "peer_review_errors": list(self.peer_review_errors),
        }


@dataclass
class PromotionDecision:
    recipe_id: str
    kind: str
    from_maturity: str
    to_maturity: str
    earned_maturity: str
    action: str                   # promote | hold | demote | quarantine | release
    reasons: List[str]
    gates: Dict[str, bool]
    summary: Dict[str, int]
    recipe_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recipe_id": self.recipe_id, "kind": self.kind, "from_maturity": self.from_maturity,
            "to_maturity": self.to_maturity, "earned_maturity": self.earned_maturity, "action": self.action,
            "reasons": list(self.reasons), "gates": dict(self.gates), "summary": dict(self.summary),
            "recipe_sha256": self.recipe_sha256,
        }


# --------------------------------------------------------------------------------------------
# Evidence summaries
# --------------------------------------------------------------------------------------------

def _coerce_bundle(evidence: Any) -> Optional[EvidenceBundle]:
    if evidence is None:
        return None
    if isinstance(evidence, EvidenceBundle):
        return evidence
    if isinstance(evidence, (list, tuple)):
        return EvidenceBundle(events=list(evidence))
    raise TypeError("evidence must be None, an EvidenceBundle or a list of events")


def _summary_from_events(recipe: Mapping[str, Any], bundle: EvidenceBundle) -> EvidenceSummary:
    rid = recipe.get("id")
    relevant = [e for e in stats_mod.collapse_events(bundle.events) if e.recipe_id == rid]
    kind = str(recipe.get("kind"))
    positives = [e for e in relevant if e.label in (None, "positive") and e.passed(kind)]
    train = [e for e in positives if e.partition in (None, "train")]
    train_repos = {e.repository.casefold() for e in relevant if e.repository and e.partition in (None, "train")}
    holdout = [e for e in positives if e.partition == "holdout" and e.repository and e.repository.casefold() not in train_repos]
    negatives = [e for e in relevant if e.label == "negative"]

    def tested(e: OutcomeEvent) -> bool:
        return e.matched or e.attempted or e.rejected is not None or e.sink_reached or e.fix_materialized or e.detected

    negative_tested = [e for e in negatives if tested(e) or e.passed(kind)]
    negative_failures = [e for e in negative_tested if e.passed(kind) or e.published or e.claimed_success()]
    negative_passes = [e for e in negative_tested if e not in negative_failures]
    s = EvidenceSummary()
    s.events = len(relevant)
    s.positive_passes = len(positives)
    s.train_passes = len(train)
    s.holdout_passes = len(holdout)
    s.independent_shapes = stats_mod.independent_shape_count(train + holdout, kind)
    s.independent_repositories = len({e.repository.casefold() for e in positives if e.repository})
    s.positive_fixtures = max(0, int(bundle.positive_fixtures))
    s.negative_fixtures = max(0, int(bundle.negative_fixtures))
    s.negative_passes = len(negative_passes)
    s.negative_failures = len(negative_failures)
    s.regressions = sum(1 for e in relevant if e.is_regression())
    s.unsafe = sum(1 for e in relevant if e.unsafe)
    s.false_matches = sum(1 for e in relevant if e.false_match or (e.reviewed_false_positive and e.claimed_success()))
    s.stable_regressions = len([x for x in bundle.stable_regressions if x])
    return s


def _summary_from_recipe(recipe: Mapping[str, Any]) -> EvidenceSummary:
    """Persisted aggregates as evidence (corpus-load mode)."""
    gates = recipe.get("gates") if isinstance(recipe.get("gates"), Mapping) else {}
    st = recipe.get("stats") if isinstance(recipe.get("stats"), Mapping) else {}
    kind = str(recipe.get("kind"))
    success = {"exploit": "oracle_verified", "fix": "fix_proven", "detection": "detected"}.get(kind, "")
    s = EvidenceSummary()
    passes = int(st.get(success, 0) or 0) if success else 0
    if kind == "exploit":
        passes = min(passes, int(st.get("sink_reached", 0) or 0))
    s.events = int(st.get("attempted", 0) or 0)
    s.positive_passes = passes
    s.train_passes = passes
    s.holdout_passes = 1 if gates.get("holdout_passed") is True else 0
    s.independent_shapes = min(int(st.get("independent_shapes", 0) or 0), passes)
    s.independent_repositories = s.independent_shapes
    s.positive_fixtures = int(gates.get("positive_fixtures", 0) or 0)
    s.negative_fixtures = int(gates.get("negative_fixtures", 0) or 0)
    s.regressions = int(st.get("regressions", 0) or 0)
    s.false_matches = int(st.get("false_matches", 0) or 0)
    return s


# --------------------------------------------------------------------------------------------
# Maturity
# --------------------------------------------------------------------------------------------

def _claimed(recipe: Mapping[str, Any]) -> str:
    value = recipe.get("maturity")
    return value if isinstance(value, str) and value in ids.MATURITIES else "guidance"


def _constraints_present(recipe: Mapping[str, Any]) -> bool:
    if recipe.get("kind") == "detection":
        return bool(recipe.get("predicates"))
    return bool(recipe.get("preconditions")) or bool(recipe.get("negative_constraints"))


def compute_maturity(recipe: Mapping[str, Any], evidence: Any = None) -> MaturityResult:
    """Calculate the maturity of ``recipe`` from evidence (see module docstring).  Never raises on
    malformed input: an invalid recipe is ``quarantined``, a non-v2 one is guidance-only."""
    if not isinstance(recipe, Mapping):
        raise TypeError("recipe must be a mapping")
    claimed = _claimed(recipe)
    kind = str(recipe.get("kind", ""))
    rid = str(recipe.get("id", ""))
    try:
        sha = artifact_sha256(recipe)
    except (TypeError, ValueError):
        sha = ""
    gates: Dict[str, bool] = {name: False for name in GATE_NAMES}
    reasons: List[str] = []

    if schema.schema_status(recipe) != schema.STATUS_V2:
        gates["no_false_match"] = True
        return MaturityResult(rid, kind, claimed, "guidance", "guidance", gates, [R_GUIDANCE_ONLY], EvidenceSummary(), sha)

    bundle = _coerce_bundle(evidence)
    summary = _summary_from_events(recipe, bundle) if bundle is not None else _summary_from_recipe(recipe)

    schema_errors = schema.validate(recipe)
    privacy_violations = privacy.lint_recipe(recipe)
    gates["schema_valid"] = not schema_errors
    gates["privacy_clean"] = not privacy_violations
    gates["constraints_present"] = _constraints_present(recipe)

    # peer review
    review_errors: List[str] = []
    if bundle is not None:
        review_errors = attestation_errors(bundle.attestation, sha)
    else:
        g = recipe.get("gates") if isinstance(recipe.get("gates"), Mapping) else {}
        if g.get("peer_reviewed") is not True:
            review_errors = ["attestation-missing"]
        elif g.get("review_sha256") != sha:
            review_errors = ["attestation-not-bound-to-artifact"]
    gates["peer_review_bound"] = not review_errors
    gates["fixtures_present"] = summary.positive_fixtures >= 1 and summary.negative_fixtures >= 1
    gates["positive_proof"] = summary.positive_passes >= 1
    gates["independent_shapes"] = summary.independent_shapes >= MIN_STABLE_SHAPES and summary.positive_passes >= MIN_STABLE_PASSES
    gates["holdout_passed"] = summary.holdout_passes >= 1
    gates["no_stable_regression"] = summary.stable_regressions == 0
    bad_event = summary.regressions or summary.false_matches or summary.negative_failures or summary.unsafe
    gates["no_false_match"] = not bad_event and summary.stable_regressions == 0

    # quarantine triggers -------------------------------------------------------------------
    quarantine_reasons: List[str] = []
    if schema_errors:
        quarantine_reasons.append(R_SCHEMA)
    if privacy_violations:
        quarantine_reasons.append(R_PRIVACY)
    if summary.false_matches:
        quarantine_reasons.append(R_FALSE_MATCH)
    if summary.negative_failures:
        quarantine_reasons.append(R_NEGATIVE)
    if summary.unsafe:
        quarantine_reasons.append(R_UNSAFE)
    if summary.regressions and not summary.unsafe:
        quarantine_reasons.append(R_REGRESSION)
    if summary.stable_regressions:
        quarantine_reasons.append(R_STABLE_REG)

    previously_quarantined = claimed == "quarantined" or bool(recipe.get("quarantine"))
    released = bool(bundle.release_quarantine) if bundle is not None else False

    if previously_quarantined and released and not quarantine_reasons:
        reasons.append(R_RELEASED)
        return MaturityResult(rid, kind, claimed, "guidance", "guidance", gates, reasons, summary, sha, review_errors)
    if quarantine_reasons:
        return MaturityResult(rid, kind, claimed, "quarantined", "quarantined", gates, quarantine_reasons, summary, sha, review_errors)
    if previously_quarantined:
        return MaturityResult(rid, kind, claimed, "quarantined", "quarantined", gates, [R_STICKY], summary, sha, review_errors)

    # earned level --------------------------------------------------------------------------
    candidate_gates = ("schema_valid", "privacy_clean", "constraints_present", "fixtures_present",
                       "peer_review_bound", "positive_proof", "no_false_match")
    candidate_ok = all(gates[g] for g in candidate_gates)
    stable_ok = candidate_ok and gates["independent_shapes"] and gates["holdout_passed"] and gates["no_stable_regression"]
    earned = "stable" if stable_ok else "candidate" if candidate_ok else "guidance"
    if not candidate_ok:
        if not gates["constraints_present"]:
            reasons.append(R_CONSTRAINTS)
        if not gates["fixtures_present"]:
            reasons.append(R_FIXTURES)
        if not gates["peer_review_bound"]:
            reasons.append(R_REVIEW)
        if not gates["positive_proof"]:
            reasons.append(R_NO_PROOF)
    elif not stable_ok:
        if not gates["independent_shapes"]:
            reasons.append(R_SHAPES)
        if not gates["holdout_passed"]:
            reasons.append(R_HOLDOUT)
    if schema.is_transformation_fix(recipe):
        # the abstraction of a proven model-written change names no operator: whatever evidence it gathers, nothing
        # can execute it, so it never earns more than guidance
        earned = "guidance"
        reasons.append(R_INERT)

    claimed_rank = ids.MATURITY_RANK.get(claimed, 0)
    earned_rank = ids.MATURITY_RANK[earned]
    effective = claimed if claimed_rank <= earned_rank else earned
    if claimed_rank > earned_rank:
        reasons.append(R_NOT_EARNED)
    elif claimed_rank < earned_rank:
        reasons.append(R_PENDING)
    return MaturityResult(rid, kind, claimed, earned, effective, gates, sorted(set(reasons)), summary, sha, review_errors)


def effective_maturity(recipe: Mapping[str, Any], evidence: Any = None) -> str:
    """``compute_maturity(...).effective`` - the level an engine must honour for this recipe."""
    return compute_maturity(recipe, evidence).effective


# --------------------------------------------------------------------------------------------
# Promotion
# --------------------------------------------------------------------------------------------

def evaluate_promotion(recipe: Mapping[str, Any], evidence: Any = None) -> PromotionDecision:
    """Decide the next lifecycle step for ``recipe`` given private ``evidence``.

    Promotion moves one level at a time (guidance -> candidate -> stable); demotion and quarantine move
    directly.  ``reasons`` are machine-readable codes."""
    result = compute_maturity(recipe, evidence)
    current = result.claimed
    if schema.schema_status(recipe) != schema.STATUS_V2:
        current = "guidance"
    rank = ids.MATURITY_RANK
    reasons = list(result.reasons)
    if result.earned == "quarantined":
        if current == "quarantined":
            action, target = "hold", "quarantined"
        else:
            action, target = "quarantine", "quarantined"
    elif current == "quarantined":
        if R_RELEASED in reasons:
            action, target = "release", "guidance"
        else:
            action, target = "hold", "quarantined"
    elif rank[result.earned] > rank[current]:
        action = "promote"
        target = "candidate" if current == "guidance" else "stable"
    elif rank[result.earned] < rank[current]:
        action, target = "demote", result.earned
    else:
        action, target = "hold", current
    return PromotionDecision(
        recipe_id=result.recipe_id, kind=result.kind, from_maturity=current, to_maturity=target,
        earned_maturity=result.earned, action=action, reasons=reasons, gates=dict(result.gates),
        summary=result.summary.to_dict(), recipe_sha256=result.recipe_sha256,
    )


def updated_recipe(recipe: Mapping[str, Any], evidence: Any, decision: Optional[PromotionDecision] = None) -> Dict[str, Any]:
    """The recipe with engine-owned fields refreshed from ``evidence`` and ``decision``.

    Only ``maturity``, ``gates``, ``stats``, ``evidence`` and ``quarantine`` change (the semantic
    content and the canonical ``id`` are untouched).  Only aggregates are written; repository names,
    shapes and transcripts never reach the result.  Raises ``ValueError`` when the result would not
    validate.  Counters use per-counter maxima, so re-evaluating the same full event log is idempotent."""
    bundle = _coerce_bundle(evidence) or EvidenceBundle()
    decision = decision or evaluate_promotion(recipe, bundle)
    out = copy.deepcopy(dict(recipe))
    kind = str(recipe.get("kind"))
    rid = recipe.get("id")
    agg = stats_mod.aggregate(bundle.events, collapse=True).get(str(rid))
    if agg is None:
        agg = stats_mod.RecipeStats(kind=kind)
    agg.kind = kind
    agg.independent_shapes = stats_mod.independent_shape_count(
        [e for e in stats_mod.collapse_events(bundle.events) if e.recipe_id == rid], kind)
    out["stats"] = stats_mod.max_stats(recipe.get("stats") if isinstance(recipe.get("stats"), Mapping) else None, agg)
    prior_gates = recipe.get("gates") if isinstance(recipe.get("gates"), Mapping) else {}
    summary = decision.summary
    review_ok = decision.gates.get("peer_review_bound", False) and bundle.attestation is not None
    out["gates"] = {
        "peer_reviewed": bool(review_ok),
        "review_sha256": decision.recipe_sha256 if review_ok else None,
        "positive_fixtures": max(int(prior_gates.get("positive_fixtures", 0) or 0), int(summary.get("positive_fixtures", 0))),
        "negative_fixtures": max(int(prior_gates.get("negative_fixtures", 0) or 0), int(summary.get("negative_fixtures", 0))),
        "holdout_passed": bool(prior_gates.get("holdout_passed") and decision.action not in ("demote", "quarantine"))
        or bool(summary.get("holdout_passes", 0)),
    }
    out["evidence"] = {
        "events": int(summary.get("events", 0)),
        "positive_passes": int(summary.get("positive_passes", 0)),
        "negative_passes": int(summary.get("negative_passes", 0)),
        "holdout_positive_passes": int(summary.get("holdout_passes", 0)),
        "independent_repositories": int(summary.get("independent_repositories", 0)),
    }
    out["maturity"] = decision.to_maturity
    if decision.to_maturity == "quarantined":
        reasons = [r for r in decision.reasons if schema.TOKEN_RE.match(r)] or [R_STICKY]
        out["quarantine"] = {"reasons": sorted(set(reasons)), "events": int(summary.get("events", 0))}
    else:
        out.pop("quarantine", None)
    if R_SCHEMA not in decision.reasons:
        errors = schema.validate(out)
        if errors:
            raise ValueError("updated recipe is invalid: %s" % "; ".join(errors[:3]))
    return out
