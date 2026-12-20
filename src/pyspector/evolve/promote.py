"""The recipe lifecycle driver: stage -> review -> evaluate -> promote (and quarantine / demote).

Flow (every step is a separate, individually testable function)::

    candidates --stage_candidates--> StagedSet (private staging dir, live corpus untouched)
    StagedSet  --peer_review.review--> ReviewReport + attestation (bound to the staged artifact SHA)
    StagedSet  --evaluate--> per-recipe PromotionDecision (maturity is CALCULATED by governance)
    StagedSet  --promote(attestation)--> corpus.save_recipe + corpus.write_manifest

Invariants

* ``stage_candidates`` never touches the live corpus; the staging directory must be outside it.
  Private provenance (derived-from repositories, repository-shape counts) is written only to
  ``<staging>/private/provenance.json`` (mode 0600), never beside a recipe.
* ``promote`` refuses everything that is not approved: the attestation must verify against the exact
  staged recipes (SHA, signature when a key exists, base manifest not stale), every recipe is
  re-validated (schema + privacy + canonical id) and the whole batch is all-or-nothing (files are
  restored if anything fails midway).
* The written ``maturity`` is the governance result, never the claim in the staged JSON; promotion
  moves one level at a time; quarantined recipes stay quarantined (sticky) unless fresh evidence
  explicitly releases them; stable promotion needs >= 2 independent repository shapes, a
  repository-level holdout pass and a regression check that reports no regression of existing stable
  recipes (``regression_check`` hook; a failing hook refuses the promotion).
* ``quarantine``/``demote`` only ever reduce trust; they return a ``demotion`` attestation so the
  change can be published like any other recipe change.
* Nothing here pushes; publishing is :mod:`pyspector.evolve.gitpush`.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from pyspector.evolve import attestation as att_mod
from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import governance, operator_ids as ids, peer_review, privacy, schema
from pyspector.evolve.anonymize import Candidate
from pyspector.evolve.canonical import dump_recipe, has_canonical_id

STAGED_FILE = "staged.json"
ATTESTATION_FILE = "attestation.json"
REVIEW_FILE = "review.json"
PROVENANCE_FILE = "private/provenance.json"
CORPUS_VERSION_KEY = "corpus_version"

RegressionCheck = Callable[[Sequence[Mapping[str, Any]], "corpus_mod.Corpus"], Sequence[str]]

__all__ = [
    "PromotionError", "PromotionRefused", "StagedSet", "Evaluation", "PromoteResult", "DemotionResult",
    "stage_candidates", "evaluate", "promote", "quarantine", "demote", "live_recipes", "corpus_manifest_digest",
    "read_corpus_version", "write_manifest_preserving_version",
]


class PromotionError(Exception):
    """A promotion step could not be carried out (bad input, failing regression hook ...)."""


class PromotionRefused(PromotionError):
    """The promotion was refused; ``reasons`` are machine-readable codes."""

    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = list(reasons)
        super().__init__("promotion refused: %s" % ", ".join(self.reasons[:8]))


# --------------------------------------------------------------------------------------------
# manifest helpers
# --------------------------------------------------------------------------------------------

def _read_manifest(corpus_dir: Union[str, Path]) -> Optional[Dict[str, Any]]:
    path = Path(corpus_dir) / corpus_mod.MANIFEST_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def corpus_manifest_digest(corpus_dir: Union[str, Path]) -> str:
    """:func:`attestation.manifest_digest` of the manifest currently on disk (empty index when absent)."""
    return att_mod.manifest_digest(_read_manifest(corpus_dir))


def read_corpus_version(corpus_dir: Union[str, Path]) -> Optional[str]:
    manifest = _read_manifest(corpus_dir)
    value = manifest.get(CORPUS_VERSION_KEY) if manifest else None
    return value if isinstance(value, str) else None


def write_manifest_preserving_version(corpus_dir: Union[str, Path]) -> Path:
    """``corpus.write_manifest`` that keeps the manifest's ``corpus_version`` (which only publishing bumps)."""
    version = read_corpus_version(corpus_dir)
    path = corpus_mod.write_manifest(corpus_dir)
    if version is not None:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest[CORPUS_VERSION_KEY] = version
        corpus_mod._atomic_write(path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return path


def live_recipes(corpus_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """Every parseable recipe currently in the corpus (any kind), sorted by id."""
    return [item.recipe for item in sorted(corpus_mod.load_corpus(corpus_dir).all(), key=lambda r: r.id)]


# --------------------------------------------------------------------------------------------
# staging
# --------------------------------------------------------------------------------------------

@dataclass
class StagedSet:
    """A reviewable batch of candidate recipes in a private staging directory."""

    staging_dir: Path
    recipes: List[Dict[str, Any]] = field(default_factory=list)
    base_manifest_sha256: str = att_mod.EMPTY_MANIFEST_SHA256
    rejected: List[Dict[str, str]] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)

    @property
    def ids(self) -> List[str]:
        return [str(r["id"]) for r in self.recipes]

    @property
    def artifact_sha256(self) -> str:
        return att_mod.artifact_digest(self.recipes)

    @property
    def attestation_path(self) -> Path:
        return self.staging_dir / ATTESTATION_FILE

    def recipe_file(self, recipe: Mapping[str, Any]) -> Path:
        return self.staging_dir / "recipes" / str(recipe["kind"]) / ("%s.json" % recipe["id"])

    def save(self) -> None:
        for recipe in self.recipes:
            _write_private(self.recipe_file(recipe), dump_recipe(recipe))
        meta = {"schema_version": 1, "base_manifest_sha256": self.base_manifest_sha256,
                "recipes": {str(r["id"]): str(r["kind"]) for r in self.recipes}, "rejected": self.rejected}
        _write_private(self.staging_dir / STAGED_FILE, json.dumps(meta, indent=2, sort_keys=True) + "\n")
        _write_private(self.staging_dir / PROVENANCE_FILE, json.dumps(self.provenance, indent=2, sort_keys=True) + "\n")

    @classmethod
    def load(cls, staging_dir: Union[str, Path]) -> "StagedSet":
        root = Path(staging_dir)
        try:
            meta = json.loads((root / STAGED_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise PromotionError("not a staging directory (staged.json is missing or unreadable)")
        recipes: List[Dict[str, Any]] = []
        for rid, kind in sorted((meta.get("recipes") or {}).items()):
            path = root / "recipes" / str(kind) / ("%s.json" % rid)
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise PromotionError("staged recipe %s is missing or unreadable" % rid)
            if not isinstance(data, dict) or data.get("id") != rid:
                raise PromotionError("staged recipe %s does not match its file name" % rid)
            recipes.append(data)
        try:
            provenance = json.loads((root / PROVENANCE_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            provenance = {}
        return cls(root, recipes, str(meta.get("base_manifest_sha256", att_mod.EMPTY_MANIFEST_SHA256)),
                   list(meta.get("rejected") or []), provenance if isinstance(provenance, dict) else {})


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _inside(inner: Path, outer: Path) -> bool:
    try:
        inner.resolve().relative_to(outer.resolve())
        return True
    except ValueError:
        return False


def stage_candidates(
    corpus_dir: Union[str, Path],
    candidates: Iterable[Union[Candidate, Mapping[str, Any]]],
    staging_dir: Optional[Union[str, Path]] = None,
) -> StagedSet:
    """Stage ``candidates`` (:class:`Candidate` objects or plain recipes) for review.

    Invalid or non-private recipes, recipes whose id is quarantined in the live corpus, and duplicates
    are recorded in ``StagedSet.rejected`` (id/index + reason code) and not staged.  The live corpus is
    only read.  ``staging_dir`` must be empty/new and outside the corpus (default: a fresh temp dir)."""
    corpus_path = Path(corpus_dir)
    if staging_dir is None:
        staging = Path(tempfile.mkdtemp(prefix="pyspector-stage-"))
    else:
        staging = Path(staging_dir)
        if _inside(staging, corpus_path) or _inside(corpus_path, staging):
            raise PromotionError("the staging directory must be outside the corpus (and not contain it)")
        if staging.exists() and any(staging.iterdir()):
            raise PromotionError("the staging directory is not empty")
        staging.mkdir(parents=True, exist_ok=True)
    live = corpus_mod.load_corpus(corpus_path)
    staged = StagedSet(staging, base_manifest_sha256=corpus_manifest_digest(corpus_path))
    seen: Dict[str, Dict[str, Any]] = {}
    provenance: Dict[str, Any] = {}
    for index, item in enumerate(candidates):
        recipe = dict(item.recipe) if isinstance(item, Candidate) else dict(item)
        label = str(recipe.get("id") or "#%d" % index)
        label = label if schema.ID_RE.match(label) else "#%d" % index
        errors = schema.validate(recipe)
        if errors:
            staged.rejected.append({"id": label, "reason": "schema-invalid"})
            continue
        if privacy.lint_recipe(recipe):
            staged.rejected.append({"id": label, "reason": "privacy-violation"})
            continue
        existing = live.find(str(recipe["id"]))
        if existing is not None and existing.effective_maturity == "quarantined":
            staged.rejected.append({"id": label, "reason": "quarantined-in-corpus"})
            continue
        if label in seen:
            staged.rejected.append({"id": label, "reason": "duplicate"})
            continue
        seen[label] = recipe
        if isinstance(item, Candidate):
            provenance[label] = item.to_private_dict()
    staged.recipes = [seen[k] for k in sorted(seen)]
    staged.provenance = provenance
    staged.save()
    return staged


# --------------------------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------------------------

@dataclass
class Evaluation:
    decisions: Dict[str, governance.PromotionDecision] = field(default_factory=dict)
    recipes: Dict[str, Dict[str, Any]] = field(default_factory=dict)      # updated (to be written) recipes
    attestation_ok: bool = False
    attestation_reasons: List[str] = field(default_factory=list)
    stable_regressions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"decisions": {k: v.to_dict() for k, v in sorted(self.decisions.items())},
                "attestation_ok": self.attestation_ok, "attestation_reasons": list(self.attestation_reasons),
                "stable_regressions": list(self.stable_regressions)}


def evaluate(
    staged: StagedSet,
    evidence: Any = None,
    *,
    attestation: Optional[Mapping[str, Any]] = None,
    corpus_dir: Optional[Union[str, Path]] = None,
    regression_check: Optional[RegressionCheck] = None,
    fixture_counts: Optional[Mapping[str, Tuple[int, int]]] = None,
    require_signature: Optional[bool] = None,
) -> Evaluation:
    """Per-recipe promotion decisions for ``staged`` (calculated by :func:`governance.evaluate_promotion`).

    ``evidence`` may be a :class:`~pyspector.evolve.peer_review.ReviewEvidence`, a governance
    ``EvidenceBundle``, a mapping or a list of events.  Fixture counts come from the verified
    attestation (what the review's runner observed); ``fixture_counts`` is only consulted when no
    attestation is given.  An attestation that does not verify (tampered, stale, unsigned ...) simply
    leaves the peer-review gate unmet.  When any recipe would reach ``stable`` and ``regression_check``
    is given it is called as ``check(recipes, live_corpus)`` and must return the ids of existing stable
    recipes that regressed (empty = none)."""
    ev = peer_review.coerce_evidence(evidence)
    live = corpus_mod.load_corpus(corpus_dir) if corpus_dir is not None else None
    result = Evaluation()
    counts: Dict[str, Tuple[int, int]] = dict(fixture_counts or {})
    verified = False
    if attestation is not None:
        base = corpus_manifest_digest(corpus_dir) if corpus_dir is not None else staged.base_manifest_sha256
        verification = att_mod.verify_attestation(attestation, staged.recipes, require_signature,
                                                  base_manifest_sha256=base, kind="promotion")
        verified = verification.ok
        result.attestation_reasons = list(verification.reasons)
        if verified:
            counts = att_mod.fixture_counts(attestation)
    result.attestation_ok = verified

    def run(regressions: Sequence[str]) -> None:
        result.decisions.clear()
        result.recipes.clear()
        for recipe in staged.recipes:
            rid = str(recipe["id"])
            existing = live.find(rid) if live is not None else None
            base_recipe = copy.deepcopy(existing.recipe) if existing is not None else copy.deepcopy(recipe)
            pos, neg = counts.get(rid, (0, 0))
            bundle = governance.EvidenceBundle(
                events=ev.events_for(rid), positive_fixtures=pos, negative_fixtures=neg,
                attestation=att_mod.recipe_attestation(attestation, recipe) if verified and attestation else None,
                stable_regressions=list(ev.stable_regressions) + list(regressions),
                release_quarantine=("*" in ev.release_quarantine or rid in ev.release_quarantine))
            decision = governance.evaluate_promotion(base_recipe, bundle)
            result.decisions[rid] = decision
            result.recipes[rid] = governance.updated_recipe(base_recipe, bundle, decision)

    run([])
    wants_stable = any(d.to_maturity == "stable" for d in result.decisions.values())
    if wants_stable and regression_check is not None:
        try:
            regressions = [str(x) for x in regression_check(list(staged.recipes), live or corpus_mod.Corpus(staged.staging_dir / "no-corpus"))
                           if x]
        except Exception as exc:
            raise PromotionRefused(["regression-check-failed:%s" % type(exc).__name__])
        result.stable_regressions = regressions
        if regressions:
            run(regressions)
    return result


# --------------------------------------------------------------------------------------------
# promotion
# --------------------------------------------------------------------------------------------

@dataclass
class PromoteResult:
    written: List[Dict[str, str]] = field(default_factory=list)       # id, kind, maturity, action, path
    manifest_path: Optional[Path] = None
    base_manifest_sha256: str = ""
    new_manifest_sha256: str = ""
    evaluation: Optional[Evaluation] = None
    attestation: Optional[Dict[str, Any]] = None       # the input attestation sealed with the written earned state

    def to_dict(self) -> Dict[str, Any]:
        return {"written": list(self.written), "manifest": str(self.manifest_path) if self.manifest_path else None,
                "base_manifest_sha256": self.base_manifest_sha256, "new_manifest_sha256": self.new_manifest_sha256,
                "evaluation": self.evaluation.to_dict() if self.evaluation else None}


def promote(
    staged: StagedSet,
    attestation: Union[Mapping[str, Any], str, Path],
    corpus_dir: Union[str, Path],
    evidence: Any = None,
    *,
    regression_check: Optional[RegressionCheck] = None,
    require_signature: Optional[bool] = None,
) -> PromoteResult:
    """Write the staged recipes into ``corpus_dir`` at their *calculated* maturity.

    Raises :class:`PromotionRefused` (and writes nothing) when the attestation does not verify against
    exactly the staged recipes and the current manifest, when any recipe fails schema/privacy/id
    validation, or when the regression hook fails.  Never pushes."""
    corpus_path = Path(corpus_dir)
    if attestation is None:
        raise PromotionRefused(["attestation-missing"])
    att = att_mod.load_attestation(attestation)
    base = corpus_manifest_digest(corpus_path)
    verification = att_mod.verify_attestation(att, staged.recipes, require_signature, base_manifest_sha256=base,
                                              kind="promotion")
    if not verification.ok:
        raise PromotionRefused(verification.reasons)
    problems: List[str] = []
    for recipe in staged.recipes:
        if schema.validate(recipe):
            problems.append("schema-invalid:%s" % recipe.get("id"))
        elif not has_canonical_id(recipe):
            problems.append("id-not-canonical:%s" % recipe.get("id"))
        if privacy.lint_recipe(recipe):
            problems.append("privacy-violation:%s" % recipe.get("id"))
    if problems:
        raise PromotionRefused(problems)
    evaluation = evaluate(staged, evidence, attestation=att, corpus_dir=corpus_path, regression_check=regression_check,
                          require_signature=require_signature)
    for rid, recipe in evaluation.recipes.items():
        errors = schema.validate(recipe)
        if errors or privacy.lint_recipe(recipe):
            raise PromotionRefused(["updated-recipe-invalid:%s" % rid])
    result = PromoteResult(base_manifest_sha256=base, evaluation=evaluation)
    manifest_path = corpus_path / corpus_mod.MANIFEST_NAME
    backups: Dict[Path, Optional[bytes]] = {}
    try:
        for rid in sorted(evaluation.recipes):
            recipe = evaluation.recipes[rid]
            target = corpus_mod.recipe_path(corpus_path, recipe)
            backups[target] = target.read_bytes() if target.exists() else None
            backups.setdefault(manifest_path, manifest_path.read_bytes() if manifest_path.exists() else None)
            corpus_mod.save_recipe(corpus_path, recipe, update_manifest=False)
            result.written.append({"id": rid, "kind": str(recipe["kind"]), "maturity": str(recipe["maturity"]),
                                   "action": evaluation.decisions[rid].action, "path": str(target)})
        backups.setdefault(manifest_path, manifest_path.read_bytes() if manifest_path.exists() else None)
        result.manifest_path = write_manifest_preserving_version(corpus_path)
    except BaseException:
        for path, data in backups.items():
            try:
                if data is None:
                    if path.exists():
                        path.unlink()
                else:
                    path.write_bytes(data)
            except OSError:
                pass
        raise
    result.new_manifest_sha256 = corpus_manifest_digest(corpus_path)
    # Seal the attestation with the earned state that was just written: publishing later verifies that the files
    # still carry exactly this maturity/gates/stats/evidence, never values edited after the review.
    try:
        result.attestation = att_mod.seal_state(att, [evaluation.recipes[rid] for rid in sorted(evaluation.recipes)])
        _write_private(staged.attestation_path, att_mod.dump_attestation(result.attestation))
    except (OSError, att_mod.AttestationError):
        result.attestation = None
    return result


# --------------------------------------------------------------------------------------------
# quarantine / demotion
# --------------------------------------------------------------------------------------------

@dataclass
class DemotionResult:
    recipe: Dict[str, Any]
    path: Path
    attestation: Dict[str, Any]


def _lower_trust(recipe_id: str, corpus_dir: Optional[Union[str, Path]], target: str, reason: str, events: int,
                 key: Optional[bytes], now: Optional[float]) -> DemotionResult:
    if not schema.TOKEN_RE.match(reason or ""):
        raise ValueError("reason must be a kebab-case code")
    corpus_path = Path(corpus_dir) if corpus_dir is not None else corpus_mod.default_corpus_dir()
    found = corpus_mod.load_corpus(corpus_path).find(recipe_id)
    if found is None:
        raise PromotionError("no such recipe in the corpus")
    base = corpus_manifest_digest(corpus_path)
    recipe = copy.deepcopy(found.recipe)
    current = str(recipe.get("maturity"))
    if target != "quarantined" and ids.MATURITY_RANK.get(target, 0) >= ids.MATURITY_RANK.get(current, 0):
        raise PromotionError("demotion must lower the maturity")
    recipe["maturity"] = target
    if target == "quarantined":
        prior = recipe.get("quarantine") if isinstance(recipe.get("quarantine"), Mapping) else {}
        reasons = sorted(set(list(prior.get("reasons") or []) + [reason]))
        recipe["quarantine"] = {"reasons": reasons, "events": max(int(prior.get("events", 0) or 0), int(events))}
    else:
        recipe.pop("quarantine", None)
        gates = recipe.get("gates") if isinstance(recipe.get("gates"), Mapping) else None
        if gates is not None and target == "guidance":
            recipe["gates"] = dict(gates, holdout_passed=False)
    backup_path = corpus_mod.recipe_path(corpus_path, recipe)
    manifest_path = corpus_path / corpus_mod.MANIFEST_NAME
    old_recipe = backup_path.read_bytes() if backup_path.exists() else None
    old_manifest = manifest_path.read_bytes() if manifest_path.exists() else None
    try:
        path = corpus_mod.save_recipe(corpus_path, recipe, update_manifest=False)
        write_manifest_preserving_version(corpus_path)
    except BaseException:
        if old_recipe is not None:
            backup_path.write_bytes(old_recipe)
        if old_manifest is not None:
            manifest_path.write_bytes(old_manifest)
        raise
    checks = [(name, True, "trust-reducing change (%s -> %s)" % (current, target)) for name in att_mod.MANDATORY_CHECKS]
    attestation = att_mod.create_attestation([recipe], checks, "approve", kind="demotion", base_manifest_sha256=base,
                                             key=key, now=now)
    return DemotionResult(recipe, path, attestation)


def quarantine(recipe_id: str, reason: str, corpus_dir: Optional[Union[str, Path]] = None, *, events: int = 0,
               key: Optional[bytes] = None, now: Optional[float] = None) -> DemotionResult:
    """Disable a live recipe (``corpus_dir`` defaults to the active corpus).  Sticky: governance keeps it
    quarantined until fresh evidence releases it."""
    return _lower_trust(recipe_id, corpus_dir, "quarantined", reason, events, key, now)


def demote(recipe_id: str, corpus_dir: Optional[Union[str, Path]] = None, to: str = "guidance", *, reason: str = "manual-demotion",
           key: Optional[bytes] = None, now: Optional[float] = None) -> DemotionResult:
    """Lower a live recipe's maturity (``to`` must be below its current level)."""
    if to not in ("guidance", "candidate"):
        raise ValueError("demote target must be guidance or candidate")
    return _lower_trust(recipe_id, corpus_dir, to, reason, 0, key, now)
