"""Regression manifests for repository-level evaluation of recipes.

A *regression manifest* is the labelled case set recipes are measured on before promotion
(``corpus/regressions/<name>.json`` at the repository root; **not packaged**).  It has two halves:

public manifest  (``<name>.json``)
    schema-validated cases, positive AND negative, described by vocabulary tokens only (vulnerability
    class, sink family, framework, entry/flow shape, expected outcome), a pseudonymous *repository
    token* (salted hash), the train/holdout partition and ``derived_from`` (recipe id -> repository
    tokens the recipe was derived from).  No repository names, revisions, paths, routes, payloads or
    finding ids.
private provenance  (``<name>.private.json``, mode 0600, never committed)
    case id -> repository, revision, finding id ...; plus recipe id -> repositories (``derived_from``).

Invariants

* The partition is a stable hash of the *repository* (:func:`governance.repository_partition`), never
  of a finding or case: all cases of one repository are on the same side of the split.
* A repository used to derive a recipe never measures that recipe: :func:`evaluation_cases` excludes
  the recipe's ``derived_from`` repositories and :func:`check_leakage` reports every violation (cases
  or events of a derived-from repository used as measurement, a repository token on both sides of the
  split).
* Case ids are content hashes (``case-<12 hex>``): deterministic, and they reveal nothing.
* Validation (:func:`validate_manifest`) is strict and closed: unknown keys, values outside the
  vocabularies, non-token strings, duplicate ids and inconsistent partitions are errors.
* Building, merging and updating are deterministic (sorted output); ``save_manifest`` writes the
  private file with mode 0600.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple, Union

from pyspector.evolve import governance, operator_ids as ids
from pyspector.evolve.stats import OutcomeEvent, as_events
from pyspector.findings.model import SOURCE_KINDS

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_KIND = "regression-manifest"
LABELS = ("positive", "negative")
PARTITIONS = ("train", "holdout")
EXPECTED_OUTCOMES = ("verified", "proven", "detected", "not-reproduced", "no-safe-fix", "not-detected", "static-only")
POSITIVE_OUTCOMES = ("verified", "proven", "detected")
CASE_FIELDS = ("case_id", "label", "class", "sink_family", "framework", "entry_shape", "flow_shape", "source_kind",
               "expected_outcome", "partition", "repository_token", "fixture")
DEFAULT_HOLDOUT_PERCENT = 30

_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_FIXTURE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}(?:/[a-z0-9][a-z0-9_-]{0,47}){0,2}$")
_CASE_ID = re.compile(r"^case-[0-9a-f]{12}$")
_REPO_TOKEN = re.compile(r"^repo-[0-9a-f]{12}$")
_RECIPE_ID = re.compile(r"^[0-9a-f]{16}$")

__all__ = [
    "ManifestError", "RegressionManifest", "Leak", "build_manifest", "validate_manifest", "load_manifest",
    "save_manifest", "merge_manifests", "update_manifest", "record_derivation", "evaluation_cases", "check_leakage",
    "summary", "private_path", "partition_of", "repository_token", "verify_partitions", "PRIVATE_SUFFIX",
]

PRIVATE_SUFFIX = ".private.json"


class ManifestError(ValueError):
    """A regression manifest (or case input) is invalid or cannot be merged."""


@dataclass
class RegressionManifest:
    seed: str
    holdout_percent: int = DEFAULT_HOLDOUT_PERCENT
    cases: List[Dict[str, Any]] = field(default_factory=list)
    derived_from: Dict[str, List[str]] = field(default_factory=dict)      # recipe id -> repository tokens
    name: str = "regressions"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": MANIFEST_SCHEMA_VERSION, "kind": MANIFEST_KIND, "name": self.name, "seed": self.seed,
            "holdout_percent": self.holdout_percent,
            "cases": sorted((dict(c) for c in self.cases), key=lambda c: c["case_id"]),
            "derived_from": {k: sorted(set(v)) for k, v in sorted(self.derived_from.items())},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RegressionManifest":
        errors = validate_manifest(data)
        if errors:
            raise ManifestError("invalid regression manifest: %s" % "; ".join(errors[:4]))
        return cls(seed=str(data["seed"]), holdout_percent=int(data["holdout_percent"]),
                   cases=[dict(c) for c in data["cases"]],
                   derived_from={str(k): list(v) for k, v in (data.get("derived_from") or {}).items()},
                   name=str(data.get("name", "regressions")))

    def case(self, case_id: str) -> Optional[Dict[str, Any]]:
        for c in self.cases:
            if c["case_id"] == case_id:
                return c
        return None


@dataclass(frozen=True)
class Leak:
    code: str
    recipe_id: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "recipe_id": self.recipe_id, "detail": self.detail}


# --------------------------------------------------------------------------------------------
# primitives
# --------------------------------------------------------------------------------------------

def partition_of(repository: str, seed: str, holdout_percent: int = DEFAULT_HOLDOUT_PERCENT) -> str:
    """``train``/``holdout`` for a *repository* (same function the promotion governance uses)."""
    return governance.repository_partition(repository, seed=seed, holdout_percent=holdout_percent)


def repository_token(repository: str, seed: str) -> str:
    """Pseudonymous public id of a repository: ``repo-`` + 12 hex of a salted hash."""
    digest = hashlib.sha256(("token\0%s\0%s" % (seed, repository.casefold())).encode("utf-8")).hexdigest()
    return "repo-" + digest[:12]


def _case_id(repository: str, revision: str, finding: str, cls: str, label: str) -> str:
    blob = "\0".join((repository.casefold(), revision, finding, cls, label))
    return "case-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def _label_for(outcome: str) -> str:
    return "positive" if outcome in POSITIVE_OUTCOMES else "negative"


# --------------------------------------------------------------------------------------------
# building
# --------------------------------------------------------------------------------------------

def _clean_input(raw: Mapping[str, Any], index: int) -> Dict[str, Any]:
    def need(name: str) -> str:
        value = raw.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ManifestError("case %d: %s is required" % (index, name))
        return value.strip()

    repository = need("repository")
    revision = need("revision")
    outcome = str(raw.get("expected_outcome", "")).strip()
    if outcome not in EXPECTED_OUTCOMES:
        raise ManifestError("case %d: expected_outcome must be one of %s" % (index, ", ".join(EXPECTED_OUTCOMES)))
    label = str(raw.get("label") or _label_for(outcome))
    if label not in LABELS:
        raise ManifestError("case %d: label must be positive or negative" % index)
    if (label == "positive") != (outcome in POSITIVE_OUTCOMES):
        raise ManifestError("case %d: label contradicts expected_outcome" % index)
    cls = str(raw.get("class") or raw.get("family") or "")
    if cls not in ids.RECIPE_CLASS_SET:
        raise ManifestError("case %d: class is not a recipe class" % index)
    case: Dict[str, Any] = {"label": label, "class": cls, "expected_outcome": outcome}
    case["sink_family"] = str(raw.get("sink_family") or cls)
    for name, vocab in (("framework", ids.RECIPE_FRAMEWORKS), ("entry_shape", ids.ENTRY_SHAPES),
                        ("flow_shape", ids.FLOW_SHAPE_NAMES), ("source_kind", SOURCE_KINDS)):
        value = raw.get(name)
        if value is not None:
            if value not in vocab:
                raise ManifestError("case %d: %s is not an allowed value" % (index, name))
            case[name] = value
    fixture = raw.get("fixture")
    if fixture is not None:
        if not (isinstance(fixture, str) and _FIXTURE.match(fixture)):
            raise ManifestError("case %d: fixture must be a short public fixture name" % index)
        case["fixture"] = fixture
    case["_repository"], case["_revision"] = repository, revision
    case["_finding"] = str(raw.get("finding_id") or raw.get("scanner_fingerprint") or "")
    return case


def build_manifest(inputs: Iterable[Mapping[str, Any]], *, seed: str, holdout_percent: int = DEFAULT_HOLDOUT_PERCENT,
                   name: str = "regressions") -> Tuple[RegressionManifest, Dict[str, Any]]:
    """Build ``(public manifest, private provenance)`` from private case descriptions.

    Each input needs ``repository``, ``revision``, ``class`` (or ``family``) and ``expected_outcome``;
    optional: ``label`` (derived from the outcome), ``sink_family``, ``framework``, ``entry_shape``,
    ``flow_shape``, ``source_kind``, ``finding_id``, ``fixture`` (a *public* fixture name).  Positive and
    negative cases are both first-class; a label that contradicts the outcome is an error."""
    if not (isinstance(seed, str) and _TOKEN.match(seed)):
        raise ManifestError("seed must be a short lowercase token")
    if not 1 <= holdout_percent <= 99:
        raise ManifestError("holdout_percent must be between 1 and 99")
    manifest = RegressionManifest(seed=seed, holdout_percent=holdout_percent, name=name)
    private: Dict[str, Any] = {"schema_version": MANIFEST_SCHEMA_VERSION, "cases": {}, "derived_from": {}}
    seen: Dict[str, Dict[str, Any]] = {}
    for index, raw in enumerate(inputs):
        case = _clean_input(raw, index)
        repo, revision, finding = case.pop("_repository"), case.pop("_revision"), case.pop("_finding")
        case["case_id"] = _case_id(repo, revision, finding, case["class"], case["label"])
        case["partition"] = partition_of(repo, seed, holdout_percent)
        case["repository_token"] = repository_token(repo, seed)
        if case["case_id"] in seen and seen[case["case_id"]] != case:
            raise ManifestError("case %d conflicts with an earlier case of the same identity" % index)
        seen[case["case_id"]] = case
        private["cases"][case["case_id"]] = {"repository": repo, "revision": revision, "finding_id": finding}
    manifest.cases = [seen[k] for k in sorted(seen)]
    errors = validate_manifest(manifest.to_dict())
    if errors:
        raise ManifestError("built manifest is invalid: %s" % "; ".join(errors[:3]))
    return manifest, private


# --------------------------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------------------------

def validate_manifest(data: Any) -> List[str]:
    """All problems of a public manifest document (empty list = valid).  Messages never echo values."""
    if not isinstance(data, Mapping):
        return ["manifest must be a JSON object"]
    errors: List[str] = []
    allowed = {"schema_version", "kind", "name", "seed", "holdout_percent", "cases", "derived_from"}
    unknown = sorted(str(k) for k in data if k not in allowed)
    if unknown:
        errors.append("unknown top-level keys: %d" % len(unknown))
    if data.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        errors.append("schema_version must be %d" % MANIFEST_SCHEMA_VERSION)
    if data.get("kind") != MANIFEST_KIND:
        errors.append("kind must be %s" % MANIFEST_KIND)
    if not (isinstance(data.get("name"), str) and _TOKEN.match(data["name"])):
        errors.append("name must be a short lowercase token")
    if not (isinstance(data.get("seed"), str) and _TOKEN.match(data["seed"])):
        errors.append("seed must be a short lowercase token")
    hp = data.get("holdout_percent")
    if not (isinstance(hp, int) and not isinstance(hp, bool) and 1 <= hp <= 99):
        errors.append("holdout_percent must be an integer in 1..99")
    cases = data.get("cases")
    if not isinstance(cases, list):
        errors.append("cases must be a list")
        cases = []
    ids_seen: Set[str] = set()
    token_partition: Dict[str, str] = {}
    vocab = {"class": ids.RECIPE_CLASS_SET, "framework": set(ids.RECIPE_FRAMEWORKS), "entry_shape": set(ids.ENTRY_SHAPES),
             "flow_shape": set(ids.FLOW_SHAPE_NAMES), "source_kind": set(SOURCE_KINDS), "label": set(LABELS),
             "partition": set(PARTITIONS), "expected_outcome": set(EXPECTED_OUTCOMES)}
    for index, case in enumerate(cases):
        where = "case %d" % index
        if not isinstance(case, Mapping):
            errors.append("%s must be an object" % where)
            continue
        extra = sorted(str(k) for k in case if k not in CASE_FIELDS)
        if extra:
            errors.append("%s has unknown keys" % where)
        for name in ("case_id", "label", "class", "sink_family", "expected_outcome", "partition", "repository_token"):
            if name not in case:
                errors.append("%s: %s is required" % (where, name))
        cid = case.get("case_id")
        if not (isinstance(cid, str) and _CASE_ID.match(cid)):
            errors.append("%s: case_id is malformed" % where)
        elif cid in ids_seen:
            errors.append("%s: duplicate case_id" % where)
        else:
            ids_seen.add(cid)
        for name, allowed_values in vocab.items():
            if name in case and case[name] not in allowed_values:
                errors.append("%s: %s is not an allowed value" % (where, name))
        if not (isinstance(case.get("sink_family"), str) and _TOKEN.match(case["sink_family"])):
            errors.append("%s: sink_family must be a token" % where)
        token = case.get("repository_token")
        if not (isinstance(token, str) and _REPO_TOKEN.match(token)):
            errors.append("%s: repository_token is malformed" % where)
        elif case.get("partition") in PARTITIONS:
            if token_partition.setdefault(token, str(case["partition"])) != case["partition"]:
                errors.append("%s: a repository appears in both partitions" % where)
        if "fixture" in case and not (isinstance(case["fixture"], str) and _FIXTURE.match(case["fixture"])):
            errors.append("%s: fixture must be a short public fixture name" % where)
        if case.get("label") in LABELS and case.get("expected_outcome") in EXPECTED_OUTCOMES:
            if (case["label"] == "positive") != (case["expected_outcome"] in POSITIVE_OUTCOMES):
                errors.append("%s: label contradicts expected_outcome" % where)
    derived = data.get("derived_from", {})
    if not isinstance(derived, Mapping):
        errors.append("derived_from must be an object")
    else:
        for rid, tokens in derived.items():
            if not (isinstance(rid, str) and _RECIPE_ID.match(rid)):
                errors.append("derived_from: recipe id is malformed")
            if not (isinstance(tokens, list) and all(isinstance(t, str) and _REPO_TOKEN.match(t) for t in tokens)):
                errors.append("derived_from: repository tokens are malformed")
    return sorted(set(errors))


def verify_partitions(manifest: RegressionManifest, private: Mapping[str, Any]) -> List[str]:
    """Recompute every case's partition and token from the private provenance; list mismatches."""
    problems: List[str] = []
    cases = private.get("cases") if isinstance(private.get("cases"), Mapping) else {}
    for case in manifest.cases:
        meta = cases.get(case["case_id"])
        if not isinstance(meta, Mapping) or not isinstance(meta.get("repository"), str):
            problems.append("%s: no private provenance" % case["case_id"])
            continue
        repo = meta["repository"]
        if case["partition"] != partition_of(repo, manifest.seed, manifest.holdout_percent):
            problems.append("%s: partition does not match the repository hash" % case["case_id"])
        if case["repository_token"] != repository_token(repo, manifest.seed):
            problems.append("%s: repository token does not match" % case["case_id"])
    return problems


# --------------------------------------------------------------------------------------------
# persistence
# --------------------------------------------------------------------------------------------

def load_manifest(path: Union[str, Path]) -> RegressionManifest:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ManifestError("regression manifest is not readable JSON")
    return RegressionManifest.from_dict(data)


def _write(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(str(tmp), mode)
    os.replace(str(tmp), str(path))


def private_path(path: Union[str, Path]) -> Path:
    """Where the private provenance of the public manifest at ``path`` lives."""
    target = Path(path)
    return target.with_name(target.stem + PRIVATE_SUFFIX)


def save_manifest(manifest: RegressionManifest, path: Union[str, Path], private: Optional[Mapping[str, Any]] = None) -> Path:
    """Write the public manifest (validated) to ``path`` and, when given, the private provenance to
    ``<stem>.private.json`` beside it (:func:`private_path`) with mode 0600.  Returns the public path."""
    document = manifest.to_dict()
    errors = validate_manifest(document)
    if errors:
        raise ManifestError("refusing to write an invalid manifest: %s" % "; ".join(errors[:3]))
    target = Path(path)
    _write(target, json.dumps(document, indent=2, sort_keys=True) + "\n", 0o644)
    if private is not None:
        _write(private_path(target), json.dumps(private, indent=2, sort_keys=True) + "\n", 0o600)
    return target


# --------------------------------------------------------------------------------------------
# merge / update / derivation
# --------------------------------------------------------------------------------------------

def merge_manifests(a: RegressionManifest, b: RegressionManifest) -> RegressionManifest:
    """Union of two manifests with the same seed and holdout percentage (a different seed would
    re-partition repositories, so it is refused).  Identical cases merge; a case id with different
    content is a conflict.  ``derived_from`` sets are unioned."""
    if a.seed != b.seed or a.holdout_percent != b.holdout_percent:
        raise ManifestError("manifests with a different seed or holdout percentage cannot be merged")
    cases: Dict[str, Dict[str, Any]] = {c["case_id"]: dict(c) for c in a.cases}
    for case in b.cases:
        existing = cases.get(case["case_id"])
        if existing is not None and existing != case:
            raise ManifestError("conflicting definitions of one case")
        cases[case["case_id"]] = dict(case)
    derived: Dict[str, Set[str]] = {}
    for src in (a.derived_from, b.derived_from):
        for rid, tokens in src.items():
            derived.setdefault(rid, set()).update(tokens)
    merged = RegressionManifest(a.seed, a.holdout_percent, [cases[k] for k in sorted(cases)],
                                {k: sorted(v) for k, v in sorted(derived.items())}, a.name)
    errors = validate_manifest(merged.to_dict())
    if errors:
        raise ManifestError("merged manifest is invalid: %s" % "; ".join(errors[:3]))
    return merged


def update_manifest(manifest: RegressionManifest, inputs: Iterable[Mapping[str, Any]], private: Optional[Mapping[str, Any]] = None
                    ) -> Tuple[RegressionManifest, Dict[str, Any]]:
    """Add new private case descriptions (same seed/holdout) and merge the provenance."""
    extra, extra_private = build_manifest(inputs, seed=manifest.seed, holdout_percent=manifest.holdout_percent,
                                          name=manifest.name)
    merged = merge_manifests(manifest, extra)
    prior_cases = dict((private or {}).get("cases") or {})
    prior_cases.update(extra_private["cases"])
    out_private = {"schema_version": MANIFEST_SCHEMA_VERSION, "cases": prior_cases,
                   "derived_from": dict((private or {}).get("derived_from") or {})}
    return merged, out_private


def record_derivation(manifest: RegressionManifest, recipe_id: str, repositories: Iterable[str],
                      private: Optional[Dict[str, Any]] = None) -> RegressionManifest:
    """Record that ``recipe_id`` was derived from ``repositories`` (private names): their tokens go into
    the public ``derived_from``, the names into ``private['derived_from']`` when given."""
    if not _RECIPE_ID.match(recipe_id or ""):
        raise ManifestError("recipe id must be 16 lowercase hex characters")
    repos = [r for r in repositories if r]
    tokens = {repository_token(r, manifest.seed) for r in repos}
    manifest.derived_from[recipe_id] = sorted(set(manifest.derived_from.get(recipe_id, [])) | tokens)
    if private is not None:
        bucket = private.setdefault("derived_from", {})
        bucket[recipe_id] = sorted(set(bucket.get(recipe_id, [])) | set(repos))
    return manifest


# --------------------------------------------------------------------------------------------
# evaluation / leakage
# --------------------------------------------------------------------------------------------

def evaluation_cases(manifest: RegressionManifest, recipe_id: Optional[str] = None, *, partition: Optional[str] = None,
                     label: Optional[str] = None, class_: Optional[str] = None) -> List[Dict[str, Any]]:
    """Cases a recipe may be measured on: filtered by partition/label/class and **never** a case of a
    repository the recipe was derived from."""
    banned = set(manifest.derived_from.get(recipe_id or "", []))
    out = []
    for case in manifest.cases:
        if partition is not None and case["partition"] != partition:
            continue
        if label is not None and case["label"] != label:
            continue
        if class_ is not None and case["class"] != class_:
            continue
        if case["repository_token"] in banned:
            continue
        out.append(dict(case))
    return sorted(out, key=lambda c: c["case_id"])


def check_leakage(manifest: RegressionManifest, evaluations: Optional[Mapping[str, Iterable[str]]] = None,
                  events: Optional[Iterable[Union[OutcomeEvent, Mapping[str, Any]]]] = None) -> List[Leak]:
    """Every way the evaluation leaks derivation data.

    * ``evaluations``: recipe id -> case ids it was (or will be) measured on; a case of a derived-from
      repository is a ``derived-case-measured`` leak, an unknown case id ``unknown-case``;
    * ``events``: private outcome events; a holdout/train *measurement* event of a repository the recipe
      was derived from is ``derived-repository-measured`` (events without a repository are ignored);
    * structural: a repository token on both sides of the split (``split-repository``)."""
    leaks: List[Leak] = []
    sides: Dict[str, Set[str]] = {}
    for case in manifest.cases:
        sides.setdefault(case["repository_token"], set()).add(case["partition"])
    for token, parts in sorted(sides.items()):
        if len(parts) > 1:
            leaks.append(Leak("split-repository", "-", "repository %s is in both partitions" % token))
    for rid, case_ids in sorted((evaluations or {}).items()):
        banned = set(manifest.derived_from.get(rid, []))
        for cid in sorted(set(case_ids)):
            case = manifest.case(cid)
            if case is None:
                leaks.append(Leak("unknown-case", rid, cid))
            elif case["repository_token"] in banned:
                leaks.append(Leak("derived-case-measured", rid, cid))
    for event in as_events(events or []):
        if not event.repository or not event.recipe_id:
            continue
        banned = set(manifest.derived_from.get(event.recipe_id, []))
        if repository_token(event.repository, manifest.seed) in banned and event.partition == "holdout":
            leaks.append(Leak("derived-repository-measured", event.recipe_id, "a holdout event of a derived-from repository"))
    return sorted(set(leaks), key=lambda l: (l.code, l.recipe_id, l.detail))


def summary(manifest: RegressionManifest) -> Dict[str, Any]:
    """Counts by label, partition, class and framework, repository counts per partition and warnings."""
    def count(key: str) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for case in manifest.cases:
            value = str(case.get(key, "unspecified"))
            out[value] = out.get(value, 0) + 1
        return {k: out[k] for k in sorted(out)}

    repos: Dict[str, Set[str]] = {"train": set(), "holdout": set()}
    for case in manifest.cases:
        repos[case["partition"]].add(case["repository_token"])
    by_label = count("label")
    by_part = count("partition")
    warnings = []
    if not by_label.get("negative"):
        warnings.append("no-negative-cases")
    if not by_label.get("positive"):
        warnings.append("no-positive-cases")
    if not by_part.get("holdout"):
        warnings.append("no-holdout-cases")
    if len(repos["holdout"]) < 2:
        warnings.append("fewer-than-two-holdout-repositories")
    return {
        "name": manifest.name, "cases": len(manifest.cases), "by_label": by_label, "by_partition": by_part,
        "by_class": count("class"), "by_framework": count("framework"),
        "repositories": {"train": len(repos["train"]), "holdout": len(repos["holdout"]),
                         "total": len(repos["train"] | repos["holdout"])},
        "derived_recipes": len(manifest.derived_from), "warnings": warnings,
    }
