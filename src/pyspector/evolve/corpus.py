"""The three recipe corpora (detection, exploit, fix): load, index, validate, save and use.

Layout (default: the packaged ``pyspector/corpus``; override with ``PYSPECTOR_CORPUS_DIR`` or an
explicit directory argument)::

    <corpus>/manifest.json
    <corpus>/detection-recipes/recipes/<class>/<id>.json
    <corpus>/exploit-recipes/recipes/<class>/<id>.json
    <corpus>/fix-recipes/recipes/<class>/<id>.json

Runtime selection is by *calculated* maturity (:func:`pyspector.evolve.governance.effective_maturity`),
never by the JSON claim: ``guidance`` is inert, ``candidate`` is used only with
``include_candidates=True`` (trusted evolution/experiment runs), ``stable`` always, ``quarantined`` never.
Version-1/unknown documents are read as guidance only and can never execute.

:class:`RecipeBook` implements the protocols the engines use::

    exploit_hints(descriptor, framework) -> List[ExploitHint]
    fix_candidates(descriptor)           -> List[FixCandidate]
    record_outcome(recipe_id, ...)       -> OutcomeEvent        (anonymous event -> stats)

Detection recipes compile to extra ``[[taint_source]]`` / ``[[taint_sink]]`` / ``[[taint_sanitizer]]``
ruleset entries (:func:`compile_detection_fragment`).  A detection recipe adds a rule only when it
states a *structural* predicate (never an API name alone); guards and propagators have no ruleset
representation and are surfaced as data (``DetectionFragment.guards`` / ``.skipped``).

Invariants: loading never raises on a bad recipe file (it is recorded in ``Corpus.errors`` and never
selected); an **empty corpus compiles to the empty fragment, so a scan with an empty corpus is
byte-identical to a scan without the feature**; output is deterministic (sorted ids, stable TOML);
only schema-valid, privacy-clean recipes are ever written (:func:`save_recipe`).

Python 3.9 compatible.
"""
from __future__ import annotations

import functools
import json
import re
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

import toml

from pyspector.evolve import governance, matching, operator_ids as ids, privacy, schema, stats as stats_mod
from pyspector.evolve.canonical import canonical_sha256, dump_recipe
from pyspector.findings.model import FindingDescriptor

CORPUS_ENV = "PYSPECTOR_CORPUS_DIR"
KIND_DIRS: Dict[str, str] = {
    "detection": "detection-recipes",
    "exploit": "exploit-recipes",
    "fix": "fix-recipes",
}
MANIFEST_NAME = "manifest.json"
MANIFEST_VERSION = 1


class CorpusError(ValueError):
    """Raised when a recipe cannot be stored (invalid, privacy violation, unknown kind)."""


# --------------------------------------------------------------------------------------------
# Locations
# --------------------------------------------------------------------------------------------

def packaged_corpus_dir() -> Path:
    """The corpus shipped inside the ``pyspector`` package."""
    try:
        from importlib import resources

        return Path(str(resources.files("pyspector").joinpath("corpus")))
    except Exception:  # pragma: no cover - very old importlib.resources
        return Path(__file__).resolve().parent.parent / "corpus"


def default_corpus_dir() -> Path:
    """``$PYSPECTOR_CORPUS_DIR`` when set (and non-empty), else the packaged corpus."""
    override = os.environ.get(CORPUS_ENV, "").strip()
    return Path(override) if override else packaged_corpus_dir()


def recipe_path(directory: Union[str, Path], recipe: Mapping[str, Any]) -> Path:
    """Canonical storage path of ``recipe`` below ``directory``."""
    kind = str(recipe.get("kind"))
    if kind not in KIND_DIRS:
        raise CorpusError("unknown recipe kind: %r" % (kind,))
    app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
    cls = str(app.get("class") or "")
    if cls not in ids.RECIPE_CLASS_SET:
        raise CorpusError("recipe has no valid applicability.class")
    rid = str(recipe.get("id", ""))
    if not schema.ID_RE.match(rid):
        raise CorpusError("recipe id must be 16 lowercase hex characters")
    return Path(directory) / KIND_DIRS[kind] / "recipes" / cls / (rid + ".json")


# --------------------------------------------------------------------------------------------
# Loaded recipes / corpus
# --------------------------------------------------------------------------------------------

@dataclass
class LoadedRecipe:
    kind: str
    recipe: Dict[str, Any]
    path: Optional[Path]
    status: str                                   # schema.STATUS_V2 | schema.STATUS_GUIDANCE_ONLY
    errors: List[str]
    privacy: List[privacy.Violation]
    maturity: governance.MaturityResult

    @property
    def id(self) -> str:
        return str(self.recipe.get("id", ""))

    @property
    def effective_maturity(self) -> str:
        return self.maturity.effective

    @property
    def valid(self) -> bool:
        return self.status == schema.STATUS_V2 and not self.errors and not self.privacy


def _loaded(kind: str, recipe: Dict[str, Any], path: Optional[Path]) -> LoadedRecipe:
    status = schema.schema_status(recipe)
    errors = schema.validate(recipe) if status == schema.STATUS_V2 else []
    violations = privacy.lint_recipe(recipe)
    return LoadedRecipe(kind, recipe, path, status, errors, violations, governance.compute_maturity(recipe))


class Corpus:
    """An in-memory view of the three corpora."""

    def __init__(self, directory: Optional[Union[str, Path]] = None) -> None:
        self.directory: Path = Path(directory) if directory is not None else default_corpus_dir()
        self.recipes: Dict[str, Dict[str, LoadedRecipe]] = {k: {} for k in KIND_DIRS}
        self.errors: List[str] = []
        self.manifest_errors: List[str] = []
        self._load()

    # -- loading ----------------------------------------------------------------------------
    def _load(self) -> None:
        for kind, dirname in KIND_DIRS.items():
            base = self.directory / dirname / "recipes"
            if not base.is_dir():
                continue
            for file in sorted(base.rglob("*.json")):
                rel = file.relative_to(self.directory).as_posix()
                try:
                    if file.stat().st_size > MAX_RECIPE_BYTES:
                        self.errors.append("%s: recipe file larger than %d bytes" % (rel, MAX_RECIPE_BYTES))
                        continue
                    data = json.loads(file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    self.errors.append("%s: unparseable" % rel)
                    continue
                if not isinstance(data, dict):
                    self.errors.append("%s: not a JSON object" % rel)
                    continue
                declared = data.get("kind")
                if declared is not None and declared != kind:
                    self.errors.append("%s: kind %r does not match its corpus directory" % (rel, declared))
                    continue
                loaded = _loaded(kind, data, file)
                rid = loaded.id
                if not rid:
                    self.errors.append("%s: missing id" % rel)
                    continue
                if rid in self.recipes[kind]:
                    self.errors.append("%s: duplicate id" % rel)
                    continue
                expected = "%s.json" % rid
                if file.name != expected:
                    self.errors.append("%s: file name does not match recipe id" % rel)
                self.recipes[kind][rid] = loaded
        self.manifest_errors = verify_manifest(self)

    # -- access -----------------------------------------------------------------------------
    def get(self, kind: str, recipe_id: str) -> Optional[LoadedRecipe]:
        return self.recipes.get(kind, {}).get(recipe_id)

    def find(self, recipe_id: str) -> Optional[LoadedRecipe]:
        for kind in KIND_DIRS:
            hit = self.recipes[kind].get(recipe_id)
            if hit is not None:
                return hit
        return None

    def all(self, kind: Optional[str] = None) -> List[LoadedRecipe]:
        kinds = [kind] if kind else list(KIND_DIRS)
        return [self.recipes[k][i] for k in kinds for i in sorted(self.recipes[k])]

    def __len__(self) -> int:
        return sum(len(v) for v in self.recipes.values())

    def counts(self) -> Dict[str, Dict[str, int]]:
        """``{kind: {effective maturity: count}}`` (all four maturities always present)."""
        out: Dict[str, Dict[str, int]] = {}
        for kind in KIND_DIRS:
            row = {m: 0 for m in ids.MATURITIES}
            for item in self.recipes[kind].values():
                row[item.effective_maturity] += 1
            out[kind] = row
        return out

    def index_by_class(self, kind: str) -> Dict[str, List[LoadedRecipe]]:
        out: Dict[str, List[LoadedRecipe]] = {}
        for item in self.all(kind):
            app = item.recipe.get("applicability")
            cls = str(app.get("class")) if isinstance(app, Mapping) and app.get("class") else "unclassified"
            out.setdefault(cls, []).append(item)
        return {k: out[k] for k in sorted(out)}

    def select(self, kind: str, *, include_candidates: bool = False, include_guidance: bool = False) -> List[LoadedRecipe]:
        """Recipes of ``kind`` that may be used under the given trust mode (calculated maturity).

        Stable always; candidate only with ``include_candidates``; guidance only with
        ``include_guidance`` (inert planner hints - never executable); quarantined and invalid never."""
        allowed = {"stable"}
        if include_candidates:
            allowed.add("candidate")
        if include_guidance:
            allowed.add("guidance")
        return [r for r in self.all(kind) if r.valid and r.effective_maturity in allowed]

    def legacy(self, kind: Optional[str] = None) -> List[LoadedRecipe]:
        """Version-1 / unknown-version documents: readable as inert guidance, never executable."""
        return [r for r in self.all(kind) if r.status != schema.STATUS_V2]

    def validate(self) -> Dict[str, List[str]]:
        """Every problem of the corpus keyed by posix-relative path (empty dict = healthy)."""
        problems: Dict[str, List[str]] = {}
        for item in self.all():
            rel = item.path.relative_to(self.directory).as_posix() if item.path else item.id
            found: List[str] = []
            if item.status != schema.STATUS_V2:
                found.append("not a schema-v2 recipe")
            found.extend(item.errors)
            found.extend("privacy:%s:%s" % (v.path, v.code) for v in item.privacy)
            if item.path is not None and item.status == schema.STATUS_V2 and not item.errors:
                expected = recipe_path(self.directory, item.recipe)
                if item.path.resolve() != expected.resolve():
                    found.append("stored at a non-canonical path")
            if found:
                problems[rel] = found
        for err in self.errors + self.manifest_errors:
            problems.setdefault("<corpus>", []).append(err)
        return problems


def load_corpus(directory: Optional[Union[str, Path]] = None) -> Corpus:
    """Load the corpora below ``directory`` (default: :func:`default_corpus_dir`)."""
    return Corpus(directory)


# --------------------------------------------------------------------------------------------
# Manifest / save
# --------------------------------------------------------------------------------------------

def _manifest_document(corpus_recipes: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
    return {
        "schema_version": ids.SCHEMA_VERSION,
        "manifest_version": MANIFEST_VERSION,
        "layout": {k: "%s/recipes/<class>/<id>.json" % v for k, v in KIND_DIRS.items()},
        "recipes": {k: {i: corpus_recipes.get(k, {})[i] for i in sorted(corpus_recipes.get(k, {}))} for k in KIND_DIRS},
    }


#: A recipe is a few KB of typed data; anything larger is refused before it is parsed or linted.
MAX_RECIPE_BYTES = 64 * 1024


def _scan_hashes(directory: Path) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {k: {} for k in KIND_DIRS}
    for kind, dirname in KIND_DIRS.items():
        base = directory / dirname / "recipes"
        if not base.is_dir():
            continue
        for file in sorted(base.rglob("*.json")):
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("id"):
                out[kind][str(data["id"])] = canonical_sha256(data)
    return out


def write_manifest(directory: Optional[Union[str, Path]] = None) -> Path:
    """Rewrite ``manifest.json`` from the recipe files currently on disk (ids -> canonical SHA-256)."""
    root = Path(directory) if directory is not None else default_corpus_dir()
    root.mkdir(parents=True, exist_ok=True)
    path = root / MANIFEST_NAME
    _atomic_write(path, json.dumps(_manifest_document(_scan_hashes(root)), indent=2, sort_keys=True) + "\n")
    return path


_MANIFEST_KEYS = frozenset({"schema_version", "manifest_version", "layout", "recipes", "corpus_version"})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")


def _manifest_shape_errors(manifest: Mapping[str, Any]) -> List[str]:
    """The manifest is a CLOSED document (it is published verbatim): unknown keys or free-form strings would be
    an open channel into the public corpus."""
    errors: List[str] = []
    extra = sorted(str(k) for k in set(manifest) - _MANIFEST_KEYS)
    if extra:
        errors.append("manifest.json has unknown key(s): %s" % ", ".join(extra[:5]))
    layout = manifest.get("layout")
    expected_layout = {k: "%s/recipes/<class>/<id>.json" % v for k, v in KIND_DIRS.items()}
    if layout is not None and layout != expected_layout:
        errors.append("manifest.json layout is not the standard layout")
    version = manifest.get("corpus_version")
    if version is not None and not (isinstance(version, str) and re.match(r"^\d+\.\d+\.\d+$", version)):
        errors.append("manifest.json corpus_version is not a semantic version")
    mv = manifest.get("manifest_version")
    if mv is not None and not isinstance(mv, (int, str)):
        errors.append("manifest.json manifest_version has an unexpected type")
    recipes = manifest.get("recipes")
    if isinstance(recipes, dict):
        if set(recipes) - set(KIND_DIRS):
            errors.append("manifest.json lists unknown recipe kinds")
        for kind, entries in recipes.items():
            if not isinstance(entries, dict):
                errors.append("manifest.json %s index is not an object" % kind)
                continue
            for rid, sha in entries.items():
                if not (_HEX16.match(str(rid)) and isinstance(sha, str) and _HEX64.match(sha)):
                    errors.append("manifest.json has a malformed %s entry" % kind)
                    break
    return errors


def verify_manifest(corpus: Corpus) -> List[str]:
    """Differences between ``manifest.json`` and the loaded recipes (missing manifest = empty corpus ok)."""
    path = corpus.directory / MANIFEST_NAME
    if not path.exists():
        return [] if len(corpus) == 0 else ["manifest.json is missing"]
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ["manifest.json is unparseable"]
    errors: List[str] = []
    if not isinstance(manifest, dict) or manifest.get("schema_version") != ids.SCHEMA_VERSION:
        errors.append("manifest.json has an unsupported schema_version")
        return errors
    errors.extend(_manifest_shape_errors(manifest))
    listed = manifest.get("recipes") if isinstance(manifest.get("recipes"), dict) else {}
    for kind in KIND_DIRS:
        want = listed.get(kind) if isinstance(listed.get(kind), dict) else {}
        have = corpus.recipes[kind]
        for rid in sorted(set(want) - set(have)):
            errors.append("manifest lists missing %s recipe %s" % (kind, rid))
        for rid in sorted(set(have) - set(want)):
            errors.append("%s recipe %s is not in the manifest" % (kind, rid))
        for rid in sorted(set(have) & set(want)):
            if want[rid] != canonical_sha256(have[rid].recipe):
                errors.append("%s recipe %s does not match its manifest digest" % (kind, rid))
    return errors


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_recipe(directory: Union[str, Path], recipe: Mapping[str, Any], *, update_manifest: bool = True) -> Path:
    """Write a recipe into the corpus (overwriting its own previous version).

    Only schema-v2, schema-valid, privacy-clean recipes are stored; anything else raises
    :class:`CorpusError` and leaves the corpus untouched."""
    errors = schema.validate(recipe)
    if errors:
        raise CorpusError("recipe is not valid: %s" % "; ".join(errors[:3]))
    violations = privacy.lint_recipe(recipe)
    if violations:
        raise CorpusError("recipe violates the privacy policy: %s" % ", ".join(sorted({v.code for v in violations})))
    path = recipe_path(directory, recipe)
    _atomic_write(path, dump_recipe(recipe))
    if update_manifest:
        write_manifest(directory)
    return path


# --------------------------------------------------------------------------------------------
# Engine-facing book
# --------------------------------------------------------------------------------------------

@dataclass
class ExploitHint:
    """An exploit recipe selected for a finding (an *advice* for the bounded planner; the native plan
    is always the fallback).  ``operators`` are allowlisted ids; ``params`` carries ``payload_family``,
    ``oracle_family``, ``controls`` and the deferred preconditions the engine must confirm."""

    recipe_id: str
    maturity: str
    operators: List[str]
    params: Dict[str, Any] = field(default_factory=dict)
    kind: str = "exploit"
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {"recipe_id": self.recipe_id, "kind": self.kind, "maturity": self.maturity,
                "operators": list(self.operators), "params": dict(self.params), "score": self.score}


@dataclass
class FixCandidate:
    """A fix recipe selected for a finding: an allowlisted ``operator`` and typed ``params``.  The
    operator must still prove ``deferred_preconditions`` against the code, and the result must pass the
    full proof sandwich - a recipe never weakens that.  A guidance recipe may instead name a
    ``transformation`` (``operator`` is then empty): inert data for the AI fix lane's prompt only."""

    recipe_id: str
    maturity: str
    operator: str
    params: Dict[str, Any] = field(default_factory=dict)
    deferred_preconditions: List[str] = field(default_factory=list)
    deferred_negative_constraints: List[str] = field(default_factory=list)
    kind: str = "fix"
    score: float = 0.0
    transformation: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {"recipe_id": self.recipe_id, "kind": self.kind, "maturity": self.maturity,
               "operator": self.operator, "params": dict(self.params),
               "deferred_preconditions": list(self.deferred_preconditions),
               "deferred_negative_constraints": list(self.deferred_negative_constraints), "score": self.score}
        if self.transformation:
            out["transformation"] = self.transformation
        return out


def _persisted_stats(recipe: Mapping[str, Any]) -> stats_mod.RecipeStats:
    raw = recipe.get("stats") if isinstance(recipe.get("stats"), Mapping) else {}
    kind = str(recipe.get("kind", "exploit"))
    rs = stats_mod.RecipeStats(kind=kind)
    for name in ("matched", "attempted", "sink_reached", "oracle_verified", "accelerated", "fix_materialized",
                 "fix_proven", "detected", "timed_out", "regressions", "false_matches", "independent_shapes"):
        setattr(rs, name, int(raw.get(name, 0) or 0))
    rs.duration_s = float(raw.get("duration_s", 0.0) or 0.0)
    return rs


class RecipeBook:
    """Runtime facade over a :class:`Corpus` for the verification and fix engines."""

    def __init__(
        self,
        corpus: Optional[Corpus] = None,
        *,
        include_candidates: bool = False,
        store: Optional[stats_mod.StatsStore] = None,
    ) -> None:
        self.corpus = corpus if corpus is not None else load_corpus()
        self.include_candidates = bool(include_candidates)
        self.store = store if store is not None else stats_mod.StatsStore()

    # -- selection ------------------------------------------------------------------------
    def _ranked(self, kind: str, facts: matching.MatchFacts, *, guidance: bool, materializable: bool
                ) -> List[Tuple[LoadedRecipe, matching.MatchResult, float]]:
        live = stats_mod.aggregate(self.store.events)
        out = []
        if guidance:
            pool = [r for r in self.corpus.select(kind, include_guidance=True) if r.effective_maturity == "guidance"]
        else:
            pool = self.corpus.select(kind, include_candidates=self.include_candidates)
        for item in pool:
            result = matching.match_recipe(item.recipe, facts)
            if not result.matched:
                continue
            if materializable and not result.materializable:
                continue
            base = live.get(item.id) or _persisted_stats(item.recipe)
            confidence = result.specificity / float(result.specificity + 2)
            out.append((item, result, stats_mod.expected_utility(base, confidence=confidence)))
        out.sort(key=lambda t: (-ids.MATURITY_RANK.get(t[0].effective_maturity, 0), -t[2], t[0].id))
        return out

    def exploit_hints(self, descriptor: FindingDescriptor, framework: Optional[str] = None, *, target_count: int = 1
                      ) -> List[ExploitHint]:
        """Executable (stable, or candidate when allowed) exploit recipes matching ``descriptor`` with a
        unique target, best first.  Guidance and ambiguous matches are not returned here."""
        facts = matching.facts_from_descriptor(descriptor, framework=framework, target_count=target_count)
        hints: List[ExploitHint] = []
        for item, result, score in self._ranked("exploit", facts, guidance=False, materializable=True):
            r = item.recipe
            params: Dict[str, Any] = {"controls": list(r.get("controls") or [])}
            if r.get("payload_family"):
                params["payload_family"] = r["payload_family"]
            if r.get("oracle_family"):
                params["oracle_family"] = r["oracle_family"]
            if result.deferred_preconditions:
                params["deferred_preconditions"] = list(result.deferred_preconditions)
            if result.deferred_negative_constraints:
                params["deferred_negative_constraints"] = list(result.deferred_negative_constraints)
            hints.append(ExploitHint(item.id, item.effective_maturity, list(r.get("operators") or []), params,
                                     score=round(score, 9)))
        return hints

    def fix_candidates(self, descriptor: FindingDescriptor, *, target_count: int = 1) -> List[FixCandidate]:
        """Executable fix recipes matching ``descriptor`` with a unique target, best first."""
        facts = matching.facts_from_descriptor(descriptor, target_count=target_count)
        out: List[FixCandidate] = []
        for item, result, score in self._ranked("fix", facts, guidance=False, materializable=True):
            r = item.recipe
            if not ids.is_fix_operator(r.get("operator")):
                continue                  # a transformation recipe is inert (governance keeps it guidance anyway)
            out.append(FixCandidate(
                item.id, item.effective_maturity, str(r.get("operator")), dict(r.get("params") or {}),
                list(result.deferred_preconditions), list(result.deferred_negative_constraints), score=round(score, 9)))
        return out

    def guidance_hints(self, descriptor: FindingDescriptor, framework: Optional[str] = None, *, target_count: int = 1
                       ) -> Dict[str, List[Any]]:
        """Inert guidance for the bounded planner: guidance-maturity recipes that match (ambiguous
        matches included).  Returned objects have ``maturity == 'guidance'`` and must never be executed."""
        facts = matching.facts_from_descriptor(descriptor, framework=framework, target_count=target_count)
        out: Dict[str, List[Any]] = {"exploit": [], "fix": []}
        for item, result, score in self._ranked("exploit", facts, guidance=True, materializable=False):
            r = item.recipe
            out["exploit"].append(ExploitHint(item.id, "guidance", list(r.get("operators") or []),
                                              {"controls": list(r.get("controls") or [])}, score=round(score, 9)))
        for item, result, score in self._ranked("fix", facts, guidance=True, materializable=False):
            r = item.recipe
            out["fix"].append(FixCandidate(item.id, "guidance", str(r.get("operator") or ""),
                                           dict(r.get("params") or {}), score=round(score, 9),
                                           transformation=r.get("transformation") if not r.get("operator") else None))
        return out

    # -- outcomes ---------------------------------------------------------------------------
    def record_outcome(self, recipe_id: str, kind: Optional[str] = None, **fields: Any) -> stats_mod.OutcomeEvent:
        """Record one anonymous outcome event (see :class:`pyspector.evolve.stats.OutcomeEvent`).  The
        kind defaults to the corpus recipe's kind (``exploit`` when the recipe is unknown)."""
        if kind is None:
            hit = self.corpus.find(recipe_id)
            kind = hit.kind if hit is not None else "exploit"
        if kind not in ids.RECIPE_KINDS:
            raise ValueError("unknown recipe kind: %r" % (kind,))
        payload = dict(fields)
        payload.update({"recipe_id": recipe_id, "kind": kind})
        return self.store.record(stats_mod.OutcomeEvent.from_dict(payload))

    def stats(self) -> Dict[str, stats_mod.RecipeStats]:
        return stats_mod.aggregate(self.store.events)

    def detection_fragment(self) -> "DetectionFragment":
        return compile_detection_fragment(self.corpus, include_candidates=self.include_candidates)


# --------------------------------------------------------------------------------------------
# Detection recipes -> ruleset fragment
# --------------------------------------------------------------------------------------------

@dataclass
class DetectionFragment:
    """Compiled detection recipes.  ``toml`` is empty exactly when nothing was compiled."""

    toml: str = ""
    entries: List[Dict[str, Any]] = field(default_factory=list)        # {"recipe_id", "table", "id"}
    guards: List[Dict[str, Any]] = field(default_factory=list)         # guard recipes, as negative-constraint data
    skipped: List[Tuple[str, str]] = field(default_factory=list)       # (recipe_id, reason)

    def __bool__(self) -> bool:
        return bool(self.toml)

    def __str__(self) -> str:
        return self.toml


_RULE_FILES = ("built-in-rules.toml", "built-in-rules-ai.toml")


def builtin_rule_ids() -> List[str]:
    """Ids of every ``[[rule]]`` of the built-in rule files (a recipe sink may only report as one)."""
    return list(_builtin_rule_ids())


@functools.lru_cache(maxsize=1)
def _builtin_rule_ids() -> Tuple[str, ...]:
    rules_dir = Path(__file__).resolve().parent.parent / "rules"
    found: Dict[str, None] = {}
    for name in _RULE_FILES:
        path = rules_dir / name
        if path.exists():
            for rule in toml.load(str(path)).get("rule", []) or []:
                found.setdefault(str(rule["id"]), None)
    return tuple(found)


def _q(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def _table(name: str, pairs: Sequence[Tuple[str, Any]]) -> str:
    lines = ["[[%s]]" % name]
    for key, value in pairs:
        if isinstance(value, bool):
            lines.append("%s = %s" % (key, "true" if value else "false"))
        elif isinstance(value, int):
            lines.append("%s = %d" % (key, value))
        else:
            lines.append("%s = %s" % (key, _q(str(value))))
    return "\n".join(lines)


def _structural_ok(recipe: Mapping[str, Any]) -> bool:
    cap = recipe.get("capability") or {}
    structural = ids.STRUCTURAL_PREDICATES_BY_CAPABILITY.get(str(cap.get("type")), ())
    return any(isinstance(p, Mapping) and p.get("type") in structural for p in recipe.get("predicates") or [])


def compile_detection_fragment(
    source: Union[Corpus, Iterable[Mapping[str, Any]], None] = None,
    *,
    include_candidates: bool = False,
    known_rule_ids: Optional[Iterable[str]] = None,
) -> DetectionFragment:
    """Compile detection recipes to ruleset TOML (extra ``taint_source``/``taint_sink``/
    ``taint_sanitizer`` entries).

    ``source`` is a :class:`Corpus` (default: the default corpus) or an iterable of recipe dicts; in
    both cases only recipes whose *calculated* maturity allows execution are compiled (stable, plus
    candidates when ``include_candidates``).  A recipe compiles only if it states a structural predicate
    of its capability type; sinks must name an existing ``[[rule]]`` of the same vulnerability class.
    Propagators and guards cannot be expressed in the ruleset: guards are returned as negative-constraint
    data (``fragment.guards``), propagators are recorded in ``fragment.skipped``.  Output is sorted by
    (table, recipe id) and therefore deterministic; no recipes -> the empty fragment."""
    if source is None:
        source = load_corpus()
    if isinstance(source, Corpus):
        selected = [r.recipe for r in source.select("detection", include_candidates=include_candidates)]
    else:
        allowed = {"stable", "candidate"} if include_candidates else {"stable"}
        selected = []
        for recipe in source:
            if isinstance(recipe, Mapping) and recipe.get("kind") == "detection" and not schema.validate(recipe) \
                    and not privacy.lint_recipe(recipe) \
                    and governance.effective_maturity(recipe) in allowed:
                selected.append(dict(recipe))
    rules = set(known_rule_ids) if known_rule_ids is not None else set(builtin_rule_ids())
    tables: Dict[str, List[Tuple[str, str]]] = {"taint_source": [], "taint_sink": [], "taint_sanitizer": []}
    fragment = DetectionFragment()
    for recipe in sorted(selected, key=lambda r: str(r.get("id"))):
        rid = str(recipe["id"])
        cap = recipe["capability"]
        ctype = cap["type"]
        app = recipe.get("applicability") or {}
        if ctype == "guard":
            fragment.guards.append({
                "recipe_id": rid, "class": app.get("class"), "sink_family": app.get("sink_family"),
                "guard_kind": cap.get("guard_kind"), "callee": cap.get("callee"),
            })
            continue
        if ctype == "propagator":
            fragment.skipped.append((rid, "propagators-have-no-ruleset-representation"))
            continue
        if not _structural_ok(recipe):
            fragment.skipped.append((rid, "no-structural-predicate"))
            continue
        callee = cap["callee"]
        if ctype == "source":
            table, entry_id = "taint_source", "TSR-%s" % rid
            text = _table(table, [
                ("id", entry_id), ("description", "Recipe-derived taint source (%s)." % rid),
                ("function_call", callee), ("taint_target", "return")])
        elif ctype == "sink":
            rule_id = cap["rule_id"]
            if rule_id not in rules:
                fragment.skipped.append((rid, "unknown-rule-id"))
                continue
            table, entry_id = "taint_sink", "SKR-%s" % rid
            pairs: List[Tuple[str, Any]] = [
                ("id", entry_id), ("vulnerability_id", rule_id),
                ("description", "Recipe-derived taint sink (%s)." % rid), ("function_call", callee)]
            if cap.get("receiver") is True:
                pairs.append(("vulnerable_receiver", True))
            elif cap.get("argument_keyword") is not None:
                pairs.append(("vulnerable_keyword", cap["argument_keyword"]))
            else:
                pairs.append(("vulnerable_parameter_index", int(cap["argument_index"])))
            pairs.append(("is_method", cap.get("call_shape") == "method"))
            if cap.get("triggers_on"):
                pairs.append(("triggers_on", cap["triggers_on"]))
            text = _table(table, pairs)
        else:  # sanitizer
            table, entry_id = "taint_sanitizer", "SNR-%s" % rid
            pairs = [("id", entry_id), ("description", "Recipe-derived taint sanitizer (%s)." % rid),
                     ("function_call", callee)]
            if cap.get("transforms_to"):
                pairs.append(("transforms_to", cap["transforms_to"]))
            text = _table(table, pairs)
        tables[table].append((rid, text))
        fragment.entries.append({"recipe_id": rid, "table": table, "id": entry_id})
    blocks = [text for table in ("taint_source", "taint_sink", "taint_sanitizer") for _, text in tables[table]]
    if blocks:
        fragment.toml = "# pyspector recipe fragment (generated from the detection corpus)\n\n" + "\n\n".join(blocks) + "\n"
    return fragment


def apply_fragment(rules_toml: str, fragment: Union[DetectionFragment, str]) -> str:
    """``rules_toml`` extended with ``fragment``; an empty fragment returns ``rules_toml`` unchanged
    (byte-identical)."""
    text = fragment.toml if isinstance(fragment, DetectionFragment) else str(fragment)
    if not text:
        return rules_toml
    return rules_toml.rstrip("\n") + "\n\n" + text
