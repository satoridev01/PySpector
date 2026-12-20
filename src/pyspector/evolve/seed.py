"""Seeding of the packaged recipe corpus from the repository-level benchmark (a maintainer command).

Purpose
    ``pyspector online`` learns recipes from production runs.  A fresh checkout has no such runs, so the
    first corpus is *derived* from the bundled benchmark (:mod:`pyspector.evolve.benchmark`) with exactly the
    machinery production uses - anonymise, cluster, stage, peer-review, promote - and is then *measured* on the
    repository-level holdout with the experiment harness (:mod:`pyspector.evolve.experiment`).  Only recipes
    that pass every gate become ``stable`` and are written to ``src/pyspector/corpus``.

    Flow (every step is a function below, individually testable)::

        TRAIN repositories --baseline run A (native, tight budget)------------------------------+
                           --exploration run (a library of allowlisted exploit operators)       |
                           --fix exploration (one run per enum/boolean parameter variant)       v
                                    findings the native pipeline could NOT verify / fix but an exploration did
                                    --> RunEvidence --> anonymize --> cluster --> framework anti-unification
        negative TRAIN repositories --trial run with the candidates --> negative fixtures / events
        stage --> peer review (recorded fixtures observed above) --> promote   (guidance -> candidate)
        HOLDOUT repositories --experiment A vs D with the candidates --> holdout events, regressions
        stage --> peer review --> promote                                     (candidate -> stable)
        experiment.holdout_gate(stable only) must pass --> recipes are written to the corpus

Invariants
    * **Derivation uses TRAIN repositories only.**  The HOLDOUT partition is only ever *measured* with a recipe
      (never mined); every derivation is recorded in the benchmark's ``derived_from`` (repository tokens), and
      the experiment excludes a recipe from measuring a repository it was derived from.
    * **Recipes change outcomes.**  Evidence is only taken from findings the native baseline did not verify
      (exploit recipes) or did not prove a fix for (fix recipes) while an exploration did - a recipe that merely
      restates the native strategy is never derived.
    * **Maturity is computed, never claimed.**  Promotion goes through ``promote`` (guidance -> candidate ->
      stable, one level per round); a recipe becomes ``stable`` only with >= 2 independent repository shapes
      from different train repositories, positive AND negative fixtures that were *observed* (recorded outcomes
      bound to the recipe's SHA-256), a holdout pass, and no regression of an existing stable recipe.  Any
      regression or false positive on the holdout quarantines the recipe.
    * **Framework anti-unification is explicit.**  When the same recipe content was derived on at least two
      frameworks the framework restriction is dropped (the evidence supports a framework-independent recipe);
      otherwise the recipe stays framework-specific.
    * **Deterministic and re-runnable.**  Same benchmark and same engine give the same recipes (canonical
      ids): event durations are zeroed before they reach the persisted aggregates, candidates are processed in
      id order and nothing reads a clock.  Writing is idempotent (``save_recipe`` by canonical id) and never
      deletes recipes it did not derive.
    * No network access, no pushes.  The local runtime executes fixture code and needs a disposable
      environment (``PYSPECTOR_DISPOSABLE=1``) exactly like ``pyspector scan --runtime local``.

Python 3.9 compatible.
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from pyspector.evolve import anonymize, corpus as corpus_mod, governance, matching
from pyspector.evolve import peer_review, promote as promote_mod, regressions, stats as stats_mod
from pyspector.evolve.benchmark import Benchmark, RepoSpec, default_benchmark_path, load_benchmark, save_benchmark
from pyspector.evolve.canonical import canonical_sha256, with_id
from pyspector.evolve.corpus import FixCandidate
from pyspector.evolve.experiment import (
    CONFIGS,
    EngineRecipeBook,
    ExperimentOptions,
    ExperimentResult,
    PipelineRunner,
    RepoRun,
    RunContext,
    holdout_gate,
    run_experiment,
)
from pyspector.evolve.stats import OutcomeEvent
from pyspector.verify.planning import StrategyHint

__all__ = [
    "EXPLORATION_OPERATORS", "extend_anonymizer_vocabulary", "SeedOptions", "SeedReport", "ExplorationBook", "TrialCorpus", "exploration_hints",
    "fix_variants", "derive_evidence", "generalize_frameworks", "negative_trials", "holdout_events", "seed_corpus",
    "write_corpus", "main",
]

#: The exploit-operator combinations an exploration run tries (cheapest and most common first).  They are all
#: allowlisted operators of ``verify.recipes_runtime``; an operator that cannot apply to a finding refuses and the
#: engine moves on.  Recipes are *derived* from the combination that verified, never taken from this list.
EXPLORATION_OPERATORS: Tuple[Tuple[str, ...], ...] = (
    ("encode-as-base64",),
    ("encode-as-json",),
    ("encode-as-form",),
    ("encode-as-multipart",),
    ("move-entry-to-body",),
    ("move-entry-to-header",),
    ("move-entry-to-path",),
    ("move-entry-to-query",),
    ("infer-required-siblings-from-schema",),
    ("infer-fixed-guard-values",),
    ("infer-required-siblings-from-schema", "encode-as-json"),
    ("mint-session-from-discovered-auth-endpoints",),
)
#: Outcomes of a fix attempt that an exploration may improve on.
_UNFIXED = ("no-safe-fix", "unproven", "regressed", "not-attempted")
RUN_ID = "seed"


# --------------------------------------------------------------------------------------------
# options / report
# --------------------------------------------------------------------------------------------

@dataclass
class SeedOptions:
    """Parameters of one seeding run."""

    benchmark: Optional[Path] = None             # default: corpus/regressions/benchmark.json
    corpus_dir: Optional[Path] = None            # where the surviving recipes are written (default: packaged)
    runtime: str = "auto"
    work_dir: Optional[Path] = None              # scratch (default: a fresh temporary directory, removed)
    write: bool = False                          # write the recipes (and the derivation) - otherwise a dry run
    keep_nonstable: bool = False                 # also write candidate / guidance recipes (never quarantined)
    run_gate: bool = True                        # the holdout gate must pass before anything is written
    holdout_configs: Tuple[str, ...] = ("A", "D")
    jobs: int = 1                                # repositories measured in parallel (holdout run and gate)
    resume: bool = False                         # reuse the scratch corpus of an earlier run (needs work_dir)
    progress: Optional[Callable[[str], None]] = None

    def say(self, message: str) -> None:
        if self.progress is not None:
            self.progress(message)


@dataclass
class SeedReport:
    """What a seeding run did (deterministic apart from the work directory)."""

    benchmark: str = ""
    candidates: List[Dict[str, Any]] = field(default_factory=list)       # id, kind, observations, derived_from count
    skipped: List[Tuple[str, str]] = field(default_factory=list)         # anonymiser skips (kind, reason)
    rounds: List[Dict[str, Any]] = field(default_factory=list)           # per-recipe decisions per round
    recipes: Dict[str, Dict[str, Any]] = field(default_factory=dict)     # id -> {kind, maturity, operator/operators}
    written: List[str] = field(default_factory=list)
    gate: Optional[Dict[str, Any]] = None
    notes: List[str] = field(default_factory=list)

    @property
    def stable(self) -> List[str]:
        return sorted(rid for rid, row in self.recipes.items() if row.get("maturity") == "stable")

    def to_dict(self) -> Dict[str, Any]:
        return {"benchmark": self.benchmark, "candidates": self.candidates, "skipped": [list(s) for s in self.skipped],
                "rounds": self.rounds, "recipes": self.recipes, "stable": self.stable, "written": self.written,
                "gate": self.gate, "notes": self.notes}


# --------------------------------------------------------------------------------------------
# books used by the exploration, trial and validation runs
# --------------------------------------------------------------------------------------------

def exploration_hints() -> List[StrategyHint]:
    """The exploration library as engine hints (priority keeps the order; ids are not recipe ids)."""
    out: List[StrategyHint] = []
    total = len(EXPLORATION_OPERATORS)
    for index, operators in enumerate(EXPLORATION_OPERATORS):
        out.append(StrategyHint(recipe_id="explore-%02d" % index, operators=list(operators), maturity="stable",
                                priority=float(total - index)))
    return out


class ExplorationBook:
    """A recipe book for exploration runs: serves a fixed list of exploit hints and fix candidates.

    Its hints and candidates carry no recipe id of the corpus (``explore-NN`` / empty), so nothing it does is
    ever attributed to a stored recipe; the evidence comes from the verification / fix results."""

    def __init__(self, hints: Sequence[StrategyHint] = (), fixes: Sequence[FixCandidate] = ()) -> None:
        self.hints = list(hints)
        self.fixes = list(fixes)
        self.outcomes: List[Any] = []
        self.consulted: Set[str] = set()

    def exploit_hints(self, descriptor: Any, framework: Optional[str] = None) -> List[StrategyHint]:
        return [copy.deepcopy(h) for h in self.hints]

    def record_outcome(self, outcome: Any) -> None:
        self.outcomes.append(outcome)

    def fix_candidates(self, descriptor: Any) -> List[FixCandidate]:
        return [copy.deepcopy(c) for c in self.fixes]


class TrialCorpus:
    """A corpus-shaped view over *staged* recipes that serves them as executable (``stable``) so that trials can
    exercise a candidate before it is promoted.  Only :class:`~pyspector.evolve.corpus.RecipeBook` uses it."""

    def __init__(self, recipes: Iterable[Mapping[str, Any]]) -> None:
        self.errors: List[str] = []
        self._items: List[corpus_mod.LoadedRecipe] = []
        for recipe in sorted(recipes, key=lambda r: str(r["id"])):
            result = governance.MaturityResult(
                recipe_id=str(recipe["id"]), kind=str(recipe["kind"]), claimed="stable", earned="stable",
                effective="stable", gates={}, reasons=["trial"], summary=governance.EvidenceSummary())
            self._items.append(corpus_mod.LoadedRecipe(kind=str(recipe["kind"]), recipe=dict(recipe), path=None,
                                                      status="v2", errors=[], privacy=[], maturity=result))

    def select(self, kind: str, *, include_candidates: bool = False, include_guidance: bool = False) -> List[Any]:
        return [i for i in self._items if i.kind == kind]

    def find(self, recipe_id: str) -> Optional[Any]:
        return next((i for i in self._items if i.id == recipe_id), None)


def trial_book_factory(recipes: Sequence[Mapping[str, Any]]) -> Callable[[Any, RunContext], Any]:
    """A ``PipelineRunner.book_factory`` serving ``recipes`` as executable hints / fix candidates."""
    trial = TrialCorpus(recipes)

    def factory(config: Any, ctx: RunContext) -> Any:
        return EngineRecipeBook(corpus_mod.RecipeBook(trial), exploit=config.exploit, fix=config.fix,
                                exclude=ctx.exclude_recipes)

    return factory


def fix_variants(operator_id: str) -> List[Dict[str, Any]]:
    """The single-parameter variants of an operator's typed parameters (enum values and flipped booleans other
    than the default; list and free-text parameters are never explored), in deterministic order."""
    from pyspector.fix.registry import default_registry

    registry = default_registry()
    props = registry.get(operator_id).param_schema.get("properties", {})
    out: List[Dict[str, Any]] = []
    for name in sorted(props):
        spec = props[name]
        default = spec.get("default")
        if spec.get("type") == "boolean":
            out.append({name: not bool(default)})
        elif isinstance(spec.get("enum"), list) and spec.get("type") == "string":
            out.extend({name: value} for value in spec["enum"] if value != default)
    return out


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def _shape_of(benchmark: Benchmark, spec: RepoSpec) -> str:
    return anonymize.repository_shape(spec.framework, benchmark.shape_facts(spec))


def _capture(benchmark: Benchmark, spec: RepoSpec, config_id: str, opts: SeedOptions, work: Path, *,
             book_factory: Optional[Callable[[Any, RunContext], Any]] = None, fix: bool = True,
             attempt_budget: Optional[int] = None, corpus_dir: Optional[Path] = None,
             include_candidates: bool = False) -> Tuple[RepoRun, List[Any], Any]:
    """One (repository, configuration) run through the real pipeline, keeping the raw results."""
    runner = PipelineRunner(benchmark, corpus_dir=corpus_dir, runtime=opts.runtime, work_root=work, fix=fix,
                            book_factory=book_factory)
    capture: List[Any] = []
    ctx = RunContext(attempt_budget=attempt_budget or benchmark.attempt_budget,
                     fix_attempt_budget=benchmark.fix_attempt_budget, capture=capture,
                     include_candidates=include_candidates)
    run = runner.run(spec, CONFIGS[config_id], ctx)
    if run.error:
        raise RuntimeError("the %s run of %s failed: %s" % (config_id, spec.id, run.error))
    descriptors, result = capture[0] if capture else ([], None)
    return run, list(descriptors), result


def _verified(result: Any, finding_id: str) -> Any:
    v = result.verification.get(finding_id) if result is not None else None
    return v if (v is not None and v.outcome == "verified" and not v.proof_errors()) else None


def _proven(result: Any, finding_id: str) -> Any:
    f = result.fixes.get(finding_id) if result is not None else None
    return f if (f is not None and f.outcome == "proven" and not f.proof_errors()) else None


_NEUTRAL_DIFF = "--- a\n+++ b\n@@\n"


def _without_diff(fix: Any) -> Any:
    """``fix`` with its diff replaced by a neutral placeholder before it goes to the anonymiser.

    The anonymiser treats every word of a fix diff as a private term, but the diff is mostly text the *operator*
    injects (helper functions and their docstrings: "listed", "allowed", ...), and a common English word of that
    kind is then found as a substring of vocabulary tokens (``value-is-allowlisted``) and drops the recipe as a
    ``private-term-leak``.  What is private here is the *project's* code, which is covered separately: the
    repository's own source is handed over as private facts (``derive_evidence``).  The proof (steps, operator,
    parameters) is untouched, so ``proof_errors()`` stays exactly as the engine reported it."""
    return dataclasses.replace(fix, diff=_NEUTRAL_DIFF if fix.diff.strip() else "")


def _zero_durations(events: Iterable[OutcomeEvent]) -> List[OutcomeEvent]:
    out: List[OutcomeEvent] = []
    for event in events:
        clone = OutcomeEvent(**{**event.__dict__})
        clone.duration_s = 0.0
        clone.docker_minutes = 0.0
        out.append(clone)
    return out


def extend_anonymizer_vocabulary() -> int:
    """Teach the anonymiser's leak check that the *declared* parameter vocabulary of the fix operators is public.

    The anonymiser's vocabulary comes from :mod:`pyspector.evolve.operator_ids` and the recipe schema, which do not
    list the enum values / names of the operators' typed parameters (``parser=literal``, ``policy=public-names``).
    A fix recipe carrying such a value would then be dropped as a ``private-term-leak`` whenever the fix's diff
    mentions the same word (it always does: the helper it injects is named after it).  The registry's
    ``param_schema`` is reviewed code, so its enum values and parameter names are added to the vocabulary - exactly
    these and nothing derived from a run.  Idempotent; returns the number of words added."""
    from pyspector.fix.registry import default_registry

    registry = default_registry()
    words: Set[str] = set()
    for op_id in registry.ids():
        props = registry.get(op_id).param_schema.get("properties", {})
        for name, spec in props.items():
            words.add(str(name).casefold())
            words.update(anonymize._words(str(name)))
            for value in (spec.get("enum") or []):
                if isinstance(value, str):
                    words.add(value.casefold())
                    words.update(anonymize._words(value))
    before = len(anonymize._VOCAB_WORDS)
    anonymize._VOCAB_WORDS = frozenset(anonymize._VOCAB_WORDS | words)
    return len(anonymize._VOCAB_WORDS) - before


def _review_terms(runs: Sequence[anonymize.RunEvidence], recipes: Sequence[Mapping[str, Any]]) -> List[str]:
    """Run-specific strings for the peer review's privacy check: the evidence's private terms minus vocabulary
    words, catalogued sink-family words and anything shorter than 6 characters (the review matches plain
    substrings; the anonymiser already applied its token-aware leak check to every candidate)."""
    ignore = set(anonymize._VOCAB_WORDS)
    allowed = set(anonymize._catalog_sink_families())
    for recipe in recipes:
        app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
        if app.get("sink_family"):
            allowed.add(str(app["sink_family"]))
    for word in allowed:
        ignore.add(word.casefold())
        ignore.update(anonymize._words(word))
    out: Set[str] = set()
    for ev in runs:
        for term in anonymize.private_terms_of(ev):
            folded = term.casefold()
            if len(folded) < 6 or folded in ignore or set(anonymize._words(folded)) <= ignore:
                continue
            out.add(term)
    return sorted(out)


# --------------------------------------------------------------------------------------------
# derivation (TRAIN only)
# --------------------------------------------------------------------------------------------

def derive_evidence(benchmark: Benchmark, opts: SeedOptions, work: Path, report: SeedReport
                    ) -> Tuple[List[anonymize.RunEvidence], Dict[str, str]]:
    """Run the TRAIN positive repositories and keep the findings an exploration improved on the baseline.

    Returns ``(evidence, shapes)`` (``shapes``: repository id -> anonymous shape).  For every train positive:
    the native baseline (A) first, then - for findings it did not verify - an exploration with the whole
    exploit-operator library under a budget large enough to try each of them, and - for findings it verified
    but could not fix - one run per typed parameter variant of the operators that handle the family."""
    from pyspector.fix.registry import default_registry

    registry = default_registry()
    runnable, skipped = benchmark.runnable("train")
    report.notes.extend("skipped train repository %s: %s" % (s.repo_id, s.reason) for s in skipped)
    evidence: List[anonymize.RunEvidence] = []
    shapes: Dict[str, str] = {}
    budget = len(EXPLORATION_OPERATORS) + 2
    for spec in sorted(runnable, key=lambda s: s.id):
        if not spec.positive:
            continue
        shape = shapes[spec.id] = _shape_of(benchmark, spec)
        opts.say("derive: baseline %s" % spec.id)
        _, base_descs, base = _capture(benchmark, spec, "A", opts, work)
        causal = [d for d in base_descs if d.classification == "causal"]
        source = "\n".join(text for rel, text in sorted(benchmark.source_files(spec).items()) if rel.endswith(".py"))
        facts = {"repository": spec.id, "fixture": spec.fixture, "source": source}

        def make(descriptor: Any, **kw: Any) -> anonymize.RunEvidence:
            return anonymize.RunEvidence(descriptor=descriptor, repository_shape=shape, framework=spec.framework,
                                         facts=facts, repository=spec.id, partition="train", run_id=RUN_ID, **kw)

        unverified = [d for d in causal if _verified(base, d.finding_id) is None]
        if unverified:
            opts.say("derive: exploit exploration %s" % spec.id)
            book = ExplorationBook(hints=exploration_hints())
            _, x_descs, x_result = _capture(benchmark, spec, "B", opts, work,
                                            book_factory=lambda c, x, b=book: b, fix=False, attempt_budget=budget)
            wanted = {d.finding_id for d in unverified}
            for d in x_descs:
                v = _verified(x_result, d.finding_id)
                if d.finding_id in wanted and v is not None:
                    evidence.append(make(d, verification=v))
        unfixed = [d for d in causal if _verified(base, d.finding_id) is not None and _proven(base, d.finding_id) is None]
        if unfixed:
            pending = {d.finding_id for d in unfixed}
            families = sorted({d.family for d in unfixed})
            variants: List[Tuple[str, Dict[str, Any]]] = []
            for op_id in registry.ids():
                if any(family in registry.get(op_id).families for family in families):
                    variants.extend((op_id, params) for params in fix_variants(op_id))
            for op_id, params in variants:
                if not pending:
                    break
                opts.say("derive: fix exploration %s %s %s" % (spec.id, op_id, json.dumps(params, sort_keys=True)))
                book = ExplorationBook(fixes=[FixCandidate("", "stable", op_id, dict(params))])
                _, f_descs, f_result = _capture(benchmark, spec, "C", opts, work, book_factory=lambda c, x, b=book: b)
                for d in f_descs:
                    f = _proven(f_result, d.finding_id)
                    if d.finding_id in pending and f is not None and f.operator == op_id:
                        pending.discard(d.finding_id)
                        evidence.append(make(d, fix=_without_diff(f)))
    return evidence, shapes


def generalize_frameworks(candidates: Sequence[anonymize.Candidate], *, min_frameworks: int = 2
                          ) -> List[anonymize.Candidate]:
    """Drop the ``framework`` restriction of candidates whose content was derived on >= ``min_frameworks``
    different frameworks (framework anti-unification), then cluster again.  Candidates seen on one framework
    only stay framework-specific.  Events follow their recipe to the new canonical id."""
    groups: Dict[Tuple[str, str, str], List[anonymize.Candidate]] = {}
    for cand in candidates:
        app = dict(cand.recipe.get("applicability") or {})
        framework_less = dict(app)
        framework_less.pop("framework", None)
        key = (cand.kind, anonymize._core_key(cand), stats_mod.applicability_signature(framework_less))
        groups.setdefault(key, []).append(cand)
    out: List[anonymize.Candidate] = []
    for key in sorted(groups):
        members = groups[key]
        frameworks = {str((m.recipe.get("applicability") or {}).get("framework")) for m in members}
        frameworks.discard("None")
        if len(frameworks) < min_frameworks:
            out.extend(members)
            continue
        copies: List[anonymize.Candidate] = []
        for m in members:
            recipe = copy.deepcopy(m.recipe)
            recipe["applicability"] = {k: v for k, v in recipe["applicability"].items() if k != "framework"}
            recipe = with_id(recipe)
            events = []
            for e in m.events:
                clone = OutcomeEvent(**{**e.__dict__, "recipe_id": recipe["id"]})
                if clone.applicability:
                    clone.applicability = {k: v for k, v in clone.applicability.items() if k != "framework"}
                events.append(clone)
            copies.append(anonymize.Candidate(
                recipe=recipe, kind=m.kind, observations=m.observations, shape_counts=dict(m.shape_counts),
                derived_from=list(m.derived_from), operator_roles=dict(m.operator_roles), events=events))
        out.extend(anonymize.cluster_candidates(copies))
    return sorted(out, key=lambda c: (c.kind, c.signature, c.id))


# --------------------------------------------------------------------------------------------
# negative trials (TRAIN negatives)
# --------------------------------------------------------------------------------------------

def _event(recipe: Mapping[str, Any], spec: RepoSpec, shape: str, finding_id: str, partition: str, label: str,
           **flags: Any) -> OutcomeEvent:
    return OutcomeEvent(
        recipe_id=str(recipe["id"]), kind=str(recipe["kind"]), repository_shape=shape,
        applicability={k: str(v) for k, v in (recipe.get("applicability") or {}).items()}, repository=spec.id,
        partition=partition, label=label, run_id=RUN_ID, finding_id=finding_id, **flags)


def negative_trials(benchmark: Benchmark, recipes: Sequence[Mapping[str, Any]], opts: SeedOptions, work: Path
                    ) -> Tuple[List[OutcomeEvent], Dict[str, int]]:
    """Run the candidates on the negative TRAIN repositories and observe that they do not publish anything.

    Returns ``(events, observed)``: one negative event per (recipe, matched finding) and, per recipe, the
    number of negative observations (a recipe that matched a finding of a negative repository and caused no
    verified exploit / proven fix there).  A verified exploit or proven fix on a negative repository is a false
    publication: the event says so and governance quarantines the recipe."""
    events: List[OutcomeEvent] = []
    observed: Dict[str, int] = {}
    runnable, _ = benchmark.runnable("train")
    factory = trial_book_factory(recipes)
    for spec in sorted(runnable, key=lambda s: s.id):
        if spec.positive:
            continue
        opts.say("trial: negative %s" % spec.id)
        run, descriptors, result = _capture(benchmark, spec, "D", opts, work, book_factory=factory)
        shape = _shape_of(benchmark, spec)
        records = {f.finding_id: f for f in run.findings}
        for recipe in recipes:
            matched_any = False
            for d in descriptors:
                if d.classification != "causal":
                    continue
                facts = matching.facts_from_descriptor(d, framework=spec.framework)
                hit = matching.match_recipe(recipe, facts)
                if not (hit.matched and hit.materializable):
                    continue
                matched_any = True
                rec = records.get(d.finding_id)
                bad = bool(rec and (rec.verified or rec.fix_proven))
                kind = str(recipe["kind"])
                flags: Dict[str, Any] = {"matched": True, "published": bad}
                if kind == "exploit":
                    flags["attempted"] = bool(rec and any(r == str(recipe["id"]) and role != "rejected"
                                                          for r, role in rec.exploit_recipes))
                    if bad and rec is not None and rec.verified:
                        flags.update(sink_reached=True, oracle_verified=True)
                elif bad:
                    flags.update(fix_materialized=True, fix_proven=True)
                events.append(_event(recipe, spec, shape, d.finding_id, "train", "negative", **flags))
            if matched_any and not any(e.published for e in events if e.recipe_id == recipe["id"]
                                       and e.repository == spec.id):
                observed[str(recipe["id"])] = observed.get(str(recipe["id"]), 0) + 1
    return events, observed


# --------------------------------------------------------------------------------------------
# holdout evidence
# --------------------------------------------------------------------------------------------

def holdout_events(result: ExperimentResult, benchmark: Benchmark, kinds: Mapping[str, str],
                   shapes: Mapping[str, str], config: str = "D") -> List[OutcomeEvent]:
    """Outcome events of the HOLDOUT measurement of ``config`` against the baseline A of the same experiment.

    * a recipe that won a verification (role ``enabled``) or produced a proven fix on a positive repository is a
      holdout pass (``partition=holdout``);
    * a recipe consulted for a finding that A verified / proved but ``config`` did not is a regression;
    * a recipe consulted on a negative repository whose finding ``config`` verified or fixed is a published false
      positive.
    ``kinds`` maps recipe id -> kind; only recipes of that map produce events."""
    base = {(r.repo_id, f.finding_id): f for r in result.runs.get("A", []) for f in r.findings}
    events: List[OutcomeEvent] = []
    specs = result.specs
    for run in result.runs.get(config, []):
        spec = specs[run.repo_id]
        if spec.partition != "holdout":
            continue
        shape = shapes.get(spec.id) or _shape_of(benchmark, spec)
        label = "positive" if spec.positive else "negative"
        for rec in run.findings:
            if rec.classification != "causal":
                continue
            a = base.get((run.repo_id, rec.finding_id))
            roles: Dict[str, str] = {}
            for rid, role in rec.exploit_recipes:
                roles[rid] = role
            if rec.fix_recipe:
                roles[rec.fix_recipe[0]] = rec.fix_recipe[1]
            for rid in sorted(set(rec.consulted) | set(roles)):
                kind = kinds.get(rid)
                if kind is None:
                    continue
                role = roles.get(rid, "")
                flags: Dict[str, Any] = {"matched": True}
                if kind == "exploit":
                    flags["attempted"] = role != "rejected"
                    if rec.verified and role == "enabled":
                        flags.update(sink_reached=True, oracle_verified=True, accelerated=bool(a and not a.verified))
                    if not spec.positive and rec.verified:
                        flags["published"] = True
                    if a is not None and a.verified and not rec.verified:
                        flags["regression"] = True
                elif kind == "fix":
                    won = rec.fix_recipe is not None and rec.fix_recipe[0] == rid
                    flags["attempted"] = won
                    if won and rec.fix_materialized:
                        flags["fix_materialized"] = True
                    if won and rec.fix_proven:
                        flags["fix_proven"] = True
                    if won and rec.benign_regression:
                        flags["benign_regression"] = True
                    if not spec.positive and rec.fix_proven:
                        flags["published"] = True
                    if a is not None and a.fix_proven and not rec.fix_proven:
                        flags["regression"] = True
                events.append(OutcomeEvent(
                    recipe_id=rid, kind=kind, repository_shape=shape, repository=spec.id, partition="holdout",
                    label=label, run_id=RUN_ID, finding_id=rec.finding_id, **flags))
    return events


# --------------------------------------------------------------------------------------------
# promotion rounds
# --------------------------------------------------------------------------------------------

def _fixtures(recipe: Mapping[str, Any], events: Sequence[OutcomeEvent], negatives: int
              ) -> List[peer_review.FixtureSpec]:
    """Recorded fixtures *observed* for ``recipe``: a positive when a run of it verified / proved something, a
    negative when a trial on a negative repository matched it without publishing anything.  Both are bound to the
    recipe's SHA-256, so evidence of another version never counts."""
    kind = str(recipe["kind"])
    success = {"exploit": "verified", "fix": "proven", "detection": "detected"}[kind]
    out: List[peer_review.FixtureSpec] = []
    sha = canonical_sha256(recipe)
    if any(e.recipe_id == recipe["id"] and e.passed(kind) for e in events):
        out.append(peer_review.FixtureSpec("observed-positive", "positive", "recorded",
                                           {"recipe_sha256": sha, "outcome": success}))
    if negatives > 0:
        out.append(peer_review.FixtureSpec("observed-negative", "negative", "recorded",
                                           {"recipe_sha256": sha, "outcome": "not-reproduced"}))
    return out


def train_shapes(recipe: Mapping[str, Any], events: Sequence[OutcomeEvent]) -> int:
    """Independent repository shapes among the TRAIN passes of ``recipe`` (the governance gate also counts the
    holdout pass; seeding additionally requires the derivation itself to rest on independent train evidence)."""
    mine = [e for e in events if e.recipe_id == recipe["id"] and e.partition == "train" and e.label != "negative"]
    return stats_mod.independent_shape_count(mine, str(recipe["kind"]))


def _promote_round(recipe: Mapping[str, Any], events: Sequence[OutcomeEvent], negatives: int, corpus_dir: Path,
                   staging_root: Path, label: str, terms: Sequence[str],
                   regression_check: Optional[Callable[..., Sequence[str]]] = None, min_train_shapes: int = 0
                   ) -> Dict[str, Any]:
    """Stage -> review -> promote one recipe; returns the decision row (never raises on a refusal).

    ``min_train_shapes`` holds the recipe where it is (no promotion attempted) while fewer independent
    repository shapes than that were observed on TRAIN repositories."""
    row: Dict[str, Any] = {"recipe": str(recipe["id"]), "round": label}
    engine_text = json.dumps({k: recipe[k] for k in ("gates", "stats", "evidence", "maturity", "quarantine")
                              if k in recipe}, sort_keys=True).casefold()
    # engine-owned fields (counters written by an earlier round) are not run data: only the semantic content,
    # whose canonical id is unchanged, is checked against the private terms
    terms = [t for t in terms if t.casefold() not in engine_text]
    if min_train_shapes and train_shapes(recipe, events) < min_train_shapes:
        row.update(action="hold", maturity=str(recipe.get("maturity", "guidance")),
                   reasons=["insufficient-train-shapes"])
        return row
    staging = Path(tempfile.mkdtemp(prefix="stage-", dir=str(staging_root)))
    staged = promote_mod.stage_candidates(corpus_dir, [recipe], staging / "set")
    if not staged.recipes:
        row.update(action="rejected", reasons=[r["reason"] for r in staged.rejected])
        return row
    mine = [e for e in events if e.recipe_id == recipe["id"]]
    evidence = peer_review.ReviewEvidence(events=mine, fixtures={str(recipe["id"]): _fixtures(recipe, mine, negatives)})
    report = peer_review.review(staged.recipes, evidence, existing=promote_mod.live_recipes(corpus_dir),
                                private_terms=list(terms), base_manifest_sha256=staged.base_manifest_sha256)
    row["review"] = report.decision
    if not report.approved or report.attestation is None:
        row.update(action="review-blocked", reasons=sorted({f.code for f in report.blocking}))
        # a regression / false publication / negative match is a quarantine trigger: a live recipe is disabled
        # (sticky) instead of being left where it was, and the report says why
        if "evidence-quarantine-trigger" in row["reasons"] and corpus_mod.load_corpus(corpus_dir).find(str(recipe["id"])):
            decision = governance.evaluate_promotion(recipe, governance.EvidenceBundle(events=mine))
            if decision.action == "quarantine":
                promote_mod.quarantine(str(recipe["id"]), decision.reasons[0], corpus_dir, events=len(mine))
                row.update(action="quarantine", maturity="quarantined", reasons=list(decision.reasons))
        return row
    try:
        done = promote_mod.promote(staged, report.attestation, corpus_dir, evidence, regression_check=regression_check)
    except promote_mod.PromotionRefused as exc:
        row.update(action="refused", reasons=list(exc.reasons)[:8])
        return row
    written = done.written[0]
    decision = done.evaluation.decisions[str(recipe["id"])] if done.evaluation else None
    row.update(action=written["action"], maturity=written["maturity"],
               reasons=list(decision.reasons) if decision else [],
               gates=dict(decision.gates) if decision else {})
    return row


def _summarise(corpus_dir: Path) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for item in corpus_mod.load_corpus(corpus_dir).all():
        r = item.recipe
        row: Dict[str, Any] = {"kind": item.kind, "maturity": item.effective_maturity,
                               "class": (r.get("applicability") or {}).get("class")}
        if item.kind == "exploit":
            row["operators"] = list(r.get("operators") or [])
        elif item.kind == "fix":
            row["operator"] = r.get("operator")
            row["params"] = dict(r.get("params") or {})
        out[item.id] = row
    return out


def _build_scratch_corpus(benchmark: Benchmark, opts: SeedOptions, work: Path, scratch: Path, staging_root: Path,
                          report: SeedReport) -> Dict[str, List[str]]:
    """Steps 1-4 of the flow (derive, trial, round 1, holdout measurement, round 2) into the scratch corpus.
    Returns the derivation record ``{recipe id: [repository ids]}`` (private; only tokens reach the benchmark)."""
    # 1. derivation -------------------------------------------------------------------------
    evidence, shapes = derive_evidence(benchmark, opts, work, report)
    result = anonymize.anonymize_runs(evidence)
    report.skipped = list(result.skipped)
    candidates = generalize_frameworks(result.candidates)
    for cand in candidates:
        cand.events = _zero_durations(cand.events)
    report.candidates = [{"id": c.id, "kind": c.kind, "observations": c.observations,
                          "repositories": len(c.derived_from)} for c in candidates]
    for cand in candidates:
        regressions.record_derivation(benchmark.manifest, cand.id, cand.derived_from)
    opts.say("derived %d candidate recipe(s)" % len(candidates))
    recipes = [c.recipe for c in candidates]
    terms = _review_terms(evidence, recipes)
    kinds = {str(r["id"]): str(r["kind"]) for r in recipes}

    # 2. negative trials + round 1 (guidance -> candidate) --------------------------------------
    neg_events, observed = negative_trials(benchmark, recipes, opts, work)
    neg_events = _zero_durations(neg_events)
    events: List[OutcomeEvent] = [e for c in candidates for e in c.events] + neg_events
    for cand in candidates:
        row = _promote_round(cand.recipe, events, observed.get(cand.id, 0), scratch, staging_root, "candidate",
                             terms)
        report.rounds.append(row)
        opts.say("round 1 %s -> %s" % (cand.id, row.get("maturity", row.get("action"))))

    # 3. holdout measurement with the candidates -------------------------------------------------
    live = corpus_mod.load_corpus(scratch)
    trusted = [i.id for i in live.all() if i.effective_maturity in ("candidate", "stable")]
    hold_events: List[OutcomeEvent] = []
    experiment: Optional[ExperimentResult] = None
    if trusted:
        options = ExperimentOptions(
            attempt_budget=benchmark.attempt_budget, fix_attempt_budget=benchmark.fix_attempt_budget,
            configs=tuple(opts.holdout_configs), partitions=("holdout",), include_candidates=True,
            reuse_identical=False, jobs=opts.jobs)
        runner = PipelineRunner(benchmark, corpus_dir=scratch, runtime=opts.runtime, work_root=work)
        experiment = run_experiment(benchmark, runner, options=options, corpus=live, strict=False,
                                    progress=opts.say)
        hold_events = _zero_durations(holdout_events(experiment, benchmark, kinds, shapes))
        regressed_recipes = sorted({rid for reg in experiment.acceptance.regressions for rid in reg["recipes"]})
        report.notes.append("holdout lift (%s vs A): %s" % (experiment.acceptance.comparison,
                                                            json.dumps(experiment.acceptance.lift, sort_keys=True)))
        if regressed_recipes:
            report.notes.append("recipes responsible for holdout regressions: %s" % ", ".join(regressed_recipes))
    events += hold_events

    # 4. round 2 (candidate -> stable) -------------------------------------------------------------
    def regression_check(staged_recipes: Sequence[Mapping[str, Any]], live_corpus: Any) -> List[str]:
        stable_ids = {i.id for i in live_corpus.all() if i.effective_maturity == "stable"}
        if experiment is None:
            return []
        return sorted({rid for reg in experiment.acceptance.regressions for rid in reg["recipes"]} & stable_ids)

    for item in sorted(corpus_mod.load_corpus(scratch).all(), key=lambda i: i.id):
        if item.effective_maturity in ("candidate", "quarantined", "guidance") and item.id in kinds:
            row = _promote_round(item.recipe, events, observed.get(item.id, 0), scratch, staging_root, "stable",
                                 terms, regression_check, min_train_shapes=governance.MIN_STABLE_SHAPES)
            report.rounds.append(row)
            opts.say("round 2 %s -> %s" % (item.id, row.get("maturity", row.get("action"))))
    report.recipes = _summarise(scratch)

    return {c.id: sorted(c.derived_from) for c in candidates}


def seed_corpus(opts: SeedOptions) -> SeedReport:
    """Derive, validate and (with ``opts.write``) write the seeded corpus; see the module docstring.

    Never writes anything unless every recipe it writes passed all gates and (``run_gate``) the holdout gate
    passed on the resulting corpus.  Returns the report; ``report.stable`` lists the recipes that qualified."""
    benchmark_path = Path(opts.benchmark) if opts.benchmark else default_benchmark_path()
    benchmark = load_benchmark(benchmark_path)
    report = SeedReport(benchmark=benchmark.name)
    previous_derivations = {rid: list(tokens) for rid, tokens in benchmark.manifest.derived_from.items()}
    extend_anonymizer_vocabulary()
    scratch_root = Path(opts.work_dir) if opts.work_dir else Path(tempfile.mkdtemp(prefix="pyspector-seed-"))
    scratch_root.mkdir(parents=True, exist_ok=True)
    cleanup = opts.work_dir is None
    try:
        work = scratch_root / "runs"
        work.mkdir(exist_ok=True)
        scratch = scratch_root / "corpus"
        scratch.mkdir(exist_ok=True)
        staging_root = scratch_root / "staging"
        staging_root.mkdir(exist_ok=True)
        corpus_mod.write_manifest(scratch)

        state_file = scratch_root / "state.json"
        if opts.resume and state_file.is_file():
            state = json.loads(state_file.read_text(encoding="utf-8"))
            derivation = {str(k): list(v) for k, v in state["derivation"].items()}
            for rid, repos in derivation.items():
                regressions.record_derivation(benchmark.manifest, rid, repos)
            report.candidates, report.rounds = state["candidates"], state["rounds"]
            report.skipped = [tuple(x) for x in state["skipped"]]
            report.notes = list(state["notes"]) + ["resumed from the scratch corpus of an earlier run"]
            report.recipes = _summarise(scratch)
            opts.say("resumed: %d recipe(s) in the scratch corpus" % len(report.recipes))
        else:
            derivation = _build_scratch_corpus(benchmark, opts, work, scratch, staging_root, report)
            state_file.write_text(json.dumps(
                {"derivation": derivation, "candidates": report.candidates, "rounds": report.rounds,
                 "skipped": [list(x) for x in report.skipped], "notes": report.notes}, indent=2, sort_keys=True,
                default=str) + "\n", encoding="utf-8")

        # 5. the release gate on the stable subset -------------------------------------------------------
        if opts.run_gate and report.stable:
            gate_dir = scratch_root / "gate-corpus"
            _copy_stable(scratch, gate_dir, report.stable)
            gate = holdout_gate(gate_dir, benchmark, strict=True, runtime=opts.runtime, jobs=opts.jobs,
                                out_dir=scratch_root / "gate")
            report.gate = {"passed": gate["passed"], "reasons": gate["reasons"],
                           "lift": gate["metrics"].get("acceptance", {}).get("lift", {})}
            opts.say("holdout gate: %s" % ("PASSED" if gate["passed"] else "FAILED"))
        elif opts.run_gate:
            report.gate = {"passed": False, "reasons": ["no recipe reached stable"], "lift": {}}

        # 6. write ------------------------------------------------------------------------------------
        gate_ok = (not opts.run_gate) or bool(report.gate and report.gate["passed"])
        if opts.write and gate_ok:
            target = Path(opts.corpus_dir) if opts.corpus_dir else corpus_mod.packaged_corpus_dir()
            keep = report.stable if not opts.keep_nonstable else sorted(
                rid for rid, row in report.recipes.items() if row["maturity"] in ("stable", "candidate", "guidance"))
            report.written = write_corpus(scratch, target, keep)
            # the derivation record keeps what was recorded before plus the recipes written now (never the
            # derivations of candidates that were not written)
            benchmark.manifest.derived_from = {
                rid: tokens for rid, tokens in sorted(benchmark.manifest.derived_from.items())
                if rid in previous_derivations or rid in report.written}
            save_benchmark(benchmark, benchmark_path)
            opts.say("wrote %d recipe(s) to %s" % (len(report.written), target))
        elif opts.write:
            report.notes.append("nothing written: the holdout gate did not pass")
        return report
    finally:
        if cleanup:
            shutil.rmtree(str(scratch_root), ignore_errors=True)


def _copy_stable(source: Path, dest: Path, recipe_ids: Sequence[str]) -> None:
    write_corpus(source, dest, recipe_ids)


def write_corpus(source: Union[str, Path], target: Union[str, Path], recipe_ids: Sequence[str]) -> List[str]:
    """Copy the recipes ``recipe_ids`` of corpus ``source`` into corpus ``target`` (``save_recipe``: schema,
    privacy and canonical-id validated; idempotent) and refresh the target's manifest.  Returns the written ids."""
    src = corpus_mod.load_corpus(source)
    tgt = Path(target)
    tgt.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for rid in sorted(recipe_ids):
        item = src.find(rid)
        if item is None:
            raise KeyError("recipe %s is not in the source corpus" % rid)
        corpus_mod.save_recipe(tgt, item.recipe, update_manifest=False)
        written.append(rid)
    promote_mod.write_manifest_preserving_version(tgt)
    return written


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pyspector.evolve.seed",
        description="Derive the seeded recipe corpus from the TRAIN repositories of the benchmark, validate it on "
                    "the HOLDOUT repositories and (with --write) write the recipes that pass every gate. "
                    "Needs a disposable environment for the local runtime: PYSPECTOR_DISPOSABLE=1.")
    parser.add_argument("--benchmark", help="benchmark manifest (default: corpus/regressions/benchmark.json)")
    parser.add_argument("--corpus-dir", help="corpus to write to (default: the packaged corpus)")
    parser.add_argument("--runtime", choices=("auto", "docker", "local"), default="auto")
    parser.add_argument("--work-dir", help="scratch directory (default: a temporary one that is removed)")
    parser.add_argument("--write", action="store_true",
                        help="write the surviving recipes and the derivation record (default: dry run)")
    parser.add_argument("--keep-nonstable", action="store_true",
                        help="also write recipes that stay candidate/guidance (never quarantined ones)")
    parser.add_argument("--no-gate", action="store_true", help="skip the holdout gate before writing (not for releases)")
    parser.add_argument("--jobs", type=int, default=1, help="repositories measured in parallel (default: 1)")
    parser.add_argument("--resume", action="store_true",
                        help="with --work-dir of an earlier run: skip derivation and promotion, run the gate and write")
    parser.add_argument("--report", help="write the JSON report to this file")
    args = parser.parse_args(list(argv) if argv is not None else None)
    opts = SeedOptions(
        benchmark=Path(args.benchmark) if args.benchmark else None,
        corpus_dir=Path(args.corpus_dir) if args.corpus_dir else None, runtime=args.runtime,
        work_dir=Path(args.work_dir) if args.work_dir else None, write=args.write, keep_nonstable=args.keep_nonstable,
        run_gate=not args.no_gate, jobs=max(1, args.jobs), resume=args.resume, progress=lambda m: print(m, file=sys.stderr))
    if args.runtime in ("auto", "local") and os.environ.get("PYSPECTOR_DISPOSABLE") != "1":
        print("note: set PYSPECTOR_DISPOSABLE=1 to allow the local runtime (fixture code is executed)", file=sys.stderr)
    try:
        report = seed_corpus(opts)
    except Exception as exc:  # noqa: BLE001 - a maintainer command reports and fails
        print("error: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2
    text = json.dumps(report.to_dict(), indent=2, sort_keys=True)
    if args.report:
        Path(args.report).write_text(text + "\n", encoding="utf-8")
    print(text)
    if not report.stable:
        return 1
    if opts.run_gate and not (report.gate and report.gate["passed"]):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
