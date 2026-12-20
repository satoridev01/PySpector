"""The experiment harness: configurations A-E on identical checkouts, repository-level split, metrics and the
acceptance rules (PLAN "Measurement and validation"; ``docs/online/EVOLUTION.md``).

Purpose
    Measure what recipes actually buy.  Five configurations run the *same* scan -> verify -> fix pipeline on
    the *same* benchmark repositories (:mod:`pyspector.evolve.benchmark`):

    ====  =====================================================================
    A     no recipes (the baseline: the native strategies and operators only)
    B     exploit recipes only
    C     fix recipes only
    D     exploit and fix recipes
    E     all recipe types, including detection recipes (extra ruleset entries)
    ====  =====================================================================

    Every configuration gets the **same bounded per-finding attempt budget** (exploit plans per finding and
    fix operator attempts per finding).  Recipes can only *reorder/parameterise* attempts inside that budget
    - the native plan always keeps a slot as the fallback (``verify.planning.merge_plans``) - so any lift
    comes from genuine engine behaviour (hints pinning the request variant / encoding / siblings of the plans
    that are tried), never from special-casing a repository.

    Outputs: a JSON document (:meth:`ExperimentResult.to_dict`) and a markdown report (:func:`render_markdown`).
    :func:`holdout_gate` is the release gate (``scripts/release/gates.py``): it runs the holdout partition
    with the **stable** recipes of a corpus and FAILS - never fakes - when the benchmark cannot demonstrate
    lift or any acceptance rule is violated.

Invariants
    * **Repository-level split.**  Which repositories are measured is decided by the benchmark's partition
      (a salted hash of the repository, :func:`pyspector.evolve.regressions.partition_of`).  A repository a
      recipe was derived from never measures it: the per-run :class:`EngineRecipeBook` excludes every recipe
      whose ``derived_from`` contains the repository, and :func:`check_leakage` of the regression tooling is
      part of the acceptance rules.
    * **Identical checkouts, fresh copies.**  Every (repository, configuration) run materialises a fresh
      byte-identical temporary copy; nothing is shared between runs except what a real second run would share
      (container image / package caches).
    * **Alternated order.**  Configurations run in alternating order between repositories (forward on even
      repository indices, reversed on odd ones) to spread cache effects; the first execution of a repository
      is reported ``cold``, later ones ``warm`` (:func:`config_order`, :class:`RepoRun.temperature`).
    * **Acceptance is conservative and never faked.**  Zero published false positives, zero incorrect
      published fixes, no loss of static recall, deterministic exploit/fix yield improving on the *holdout*
      repositories, a bounded runtime cost per extra result, and every regression attributed to its
      responsible recipe with a quarantine proposal.  An empty corpus therefore fails the lift rule.
    * A configuration whose recipe set is empty is byte-for-byte configuration A; with ``reuse_identical`` its
      measurement is reused from A and flagged (``reused_from``) rather than silently re-labelled.
    * No network access and no pushes; the local runtime executes fixture code and therefore requires a
      disposable environment (``PYSPECTOR_DISPOSABLE=1``) exactly like ``pyspector scan --runtime local``.

Python 3.9 compatible.
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

try:  # pragma: no cover - typing.Protocol exists on 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore[assignment,misc]

from pyspector.evolve import corpus as corpus_mod
from pyspector.evolve import regressions
from pyspector.evolve.benchmark import (
    DEFAULT_ATTEMPT_BUDGET,
    DEFAULT_FIX_BUDGET,
    Benchmark,
    BenchmarkError,
    RepoSpec,
    SkippedRepo,
    default_benchmark_path,
    load_benchmark,
)

CONFIG_IDS = ("A", "B", "C", "D", "E")
RESULT_SCHEMA_VERSION = 1
#: Reasons that make a verification result an operational (infrastructure) failure, not a security result.
OPERATIONAL_REASONS = ("build-failed", "dependency-install-failed", "start-failed", "health-timeout", "copy-failed",
                       "docker-unavailable", "not-disposable", "instrumentation failed", "verification engine error",
                       "runtime check failed")
#: Outcomes that mean "the engine really tried" (a plan was run or a proof was complete).
ATTEMPTED_OUTCOMES = ("verified", "not-reproduced", "inconclusive")

__all__ = [
    "CONFIG_IDS", "CONFIGS", "ConfigSpec", "ExperimentOptions", "FindingRecord", "RepoRun", "RunContext",
    "ExperimentResult", "Acceptance", "Runner", "PipelineRunner", "EngineRecipeBook", "BoundedFixEngine",
    "config_order", "percentile", "compute_metrics", "compute_contributions", "find_regressions",
    "evaluate_acceptance", "run_experiment", "render_markdown", "holdout_gate", "effective_kinds", "main",
]


# --------------------------------------------------------------------------------------------
# configurations
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ConfigSpec:
    id: str
    label: str
    exploit: bool = False
    fix: bool = False
    detection: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "label": self.label, "exploit": self.exploit, "fix": self.fix,
                "detection": self.detection}


CONFIGS: Dict[str, ConfigSpec] = {
    "A": ConfigSpec("A", "no recipes"),
    "B": ConfigSpec("B", "exploit recipes only", exploit=True),
    "C": ConfigSpec("C", "fix recipes only", fix=True),
    "D": ConfigSpec("D", "exploit + fix recipes", exploit=True, fix=True),
    "E": ConfigSpec("E", "all recipe types (incl. detection)", exploit=True, fix=True, detection=True),
}


@dataclass
class ExperimentOptions:
    """Parameters of one experiment (the budget is shared by every configuration)."""

    attempt_budget: int = DEFAULT_ATTEMPT_BUDGET
    fix_attempt_budget: int = DEFAULT_FIX_BUDGET
    configs: Tuple[str, ...] = CONFIG_IDS
    partitions: Tuple[str, ...] = ("train", "holdout")
    include_candidates: bool = False        # trusted evolution run: candidate recipes participate
    reuse_identical: bool = True            # a config with an empty recipe set reuses A's measurement
    jobs: int = 1                           # repositories measured in parallel (processes) - real runners only
    # acceptance thresholds
    min_improved_repos: int = 2             # holdout repositories on which the comparison config must beat A
    max_seconds_per_extra_result: float = 60.0
    min_holdout_positive: int = 2           # strict gate: the holdout must be big enough to mean something
    min_holdout_negative: int = 1

    def __post_init__(self) -> None:
        if self.attempt_budget < 1 or self.fix_attempt_budget < 1:
            raise ValueError("attempt budgets must be >= 1")
        unknown = [c for c in self.configs if c not in CONFIGS]
        if unknown:
            raise ValueError("unknown configuration(s): %s" % ", ".join(unknown))
        if "A" not in self.configs:
            raise ValueError("the baseline configuration A must be part of every experiment")
        bad = [p for p in self.partitions if p not in ("train", "holdout")]
        if bad or not self.partitions:
            raise ValueError("partitions must be a non-empty subset of train, holdout")
        if self.jobs < 1:
            raise ValueError("jobs must be >= 1")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "attempt_budget": self.attempt_budget, "fix_attempt_budget": self.fix_attempt_budget,
            "configs": list(self.configs), "partitions": list(self.partitions),
            "include_candidates": self.include_candidates, "reuse_identical": self.reuse_identical,
            "jobs": self.jobs, "min_improved_repos": self.min_improved_repos,
            "max_seconds_per_extra_result": self.max_seconds_per_extra_result,
        }


def config_order(index: int, configs: Sequence[str] = CONFIG_IDS) -> List[str]:
    """The order configurations run for the ``index``-th repository: forward on even indices, reversed on
    odd ones (alternation spreads build/cache bias evenly over the configurations)."""
    ordered = list(configs)
    return ordered if index % 2 == 0 else list(reversed(ordered))


# --------------------------------------------------------------------------------------------
# records
# --------------------------------------------------------------------------------------------

@dataclass
class FindingRecord:
    """What one configuration produced for one finding of one repository."""

    finding_id: str
    family: str = ""
    classification: str = "causal"          # causal | static-only | unsupported-framework
    outcome: str = "not-attempted"          # exploitation outcome
    attempts: int = 0                       # exploit plans actually run
    sink_hit: bool = False                  # the planned sink was observed with this run's canary
    verified: bool = False                  # complete causal proof (``VerificationResult.is_verified``)
    t_verified_s: Optional[float] = None    # seconds from the repository run start
    fix_outcome: Optional[str] = None
    fix_materialized: bool = False          # a validated diff was produced
    fix_proven: bool = False                # the whole proof sandwich passed (``FixResult.is_proven``)
    fix_claimed_proven_unsound: bool = False  # outcome said proven but ``proof_errors()`` disagrees
    t_fix_s: Optional[float] = None
    fix_operator: Optional[str] = None
    benign_regression: bool = False         # a fix broke a benign/negative control or the project tests
    exploit_recipes: List[Tuple[str, str]] = field(default_factory=list)   # (recipe id, role)
    fix_recipe: Optional[Tuple[str, str]] = None
    consulted: List[str] = field(default_factory=list)                      # every recipe id consulted
    duration_s: float = 0.0
    route: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id, "family": self.family, "classification": self.classification,
            "outcome": self.outcome, "attempts": self.attempts, "sink_hit": self.sink_hit, "verified": self.verified,
            "t_verified_s": self.t_verified_s, "fix_outcome": self.fix_outcome,
            "fix_materialized": self.fix_materialized, "fix_proven": self.fix_proven,
            "fix_claimed_proven_unsound": self.fix_claimed_proven_unsound, "t_fix_s": self.t_fix_s,
            "fix_operator": self.fix_operator, "benign_regression": self.benign_regression,
            "exploit_recipes": [list(x) for x in self.exploit_recipes],
            "fix_recipe": list(self.fix_recipe) if self.fix_recipe else None, "consulted": list(self.consulted),
            "duration_s": self.duration_s, "route": self.route,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "FindingRecord":
        return cls(
            finding_id=str(data.get("finding_id", "")), family=str(data.get("family", "")),
            classification=str(data.get("classification", "causal")), outcome=str(data.get("outcome", "not-attempted")),
            attempts=int(data.get("attempts", 0)), sink_hit=bool(data.get("sink_hit", False)),
            verified=bool(data.get("verified", False)), t_verified_s=data.get("t_verified_s"),
            fix_outcome=data.get("fix_outcome"), fix_materialized=bool(data.get("fix_materialized", False)),
            fix_proven=bool(data.get("fix_proven", False)),
            fix_claimed_proven_unsound=bool(data.get("fix_claimed_proven_unsound", False)),
            t_fix_s=data.get("t_fix_s"), fix_operator=data.get("fix_operator"),
            benign_regression=bool(data.get("benign_regression", False)),
            exploit_recipes=[(str(a), str(b)) for a, b in (data.get("exploit_recipes") or [])],
            fix_recipe=tuple(data["fix_recipe"]) if data.get("fix_recipe") else None,  # type: ignore[arg-type]
            consulted=[str(c) for c in (data.get("consulted") or [])], duration_s=float(data.get("duration_s", 0.0)),
            route=data.get("route"))


@dataclass
class RepoRun:
    """One (repository, configuration) execution."""

    repo_id: str
    config: str
    order_index: int = 0                    # position of the repository in the experiment
    position: int = 0                       # position of the configuration within the repository's order
    temperature: str = "cold"               # cold: first execution of the repository; warm: later ones
    duration_s: float = 0.0
    findings: List[FindingRecord] = field(default_factory=list)
    startup_failure: bool = False
    timed_out: bool = False
    infra_errors: List[str] = field(default_factory=list)
    runtime: Optional[str] = None
    docker_seconds: float = 0.0
    error: Optional[str] = None
    reused_from: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "repo_id": self.repo_id, "config": self.config, "order_index": self.order_index, "position": self.position,
            "temperature": self.temperature, "duration_s": self.duration_s,
            "findings": [f.to_dict() for f in self.findings], "startup_failure": self.startup_failure,
            "timed_out": self.timed_out, "infra_errors": list(self.infra_errors), "runtime": self.runtime,
            "docker_seconds": self.docker_seconds, "error": self.error, "reused_from": self.reused_from,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RepoRun":
        return cls(
            repo_id=str(data.get("repo_id", "")), config=str(data.get("config", "A")),
            order_index=int(data.get("order_index", 0)), position=int(data.get("position", 0)),
            temperature=str(data.get("temperature", "cold")), duration_s=float(data.get("duration_s", 0.0)),
            findings=[FindingRecord.from_dict(f) for f in (data.get("findings") or [])],
            startup_failure=bool(data.get("startup_failure", False)), timed_out=bool(data.get("timed_out", False)),
            infra_errors=[str(e) for e in (data.get("infra_errors") or [])], runtime=data.get("runtime"),
            docker_seconds=float(data.get("docker_seconds", 0.0)), error=data.get("error"),
            reused_from=data.get("reused_from"))

    # convenience ------------------------------------------------------------------------
    @property
    def verified(self) -> List[FindingRecord]:
        return [f for f in self.findings if f.verified]

    @property
    def proven(self) -> List[FindingRecord]:
        return [f for f in self.findings if f.fix_proven]

    @property
    def causal(self) -> List[FindingRecord]:
        return [f for f in self.findings if f.classification == "causal"]


@dataclass
class RunContext:
    """What a runner needs besides the repository and the configuration."""

    attempt_budget: int = DEFAULT_ATTEMPT_BUDGET
    fix_attempt_budget: int = DEFAULT_FIX_BUDGET
    order_index: int = 0
    position: int = 0
    temperature: str = "cold"
    include_candidates: bool = False
    exclude_recipes: Tuple[str, ...] = ()   # recipe ids that must not measure this repository (derivation)
    capture: Optional[List[Any]] = None     # a runner appends ``(descriptors, PipelineResult)`` here (seeding)


class Runner(Protocol):
    """Executes one (repository, configuration): returns the :class:`RepoRun` (never raises for a
    repository-level failure - record it in ``RepoRun.error`` / ``startup_failure``)."""

    def run(self, spec: RepoSpec, config: ConfigSpec, ctx: RunContext) -> RepoRun: ...


# --------------------------------------------------------------------------------------------
# recipe book adapter (corpus -> engine protocols)
# --------------------------------------------------------------------------------------------

class EngineRecipeBook:
    """Adapts :class:`pyspector.evolve.corpus.RecipeBook` to the protocols the engines consume.

    The verification engine wants :class:`~pyspector.verify.planning.StrategyHint` objects (and
    ``record_outcome(RecipeOutcome)``), the corpus book returns :class:`~pyspector.evolve.corpus.ExploitHint`.
    The adapter converts with :func:`pyspector.verify.planning.as_strategy_hint` (which the engine applies itself
    to anything that is not a ``StrategyHint``, so the production wiring does not depend on this adapter), enforces
    the configuration's kinds (``exploit``/``fix``) and the **derivation exclusion** (``exclude``: recipe ids that
    must not measure this repository), and keeps every outcome the engine reports for the contribution
    accounting."""

    def __init__(self, book: Any, *, exploit: bool = True, fix: bool = True, exclude: Iterable[str] = ()) -> None:
        self.book = book
        self.exploit = bool(exploit)
        self.fix = bool(fix)
        self.exclude: Set[str] = set(exclude)
        self.outcomes: List[Any] = []
        self.consulted: Set[str] = set()

    # -- verification engine protocol ------------------------------------------------------
    def exploit_hints(self, descriptor: Any, framework: Optional[str] = None) -> List[Any]:
        if not self.exploit:
            return []
        from pyspector.verify.planning import as_strategy_hint

        hints: List[Any] = []
        for hint in self.book.exploit_hints(descriptor, framework):
            if hint.recipe_id in self.exclude:
                continue
            self.consulted.add(hint.recipe_id)
            hints.append(as_strategy_hint(hint))
        return hints

    def record_outcome(self, outcome: Any) -> None:
        self.outcomes.append(outcome)

    # -- fix engine protocol ---------------------------------------------------------------
    def fix_candidates(self, descriptor: Any) -> List[Any]:
        if not self.fix:
            return []
        out = [c for c in self.book.fix_candidates(descriptor) if c.recipe_id not in self.exclude]
        self.consulted.update(c.recipe_id for c in out)
        return out


class BoundedFixEngine:
    """A :class:`pyspector.fix.engine.FixEngine` whose attempts per finding are bounded.

    One attempt is one ``(operator, parameters)`` try.  Like the exploit planner, the bound keeps the first
    native operator as the fallback and gives the remaining slots to recipe-selected attempts (recipes
    first), so a recipe can only *reorder or parameterise* inside the budget - it cannot add attempts."""

    def __init__(self, budget: int, events: Any = None) -> None:
        from pyspector.fix.engine import FixEngine

        outer = self

        class _Engine(FixEngine):  # type: ignore[misc,valid-type]
            def _attempts(self, descriptor, recipes, rejected):  # type: ignore[no-untyped-def]
                return bound_attempts(super()._attempts(descriptor, recipes, rejected), outer.budget)

        self.budget = int(budget)
        self._engine = _Engine(events=events)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._engine, name)


def bound_attempts(attempts: Sequence[Any], budget: int) -> List[Any]:
    """``attempts`` (``(operator, params, candidate-or-None)`` triples, recipes first) cut to ``budget``,
    keeping the first native attempt as the fallback.  With ``budget == 1`` only the native attempt remains."""
    attempts = list(attempts)
    if len(attempts) <= budget:
        return attempts
    recipe = [a for a in attempts if a[2] is not None]
    native = [a for a in attempts if a[2] is None]
    if not native:
        return recipe[:budget]
    return recipe[:max(budget - 1, 0)] + native[:1]


# --------------------------------------------------------------------------------------------
# the real runner
# --------------------------------------------------------------------------------------------

class PipelineRunner:
    """Runs one repository/configuration through the real scan -> verify -> fix pipeline.

    The repository is copied to a fresh temporary directory, scanned (with the detection fragment in
    configuration E), verified and fixed with ``verify.pipeline.run_pipeline`` under the shared attempt
    budget, and the outcome is distilled into a :class:`RepoRun`.  The runner is picklable (it only holds
    paths and numbers), so repositories can be measured in worker processes."""

    def __init__(self, benchmark: Benchmark, *, corpus_dir: Optional[Union[str, Path]] = None, runtime: str = "auto",
                 work_root: Optional[Union[str, Path]] = None, fix: bool = True, exploit_timeout_s: float = 120.0,
                 oracle_wait_s: float = 1.0, repo_timeout_s: float = 900.0, install_deps: bool = False,
                 tests_timeout_s: float = 120.0, book_factory: Optional[Callable[[ConfigSpec, RunContext], Any]] = None
                 ) -> None:
        self.benchmark = benchmark
        self.corpus_dir = str(corpus_dir) if corpus_dir is not None else None
        self.runtime = runtime
        self.work_root = str(work_root) if work_root is not None else None
        self.fix = fix
        self.exploit_timeout_s = exploit_timeout_s
        self.oracle_wait_s = oracle_wait_s
        self.repo_timeout_s = repo_timeout_s
        self.install_deps = install_deps
        self.tests_timeout_s = tests_timeout_s
        #: Replaces the corpus-backed recipe book of the recipe configurations (exploration runs of ``seed.py``);
        #: not picklable in general, so such a runner measures repositories in-process.
        self.book_factory = book_factory
        self._corpus: Optional[corpus_mod.Corpus] = None

    def __getstate__(self) -> Dict[str, Any]:
        state = dict(self.__dict__)
        state["_corpus"] = None
        return state

    def corpus(self) -> corpus_mod.Corpus:
        if self._corpus is None:
            self._corpus = corpus_mod.load_corpus(self.corpus_dir) if self.corpus_dir else corpus_mod.load_corpus()
        return self._corpus

    # -- static scan ------------------------------------------------------------------------
    def _rules(self, config: ConfigSpec, ctx: RunContext) -> str:
        from pyspector.config import get_default_rules

        rules = get_default_rules(False)
        if config.detection:
            fragment = corpus_mod.compile_detection_fragment(self.corpus(), include_candidates=ctx.include_candidates)
            rules = corpus_mod.apply_fragment(rules, fragment)
        return rules

    @staticmethod
    def _scan(repo_dir: Path, rules_toml: str) -> List[Any]:
        from pyspector._rust_core import run_scan
        from pyspector.ast_cache import IncrementalAstCache
        from pyspector.cli import get_python_file_asts
        from pyspector.config import load_config

        config = load_config(None)  # type: ignore[arg-type]
        # ``get_cache`` is a process-wide singleton rooted at the first scanned path; every run scans a fresh
        # temporary copy, so each scan gets its own in-memory cache (nothing is written next to the checkout).
        data = get_python_file_asts(repo_dir, exclude=list(config.get("exclude", [])),
                                    cache=IncrementalAstCache(cache_dir=None), parallel=False)
        return list(run_scan(str(repo_dir.resolve()), rules_toml, config, data, verbose=False))

    # -- one run ----------------------------------------------------------------------------
    def run(self, spec: RepoSpec, config: ConfigSpec, ctx: RunContext) -> RepoRun:
        from pyspector.findings.enrich import descriptors_from_issues
        from pyspector.telemetry import EventLog
        from pyspector.verify.options import VerifyOptions
        from pyspector.verify.pipeline import PipelineOptions, run_pipeline

        run = RepoRun(spec.id, config.id, order_index=ctx.order_index, position=ctx.position,
                      temperature=ctx.temperature)
        wall0 = time.time()
        mono0 = time.monotonic()
        work = Path(tempfile.mkdtemp(prefix="pyspector-exp-", dir=self.work_root)).resolve()
        try:
            repo_dir = self.benchmark.materialize(spec, work / "repo")
            issues = self._scan(repo_dir, self._rules(config, ctx))
            descriptors = descriptors_from_issues(issues, str(repo_dir))
            events = EventLog(component="pyspector.experiment")
            book = None
            if config.exploit or config.fix:
                if self.book_factory is not None:
                    book = self.book_factory(config, ctx)
                else:
                    inner = corpus_mod.RecipeBook(self.corpus(), include_candidates=ctx.include_candidates)
                    book = EngineRecipeBook(inner, exploit=config.exploit, fix=config.fix,
                                            exclude=ctx.exclude_recipes)
            vopts = VerifyOptions(
                runtime=self.runtime, max_attempts=ctx.attempt_budget, exploit_timeout_s=self.exploit_timeout_s,
                oracle_wait_s=self.oracle_wait_s, use_candidate_recipes=ctx.include_candidates,
                install_deps=self.install_deps, work_root=str(work))
            popts = PipelineOptions(
                verify=True, fix=self.fix, verify_options=vopts, use_recipes=False, recipes=book, events=events,
                verify_budget_s=self.repo_timeout_s, fix_budget_s=self.repo_timeout_s,
                tests_timeout_s=self.tests_timeout_s,
                fix_engine=BoundedFixEngine(ctx.fix_attempt_budget, events=events) if self.fix else None)
            result = run_pipeline(repo_dir, issues, popts, descriptors=descriptors)
            if ctx.capture is not None:
                ctx.capture.append((descriptors, result))
            self._distil(run, result, events, book, wall0)
        except Exception as exc:  # noqa: BLE001 - a repository-level failure is a measurement, not a crash
            run.error = "%s: %s" % (type(exc).__name__, exc)
            run.startup_failure = True
        finally:
            run.duration_s = round(time.monotonic() - mono0, 4)
            shutil.rmtree(str(work), ignore_errors=True)
        return run

    @staticmethod
    def _distil(run: RepoRun, result: Any, events: Any, book: Optional[EngineRecipeBook], wall0: float) -> None:
        run.infra_errors = list(result.infrastructure_errors)
        runtimes = result.meta.get("runtimes_used") or []
        run.runtime = runtimes[0] if len(runtimes) == 1 else (result.meta.get("runtime") or None)
        if run.runtime == "docker":
            run.docker_seconds = float(result.meta.get("timing", {}).get("total_s", 0.0))
        verify_end: Dict[str, float] = {}
        fix_end: Dict[str, float] = {}
        for event in events.events:
            kind = event.get("event")
            if kind == "verify.plan.end" and event.get("finding"):
                verify_end[str(event["finding"])] = float(event["ts"]) - wall0
            elif kind == "pipeline.fix.end" and event.get("finding_id"):
                fix_end[str(event["finding_id"])] = float(event["ts"]) - wall0
        for descriptor in result.descriptors:
            fid = descriptor.finding_id
            v = result.verification.get(fid)
            f = result.fixes.get(fid)
            rec = FindingRecord(finding_id=fid, family=descriptor.family, classification=descriptor.classification,
                                route=descriptor.entry.route.path if descriptor.entry.route else None)
            if v is not None:
                rec.outcome = v.outcome
                rec.attempts = len(v.attempts)
                rec.sink_hit = any(a.sink_observed for a in v.attempts)
                rec.verified = bool(v.outcome == "verified" and v.is_verified())
                rec.duration_s = float(v.timing.get("exploit_s", 0.0) or 0.0)
                rec.exploit_recipes = [(a.id, a.role) for a in v.recipes if a.kind == "exploit"]
                rec.consulted = sorted({a.id for a in v.recipes})
                if rec.verified:
                    rec.t_verified_s = round(verify_end.get(fid, time.time() - wall0), 4)
                if any(v.outcome == "inconclusive" and v.reason.startswith(r) for r in OPERATIONAL_REASONS):
                    run.startup_failure = True
                if (v.outcome == "skipped" and "budget" in v.reason) or "time budget exhausted" in v.reason \
                        or "timed out" in v.reason:
                    run.timed_out = True
            if f is not None:
                rec.fix_outcome = f.outcome
                rec.fix_operator = f.operator
                rec.fix_materialized = bool(f.diff.strip())
                rec.fix_proven = bool(f.is_proven())
                rec.fix_claimed_proven_unsound = bool(f.outcome == "proven" and f.proof_errors())
                rec.benign_regression = bool(f.outcome == "regressed" or any(
                    s.name == "controls-preserved" and not s.passed for s in f.steps))
                if f.recipe is not None:
                    rec.fix_recipe = (f.recipe.id, f.recipe.role)
                    if f.recipe.id not in rec.consulted:
                        rec.consulted = sorted(set(rec.consulted) | {f.recipe.id})
                if rec.fix_proven:
                    rec.t_fix_s = round(fix_end.get(fid, time.time() - wall0), 4)
            run.findings.append(rec)
        run.findings.sort(key=lambda r: r.finding_id)          # the same order in every configuration
        if run.infra_errors:
            run.startup_failure = run.startup_failure or any(
                m.startswith("verification runtime unavailable") or "infrastructure failed" in m
                for m in run.infra_errors)


# --------------------------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------------------------

def percentile(values: Sequence[float], q: float) -> Optional[float]:
    """The ``q``-th percentile (0..100) by linear interpolation between closest ranks; ``None`` when empty."""
    data = sorted(float(v) for v in values)
    if not data:
        return None
    if not 0.0 <= q <= 100.0:
        raise ValueError("q must be between 0 and 100")
    if len(data) == 1:
        return data[0]
    pos = (len(data) - 1) * q / 100.0
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return data[lo]
    return data[lo] + (data[hi] - data[lo]) * (pos - lo)


def _ratio(num: float, den: float) -> Optional[float]:
    return round(num / den, 6) if den else None


def _dist(values: Sequence[float]) -> Dict[str, Any]:
    vals = [float(v) for v in values]
    return {"n": len(vals), "median": _round(percentile(vals, 50)), "mean": _round(sum(vals) / len(vals)) if vals else None,
            "p50": _round(percentile(vals, 50)), "p95": _round(percentile(vals, 95))}


def _round(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(float(value), 4)


def compute_metrics(runs: Sequence[RepoRun], specs: Mapping[str, RepoSpec]) -> Dict[str, Any]:
    """All PLAN metrics for the runs of ONE configuration (see the module docstring for the definitions).

    ``specs`` maps repository id -> :class:`RepoSpec` (expectations: recall denominators, false-positive and
    incorrect-fix accounting).  Rates over empty denominators are ``None`` (never a fake 0 or 1)."""
    runs = list(runs)
    causal_found = verified = proven = materialized = fix_attempted = sink_hits = attempted = 0
    candidates = 0
    expected_static = found_static = 0
    false_positives = incorrect_fixes = benign_regressions = 0
    t_verified: List[float] = []
    t_fix: List[float] = []
    for run in runs:
        spec = specs.get(run.repo_id)
        findings = run.findings
        candidates += len(findings)
        causal = [f for f in findings if f.classification == "causal"]
        causal_found += len(causal)
        run_verified = [f for f in findings if f.verified]
        run_proven = [f for f in findings if f.fix_proven]
        verified += len(run_verified)
        proven += len(run_proven)
        attempted += sum(1 for f in causal if f.outcome in ATTEMPTED_OUTCOMES)
        sink_hits += sum(1 for f in causal if f.sink_hit)
        fix_attempted += sum(1 for f in findings if f.fix_outcome not in (None, "not-attempted"))
        materialized += sum(1 for f in findings if f.fix_materialized)
        benign_regressions += sum(1 for f in findings if f.benign_regression)
        times = [f.t_verified_s for f in run_verified if f.t_verified_s is not None]
        if times:
            t_verified.append(min(times))
        fix_times = [f.t_fix_s for f in run_proven if f.t_fix_s is not None]
        if fix_times:
            t_fix.append(min(fix_times))
        if spec is not None:
            expected_static += spec.expected.static_candidates
            found_static += min(len(causal), spec.expected.static_candidates)
            false_positives += max(0, len(run_verified) - spec.expected.verified)
            incorrect_fixes += max(0, len(run_proven) - spec.expected.fix_proven)
        incorrect_fixes += sum(1 for f in findings if f.fix_claimed_proven_unsound)
    durations = [r.duration_s for r in runs]
    total_s = sum(durations)
    hours = total_s / 3600.0
    results = verified + proven
    docker_min = sum(r.docker_seconds for r in runs) / 60.0
    n = len(runs)
    return {
        "repos": n,
        "static_candidates": candidates,
        "causal_candidates": causal_found,
        "expected_static_candidates": expected_static,
        "static_recall": _ratio(found_static, expected_static),
        "attempted_findings": attempted,
        "sink_hit_rate": _ratio(sink_hits, attempted),
        "verified_exploits": verified,
        "verified_exploit_rate": _ratio(verified, causal_found),
        "time_to_first_verified_s": _dist(t_verified),
        "fix_attempts": fix_attempted,
        "fix_materialization_rate": _ratio(materialized, fix_attempted),
        "proven_fixes": proven,
        "proven_fixes_per_verified_exploit": _ratio(proven, verified),
        "time_to_first_proven_fix_s": _dist(t_fix),
        "verified_exploits_per_hour": _ratio(verified, hours),
        "proven_fixes_per_hour": _ratio(proven, hours),
        "docker_minutes": round(docker_min, 4),
        "docker_minutes_per_result": _ratio(docker_min, results) if results else None,
        "duration_s": dict(_dist(durations), total=round(total_s, 4)),
        "duration_cold_s": _dist([r.duration_s for r in runs if r.temperature == "cold"]),
        "duration_warm_s": _dist([r.duration_s for r in runs if r.temperature == "warm"]),
        "timeout_rate": _ratio(sum(1 for r in runs if r.timed_out), n),
        "operational_failure_rate": _ratio(sum(1 for r in runs if r.startup_failure), n),
        "benign_control_regressions": benign_regressions,
        "false_positive_publications": false_positives,
        "incorrect_fixes_attached": incorrect_fixes,
    }


def compute_contributions(runs_by_config: Mapping[str, Sequence[RepoRun]], specs: Mapping[str, RepoSpec]) -> Dict[str, Any]:
    """Which recipes (and which independent repository shapes) produced the lift over configuration A.

    For every non-baseline configuration and every finding: ``enabled`` - verified (or fix proven) where A
    did not; ``accelerated`` - verified in both but with fewer exploit attempts than A; credit goes to the
    recipes the engine attributed to the winning plan/fix (roles ``enabled``/``accelerated``).  ``lost`` is the
    opposite (A succeeded, the configuration did not) with every recipe consulted for that finding."""
    base = {(r.repo_id, f.finding_id): f for r in runs_by_config.get("A", ()) for f in r.findings}
    by_recipe: Dict[str, Dict[str, Any]] = {}
    by_shape: Dict[str, Dict[str, int]] = {}

    def recipe_row(recipe_id: str) -> Dict[str, Any]:
        return by_recipe.setdefault(recipe_id, {"verified_enabled": 0, "verified_accelerated": 0, "fixes_enabled": 0,
                                                "lost": 0, "configs": []})

    def shape_row(spec: Optional[RepoSpec]) -> Dict[str, int]:
        key = "%s/%s" % (spec.framework, spec.shape) if spec is not None else "unknown"
        return by_shape.setdefault(key, {"verified_enabled": 0, "verified_accelerated": 0, "fixes_enabled": 0, "lost": 0})

    for config_id, runs in sorted(runs_by_config.items()):
        if config_id == "A":
            continue
        for run in runs:
            spec = specs.get(run.repo_id)
            for f in run.findings:
                a = base.get((run.repo_id, f.finding_id))
                credit = sorted({rid for rid, role in f.exploit_recipes if role in ("enabled", "accelerated")})
                if f.verified and (a is None or not a.verified):
                    shape_row(spec)["verified_enabled"] += 1
                    for rid in credit:
                        row = recipe_row(rid)
                        row["verified_enabled"] += 1
                        row["configs"] = sorted(set(row["configs"]) | {config_id})
                elif f.verified and a is not None and a.verified and 0 < f.attempts < a.attempts:
                    shape_row(spec)["verified_accelerated"] += 1
                    for rid in credit:
                        row = recipe_row(rid)
                        row["verified_accelerated"] += 1
                        row["configs"] = sorted(set(row["configs"]) | {config_id})
                if f.fix_proven and (a is None or not a.fix_proven) and f.fix_recipe is not None:
                    shape_row(spec)["fixes_enabled"] += 1
                    row = recipe_row(f.fix_recipe[0])
                    row["fixes_enabled"] += 1
                    row["configs"] = sorted(set(row["configs"]) | {config_id})
                elif f.fix_proven and (a is None or not a.fix_proven):
                    shape_row(spec)["fixes_enabled"] += 1
                if a is not None and ((a.verified and not f.verified) or (a.fix_proven and not f.fix_proven)):
                    shape_row(spec)["lost"] += 1
                    for rid in f.consulted:
                        recipe_row(rid)["lost"] += 1
    return {"by_recipe": {k: by_recipe[k] for k in sorted(by_recipe)}, "by_shape": {k: by_shape[k] for k in sorted(by_shape)}}


def find_regressions(runs_by_config: Mapping[str, Sequence[RepoRun]], specs: Mapping[str, RepoSpec]) -> List[Dict[str, Any]]:
    """Every finding where configuration A succeeded (verified / fix proven / static candidate) and another
    configuration did not, with the responsible recipes (every recipe consulted for that finding)."""
    base_runs = {r.repo_id: r for r in runs_by_config.get("A", ())}
    out: List[Dict[str, Any]] = []
    for config_id, runs in sorted(runs_by_config.items()):
        if config_id == "A":
            continue
        for run in runs:
            base = base_runs.get(run.repo_id)
            if base is None:
                continue
            mine = {f.finding_id: f for f in run.findings}
            for a in base.findings:
                f = mine.get(a.finding_id)
                if f is None:
                    out.append({"config": config_id, "repo_id": run.repo_id, "finding_id": a.finding_id,
                                "kind": "detection", "recipes": [], "partition": _partition(specs, run.repo_id)})
                    continue
                for kind, was, now in (("exploit", a.verified, f.verified), ("fix", a.fix_proven, f.fix_proven)):
                    if was and not now:
                        recipes = list(f.consulted)
                        if kind == "fix" and f.fix_recipe and f.fix_recipe[0] not in recipes:
                            recipes.append(f.fix_recipe[0])
                        out.append({"config": config_id, "repo_id": run.repo_id, "finding_id": f.finding_id,
                                    "kind": kind, "recipes": sorted(recipes),
                                    "partition": _partition(specs, run.repo_id)})
    return out


def _partition(specs: Mapping[str, RepoSpec], repo_id: str) -> str:
    spec = specs.get(repo_id)
    return spec.partition if spec is not None else "unknown"


# --------------------------------------------------------------------------------------------
# acceptance
# --------------------------------------------------------------------------------------------

@dataclass
class Acceptance:
    """Result of the acceptance rules: ``passed`` iff every rule passed."""

    rules: List[Dict[str, Any]] = field(default_factory=list)
    regressions: List[Dict[str, Any]] = field(default_factory=list)
    quarantine_proposals: List[Dict[str, Any]] = field(default_factory=list)
    comparison: Optional[str] = None
    lift: Dict[str, Any] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return bool(self.rules) and all(r["passed"] for r in self.rules)

    @property
    def reasons(self) -> List[str]:
        return ["%s: %s" % (r["rule"], r["detail"]) for r in self.rules if not r["passed"]]

    def to_dict(self) -> Dict[str, Any]:
        return {"passed": self.passed, "rules": [dict(r) for r in self.rules], "reasons": self.reasons,
                "comparison": self.comparison, "lift": dict(self.lift), "regressions": list(self.regressions),
                "quarantine_proposals": list(self.quarantine_proposals)}


def _rule(name: str, passed: bool, detail: str, **data: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"rule": name, "passed": bool(passed), "detail": detail}
    out.update(data)
    return out


def _yield(runs: Sequence[RepoRun]) -> Tuple[int, int]:
    return sum(len(r.verified) for r in runs), sum(len(r.proven) for r in runs)


def _scoped(runs_by_config: Mapping[str, Sequence[RepoRun]], specs: Mapping[str, RepoSpec], partition: Optional[str]
            ) -> Dict[str, List[RepoRun]]:
    return {c: [r for r in runs if partition is None or _partition(specs, r.repo_id) == partition]
            for c, runs in runs_by_config.items()}


def evaluate_acceptance(runs_by_config: Mapping[str, Sequence[RepoRun]], specs: Mapping[str, RepoSpec], *,
                        options: Optional[ExperimentOptions] = None, manifest: Optional[regressions.RegressionManifest] = None,
                        evaluations: Optional[Mapping[str, Iterable[str]]] = None, strict: bool = True,
                        skipped: Sequence[SkippedRepo] = ()) -> Acceptance:
    """Evaluate the acceptance rules over the measured runs (see the module docstring).

    Rules (each reported with its own ``passed``/``detail``): ``measured`` (there are baseline runs and
    repositories), ``operational`` (not every run failed operationally), ``false-positive-publications``,
    ``incorrect-published-fixes``, ``benign-control-regressions``, ``static-recall``, ``holdout-coverage``
    (strict: enough positive and negative holdout repositories), ``holdout-yield-lift`` (the comparison
    configuration beats A on the holdout repositories, without losing anywhere), ``runtime-lift`` (the extra
    runtime of the comparison configuration buys results at a bounded price), ``regressions`` (none; each one
    is attributed to its recipes with a quarantine proposal), ``leakage`` (no recipe measured on a repository
    it was derived from)."""
    opts = options or ExperimentOptions()
    acc = Acceptance()
    base_runs = list(runs_by_config.get("A", ()))
    if not base_runs:
        acc.rules.append(_rule("measured", False, "no baseline (configuration A) runs"))
        return acc
    acc.rules.append(_rule("measured", True, "%d baseline repositories" % len(base_runs)))

    all_metrics = {c: compute_metrics(r, specs) for c, r in runs_by_config.items()}
    # operational ------------------------------------------------------------------------------------
    failures = [c for c, runs in runs_by_config.items() if runs and all(r.startup_failure for r in runs)]
    acc.rules.append(_rule("operational", not failures,
                           "every run failed operationally in: %s" % ", ".join(sorted(failures)) if failures
                           else "no configuration failed on every repository"))
    # safety ------------------------------------------------------------------------------------------
    fp = {c: m["false_positive_publications"] for c, m in all_metrics.items()}
    acc.rules.append(_rule("false-positive-publications", not any(fp.values()),
                           "published false positives: %s" % json.dumps(fp, sort_keys=True), per_config=fp))
    incorrect = {c: m["incorrect_fixes_attached"] for c, m in all_metrics.items()}
    acc.rules.append(_rule("incorrect-published-fixes", not any(incorrect.values()),
                           "incorrect published fixes: %s" % json.dumps(incorrect, sort_keys=True), per_config=incorrect))
    benign = {c: m["benign_control_regressions"] for c, m in all_metrics.items()}
    acc.rules.append(_rule("benign-control-regressions", not any(benign.values()),
                           "benign-control regressions: %s" % json.dumps(benign, sort_keys=True), per_config=benign))
    # static recall -----------------------------------------------------------------------------------
    base_recall = all_metrics["A"]["static_recall"]
    recall_bad = [c for c, m in all_metrics.items()
                  if base_recall is not None and m["static_recall"] is not None and m["static_recall"] < base_recall]
    acc.rules.append(_rule("static-recall", not recall_bad,
                           ("static recall regressed in %s (baseline %s)" % (", ".join(sorted(recall_bad)), base_recall))
                           if recall_bad else "static recall %s is not below the baseline in any configuration" % base_recall,
                           per_config={c: m["static_recall"] for c, m in all_metrics.items()}))
    # holdout coverage and lift -------------------------------------------------------------------------
    holdout = _scoped(runs_by_config, specs, "holdout")
    holdout_base = holdout.get("A", [])
    positives = [r for r in holdout_base if specs.get(r.repo_id) is not None and specs[r.repo_id].positive]
    negatives = [r for r in holdout_base if specs.get(r.repo_id) is not None and not specs[r.repo_id].positive]
    covered = len(positives) >= opts.min_holdout_positive and len(negatives) >= opts.min_holdout_negative
    acc.rules.append(_rule("holdout-coverage", covered or not strict,
                           "holdout repositories measured: %d positive, %d negative (need %d / %d)" % (
                               len(positives), len(negatives), opts.min_holdout_positive, opts.min_holdout_negative),
                           positive=len(positives), negative=len(negatives), skipped=[s.to_dict() for s in skipped]))
    comparison = next((c for c in ("E", "D", "C", "B") if holdout.get(c)), None)
    acc.comparison = comparison
    if comparison is None or not holdout_base:
        acc.rules.append(_rule("holdout-yield-lift", False, "no recipe configuration was measured on the holdout"))
        acc.rules.append(_rule("runtime-lift", False, "no recipe configuration was measured on the holdout"))
    else:
        va, pa = _yield(holdout_base)
        vx, px = _yield(holdout[comparison])
        a_by_repo = {r.repo_id: r for r in holdout_base}
        improved, worse = [], []
        for run in holdout[comparison]:
            base = a_by_repo.get(run.repo_id)
            if base is None:
                continue
            delta = (len(run.verified) + len(run.proven)) - (len(base.verified) + len(base.proven))
            if delta > 0:
                improved.append(run.repo_id)
            elif delta < 0:
                worse.append(run.repo_id)
        needed = min(opts.min_improved_repos, max(len(positives), 1))
        lift = (vx > va or px > pa) and vx >= va and px >= pa and not worse and len(improved) >= needed
        acc.lift = {"comparison": comparison, "baseline_verified": va, "baseline_proven": pa, "verified": vx,
                    "proven": px, "improved_repositories": sorted(improved), "worse_repositories": sorted(worse)}
        if lift:
            detail = ("%s beats A on the holdout: verified %d -> %d, proven fixes %d -> %d, improved on %d "
                      "repositories" % (comparison, va, vx, pa, px, len(improved)))
        else:
            detail = ("no deterministic holdout lift of %s over A: verified %d -> %d, proven fixes %d -> %d, improved "
                      "%d of the %d required repositories, worse on %d" % (comparison, va, vx, pa, px, len(improved),
                                                                         needed, len(worse)))
        acc.rules.append(_rule("holdout-yield-lift", lift, detail, **acc.lift))
        extra = (vx + px) - (va + pa)
        t_a = sum(r.duration_s for r in holdout_base)
        t_x = sum(r.duration_s for r in holdout[comparison])
        extra_s = max(0.0, t_x - t_a)
        per_result = (extra_s / extra) if extra > 0 else None
        runtime_ok = extra > 0 and per_result is not None and per_result <= opts.max_seconds_per_extra_result
        acc.rules.append(_rule(
            "runtime-lift", runtime_ok,
            ("%d extra result(s) for %.1fs of extra runtime (%.1fs each, limit %.0fs)" % (
                extra, extra_s, per_result or 0.0, opts.max_seconds_per_extra_result)) if extra > 0
            else "the additional runtime produced no extra verified exploit or proven fix",
            extra_results=extra, extra_runtime_s=round(extra_s, 4)))
    # regressions ---------------------------------------------------------------------------------------
    regs = find_regressions(runs_by_config, specs)
    acc.regressions = regs
    proposals: Dict[str, Dict[str, Any]] = {}
    unattributed = 0
    for reg in regs:
        if not reg["recipes"]:
            unattributed += 1
        for rid in reg["recipes"]:
            row = proposals.setdefault(rid, {"recipe_id": rid, "action": "quarantine", "reason": "regression",
                                             "affected_findings": 0, "configs": []})
            row["affected_findings"] += 1
            row["configs"] = sorted(set(row["configs"]) | {reg["config"]})
    acc.quarantine_proposals = [proposals[k] for k in sorted(proposals)]
    if regs:
        detail = "%d regression(s) versus A; responsible recipes: %s%s" % (
            len(regs), ", ".join(sorted(proposals)) or "none identified",
            "; %d regression(s) cannot be attributed to a recipe" % unattributed if unattributed else "")
    else:
        detail = "no finding that A verified/proved/detected is lost in another configuration"
    acc.rules.append(_rule("regressions", not regs, detail, count=len(regs), unattributed=unattributed))
    # leakage -------------------------------------------------------------------------------------------
    if manifest is not None:
        leaks = regressions.check_leakage(manifest, evaluations or {})
        acc.rules.append(_rule("leakage", not leaks,
                               "no recipe is measured on a repository it was derived from" if not leaks
                               else "%d derivation leak(s): %s" % (len(leaks), ", ".join(sorted({l.code for l in leaks}))),
                               leaks=[l.to_dict() for l in leaks]))
    return acc


# --------------------------------------------------------------------------------------------
# the experiment
# --------------------------------------------------------------------------------------------

@dataclass
class ExperimentResult:
    benchmark: str
    options: ExperimentOptions
    specs: Dict[str, RepoSpec]
    runs: Dict[str, List[RepoRun]]
    metrics: Dict[str, Dict[str, Dict[str, Any]]]          # scope -> config -> metrics
    contributions: Dict[str, Any]
    acceptance: Acceptance
    order: List[Dict[str, Any]]
    skipped: List[SkippedRepo]
    split: Dict[str, Any]
    corpus: Dict[str, Any]
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": RESULT_SCHEMA_VERSION, "benchmark": self.benchmark, "options": self.options.to_dict(),
            "configs": {c: CONFIGS[c].to_dict() for c in sorted(self.runs)}, "split": self.split,
            "corpus": self.corpus, "order": self.order, "skipped": [s.to_dict() for s in self.skipped],
            "metrics": self.metrics, "contributions": self.contributions, "acceptance": self.acceptance.to_dict(),
            "runs": {c: [r.to_dict() for r in runs] for c, runs in sorted(self.runs.items())}, "notes": list(self.notes),
        }


def effective_kinds(corpus: Optional[corpus_mod.Corpus], include_candidates: bool = False) -> Dict[str, int]:
    """Number of executable recipes per kind under the trust mode (calculated maturity, never the claim)."""
    out = {"exploit": 0, "fix": 0, "detection": 0}
    if corpus is None:
        return out
    for kind in out:
        out[kind] = len(corpus.select(kind, include_candidates=include_candidates))
    return out


def _empty_for(config: ConfigSpec, kinds: Mapping[str, int]) -> bool:
    """A configuration with no executable recipe of any kind it selects is identical to configuration A."""
    usable = (config.exploit and kinds.get("exploit", 0)) or (config.fix and kinds.get("fix", 0)) or \
             (config.detection and kinds.get("detection", 0))
    return not usable


def _excluded_recipes(benchmark: Benchmark, spec: RepoSpec, corpus: Optional[corpus_mod.Corpus]) -> Tuple[str, ...]:
    derived = benchmark.manifest.derived_from
    return tuple(sorted(rid for rid, tokens in derived.items() if spec.repository_token in tokens))


def _repo_worker(runner: Any, spec: RepoSpec, order: Sequence[str], index: int, ctx_base: Dict[str, Any],
                 reuse: Mapping[str, bool], exclude: Sequence[str]) -> List[RepoRun]:
    """Run every configuration of one repository (alternated order) - the unit of parallelism."""
    runs: List[RepoRun] = []
    first = True
    reused: Dict[str, RepoRun] = {}
    for position, config_id in enumerate(order):
        if reuse.get(config_id):
            continue
        ctx = RunContext(order_index=index, position=position, temperature="cold" if first else "warm",
                         exclude_recipes=tuple(exclude), **ctx_base)
        run = runner.run(spec, CONFIGS[config_id], ctx)
        run.repo_id, run.config, run.order_index, run.position = spec.id, config_id, index, position
        run.temperature = ctx.temperature
        first = False
        runs.append(run)
        reused[config_id] = run
    baseline = reused.get("A")
    for position, config_id in enumerate(order):
        if reuse.get(config_id) and baseline is not None:
            clone = RepoRun.from_dict(baseline.to_dict())
            clone.config, clone.position, clone.reused_from = config_id, position, "A"
            runs.append(clone)
    return runs


def run_experiment(benchmark: Benchmark, runner: Runner, *, options: Optional[ExperimentOptions] = None,
                   corpus: Optional[corpus_mod.Corpus] = None, strict: bool = True,
                   progress: Optional[Callable[[str], None]] = None) -> ExperimentResult:
    """Run configurations A-E over the benchmark repositories of ``options.partitions``.

    ``runner`` executes single (repository, configuration) runs (:class:`PipelineRunner` in production, a
    fake in unit tests).  ``corpus`` (default: none) is only used to decide which configurations are
    identical to A and to describe the recipe set in the result; the runner owns the recipes it applies."""
    opts = options or ExperimentOptions()
    selected: List[RepoSpec] = []
    skipped: List[SkippedRepo] = []
    for partition in opts.partitions:
        ok, skip = benchmark.runnable(partition)
        selected.extend(ok)
        skipped.extend(skip)
    selected.sort(key=lambda s: s.id)
    kinds = effective_kinds(corpus, opts.include_candidates) if corpus is not None else {"exploit": 1, "fix": 1, "detection": 1}
    reuse = {c: bool(opts.reuse_identical and c != "A" and _empty_for(CONFIGS[c], kinds)) for c in opts.configs}
    ctx_base = {"attempt_budget": opts.attempt_budget, "fix_attempt_budget": opts.fix_attempt_budget,
                "include_candidates": opts.include_candidates}
    runs: Dict[str, List[RepoRun]] = {c: [] for c in opts.configs}
    order_log: List[Dict[str, Any]] = []
    specs = {s.id: s for s in benchmark.repos}
    jobs: List[Tuple[int, RepoSpec, List[str]]] = []
    for index, spec in enumerate(selected):
        order = config_order(index, opts.configs)
        jobs.append((index, spec, order))
        order_log.append({"repo_id": spec.id, "order_index": index, "order": order, "partition": spec.partition})

    def collect(index: int, spec: RepoSpec, produced: Sequence[RepoRun]) -> None:
        for run in produced:
            runs[run.config].append(run)
        if progress is not None:
            progress("measured %s (%d/%d)" % (spec.id, index + 1, len(selected)))

    notes: List[str] = []
    if opts.jobs > 1 and len(jobs) > 1:
        from concurrent.futures import ProcessPoolExecutor
        from concurrent.futures.process import BrokenProcessPool

        rerun = 0
        with ProcessPoolExecutor(max_workers=min(opts.jobs, len(jobs))) as pool:
            futures = [(index, spec, order, pool.submit(_repo_worker, runner, spec, order, index, ctx_base, reuse,
                                                        _excluded_recipes(benchmark, spec, corpus)))
                       for index, spec, order in jobs]
            for index, spec, order, future in futures:
                try:
                    produced = future.result()
                except BrokenProcessPool:
                    # a worker died (killed, out of memory ...): the measurement of one repository is
                    # deterministic and independent, so it is repeated in this process - an infrastructure
                    # failure of the pool must not decide the outcome of an experiment
                    rerun += 1
                    produced = _repo_worker(runner, spec, order, index, ctx_base, reuse,
                                            _excluded_recipes(benchmark, spec, corpus))
                collect(index, spec, produced)
        if rerun:
            notes.append("the worker pool broke: %d repositories were measured again in-process" % rerun)
    else:
        for index, spec, order in jobs:
            collect(index, spec, _repo_worker(runner, spec, order, index, ctx_base, reuse,
                                              _excluded_recipes(benchmark, spec, corpus)))
    for config_id in runs:
        runs[config_id].sort(key=lambda r: r.repo_id)
    scopes: Dict[str, Optional[str]] = {"all": None, "train": "train", "holdout": "holdout"}
    metrics: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for scope, partition in scopes.items():
        scoped = _scoped(runs, specs, partition)
        if not any(scoped.values()):
            continue
        metrics[scope] = {c: compute_metrics(r, specs) for c, r in sorted(scoped.items())}
    evaluations: Dict[str, List[str]] = {}
    case_by_token = {c["repository_token"]: c["case_id"] for c in benchmark.manifest.cases}
    for config_runs in runs.values():
        for run in config_runs:
            token = specs[run.repo_id].repository_token if run.repo_id in specs else ""
            for rec in run.findings:
                for rid in rec.consulted:
                    if token in case_by_token:
                        evaluations.setdefault(rid, [])
                        if case_by_token[token] not in evaluations[rid]:
                            evaluations[rid].append(case_by_token[token])
    acceptance = evaluate_acceptance(runs, specs, options=opts, manifest=benchmark.manifest, evaluations=evaluations,
                                     strict=strict, skipped=skipped)
    split = {
        "seed": benchmark.seed, "holdout_percent": benchmark.holdout_percent,
        "repositories": {p: [s.id for s in selected if s.partition == p] for p in ("train", "holdout")},
        "summary": regressions.summary(benchmark.manifest),
    }
    corpus_info: Dict[str, Any] = {"executable_recipes": kinds if corpus is not None else None,
                                   "include_candidates": opts.include_candidates,
                                   "identical_to_A": sorted(c for c, v in reuse.items() if v)}
    if skipped:
        notes.append("%d benchmark repositories were skipped (adapter/verifier/fixture not available)" % len(skipped))
    return ExperimentResult(benchmark=benchmark.name, options=opts, specs=specs, runs=runs, metrics=metrics,
                            contributions=compute_contributions(runs, specs), acceptance=acceptance, order=order_log,
                            skipped=skipped, split=split, corpus=corpus_info, notes=notes)


# --------------------------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------------------------

def _fmt(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return ("%.3f" % value).rstrip("0").rstrip(".") if value != int(value) else str(int(value))
    return str(value)


def render_markdown(result: ExperimentResult) -> str:
    """The human report: split, per-configuration metrics (holdout and all), acceptance rules, regressions
    with quarantine proposals, contribution by recipe and by repository shape, skipped repositories."""
    lines: List[str] = ["# PySpector recipe experiment", ""]
    acc = result.acceptance
    lines += ["**Acceptance: %s**" % ("PASSED" if acc.passed else "FAILED"), ""]
    lines += ["| rule | result | detail |", "|---|---|---|"]
    for rule in acc.rules:
        lines.append("| %s | %s | %s |" % (rule["rule"], "pass" if rule["passed"] else "FAIL", rule["detail"].replace("|", "/")))
    lines += ["", "## Setup", "",
              "* attempt budget per finding: %d exploit plans, %d fix attempts (shared by every configuration)" % (
                  result.options.attempt_budget, result.options.fix_attempt_budget),
              "* split seed `%s`, %d%% holdout, by repository" % (result.split["seed"], result.split["holdout_percent"]),
              "* train repositories: %s" % (", ".join(result.split["repositories"]["train"]) or "-"),
              "* holdout repositories: %s" % (", ".join(result.split["repositories"]["holdout"]) or "-"),
              "* recipes: %s%s" % (json.dumps(result.corpus.get("executable_recipes"), sort_keys=True),
                                   " (candidates included)" if result.options.include_candidates else " (stable only)")]
    if result.corpus.get("identical_to_A"):
        lines.append("* configurations identical to A (no executable recipe of their kinds): %s" % ", ".join(
            result.corpus["identical_to_A"]))
    names = [("static_candidates", "static candidates"), ("static_recall", "static recall"),
             ("sink_hit_rate", "sink-hit rate"), ("verified_exploits", "verified exploits"),
             ("verified_exploit_rate", "verified exploit rate"), ("time_to_first_verified_s", "time to first verified (s)"),
             ("fix_materialization_rate", "fix materialisation rate"), ("proven_fixes", "proven fixes"),
             ("proven_fixes_per_verified_exploit", "proven fixes / verified"),
             ("time_to_first_proven_fix_s", "time to first proven fix (s)"),
             ("verified_exploits_per_hour", "verified exploits / hour"), ("proven_fixes_per_hour", "proven fixes / hour"),
             ("docker_minutes_per_result", "Docker-minutes / result"), ("duration_s", "duration p50 / p95 (s)"),
             ("duration_cold_s", "cold duration p50 (s)"), ("duration_warm_s", "warm duration p50 (s)"),
             ("timeout_rate", "timeout rate"), ("operational_failure_rate", "operational failure rate"),
             ("benign_control_regressions", "benign-control regressions"),
             ("false_positive_publications", "false-positive publications"),
             ("incorrect_fixes_attached", "incorrect fixes attached")]
    for scope in ("holdout", "all", "train"):
        table = result.metrics.get(scope)
        if not table:
            continue
        configs = sorted(table)
        lines += ["", "## Metrics - %s repositories" % scope, "",
                  "| metric | " + " | ".join(configs) + " |", "|---|" + "---|" * len(configs)]
        lines.append("| repositories | " + " | ".join(str(table[c]["repos"]) for c in configs) + " |")
        for key, label in names:
            cells = []
            for c in configs:
                value = table[c][key]
                if key == "duration_s":
                    cells.append("%s / %s" % (_fmt(value["p50"]), _fmt(value["p95"])))
                elif isinstance(value, dict):
                    cells.append(_fmt(value.get("median") if "median" in value else value.get("p50")))
                else:
                    cells.append(_fmt(value))
            lines.append("| %s | %s |" % (label, " | ".join(cells)))
    if acc.regressions:
        lines += ["", "## Regressions and quarantine proposals", ""]
        for reg in acc.regressions:
            lines.append("* %s on `%s` (%s, %s): recipes %s" % (reg["kind"], reg["repo_id"], reg["config"], reg["partition"],
                                                                 ", ".join(reg["recipes"]) or "none identified"))
        for prop in acc.quarantine_proposals:
            lines.append("* propose `quarantine` of recipe `%s` (%d affected findings)" % (prop["recipe_id"],
                                                                                          prop["affected_findings"]))
    contrib = result.contributions
    if contrib.get("by_recipe"):
        lines += ["", "## Contribution by recipe", "", "| recipe | exploits enabled | exploits accelerated | fixes enabled | lost |",
                  "|---|---|---|---|---|"]
        for rid, row in contrib["by_recipe"].items():
            lines.append("| `%s` | %d | %d | %d | %d |" % (rid, row["verified_enabled"], row["verified_accelerated"],
                                                          row["fixes_enabled"], row["lost"]))
    if contrib.get("by_shape"):
        lines += ["", "## Contribution by repository shape", "", "| shape | exploits enabled | accelerated | fixes enabled | lost |",
                  "|---|---|---|---|---|"]
        for key, row in contrib["by_shape"].items():
            lines.append("| %s | %d | %d | %d | %d |" % (key, row["verified_enabled"], row["verified_accelerated"],
                                                        row["fixes_enabled"], row["lost"]))
    if result.skipped:
        lines += ["", "## Skipped repositories", ""]
        lines += ["* `%s`: %s" % (s.repo_id, s.reason) for s in result.skipped]
    lines += ["", "## Order and temperature", ""]
    for entry in result.order:
        lines.append("* `%s` (%s): %s" % (entry["repo_id"], entry["partition"], " -> ".join(entry["order"])))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------
# the release gate
# --------------------------------------------------------------------------------------------

def _runtime_problem(runtime: str) -> Optional[str]:
    """Why the requested runtime cannot be provided here (``None`` = fine)."""
    from pyspector.verify.options import VerifyOptions
    from pyspector.verify.pipeline import check_runtime, explain_start_error
    from pyspector.verify.sandbox.base import StartError

    try:
        check_runtime(VerifyOptions(runtime=runtime))
    except StartError as exc:
        return explain_start_error(exc.reason, exc.detail)
    except Exception as exc:  # noqa: BLE001
        return "%s: %s" % (type(exc).__name__, exc)
    return None


def holdout_gate(corpus_dir: Optional[Union[str, Path]] = None, manifest: Optional[Union[str, Path, Benchmark]] = None,
                 strict: bool = True, *, runtime: str = "auto", runner: Optional[Runner] = None,
                 options: Optional[ExperimentOptions] = None, jobs: int = 1,
                 out_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """The holdout release gate: ``{'passed': bool, 'reasons': [...], 'metrics': {...}}``.

    Runs configurations A-E on the **holdout** repositories of the benchmark (default
    ``corpus/regressions/benchmark.json``) with the **stable** recipes of ``corpus_dir`` (default: the packaged
    corpus; ``PYSPECTOR_CORPUS_DIR`` is honoured) and evaluates the acceptance rules.  Fails - never fakes - when
    the benchmark is unreadable or too small, the runtime is unavailable, the corpus does not load cleanly,
    the benchmark cannot demonstrate lift or any rule is violated.  ``strict`` additionally requires the
    holdout to be large enough (``ExperimentOptions.min_holdout_*``) and treats unrunnable benchmark entries as
    a reason when they leave the holdout under that size.  Never raises: an unexpected error is a failure."""
    reasons: List[str] = []
    metrics: Dict[str, Any] = {}

    def failed() -> Dict[str, Any]:
        return {"passed": False, "reasons": reasons, "metrics": metrics}

    try:
        if isinstance(manifest, Benchmark):
            benchmark = manifest
        else:
            benchmark = load_benchmark(manifest if manifest is not None else default_benchmark_path())
    except BenchmarkError as exc:
        reasons.append("the benchmark manifest cannot be used: %s" % exc)
        return failed()
    except Exception as exc:  # noqa: BLE001
        reasons.append("the benchmark manifest cannot be loaded: %s: %s" % (type(exc).__name__, exc))
        return failed()
    try:
        corpus = corpus_mod.load_corpus(corpus_dir) if corpus_dir is not None else corpus_mod.load_corpus()
    except Exception as exc:  # noqa: BLE001
        reasons.append("the recipe corpus cannot be loaded: %s: %s" % (type(exc).__name__, exc))
        return failed()
    problems = corpus.validate()
    if problems:
        reasons.append("the recipe corpus is not healthy (%d problem file(s): %s)" % (
            len(problems), ", ".join(sorted(problems)[:3])))
        return failed()
    opts = options or ExperimentOptions(attempt_budget=benchmark.attempt_budget,
                                        fix_attempt_budget=benchmark.fix_attempt_budget, partitions=("holdout",),
                                        jobs=jobs)
    if runner is None:
        problem = _runtime_problem(runtime)
        if problem:
            reasons.append("the verification runtime is unavailable, so no lift can be demonstrated: %s" % problem)
            return failed()
        runner = PipelineRunner(benchmark, corpus_dir=corpus.directory, runtime=runtime)
    try:
        result = run_experiment(benchmark, runner, options=opts, corpus=corpus, strict=strict)
    except Exception as exc:  # noqa: BLE001 - fail closed
        reasons.append("the experiment could not be run: %s: %s" % (type(exc).__name__, exc))
        return failed()
    metrics.update({"acceptance": result.acceptance.to_dict(), "holdout": result.metrics.get("holdout", {}),
                    "split": result.split, "corpus": result.corpus, "contributions": result.contributions,
                    "skipped": [s.to_dict() for s in result.skipped], "options": opts.to_dict()})
    if out_dir is not None:
        try:
            target = Path(out_dir)
            target.mkdir(parents=True, exist_ok=True)
            (target / "experiment.json").write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n",
                                                    encoding="utf-8")
            (target / "experiment.md").write_text(render_markdown(result), encoding="utf-8")
        except OSError as exc:
            reasons.append("the experiment report could not be written: %s" % exc)
    reasons.extend(result.acceptance.reasons)
    if strict and result.skipped:
        runnable_holdout = [s for s in benchmark.by_partition("holdout") if s.id not in {k.repo_id for k in result.skipped}]
        if len(runnable_holdout) < opts.min_holdout_positive + opts.min_holdout_negative:
            reasons.append("%d benchmark repositories could not run and the holdout is too small without them" %
                           len(result.skipped))
    return {"passed": not reasons, "reasons": reasons, "metrics": metrics}


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pyspector.evolve.experiment",
        description="Run recipe configurations A-E on the repository-level benchmark and evaluate the acceptance rules.")
    parser.add_argument("--benchmark", help="benchmark manifest (default: corpus/regressions/benchmark.json)")
    parser.add_argument("--corpus", help="recipe corpus directory (default: the packaged corpus)")
    parser.add_argument("--partition", choices=("holdout", "train", "all"), default="holdout")
    parser.add_argument("--configs", default=",".join(CONFIG_IDS), help="comma separated subset of A,B,C,D,E (A is required)")
    parser.add_argument("--attempt-budget", type=int, help="exploit plans per finding (default: the benchmark's)")
    parser.add_argument("--fix-attempt-budget", type=int, help="fix attempts per finding (default: the benchmark's)")
    parser.add_argument("--candidates", action="store_true", help="trusted run: candidate recipes participate")
    parser.add_argument("--runtime", choices=("auto", "docker", "local"), default="auto")
    parser.add_argument("--jobs", type=int, default=1, help="repositories measured in parallel")
    parser.add_argument("--no-fix", action="store_true", help="skip the fix phase (exploit metrics only)")
    parser.add_argument("--out", help="directory for experiment.json and experiment.md")
    parser.add_argument("--gate", action="store_true", help="run holdout_gate() (stable recipes, holdout only) and exit 1 on failure")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.gate:
        outcome = holdout_gate(args.corpus, args.benchmark, runtime=args.runtime, jobs=args.jobs, out_dir=args.out)
        print(json.dumps(outcome, indent=2, sort_keys=True, default=str))
        return 0 if outcome["passed"] else 1
    try:
        benchmark = load_benchmark(args.benchmark) if args.benchmark else load_benchmark()
        corpus = corpus_mod.load_corpus(args.corpus) if args.corpus else corpus_mod.load_corpus()
        partitions = ("train", "holdout") if args.partition == "all" else (args.partition,)
        options = ExperimentOptions(
            attempt_budget=args.attempt_budget or benchmark.attempt_budget,
            fix_attempt_budget=args.fix_attempt_budget or benchmark.fix_attempt_budget,
            configs=tuple(c.strip().upper() for c in args.configs.split(",") if c.strip()), partitions=partitions,
            include_candidates=args.candidates, jobs=args.jobs)
    except (BenchmarkError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    problem = _runtime_problem(args.runtime)
    if problem:
        print("error: the verification runtime is unavailable: %s" % problem, file=sys.stderr)
        return 2
    runner = PipelineRunner(benchmark, corpus_dir=corpus.directory, runtime=args.runtime, fix=not args.no_fix)
    result = run_experiment(benchmark, runner, options=options, corpus=corpus,
                            progress=lambda m: print(m, file=sys.stderr))
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "experiment.json").write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (out / "experiment.md").write_text(render_markdown(result), encoding="utf-8")
    print(render_markdown(result))
    return 0 if result.acceptance.passed else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
