"""Per-repository pipeline of ``pyspector online``: clone -> contacts -> scan -> verify -> fix -> evidence -> learn.

``process_repo(repo, ctx)`` turns one queue row into a :class:`~pyspector.online.report.RepoResult`:

1. **clone** the pinned commit (``github.clone_repo``: hardened, shallow, size-checked; a local path only
   when ``--local-only`` allows it) into ``runs/<owner>__<repo>/checkout``;
   **contacts**: unless ``--analyze-uncontactable``, a GitHub repository whose maintainers publish no channel (an
   email, a LinkedIn profile, private vulnerability reporting, a security policy: ``online.contacts``) is skipped
   before the scan, and
   one whose channels GitHub did not answer for is retried later;
2. **scan** with the same code path as ``pyspector scan`` (:func:`scan_repository` calls
   ``get_python_file_asts`` + ``run_scan`` exactly like ``cli._execute_scan``: same config, recipe-extended
   rules and severity filtering; the checkout is not trusted, as a ``scan --url`` clone is not: its
   ``.pyspector_baseline.json`` is not read and the AST cache is private, outside it);
3. **verify + fix** through :func:`pyspector.verify.pipeline.run_pipeline` (sandbox, oracle, proof sandwich);
4. write the PRIVATE evidence (JSON v2 ``report.json``, ``result.json``, ``events.jsonl``, ``outcomes.jsonl``)
   under ``runs/<owner>__<repo>/`` and nowhere else;
5. unless ``--no-evolve``: anonymise every verified finding / proven fix into candidate recipes, cluster them,
   stage them in ``<state>/staging``, peer-review and promote them into the ``--corpus`` checkout
   (:class:`Evolver`); with ``--publish`` the controller finally calls :meth:`Evolver.publish`.

Invariants
    * A failure of one repository is a :class:`RepoResult` (``failed`` with ``retryable`` set, or ``skipped``),
      never an exception: ``process_repo`` only raises for programming errors in an injected seam.
    * The checkout and the sandbox work directory are removed in ``finally``; a retried attempt starts clean.
    * ``verified`` / ``proven`` come only from the engines (``proof_errors()`` is re-checked here); a repository
      whose *infrastructure* failed (Docker unreachable, not a disposable host) and that verified nothing is
      ``failed`` + retryable, never a security verdict.
    * Evolution never writes outside the ``--corpus`` directory (promotion) and ``<state>/{staging,evolve}``
      (private staging, outcome store, regression manifest, and ``evolve/fix-examples``: the PRIVATE exact replay of
      proven - and, when reviewed, peer-approved - model-written fixes, tried first when the same finding is met
      again on the same file bytes and shown, bounded, to the AI fix lane of similar findings).  The corpus is only
      written when it is an explicit writable directory or a writable source checkout (:func:`plan_evolution`);
      promoted maturity is always
      the governance result - a single observation yields at most ``guidance`` (see :class:`Evolver`).
    * A repository that derived a recipe is recorded (``regressions.record_derivation``) and its later
      consumption events of that recipe are never stored, so a recipe is never measured on its own source.
    * Everything that is private (repository identity, paths, routes, payloads, canaries) stays in the repository
      run directory, the staging directory and the private outcome store; recipes carry structure only
      (anonymiser + privacy lint + peer review).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from pyspector.evolve import anonymize, attestation as att_mod, corpus as corpus_mod, matching, peer_review
from pyspector.evolve import promote as promote_mod, regressions
from pyspector.evolve.canonical import canonical_sha256
from pyspector.evolve.stats import OutcomeEvent, StatsStore, independent_shape_count
from pyspector.online.delivery import AccountRefusal
from pyspector.online.github import CloneError, clone_repo
from pyspector.online.governor import DEFAULT_MIN_FREE_GIB, DISK_WAIT_PHASE
from pyspector.online.network_health import DEGRADED_CLONE_TIMEOUT_S, NETWORK_RETRY_S, SLOW_CLONE_PHASE
from pyspector.online.report import RepoResult, is_startup_reason, read_repo_result, reason_code, write_repo_result
from pyspector.online.resources import (Budget, DockerLimits, JobSlots, ResourcePlan, parse_memory, plan_resources)
from pyspector.online.state import RunDir, atomic_write_json, read_json
from pyspector.online.timeparse import parse_since, parse_timestamp
from pyspector.telemetry import EventLog
from pyspector.verify.sandbox.base import VerificationCancelled

__all__ = [
    "OnlineOptions", "OnlineOptionsError", "RepoContext", "ScanOutcome", "EvolutionPlan", "Evolver",
    "scan_repository", "process_repo", "plan_evolution", "build_verify_options", "build_recipe_book",
    "outcome_events", "repository_facts", "source_tree_fingerprint", "scan_path_hazards", "summarize_pipeline",
    "RepoResult", "apply_deferred_review", "sync_approved", "REVIEW_RETRIES", "SYNC_STATE",
]

DEFAULT_STATE_DIR = "runs/pyspector-online"
FIX_EXAMPLES_DIR = "fix-examples"         # below <state>/evolve: the private replay store of proven model fixes
MAX_PEER_FIX_RETRIES = 3
#: The Satori syncs that did not complete (``online.satori.SyncState``) and the deferred peer reviews
#: (``online.peer_review.DeferredReviews``), in the state directory.
SYNC_STATE = "satori-sync.json"
REVIEW_RETRIES = "peer-review-retries.json"
#: Families an online run records but does not exploit: in every online run so far they were most causal findings
#: (file operations alone 40%) and none was ever exploitable over HTTP, while their builds held the job slots.
LOW_VALUE_FAMILIES = frozenset({"file-operation", "dynamic-attribute", "orm-injection", "log-injection",
                                "plaintext-password", "unsafe-format", "symlink", "cookie-file"})
DEFAULT_CLONE_TIMEOUT = 120
GUIDANCE_REVIEWER = "pyspector-online-guidance-review"
MIN_INDEPENDENT_OBSERVATIONS = 2          # independent shapes before recorded fixtures are attached
_RUNTIMES = ("auto", "docker", "local")


class OnlineOptionsError(ValueError):
    """Invalid or conflicting ``pyspector online`` options (the CLI reports it as a usage error)."""


# --------------------------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------------------------

@dataclass
class OnlineOptions:
    """Everything a pass reads.  CLI spellings are the field names with ``-`` -> ``_``.

    The last block are programmatic seams (tests, the experiment harness) with no CLI flag."""

    # discovery
    since: str = "24h"
    until: Optional[str] = None
    limit: int = 0
    min_stars: int = 0
    max_size_kb: int = 100 * 1024
    language: str = "Python"
    repos_file: Optional[str] = None
    odoo_apps_file: Optional[str] = None
    odoo_archive_dir: Optional[str] = None
    odoo_app_url: Optional[str] = None
    odoo_archive: Optional[str] = None
    # resources and budgets
    concurrency: Optional[int] = None
    parallel_ai: Optional[int] = None           # workers of the AI lane (Sonnet exploit lanes); default 2 when on
    parallel_no_ai: Optional[int] = None        # workers of the deterministic lane; default: the rest of the slots
    utilization: float = 0.8
    docker_cpus: Optional[float] = None
    docker_memory: Optional[Union[str, int]] = None
    pids_limit: Optional[int] = None
    run_minutes: Optional[float] = None
    drain_minutes: Optional[float] = None
    verify_timeout: Optional[int] = None        # seconds for the verification phase of one repository
    verify_extended_timeout: Optional[int] = None   # ... once one of its findings reached its sink (default 1800)
    verify_candidate_hard_timeout: Optional[int] = None  # seconds a finding may try plans with no sink signal (180)
    fix_timeout: Optional[int] = None           # seconds for the fix phase of one repository
    build_timeout: Optional[int] = None         # seconds for one sandbox image build
    clone_timeout: Optional[int] = None
    max_attempts: Optional[int] = None          # exploit plans per finding (as `scan --max-attempts`)
    repo_attempts: int = 3                      # queue attempts per repository (retries after failures)
    min_free_gb: float = DEFAULT_MIN_FREE_GIB    # free-disk floor: below it no new clone/build/verification starts
    network_ceiling_mbps: Optional[float] = None  # MB/s downloads level off at: no verification slot added near it
    # state / modes
    state_dir: str = DEFAULT_STATE_DIR
    preflight: bool = False
    estimate: bool = False
    resume: bool = True
    runtime: str = "auto"
    local_only: bool = False
    no_evolve: bool = False
    corpus_dir: Optional[str] = None
    include_candidates: bool = False
    publish: bool = False
    dry_run: bool = False
    json_output: bool = False
    debug: bool = False
    skip_preflight: bool = False
    fix: bool = True
    recipes: bool = True
    ai_exploit: Optional[bool] = None           # None: on unless --local-only (a model call is a remote effect)
    ai_model: Optional[str] = None
    ai_rescue_model: Optional[str] = None
    ai_fix: Optional[bool] = None               # None: on with --fix unless --local-only
    peer_review: Optional[bool] = None          # None: Opus reviews every verified finding unless --local-only
    peer_review_model: Optional[str] = None
    verify_all_families: bool = False           # False: low-value families are recorded, not exploited
    verify_heavy_ml: bool = False               # False: projects with heavy ML dependencies are recorded, not built
    verify_intentionally_vulnerable: bool = False  # False: training apps/CTFs (SECURITY.md, README...) are recorded only
    analyze_uncontactable: bool = False         # False: repositories nobody can be told about are skipped (contacts)
    analyze_contactable: bool = False           # True: only Odoo Apps with a published contact are analyzed
    analyze_reported: bool = False              # False: repositories Satori already holds are skipped (--satori-sync)
    satori_sync: bool = False                   # explicit opt-in: sync peer-approved findings to Satori (private)
    satori_profile: Optional[str] = None        # Satori credential profile (default: $SATORI_PROFILE / default)
    satori_cli: str = "satori-v2"
    # --- programmatic seams (no CLI flags) ---
    odoo_archive_sha256: Optional[str] = None  # internal same-bytes guard after state selection
    exploit_advisor: Optional[Any] = None       # verify.ai_exploit.ExploitAdvisor replacing the claude CLI lanes
    fix_advisor: Optional[Any] = None           # fix.ai_fix.FixAdvisor replacing the claude CLI fix lane
    peer_reviewer: Optional[Any] = None         # callable(ReviewBundle) -> PeerReviewRun replacing Claude Opus
    satori_client: Optional[Any] = None         # online.satori.SatoriClient replacing the satori-v2 CLI
    allow_local_remote: bool = False
    retry_backoff_s: Optional[float] = None     # first retry wait of the queue, deferred reviews and pending syncs
    lease_ttl_s: float = 300.0
    repo_timeout_s: Optional[float] = None
    regression_check: Optional[Callable[..., Sequence[str]]] = None
    publish_expected_sha: Optional[str] = None
    publish_remote: str = "origin"

    # -- validation -------------------------------------------------------------------------
    def validate(self, *, for_run: bool = True) -> "OnlineOptions":
        """Raise :class:`OnlineOptionsError` for an invalid value or a conflicting combination."""
        if self.runtime not in _RUNTIMES:
            raise OnlineOptionsError("--runtime must be one of %s" % ", ".join(_RUNTIMES))
        try:
            since = parse_since(self.since)
            until = parse_timestamp(self.until) if self.until else None
        except ValueError as exc:
            raise OnlineOptionsError(str(exc))
        if until is not None and since >= until:
            raise OnlineOptionsError("--since must be earlier than --until")
        for name, minimum in (("limit", 0), ("min_stars", 0)):
            if int(getattr(self, name)) < minimum:
                raise OnlineOptionsError("--%s must be >= %d" % (name.replace("_", "-"), minimum))
        if self.max_size_kb < 1:
            raise OnlineOptionsError("--max-size-kb must be >= 1")
        if self.concurrency is not None and self.concurrency < 1:
            raise OnlineOptionsError("--concurrency must be >= 1")
        for name, flag in (("parallel_ai", "--parallel-ai"), ("parallel_no_ai", "--parallel-no-ai")):
            value = getattr(self, name)
            if value is not None and value < 0:
                raise OnlineOptionsError("%s must be >= 0" % flag)
        if self.parallel_no_ai == 0 and (not self.ai_wanted() or self.parallel_ai == 0):
            # every repository in the AI lane needs AI-lane workers: without them no worker would be left
            raise OnlineOptionsError("--parallel-no-ai 0 needs the AI exploit lanes and at least one --parallel-ai "
                                     "worker")
        if (self.parallel_ai is not None or self.parallel_no_ai is not None) and self.concurrency is not None:
            raise OnlineOptionsError("--parallel-ai/--parallel-no-ai size the lanes; they conflict with --concurrency")
        if self.parallel_ai and self.ai_exploit is False:
            raise OnlineOptionsError("--parallel-ai conflicts with --no-ai-exploit (the AI lane is the AI exploit "
                                     "lane)")
        if not 0 < self.utilization <= 1:
            raise OnlineOptionsError("--utilization must be in (0, 1]")
        for name in ("run_minutes", "verify_timeout", "verify_extended_timeout", "verify_candidate_hard_timeout",
                     "fix_timeout", "build_timeout", "clone_timeout", "max_attempts", "docker_cpus", "pids_limit"):
            value = getattr(self, name)
            if value is not None and value <= 0:
                raise OnlineOptionsError("--%s must be positive" % name.replace("_", "-"))
        if self.verify_extended_timeout is not None and self.verify_timeout is not None \
                and self.verify_extended_timeout < self.verify_timeout:
            raise OnlineOptionsError("--verify-extended-timeout must be at least --verify-timeout")
        if self.drain_minutes is not None and self.drain_minutes < 0:
            raise OnlineOptionsError("--run-drain-minutes must be >= 0")
        if self.repo_attempts < 1:
            raise OnlineOptionsError("--repo-attempts must be >= 1")
        if self.min_free_gb < 0:
            raise OnlineOptionsError("--min-free-gb must be >= 0")
        if self.network_ceiling_mbps is not None and self.network_ceiling_mbps <= 0:
            raise OnlineOptionsError("--network-ceiling-mbps must be positive")
        if self.docker_memory is not None:
            try:
                parse_memory(self.docker_memory)
            except ValueError as exc:
                raise OnlineOptionsError("--docker-memory: %s" % exc)
        if self.pids_limit is not None and self.pids_limit < 16:
            raise OnlineOptionsError("--pids-limit must be at least 16")
        # conflicts
        if self.preflight and self.estimate:
            raise OnlineOptionsError("--preflight and --estimate are separate actions; run them one at a time")
        if self.publish and self.local_only:
            raise OnlineOptionsError("--publish conflicts with --local-only (publishing is a remote effect)")
        if self.publish and self.no_evolve:
            raise OnlineOptionsError("--publish conflicts with --no-evolve (nothing is learned, so there is "
                                     "nothing to publish)")
        if self.publish and self.dry_run:
            raise OnlineOptionsError("--publish conflicts with --dry-run (a dry run only discovers and enqueues)")
        if self.include_candidates and self.no_evolve:
            raise OnlineOptionsError("--include-candidates is for trusted evolution runs and conflicts with "
                                     "--no-evolve")
        if self.ai_exploit and self.local_only:
            raise OnlineOptionsError("--ai-exploit conflicts with --local-only (a model call is a remote effect)")
        if self.ai_rescue_model and self.ai_exploit is False:
            raise OnlineOptionsError("--ai-rescue-model conflicts with --no-ai-exploit")
        if self.ai_model and self.ai_exploit is False and self.ai_fix is False:
            raise OnlineOptionsError("--ai-model conflicts with --no-ai-exploit --no-ai-fix")
        if self.ai_fix and self.local_only:
            raise OnlineOptionsError("--ai-fix conflicts with --local-only (a model call is a remote effect)")
        if self.ai_fix and not self.fix:
            raise OnlineOptionsError("--ai-fix conflicts with --no-fix")
        if self.peer_review and self.local_only:
            raise OnlineOptionsError("--peer-review conflicts with --local-only (a model call is a remote effect)")
        if self.peer_review_model and self.peer_review is False:
            raise OnlineOptionsError("--peer-review-model conflicts with --no-peer-review")
        if self.satori_sync and self.local_only:
            raise OnlineOptionsError("--satori-sync conflicts with --local-only (a sync is a remote effect)")
        if self.satori_sync and self.peer_review is False:
            raise OnlineOptionsError("--satori-sync needs the peer review (conflicts with --no-peer-review): only "
                                     "peer-approved findings are ever synchronized")
        if self.satori_sync and self.dry_run:
            raise OnlineOptionsError("--satori-sync conflicts with --dry-run")
        if self.satori_profile and not self.satori_sync:
            raise OnlineOptionsError("--satori-profile only applies together with --satori-sync")
        if self.repos_file and self.odoo_apps_file:
            raise OnlineOptionsError("--repos and --odoo-apps are separate source lists")
        if self.odoo_app_url is not None and (self.repos_file or self.odoo_apps_file or self.odoo_archive_dir):
            raise OnlineOptionsError("--odoo-app-url is one source and conflicts with --repos, --odoo-apps and "
                                     "--odoo-archive-dir")
        if self.odoo_app_url is not None and not self.odoo_archive:
            raise OnlineOptionsError("--odoo-app-url needs --odoo-archive with its downloaded ZIP")
        if self.odoo_archive and self.odoo_app_url is None:
            raise OnlineOptionsError("--odoo-archive needs --odoo-app-url")
        if self.odoo_archive_sha256 is not None and (
                self.odoo_app_url is None or not re.fullmatch(r"[0-9a-f]{64}", self.odoo_archive_sha256)):
            raise OnlineOptionsError("internal Odoo ZIP digest requires one direct Odoo Apps URL")
        if self.odoo_archive_dir and not self.odoo_apps_file:
            raise OnlineOptionsError("--odoo-archive-dir needs --odoo-apps")
        if self.analyze_contactable and not (self.odoo_apps_file or self.odoo_app_url is not None):
            raise OnlineOptionsError("--analyze-contactable only applies to --odoo-apps or --odoo-app-url")
        if self.analyze_contactable and self.analyze_uncontactable:
            raise OnlineOptionsError("--analyze-contactable conflicts with --analyze-uncontactable")
        if self.local_only and (self.odoo_apps_file or self.odoo_app_url is not None):
            raise OnlineOptionsError("Odoo Apps sources conflict with --local-only; use the Odoo archive options for "
                                     "authorized offline archives without disabling AI")
        if self.include_candidates and not self.recipes:
            raise OnlineOptionsError("--include-candidates needs recipes (conflicts with --no-recipes)")
        if for_run and not (self.preflight or self.estimate):
            if self.local_only and not self.repos_file:
                raise OnlineOptionsError("--local-only needs --repos FILE with local repository paths "
                                         "(GitHub discovery is a network operation)")
        return self

    # -- derived ----------------------------------------------------------------------------
    def ai_wanted(self) -> bool:
        """Whether the AI exploit lanes should run (an injected advisor always does)."""
        if self.exploit_advisor is not None:
            return True
        if self.ai_exploit is False or self.local_only:
            return False
        return True

    def exploit_ai(self) -> Optional[Any]:
        """The advisor for the verification options, or ``None`` (off, or the claude CLI is missing)."""
        if self.exploit_advisor is not None:
            return self.exploit_advisor
        if not self.ai_wanted():
            return None
        from pyspector.verify.ai_exploit import ClaudeExploitAdvisor

        advisor = ClaudeExploitAdvisor(model=self.ai_model, rescue_model=self.ai_rescue_model)
        return advisor if advisor.cli.available() else None

    def fix_ai_wanted(self) -> bool:
        """Whether the AI fix lane should run (an injected advisor always does, with --fix)."""
        if not self.fix:
            return False
        if self.fix_advisor is not None:
            return True
        return not (self.ai_fix is False or self.local_only)

    def fix_ai(self) -> Optional[Any]:
        """The fix advisor for the pipeline, or ``None`` (off, or the claude CLI is missing)."""
        if not self.fix_ai_wanted():
            return None
        if self.fix_advisor is not None:
            return self.fix_advisor
        from pyspector.fix.ai_fix import ClaudeFixAdvisor

        advisor = ClaudeFixAdvisor(model=self.ai_model)
        return advisor if advisor.cli.available() else None

    def peer_review_wanted(self) -> bool:
        """Whether verified findings get an Opus peer review (an injected reviewer always does)."""
        if self.peer_reviewer is not None:
            return True
        return not (self.peer_review is False or self.local_only)

    def peer_review_config(self) -> Any:
        from pyspector.online.peer_review import PeerReviewConfig

        return PeerReviewConfig(model=self.peer_review_model) if self.peer_review_model else PeerReviewConfig()

    def reviewer(self) -> Optional[Any]:
        """The reviewer callable, or ``None`` (off, or the claude CLI is missing)."""
        if not self.peer_review_wanted():
            return None
        if self.peer_reviewer is not None:
            return self.peer_reviewer
        from pyspector.llm.claude import ClaudeCLI
        from pyspector.online.peer_review import run_peer_review

        cli = ClaudeCLI()
        if not cli.available():
            return None
        config = self.peer_review_config()
        return lambda bundle: run_peer_review(bundle, config, cli)

    def satori(self) -> Optional[Any]:
        """The Satori client of the sync, or ``None`` when the sync is off."""
        if not self.satori_sync:
            return None
        if self.satori_client is not None:
            return self.satori_client
        from pyspector.online.satori import SatoriClient

        return SatoriClient(cli=self.satori_cli, profile=self.satori_profile)

    def limits(self) -> DockerLimits:
        base = DockerLimits()
        return DockerLimits(cpus=float(self.docker_cpus) if self.docker_cpus else base.cpus,
                            memory=str(self.docker_memory) if self.docker_memory else base.memory,
                            pids=int(self.pids_limit) if self.pids_limit else base.pids)

    def phase_timeouts(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for key, value in (("verify", self.verify_timeout), ("verify_extended", self.verify_extended_timeout),
                           ("fix", self.fix_timeout), ("clone", self.clone_timeout)):
            if value:
                out[key] = int(value)
        return out

    @staticmethod
    def verify_budgets(plan: ResourcePlan) -> Tuple[int, int]:
        """``(normal, extended)`` seconds of a repository's verification phase: the extended budget applies once one
        of its findings reached its sink, and is never shorter than the normal one."""
        t = plan.phase_timeouts
        normal = int(t.get("verify", 900))
        return normal, max(normal, int(t.get("verify_extended", 1800)))

    def lanes(self, concurrency: int) -> Tuple[int, int]:
        """``(ai, deterministic)`` workers for ``concurrency`` slots, as JSSpector sizes them: the AI lane (the
        Sonnet exploit lanes) gets ``parallel_ai`` workers (2 by default, never every slot), the deterministic
        lane the rest.  Without the AI exploit lanes every worker is deterministic."""
        if not self.ai_wanted():
            return 0, max(1, concurrency)
        ai = 2 if self.parallel_ai is None else int(self.parallel_ai)
        if self.parallel_no_ai == 0:
            # asked explicitly: every repository goes through the AI lane
            return max(1, ai), 0
        if self.parallel_no_ai is None:
            ai = min(ai, max(0, concurrency - 1))
        return ai, max(1, concurrency - ai)

    def plan(self, host: Optional[Any] = None) -> ResourcePlan:
        kwargs: Dict[str, Any] = {}
        if self.drain_minutes is not None:
            kwargs["drain_minutes"] = float(self.drain_minutes)
        if host is None and self.runtime != "local":
            from pyspector.online.resources import detect_host

            host = detect_host(docker=True)      # containers get the Docker VM's share, not the whole host
        concurrency = self.concurrency
        if self.parallel_no_ai is not None:
            concurrency = int(self.parallel_no_ai) + (
                (2 if self.parallel_ai is None else int(self.parallel_ai)) if self.ai_wanted() else 0)
        try:
            return plan_resources(host, utilization=self.utilization, concurrency=concurrency,
                                  limits=self.limits(), run_minutes=self.run_minutes,
                                  phase_timeouts=self.phase_timeouts(), **kwargs)
        except ValueError as exc:
            raise OnlineOptionsError(str(exc))

    def repo_timeout(self, plan: ResourcePlan) -> float:
        """Hard wall-clock cap of one repository job: every phase timeout plus a build and a slack allowance (the
        controller adds what the extended verification budget adds, once a finding of the job reached its sink)."""
        if self.repo_timeout_s:
            return float(self.repo_timeout_s)
        t = plan.phase_timeouts
        build = float(self.build_timeout or 600)
        return float(t.get("clone", 120) + t.get("scan", 600) + build + t.get("startup", 180) + t.get("verify", 900)
                     + (t.get("fix", 1200) if self.fix else 0) + 300)

    def to_config(self) -> Dict[str, Any]:
        """Config snapshot recorded in ``state.json`` (``snapshot_config`` redacts secret-looking keys)."""
        skip = {"regression_check", "exploit_advisor", "fix_advisor", "peer_reviewer", "satori_client"}
        out: Dict[str, Any] = {}
        for key, value in self.__dict__.items():
            if key in skip or callable(value):
                continue
            out[key] = value
        return out


# --------------------------------------------------------------------------------------------
# scanning (the `pyspector scan` code path)
# --------------------------------------------------------------------------------------------

@dataclass
class ScanOutcome:
    issues: List[Any] = field(default_factory=list)
    raw_issues: int = 0
    files: int = 0
    parse_errors: int = 0
    baseline_ignored: int = 0
    duration_s: float = 0.0


def scan_path_hazards(path: Union[str, Path]) -> List[str]:
    """Components of ``path`` that make the scanner's default exclusion patterns match every file below it
    (``build``, ``dist``, ``venv``, ``vendor``, ``test_*`` ...).  The scanner matches *absolute* paths too, so a
    state directory under such a name would silently scan nothing."""
    import fnmatch

    from pyspector.config import DEFAULT_CONFIG

    found: List[str] = []
    parts = [p for p in Path(path).resolve().parts if p not in ("/", "")]
    for part in parts:
        for pat in DEFAULT_CONFIG["exclude"]:
            if part == pat or (("*" in pat) and "/" not in pat.strip("*/") and fnmatch.fnmatch(part, pat)):
                found.append(part)
                break
        else:
            if part.startswith("test_") or part.endswith("_test.py") or part in ("fixtures", "testdata"):
                found.append(part)
    return sorted(set(found))


def scan_repository(root: Union[str, Path], *, severity: str = "LOW", ai_scan: bool = False,
                    use_recipes: bool = True, corpus_dir: Optional[Union[str, Path]] = None,
                    config_path: Optional[Path] = None, parallel: bool = False, debug: bool = False,
                    trusted_tree: bool = True) -> ScanOutcome:
    """Scan ``root`` exactly as ``pyspector scan ROOT`` does and return the filtered issues.

    Same sequence as ``cli._execute_scan``: ``load_config`` -> ``get_default_rules`` -> stable detection
    recipes (``apply_detection_recipes``) -> incremental AST cache (per scan, see below) -> ``.pyspector_baseline.json`` ->
    ``get_python_file_asts`` -> ``run_scan`` (Rust core) -> severity then baseline filter.  The CLI helper
    itself prints and renders, so the sequence is repeated here without duplicating any rule or AST logic.
    ``trusted_tree=False`` scans a tree PySpector does not own (an online run's checkout) as ``pyspector scan --url``
    scans its clone: the tree's baseline is not read and the AST cache is private (``ast_cache.private_cache``)."""
    from contextlib import nullcontext

    from pyspector import cli as cli_module                       # lazy: cli registers the online command
    from pyspector._rust_core import run_scan
    from pyspector.ast_cache import IncrementalAstCache, private_cache
    from pyspector.config import apply_detection_recipes, get_default_rules, load_config

    started = time.monotonic()
    scan_path = Path(root)
    config = load_config(config_path)
    rules_toml = get_default_rules(ai_scan)
    rules_toml, _fragment = apply_detection_recipes(rules_toml, use_recipes, corpus_dir)
    if trusted_tree:
        # ``get_cache`` is a process-wide singleton rooted at the FIRST scanned path; a controller scans many
        # repositories (and deletes each checkout), so every scan gets its own cache rooted in its own checkout.
        cache_root = scan_path if scan_path.is_dir() else scan_path.parent
        cache_scope = nullcontext(IncrementalAstCache(cache_dir=cache_root / ".pyspector_cache" / "ast"))
    else:
        cache_scope = private_cache()
    baseline_path = scan_path / ".pyspector_baseline.json" if scan_path.is_dir() else \
        scan_path.parent / ".pyspector_baseline.json"
    ignored: set = set()
    if trusted_tree and baseline_path.exists():
        try:
            with baseline_path.open("r") as fh:
                ignored = set((json.load(fh) or {}).get("ignored_fingerprints", []))
        except (ValueError, OSError, AttributeError):
            ignored = set()
    meta: Dict[str, int] = {}
    with cache_scope as cache:
        files = cli_module.get_python_file_asts(
            scan_path, enable_syntax_warnings=False, _stats_meta=meta, debug=debug,
            exclude=list(config.get("exclude", [])), cache=cache, parallel=parallel)
    raw = run_scan(str(scan_path.resolve()), rules_toml, config, files, verbose=debug)
    severity_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    minimum = severity_map[severity.upper()]
    passed = [i for i in raw if severity_map[str(i.severity).split(".")[-1].upper()] >= minimum]
    final = [i for i in passed if i.get_fingerprint() not in ignored]
    return ScanOutcome(issues=final, raw_issues=len(raw), files=len(files), parse_errors=int(meta.get("errors", 0)),
                       baseline_ignored=len(passed) - len(final), duration_s=time.monotonic() - started)


# --------------------------------------------------------------------------------------------
# repository shape (anonymous)
# --------------------------------------------------------------------------------------------

_ORM_NAMES = ("sqlalchemy", "peewee", "pony", "tortoise", "django")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "build", "dist", ".tox", ".pyspector_cache"}
_FACT_PATTERNS = {
    "app_factory": re.compile(r"def\s+create_app\s*\("),
    "blueprints": re.compile(r"\b(Blueprint|APIRouter|RouteTableDef)\s*\(|include_router\s*\("),
    "async": re.compile(r"^\s*async\s+def\s", re.M),
}

_SOURCE_MANIFESTS = frozenset({"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock",
                               "poetry.lock", "uv.lock"})


def source_tree_fingerprint(root: Union[str, Path], *, max_files: int = 5000,
                            max_file_bytes: int = 2 * 1024 * 1024) -> Optional[str]:
    """Hash the executable Python source and dependency manifests of a checkout.

    GitHub's recent-repository inventory often contains renamed copies and forks of the same application.  Running
    their identical builds consumes verification slots without adding independent evidence.  The hash includes
    relative paths and complete bytes; a large/unreadable file makes the result unknown instead of allowing a
    partial hash to collapse different projects.
    """
    base = Path(root)
    paths: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(str(base)):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            if not (filename.endswith(".py") or filename.startswith("requirements") and filename.endswith(".txt")
                    or filename in _SOURCE_MANIFESTS):
                continue
            path = Path(dirpath, filename)
            if path.is_symlink():
                continue
            paths.append(path)
            if len(paths) > max_files:
                return None
    if not any(path.suffix == ".py" for path in paths):
        return None
    digest = hashlib.sha256()
    for path in sorted(paths, key=lambda item: item.relative_to(base).as_posix()):
        try:
            if path.stat().st_size > max_file_bytes:
                return None
            data = path.read_bytes()
        except OSError:
            return None
        relative = path.relative_to(base).as_posix().encode("utf-8", "surrogateescape")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def repository_facts(root: Union[str, Path], *, max_files: int = 300, max_bytes: int = 200_000) -> Dict[str, Any]:
    """Anonymous structural facts of a checkout (vocabulary tokens and booleans only): ORM family, ``src``
    layout, application factory, blueprints/routers, async handlers.  Static: nothing is executed."""
    base = Path(root)
    facts: Dict[str, Any] = {"orm": "none", "package_layout": "flat", "app_factory": False, "blueprints": False,
                             "async": False}
    if (base / "src").is_dir():
        facts["package_layout"] = "src"
    text = ""
    for name in ("requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile"):
        try:
            text += (base / name).read_text(encoding="utf-8", errors="ignore")[:max_bytes].lower() + "\n"
        except OSError:
            pass
    for orm in _ORM_NAMES:
        if orm in text:
            facts["orm"] = orm
            break
    facts.update(_odoo_structural_facts(base, max_files=max_files, max_bytes=max_bytes))
    seen = 0
    for dirpath, dirnames, filenames in os.walk(str(base)):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            seen += 1
            if seen > max_files:
                return facts
            try:
                content = Path(dirpath, filename).read_text(encoding="utf-8", errors="ignore")[:max_bytes]
            except OSError:
                continue
            for key, pattern in _FACT_PATTERNS.items():
                if not facts[key] and pattern.search(content):
                    facts[key] = True
    return facts


def _odoo_structural_facts(base: Path, *, max_files: int, max_bytes: int) -> Dict[str, Any]:
    """Small, anonymous Odoo architecture features for independent recipe shapes.

    Names, versions, route paths and model names are used only while calculating
    booleans and buckets; none become recipe data.  A package version is never a
    new shape by itself.
    """
    try:
        addons = sorted(p for p in base.iterdir() if p.is_dir() and (p / "__manifest__.py").is_file()
                        and (p / "__init__.py").is_file())
    except OSError:
        return {}
    if not addons:
        return {}
    names = {p.name for p in addons}
    dependencies = 0
    for addon in addons[:max_files]:
        try:
            manifest = ast.parse((addon / "__manifest__.py").read_text(encoding="utf-8")[:max_bytes])
            value = manifest.body[0].value if manifest.body and isinstance(manifest.body[0], ast.Expr) else None
            data = ast.literal_eval(value)
            dependencies += len(data.get("depends") or []) if isinstance(data, dict) else 0
        except (OSError, SyntaxError, ValueError, TypeError):
            continue
    http_route = json_route = extension = new_model = cross_import = False
    seen = 0
    for addon in addons:
        for path in addon.rglob("*.py"):
            seen += 1
            if seen > max_files:
                break
            try:
                if path.stat().st_size > max_bytes:
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    parts = node.module.split(".")
                    imported_addon = parts[2] if len(parts) > 2 and parts[:2] == ["odoo", "addons"] else parts[0]
                    if imported_addon in names and imported_addon != addon.name:
                        cross_import = True
                elif isinstance(node, ast.ClassDef):
                    for body in node.body:
                        if not isinstance(body, ast.Assign):
                            continue
                        keys = [target.id for target in body.targets if isinstance(target, ast.Name)]
                        extension |= "_inherit" in keys
                        new_model |= "_name" in keys
                elif isinstance(node, ast.Call) and "controllers" in path.parts \
                        and isinstance(node.func, ast.Attribute) and node.func.attr == "route":
                    route_type = next((kw.value.value for kw in node.keywords if kw.arg == "type"
                                       and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)),
                                      "http")
                    if route_type in ("json", "jsonrpc"):
                        json_route = True
                    else:
                        http_route = True
        if seen > max_files:
            break
    routes = "mixed" if http_route and json_route else "json" if json_route else "http" if http_route else "none"
    models = "mixed" if extension and new_model else "extension" if extension else "new" if new_model else "none"
    return {"odoo_layout": "single" if len(addons) == 1 else "bundle",
            "odoo_routes": routes, "odoo_models": models, "odoo_cross_addon": cross_import,
            "odoo_dependencies": "none" if dependencies == 0 else "few" if dependencies <= 3 else "many"}


# --------------------------------------------------------------------------------------------
# outcome events (private recipe-use evidence)
# --------------------------------------------------------------------------------------------

def outcome_events(descriptors: Sequence[Any], verification: Mapping[str, Any], fixes: Mapping[str, Any], *,
                   repository: str, shape: Optional[str], run_id: str, partition: Optional[str] = None,
                   skip_recipes: Iterable[str] = (),
                   peer_reviews: Optional[Mapping[str, Mapping[str, Any]]] = None) -> List[OutcomeEvent]:
    """One :class:`OutcomeEvent` per recipe use recorded in the verification / fix results.

    Events are PRIVATE (they carry the repository identity).  A recipe id in ``skip_recipes`` (recipes derived
    from this repository) yields no event: a repository never measures a recipe it taught."""
    skip = set(skip_recipes)
    out: List[OutcomeEvent] = []
    for d in descriptors:
        review = peer_reviews.get(d.finding_id) if peer_reviews is not None else None
        decision = str(review.get("decision") or "") if isinstance(review, Mapping) else ""
        reviewed_real = decision in ("publish_fixed", "publish_unfixed", "retry_fix")
        reviewed_false_positive = decision == "delete_false_positive"
        v = verification.get(d.finding_id)
        if v is not None:
            engine_verified = v.outcome == "verified" and not v.proof_errors()
            reviewed_claim = reviewed_real or reviewed_false_positive
            verified = engine_verified if peer_reviews is None or reviewed_claim else False
            so = v.sink_observation
            engine_sink = bool(engine_verified and so is not None and so.matched_planned_sink)
            sink = engine_sink if peer_reviews is None or reviewed_claim else False
            duration = float((v.timing or {}).get("exploit_s", 0.0) or 0.0)
            for attr in v.recipes:
                if attr.id in skip or attr.kind not in ("exploit", "detection"):
                    continue
                attempted = attr.role != "rejected"
                out.append(OutcomeEvent(
                    recipe_id=attr.id, kind=attr.kind, matched=True, attempted=attempted, sink_reached=sink,
                    oracle_verified=verified and attempted, accelerated=verified and attr.role in ("accelerated", "enabled"),
                    duration_s=duration, repository_shape=shape, repository=repository, partition=partition,
                    reviewed_false_positive=reviewed_false_positive,
                    run_id=run_id, finding_id=d.finding_id))
        f = fixes.get(d.finding_id)
        if f is not None and f.recipe is not None and f.recipe.id not in skip:
            engine_proven = f.outcome == "proven" and not f.proof_errors()
            proven = engine_proven if peer_reviews is None else engine_proven and decision == "publish_fixed"
            review_fix = review.get("fix") if isinstance(review, Mapping) and isinstance(review.get("fix"), Mapping) else {}
            rejected_claim = bool(engine_proven and decision in ("publish_unfixed", "retry_fix"))
            out.append(OutcomeEvent(
                recipe_id=f.recipe.id, kind="fix", matched=True, attempted=f.outcome != "not-attempted",
                fix_materialized=bool(f.diff), fix_proven=proven, benign_regression=f.outcome == "regressed",
                reviewed_false_positive=reviewed_false_positive, false_match=rejected_claim,
                unsafe=bool(rejected_claim and review_fix.get("exploit_blocked") is False),
                benign_preserved_failed=bool(rejected_claim and
                                             review_fix.get("legitimate_behavior_preserved") is False),
                duration_s=float((f.timing or {}).get("total", 0.0) or 0.0), repository_shape=shape,
                repository=repository, partition=partition, run_id=run_id, finding_id=d.finding_id))
    return out


# --------------------------------------------------------------------------------------------
# evolution (anonymise -> stage -> review -> promote [-> publish])
# --------------------------------------------------------------------------------------------

@dataclass
class EvolutionPlan:
    """Whether and where a pass may learn.  ``write_dir`` is the only directory evolution may write recipes to."""

    enabled: bool
    reason: str = ""
    write_dir: Optional[Path] = None          # the corpus checkout recipes are promoted into
    read_dir: Optional[Path] = None           # the corpus recipes are consumed from (None: packaged default)

    def to_dict(self) -> Dict[str, Any]:
        return {"enabled": self.enabled, "reason": self.reason,
                "corpus": str(self.write_dir) if self.write_dir else None}


def _has_git_ancestor(path: Path, levels: int = 5) -> bool:
    current = path.resolve()
    for _ in range(levels):
        if (current / ".git").exists():
            return True
        if current.parent == current:
            break
        current = current.parent
    return False


def plan_evolution(options: OnlineOptions, env: Optional[Mapping[str, str]] = None) -> EvolutionPlan:
    """Resolve the corpus for a pass.

    ``--corpus DIR`` must be an existing writable directory (its recipes are consumed and learned into).  Without
    it the packaged corpus is *read*; it is *written* only when it lives in a writable source checkout (a git
    work tree), never inside an installed package.  ``--no-evolve`` disables writing but not reading."""
    environ = os.environ if env is None else env
    explicit = options.corpus_dir or (environ.get(corpus_mod.CORPUS_ENV, "").strip() or None)
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_dir():
            if options.corpus_dir:
                raise OnlineOptionsError("--corpus %s is not a directory" % explicit)
            return EvolutionPlan(False, "PYSPECTOR_CORPUS_DIR is not a directory", None, None)
        read_dir: Optional[Path] = path.resolve()
        write_ok = os.access(str(path), os.W_OK)
        checkout = True
    else:
        path = corpus_mod.packaged_corpus_dir()
        read_dir = None
        write_ok = path.is_dir() and os.access(str(path), os.W_OK)
        checkout = path.is_dir() and _has_git_ancestor(path)
    if options.no_evolve:
        return EvolutionPlan(False, "--no-evolve", None, read_dir)
    if not path.is_dir():
        return EvolutionPlan(False, "the corpus directory does not exist", None, read_dir)
    if not write_ok:
        return EvolutionPlan(False, "the corpus directory is not writable", None, read_dir)
    if not checkout:
        return EvolutionPlan(False, "the packaged corpus is not in a writable source checkout; pass --corpus DIR",
                             None, read_dir)
    return EvolutionPlan(True, "", path.resolve(), read_dir)


def build_recipe_book(options: OnlineOptions, plan: EvolutionPlan, store: Optional[StatsStore] = None) -> Optional[Any]:
    """A fresh runtime :class:`~pyspector.evolve.corpus.RecipeBook` (re-read per repository, so recipes promoted
    earlier in the pass are visible), or ``None`` with ``--no-recipes`` / an unloadable corpus."""
    if not options.recipes:
        return None
    directory = plan.write_dir or plan.read_dir
    try:
        corpus = corpus_mod.load_corpus(directory) if directory else corpus_mod.load_corpus()
        return corpus_mod.RecipeBook(corpus, include_candidates=bool(options.include_candidates), store=store)
    except Exception:  # noqa: BLE001 - recipes are an accelerator, never a requirement
        return None


class Evolver:
    """Anonymise -> cluster -> stage -> review -> promote, serialised by one lock.

    Policy (the contract of "guidance first; maturity is computed")
        * Candidates start as ``guidance``.  Governance computes what the evidence earns; the controller adds
          nothing to it.
        * Recorded fixtures (a verified exploit / proven fix as positive, its clean negative control as negative)
          are attached to the review only once the recipe has :data:`MIN_INDEPENDENT_OBSERVATIONS` independent
          repository shapes.  Without fixtures the full review says ``needs-work: fixtures-missing``; if that is
          the *only* blocking gap a guidance-tier attestation (all five mandatory checks passing, tool
          ``pyspector-online-guidance-review``) lets the recipe be written as inert ``guidance``.  One
          observation therefore never becomes executable; ``candidate`` needs a second independent shape, and
          ``stable`` additionally the holdout pass and the regression hook.
        * Stable promotion consults ``regression_check`` (default: corpus integrity of the existing stable
          recipes; the behavioural gate is the release workflow and the experiment holdout).
    """

    def __init__(self, corpus_dir: Union[str, Path], state_dir: Union[str, Path], *,
                 events: Optional[EventLog] = None, holdout_percent: int = regressions.DEFAULT_HOLDOUT_PERCENT,
                 regression_check: Optional[Callable[..., Sequence[str]]] = None,
                 public_modules: Sequence[str] = ()) -> None:
        self.corpus_dir = Path(corpus_dir)
        self.state_dir = Path(state_dir)
        self.events = events
        self.public_modules = tuple(public_modules)
        self.regression_check = regression_check or _corpus_integrity_check
        self.evolve_dir = self.state_dir / "evolve"
        self.staging_root = self.state_dir / "staging"
        self.evolve_dir.mkdir(parents=True, exist_ok=True)
        self.store = StatsStore(self.evolve_dir / "outcomes.jsonl")
        self.lock = threading.RLock()
        self.manifest_path = self.evolve_dir / "regressions.json"
        self.manifest = self._load_manifest(holdout_percent)
        self.counters: Counter = Counter()
        self.promoted: Dict[str, Dict[str, str]] = {}
        self._promoted_state: Dict[str, str] = {}      # recipe id -> earned-state digest written by promote()
        self._staged_n = 0

    # -- manifest / isolation ---------------------------------------------------------------
    def _load_manifest(self, holdout_percent: int) -> "regressions.RegressionManifest":
        if self.manifest_path.exists():
            try:
                return regressions.load_manifest(self.manifest_path)
            except regressions.ManifestError:
                pass
        manifest = regressions.RegressionManifest(seed=secrets.token_hex(8), holdout_percent=holdout_percent,
                                                  name="online")
        regressions.save_manifest(manifest, self.manifest_path, {"cases": [], "derived_from": {}})
        return manifest

    def partition_of(self, repository: str) -> str:
        return regressions.partition_of(repository, self.manifest.seed, self.manifest.holdout_percent)

    def derived_recipes_of(self, repository: str) -> set:
        """Recipe ids derived from ``repository`` (so it must not measure them)."""
        token = regressions.repository_token(repository, self.manifest.seed)
        with self.lock:
            return {rid for rid, tokens in self.manifest.derived_from.items() if token in tokens}

    def _record_derivation(self, recipe_ids: Iterable[str], repository: str) -> None:
        private: Dict[str, Any] = {"cases": [], "derived_from": {}}
        try:
            loaded = json.loads(regressions.private_path(self.manifest_path).read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                private = loaded
        except (OSError, ValueError):
            pass
        for rid in recipe_ids:
            regressions.record_derivation(self.manifest, rid, [repository], private)
        regressions.save_manifest(self.manifest, self.manifest_path, private)

    # -- events -----------------------------------------------------------------------------
    def record_events(self, events: Iterable[OutcomeEvent], repository: str) -> int:
        """Store consumption events, dropping those of recipes derived from ``repository``."""
        with self.lock:
            skip = self.derived_recipes_of(repository)
            n = 0
            for event in events:
                if event.recipe_id in skip:
                    continue
                self.store.record(event)
                n += 1
            return n

    # -- review helpers ---------------------------------------------------------------------
    def _fixtures(self, recipes: Sequence[Mapping[str, Any]], events: Sequence[OutcomeEvent]
                  ) -> Dict[str, List[peer_review.FixtureSpec]]:
        out: Dict[str, List[peer_review.FixtureSpec]] = {}
        success = {"exploit": "verified", "fix": "proven", "detection": "detected"}
        for recipe in recipes:
            rid = str(recipe["id"])
            kind = str(recipe["kind"])
            mine = [e for e in events if e.recipe_id == rid]
            if independent_shape_count(mine, kind) < MIN_INDEPENDENT_OBSERVATIONS:
                continue
            sha = canonical_sha256(recipe)
            out[rid] = [
                peer_review.FixtureSpec("recorded-positive", "positive", "recorded",
                                        {"recipe_sha256": sha, "outcome": success.get(kind, "verified")}),
                peer_review.FixtureSpec("recorded-negative-control", "negative", "recorded",
                                        {"recipe_sha256": sha, "outcome": "not-reproduced"}),
            ]
        return out

    def _attest(self, recipes: Sequence[Mapping[str, Any]], evidence: peer_review.ReviewEvidence,
                private_terms: Sequence[str], base_sha: str, existing: Sequence[Mapping[str, Any]]
                ) -> Tuple[Optional[Dict[str, Any]], peer_review.ReviewReport, str]:
        """Review ``recipes``; returns ``(attestation or None, report, tier)`` with tier ``full`` | ``guidance`` |
        ``none``.  See the class docstring for the guidance tier."""
        report = peer_review.review(recipes, evidence, existing=existing, private_terms=list(private_terms),
                                    public_modules=list(self.public_modules), base_manifest_sha256=base_sha)
        if report.approved and report.attestation is not None:
            return report.attestation, report, "full"
        blocking = report.blocking
        passed = {c["name"]: bool(c.get("passed")) for c in report.checks}
        only_fixtures = bool(blocking) and all(f.code == "fixtures-missing" for f in blocking)
        if only_fixtures and all(passed.get(n, False) for n in att_mod.MANDATORY_CHECKS):
            checks = [{"name": n, "passed": True, "detail": "%d recipe(s) reviewed" % len(recipes)}
                      for n in att_mod.MANDATORY_CHECKS]
            attestation = att_mod.create_attestation(
                list(recipes), checks, "approve", reviewer_tool=GUIDANCE_REVIEWER, base_manifest_sha256=base_sha,
                fixtures={str(r["id"]): (0, 0) for r in recipes})
            return attestation, report, "guidance"
        return None, report, "none"

    # -- learning ---------------------------------------------------------------------------
    def learn(self, repository: str, runs: Sequence[anonymize.RunEvidence], run_id: str) -> Dict[str, Any]:
        """Learn from the verified/proven results of one repository.  Never raises; returns a summary dict."""
        summary: Dict[str, Any] = {"candidates": 0, "staged": 0, "promoted": [], "skipped": [], "review": "",
                                   "blocking": [], "tier": "none", "refused": []}
        if not runs:
            return summary
        try:
            with self.lock:
                return self._learn(repository, runs, run_id, summary)
        except Exception as exc:  # noqa: BLE001 - learning must never fail a repository
            summary["error"] = type(exc).__name__
            self.counters["errors"] += 1
            if self.events is not None:
                self.events.emit("evolve.error", error=type(exc).__name__)
            return summary

    def _learn(self, repository: str, runs: Sequence[anonymize.RunEvidence], run_id: str,
               summary: Dict[str, Any]) -> Dict[str, Any]:
        result = anonymize.anonymize_runs(runs, public_modules=self.public_modules)
        summary["skipped"] = [list(item) for item in result.skipped]
        candidates = result.candidates
        summary["candidates"] = len(candidates)
        self.counters["candidates"] += len(candidates)
        if not candidates:
            return summary
        for candidate in candidates:
            for event in candidate.events:
                self.store.record(event)
        self._record_derivation([c.id for c in candidates], repository)
        self._staged_n += 1
        staging = self.staging_root / ("%s-%04d" % (re.sub(r"[^A-Za-z0-9._-]", "_", run_id), self._staged_n))
        staged = promote_mod.stage_candidates(self.corpus_dir, candidates, staging)
        summary["staged"] = len(staged.recipes)
        summary["rejected"] = list(staged.rejected)
        self.counters["staged"] += len(staged.recipes)
        if not staged.recipes:
            return summary
        ids = set(staged.ids)
        events = [e for e in self.store.events if e.recipe_id in ids]
        evidence = peer_review.ReviewEvidence(events=events, fixtures=self._fixtures(staged.recipes, events))
        attestation, report, tier = self._attest(staged.recipes, evidence, _review_terms(runs, staged.recipes),
                                                 staged.base_manifest_sha256, promote_mod.live_recipes(self.corpus_dir))
        summary["review"] = report.decision
        summary["tier"] = tier
        summary["blocking"] = sorted({f.code for f in report.blocking})
        _write_private_json(staging / promote_mod.REVIEW_FILE, report.to_dict())
        if attestation is None:
            self.counters["review_blocked"] += 1
            return summary
        _write_private_json(staged.attestation_path, attestation)
        try:
            promoted = promote_mod.promote(staged, attestation, self.corpus_dir, evidence,
                                           regression_check=self.regression_check)
        except promote_mod.PromotionRefused as exc:
            summary["refused"] = list(exc.reasons)[:12]
            self.counters["refused"] += 1
            return summary
        for item in promoted.written:
            self.promoted[item["id"]] = {"kind": item["kind"], "maturity": item["maturity"]}
            written = promoted.evaluation.recipes.get(item["id"]) if promoted.evaluation else None
            if written is not None:
                self._promoted_state[item["id"]] = att_mod.recipe_state_sha256(written)
            summary["promoted"].append({k: item[k] for k in ("id", "kind", "maturity", "action")})
        self.counters["promoted"] += len(promoted.written)
        if self.events is not None:
            self.events.emit("evolve.promoted", recipes=len(promoted.written),
                             maturities=sorted({w["maturity"] for w in promoted.written}))
        return summary

    # -- publishing -------------------------------------------------------------------------
    def publish(self, *, remote: str = "origin", expected_remote_sha: Optional[str] = None,
                allow_local_remote: bool = False, bench_dir: Optional[Union[str, Path]] = None,
                on_plan: Optional[Callable[[Dict[str, Any]], None]] = None) -> Dict[str, Any]:
        """Guarded recipe-only push of what this pass promoted (plan first, then the real run).

        Builds ONE attestation bound to exactly the promoted recipes as they are now in the work tree and the
        manifest of ``HEAD``, runs :func:`gitpush.publish_recipe_changes` as a dry run (the plan is returned in
        ``plan``) and, only if every guard passed, again for real.  The corpus this pass changed has no A/B gate
        decision yet (``pyspector evolve gate``, recorded in ``bench_dir``), so the gate refuses: the attestation is
        then kept privately (``attestation``: ``<state-dir>/publish/attestation.json``) for ``pyspector recipes
        publish`` once the gate promoted that exact corpus.  Never raises."""
        from pyspector.evolve import gitpush

        out: Dict[str, Any] = {"attempted": False, "pushed": False}
        attestation: Optional[Dict[str, Any]] = None
        with self.lock:
            if not self.promoted:
                out["code"] = "nothing-promoted"
                return out
            out["attempted"] = True
            try:
                top = _git_toplevel(self.corpus_dir)
                if top is None or (top / gitpush.CORPUS_PREFIX.rstrip("/")).resolve() != self.corpus_dir.resolve():
                    out["code"] = "corpus-not-in-checkout"
                    return out
                live = corpus_mod.load_corpus(self.corpus_dir)
                recipes = [live.find(rid).recipe for rid in sorted(self.promoted) if live.find(rid) is not None]
                if not recipes:
                    out["code"] = "recipes-missing"
                    return out
                for recipe in recipes:     # the files must still carry the state promote() wrote
                    expected_state = self._promoted_state.get(str(recipe["id"]))
                    if expected_state is not None and att_mod.recipe_state_sha256(recipe) != expected_state:
                        out["code"] = "recipe-state-changed"
                        out["detail"] = "a promoted recipe was modified after promotion"
                        return out
                head = _git_head_manifest(top)
                base_sha = att_mod.manifest_digest(head)
                ids = {str(r["id"]) for r in recipes}
                events = [e for e in self.store.events if e.recipe_id in ids]
                evidence = peer_review.ReviewEvidence(events=events, fixtures=self._fixtures(recipes, events))
                attestation, report, tier = self._attest(recipes, evidence, [], base_sha,
                                                         promote_mod.live_recipes(self.corpus_dir))
                if attestation is None:
                    out["code"] = "review-blocked"
                    out["blocking"] = sorted({f.code for f in report.blocking})
                    return out
                kwargs = dict(remote=remote, attestation=attestation, expected_remote_sha=expected_remote_sha,
                              allow_local_remote=allow_local_remote, bench_dir=bench_dir)
                plan = gitpush.publish_recipe_changes(top, dry_run=True, **kwargs)
                out["plan"] = plan.to_dict()
                if on_plan is not None:
                    on_plan(out["plan"])           # the dry-run plan is shown before anything is committed
                done = gitpush.publish_recipe_changes(top, dry_run=False, **kwargs)
                out.update({"pushed": bool(done.pushed), "commit_sha": done.commit_sha, "tier": tier,
                            "recipes": sorted(ids), "corpus_version": done.corpus_version})
            except gitpush.PublishRefused as exc:
                out.update({"code": exc.code, "detail": exc.detail})
                if exc.code.startswith("gate-") and attestation is not None:
                    kept = self.state_dir / "publish" / "attestation.json"
                    _write_private_json(kept, attestation)
                    os.chmod(str(kept.parent), 0o700)
                    out["attestation"] = str(kept)
            except gitpush.PublishError as exc:
                out.update({"code": exc.code, "detail": exc.detail})
            except Exception as exc:  # noqa: BLE001
                out.update({"code": "error", "error": type(exc).__name__})
            return out

    def summary(self) -> Dict[str, Any]:
        out = {"enabled": True, "corpus": str(self.corpus_dir), "candidates": int(self.counters["candidates"]),
               "staged": int(self.counters["staged"]), "promoted": int(self.counters["promoted"]),
               "review_blocked": int(self.counters["review_blocked"]), "refused": int(self.counters["refused"]),
               "errors": int(self.counters["errors"]),
               "recipes": {rid: dict(v) for rid, v in sorted(self.promoted.items())}}
        return out


def _review_terms(runs: Sequence[anonymize.RunEvidence], recipes: Sequence[Mapping[str, Any]] = ()) -> List[str]:
    """Run-specific strings handed to the peer review's privacy check: the evidence's private terms minus
    vocabulary words (including the catalogued sink-family words, as the anonymiser's own leak check allows) and
    anything shorter than 6 characters.  The review matches terms as plain substrings, so a harmless identifier
    such as ``host`` or ``system`` would flag vocabulary; the anonymiser already applied its token-aware leak
    check to every candidate.  A term the recipes contain only inside closed-vocabulary tokens (a comment word
    ``confine`` inside ``resolved-path-confined-to-base``) is left out for the same reason."""
    ignore = set(anonymize._VOCAB_WORDS)
    allowed = set(anonymize._catalog_sink_families())
    for recipe in recipes:
        app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
        if app.get("sink_family"):
            allowed.add(str(app["sink_family"]))
        if isinstance(recipe.get("params"), Mapping):   # operator parameter names: public schema vocabulary
            allowed.update(str(k) for k in recipe["params"])
    for word in allowed:
        ignore.add(word.casefold())
        ignore.update(anonymize._words(word))
    texts = [s.casefold() for recipe in recipes for s in anonymize._strings(recipe)]
    free = [s.casefold() for recipe in recipes for s in anonymize.free_strings(recipe, allowed=allowed)]
    out = set()
    for ev in runs:
        for term in anonymize.private_terms_of(ev):
            folded = term.casefold()
            if len(folded) < 6 or folded in ignore or set(anonymize._words(folded)) <= ignore:
                continue
            if any(folded in text for text in texts) and not any(folded in text for text in free):
                continue
            out.add(term)
    return sorted(out)


def _write_private_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True, default=str) + "\n"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _corpus_integrity_check(recipes: Sequence[Mapping[str, Any]], live: Any) -> List[str]:
    """Default stable-promotion regression hook: ids of existing *stable* recipes that no longer validate."""
    problems = live.validate() if live is not None else {}
    bad: List[str] = []
    for loaded in live.all() if live is not None else []:
        if loaded.effective_maturity == "stable" and any(str(loaded.id) in str(k) for k in problems):
            bad.append(str(loaded.id))
    return sorted(set(bad))


def _git(top: Path, *args: str) -> "subprocess.CompletedProcess[str]":
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
    return subprocess.run(["git", "-C", str(top)] + list(args), capture_output=True, text=True, timeout=60,
                          env=env, stdin=subprocess.DEVNULL)


def _git_toplevel(path: Path) -> Optional[Path]:
    try:
        proc = _git(path, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return Path(proc.stdout.strip()).resolve()


def _git_head_manifest(top: Path) -> Optional[Dict[str, Any]]:
    from pyspector.evolve.gitpush import MANIFEST_REL

    proc = _git(top, "show", "HEAD:%s" % MANIFEST_REL)
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


# --------------------------------------------------------------------------------------------
# context + verify options
# --------------------------------------------------------------------------------------------

@dataclass
class RepoContext:
    """Everything ``process_repo`` needs besides the repository.  ``clone``/``scan``/``pipeline`` are seams
    (tests inject fakes); ``cancel`` is set by the controller on timeout or hard stop."""

    options: OnlineOptions
    run_dir: RunDir
    events: EventLog
    plan: ResourcePlan
    budget: Budget
    run_id: str = ""
    evolution: EvolutionPlan = field(default_factory=lambda: EvolutionPlan(False, "unset"))
    evolver: Optional[Evolver] = None
    cancel: threading.Event = field(default_factory=threading.Event)
    runner: Optional[Callable[..., Any]] = None          # git command runner for clone_repo
    clone: Callable[..., Any] = clone_repo
    scan: Callable[..., ScanOutcome] = scan_repository
    pipeline: Optional[Callable[..., Any]] = None        # default: verify.pipeline.run_pipeline
    attempt: int = 1
    keep_checkout: bool = False
    # Satori refused the account: no later sync of the run reaches Satori (the controller shares one for the run)
    satori_refused: AccountRefusal = field(default_factory=AccountRefusal)
    lane: str = "ai"                       # "ai" (AI exploit lanes on) or "deterministic" (native plans only)
    phase: str = "queued"                  # what the job is doing now (shown live by the online dashboard)
    github: Optional[Any] = None           # GitHub client for the maintainers' contacts (None: checkout only)
    verification_slots: Optional[JobSlots] = None  # shared gate: scans must not flood Docker builds
    disk_floor: Optional[Any] = None       # online.governor.DiskFloor: no clone or verification starts below it
    clone_health: Optional[Any] = None     # online.network_health.CloneHealth: the pass's clones, shared
    source_trees: Optional[Dict[str, str]] = None   # exact Python/manifests seen in this pass -> first repository
    source_trees_lock: Optional[threading.Lock] = None
    reported: Optional[Any] = None         # online.satori.ReportedRepositories: not analyzed again
    verify_extended: threading.Event = field(default_factory=threading.Event)  # a finding reached its sink: the
                                           # verification phase (and the job's deadline) get the extended budget

    def cancelled(self) -> bool:
        return self.cancel.is_set()

    def duplicate_source_of(self, root: Union[str, Path], repository: str) -> Optional[str]:
        """Claim an exact source-tree fingerprint, returning the first repository when this is a duplicate."""
        if self.source_trees is None or self.source_trees_lock is None:
            return None
        fingerprint = source_tree_fingerprint(root)
        if fingerprint is None:
            return None
        with self.source_trees_lock:
            first = self.source_trees.setdefault(fingerprint, repository)
        return first if first != repository else None


def build_verify_options(options: OnlineOptions, plan: ResourcePlan, work_root: Optional[Union[str, Path]] = None,
                         lane: str = "ai") -> Any:
    """:class:`~pyspector.verify.options.VerifyOptions` for one repository (strict mode, the plan's Docker limits).
    Only the ``ai`` lane gets the AI exploit lanes; the ``deterministic`` lane verifies with native plans and
    recipes alone.  Environment variables (``PYSPECTOR_VERIFY_*``) still apply where the options leave a value
    unset."""
    from pyspector.verify.options import VerifyOptions, VerifyOptionsError

    try:
        return VerifyOptions.from_cli(
            mode="strict", runtime=options.runtime, max_attempts=options.max_attempts,
            verify_candidate_hard_timeout=options.verify_candidate_hard_timeout,
            docker_cpus=plan.limits.cpus, docker_memory=max(1, plan.limits.memory_bytes // (1024 * 1024)),
            pids_limit=plan.limits.pids, build_timeout=options.build_timeout,
            start_timeout=plan.phase_timeouts.get("startup"), use_candidate_recipes=bool(options.include_candidates),
            work_root=str(work_root) if work_root else None,
            exploit_ai=options.exploit_ai() if lane == "ai" else None)
    except VerifyOptionsError as exc:
        raise OnlineOptionsError("invalid verification option: %s" % exc)


# --------------------------------------------------------------------------------------------
# per-repository processing
# --------------------------------------------------------------------------------------------

class _Stopped(Exception):
    """The job was cancelled (timeout, graceful stop with drain exhausted, or hard stop)."""


#: Seconds between two looks at the free-disk floor while a job waits for it.
DISK_WAIT_POLL_S = 1.0
#: The phases of a job that waits for a verification slot (the verification governor counts them as demand).
VERIFICATION_WAIT_PHASES = ("waiting for verification", "waiting to retry fix")


def _wait_for_disk(ctx: RepoContext, check: Callable[[], None]) -> None:
    """Hold the job while the run's free-disk floor is engaged: no clone, image build or verification starts below
    it.  The job keeps its lease and its place, and the controller does not count the wait against its timeout."""
    floor = ctx.disk_floor
    if floor is None or not floor.below():
        return
    previous, ctx.phase = ctx.phase, DISK_WAIT_PHASE
    floor.note_wait()
    try:
        while floor.below():
            check()
            ctx.cancel.wait(DISK_WAIT_POLL_S)
        check()
    finally:
        ctx.phase = previous


def _acquire_verification_slot(ctx: RepoContext, check: Callable[[], None], phase: str) -> bool:
    """Wait for the free-disk floor and for a verification slot before a build or verification starts; returns
    whether a slot was taken (the caller releases it).  A job waiting for a slot when the disk falls under the floor
    goes back to waiting for disk."""
    while True:
        _wait_for_disk(ctx, check)
        if ctx.verification_slots is None:
            return False
        ctx.phase = phase
        while True:
            check()
            if ctx.disk_floor is not None and ctx.disk_floor.below():
                break
            if ctx.verification_slots.acquire(True, 0.25):
                return True


def _size_lookup(ctx: RepoContext, name: str) -> Optional[Callable[[], Optional[int]]]:
    """GitHub's current size of the repository (KiB), which ``clone_repo`` asks for when the queue's is unknown: the
    search that discovered it reports 0 for a repository whose size GitHub had not computed yet, and among those
    were repositories of hundreds of MB to over a GB, which ``--max-size-kb`` never stopped."""
    github = ctx.github
    if github is None or not _GITHUB_NAME.match(name):
        return None
    return lambda: github.repo_size_kb(name)


def _classify_clone_error(err: CloneError) -> Tuple[str, bool]:
    if err.kind in ("too_large", "not_found", "name_too_long", "empty"):
        return "skipped", False                 # nothing a retry could change
    if err.kind in ("invalid_url", "invalid_revision", "revision_mismatch"):
        return "failed", False
    return "failed", True


def _short(text: Any, limit: int = 300) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()[:limit]


def _odoo_target_issue(issue: Any, checkout: Path, technical_name: str) -> bool:
    """Attribute a marketplace finding to the listed addon's reported sink file.

    The complete bundle is scanned, so cross-addon calls remain visible, but a
    sibling dependency's own finding is not filed against this listing.
    """
    raw = getattr(issue, "file_path", None)
    if not isinstance(raw, str) or not raw:
        return False
    path = Path(raw)
    candidate = (path if path.is_absolute() else checkout / path).resolve()
    try:
        candidate.relative_to((checkout / technical_name).resolve())
    except ValueError:
        return False
    return True


def _budget_decisions(pr: Any) -> Dict[str, int]:
    """What the time budgets decided in one verification (``verify.budget``), for the dashboard: the findings whose
    deadline their first sink signal extended (``extended``) and how many of those were verified
    (``extended-verified``), the findings a budget stopped before their plans were all tried, with no sink signal
    (``cut-no-signal``) or after one (``cut-after-signal``), and ``repository-extended`` when a finding's sink signal
    gave the verification phase its extended budget."""
    counts: Counter = Counter()
    for v in pr.verification.values():
        timing = v.timing or {}
        if "extended_s" in timing:
            counts["extended"] += 1
            counts["extended-verified"] += int(v.outcome == "verified")
        if "cut_s" in timing:
            signal = timing.get("signal_s")
            counts["cut-after-signal" if signal is not None and signal <= timing["cut_s"] else "cut-no-signal"] += 1
    if (pr.meta.get("verify_budget") or {}).get("extended"):
        counts["repository-extended"] += 1
    return {k: n for k, n in sorted(counts.items()) if n}


def summarize_pipeline(result: RepoResult, pr: Any, *, pre_s: float) -> None:
    """Fill the counters/histograms/timings of ``result`` from a :class:`~pyspector.verify.pipeline.PipelineResult`.

    ``time_to_proof_s`` per verified finding = clone+scan time + sandbox set-up share + the exploit time of the
    findings verified so far; ``time_to_fix_s`` = clone+scan+verification time + the cumulative fix time (the
    engines do not timestamp findings individually, so these are cumulative estimates)."""
    # A peer-rejected fix may be replaced and summarized a second time.  Rebuild every derived accumulator so the
    # retry does not double-count attempts or leave the first patch's timing in the report.
    result.startup_failures = 0
    result.attempts_sink_reached = 0
    result.attempts_canary_at_sink = 0
    result.budget_decisions = {}
    result.time_to_proof_s = []
    result.time_to_fix_s = []
    result.docker_s = 0.0
    descriptors = pr.descriptors
    result.findings = len(descriptors)
    result.causal = sum(1 for d in descriptors if d.classification == "causal")
    outcomes: Counter = Counter()
    reasons: Counter = Counter()
    statuses: Counter = Counter()          # HTTP status of every attempt of a not-reproduced finding
    verified_ids: List[str] = []
    for d in descriptors:
        v = pr.verification.get(d.finding_id)
        if v is None:
            continue
        outcome = v.outcome
        if outcome == "verified" and v.proof_errors():
            outcome = "inconclusive"
            reasons["proof-incomplete"] += 1
        elif outcome == "inconclusive":
            reasons[reason_code(v.reason)] += 1
            if is_startup_reason(v.reason):
                result.startup_failures += 1
        outcomes[outcome] += 1
        if outcome == "verified":
            verified_ids.append(d.finding_id)
        elif outcome == "not-reproduced":
            for attempt in v.attempts:
                key = str(attempt.status) if attempt.status else ("error" if attempt.error else "none")
                statuses[key] += 1
                result.attempts_sink_reached += int(bool(attempt.sink_observed))
                result.attempts_canary_at_sink += int(bool(attempt.carries_canary))
    result.verification_outcomes = dict(sorted(outcomes.items()))
    result.attempt_statuses = dict(sorted(statuses.items()))
    result.inconclusive_reasons = dict(sorted(reasons.items()))
    result.budget_decisions = _budget_decisions(pr)
    result.verified = outcomes.get("verified", 0)
    fix_outcomes: Counter = Counter()
    failed_steps: Counter = Counter()
    for f in pr.fixes.values():
        outcome = f.outcome
        if outcome == "proven" and f.proof_errors():
            outcome = "unproven"
        fix_outcomes[outcome] += 1
        if outcome != "proven":
            # where the fix funnel lost it: no patch at all, or the first proof step that failed
            steps = list(getattr(getattr(f, "validation", None), "steps", None) or [])
            failed = next((st.name for st in steps if not st.passed), None)
            failed_steps[failed or ("no-patch" if outcome in ("no-safe-fix", "not-attempted") else outcome)] += 1
    result.fix_outcomes = dict(sorted(fix_outcomes.items()))
    result.fix_failed_steps = dict(sorted(failed_steps.items()))
    result.fixes_proven = fix_outcomes.get("proven", 0)
    result.fixes_attempted = sum(n for k, n in fix_outcomes.items() if k != "not-attempted")
    timing = pr.meta.get("timing") or {}
    verify_s = float(timing.get("verify_s", 0.0) or 0.0)
    fix_s = float(timing.get("fix_s", 0.0) or 0.0)
    exploit = {d.finding_id: float((pr.verification[d.finding_id].timing or {}).get("exploit_s", 0.0) or 0.0)
               for d in descriptors if d.finding_id in pr.verification}
    setup = max(0.0, verify_s - sum(exploit.values()))
    elapsed = pre_s + setup
    for d in descriptors:
        if d.finding_id not in exploit:
            continue
        elapsed += exploit[d.finding_id]
        if d.finding_id in verified_ids:
            result.time_to_proof_s.append(round(elapsed, 4))
    fix_elapsed = pre_s + verify_s
    for d in descriptors:
        f = pr.fixes.get(d.finding_id)
        if f is None:
            continue
        fix_elapsed += float((f.timing or {}).get("total", 0.0) or 0.0)
        if f.outcome == "proven" and not f.proof_errors():
            result.time_to_fix_s.append(round(fix_elapsed, 4))
    used = pr.meta.get("runtimes_used") or []
    if "docker" in used or (not used and pr.meta.get("runtime") == "docker"):
        result.docker_s = verify_s + fix_s
    result.timings["verify_s"] = round(verify_s, 4)
    result.timings["fix_s"] = round(fix_s, 4)
    result.infrastructure_errors = [_short(e) for e in pr.infrastructure_errors][:10]
    kinds: Counter = Counter()
    for v in pr.verification.values():
        for attr in v.recipes:
            kinds[attr.kind] += 1
    for f in pr.fixes.values():
        if f.recipe is not None:
            kinds["fix"] += 1
    result.recipes_consulted = dict(sorted(kinds.items()))
    wins: Counter = Counter()
    helped = ("enabled", "accelerated")
    for v in pr.verification.values():
        if v.outcome == "verified" and v.is_verified() and any(
                a.kind == "exploit" and a.role in helped for a in v.recipes):
            wins["exploit"] += 1
    for f in pr.fixes.values():
        if f.recipe is not None and f.is_proven() and getattr(f.recipe, "role", "accelerated") in helped:
            wins["fix"] += 1
    result.recipe_wins = dict(sorted(wins.items()))


def _dominant_framework(pr: Any) -> Optional[str]:
    counts: Counter = Counter()
    for d in pr.descriptors:
        v = pr.verification.get(d.finding_id)
        name = (v.framework if v is not None and v.framework else None) or d.entry.framework
        fw = matching.normalize_framework(name) if name else None
        if fw:
            counts[fw] += 1
    return counts.most_common(1)[0][0] if counts else None


def process_repo(repo: Any, ctx: RepoContext) -> RepoResult:
    """Run the whole pipeline for one queue row (see the module docstring).  Never raises for repository trouble."""
    started = time.monotonic()
    name = str(repo.full_name)
    source_kind = str(getattr(repo, "source_kind", "git") or "git")
    opts = ctx.options
    repo_dir = ctx.run_dir.source_dir(name, str(getattr(repo, "revision", "") or ""), source_kind, create=True)
    checkout = repo_dir / "checkout"
    work = repo_dir / "work"
    result = RepoResult(repo=name, attempt=int(getattr(repo, "attempts", ctx.attempt) or ctx.attempt), lane=ctx.lane,
                        source_kind=source_kind,
                        source_url=str(repo.url) if source_kind == "odoo_apps" else "")
    rlog = EventLog(repo_dir / "events.jsonl", component="pyspector.online.repo", base_fields={"repo": name})

    def check() -> None:
        if ctx.cancelled():
            raise _Stopped()

    try:
        for leftover in (checkout, work):
            shutil.rmtree(str(leftover), ignore_errors=True)
        check()
        # ---- already reported ---------------------------------------------------------------
        if source_kind != "odoo_apps" and ctx.reported is not None and ctx.reported.contains(name):
            result.outcome, result.retryable = "skipped", False
            result.reason = "already in Satori: an issue or advisory names this repository"
            return result
        # ---- acquire immutable source -------------------------------------------------------
        _wait_for_disk(ctx, check)
        t0 = time.monotonic()
        if source_kind == "odoo_apps":
            from pyspector.online.odoo_apps import AppsSourceError, materialize, parse_listing_url

            ctx.phase = "materialize"
            try:
                listing = parse_listing_url(str(repo.url))
                revision = str(getattr(repo, "revision", ""))
                if listing.full_name != name or not revision.startswith("sha256:"):
                    raise AppsSourceError("queue identity does not match Apps listing")
                with rlog.phase("materialize"):
                    materialize(listing, revision[7:], ctx.run_dir.root / "artifacts" / "odoo-apps", checkout)
                result.revision = revision
                result.artifact_path = str(ctx.run_dir.root / "artifacts" / "odoo-apps" / "sha256" /
                                           (revision[7:] + ".zip"))
                try:
                    private_source = json.loads((checkout / ".pyspector-odoo-source.json").read_text(encoding="utf-8"))
                    result.publisher_id = str(private_source.get("publisher_id") or "")
                except (OSError, ValueError, TypeError):
                    pass
            except AppsSourceError as err:
                result.outcome, result.retryable = "failed", False
                result.reason = "Odoo Apps source invalid: %s" % _short(err, 200)
                return result
        else:
            clone_timeout = float(ctx.plan.phase_timeouts.get("clone", DEFAULT_CLONE_TIMEOUT))
            slow_network = ctx.clone_health is not None and ctx.clone_health.degraded()
            try:
                # a degraded network gives the clone more time: what a timed-out clone received is lost, and its retry
                # starts again from zero
                ctx.phase = SLOW_CLONE_PHASE if slow_network else "clone"
                with rlog.phase("clone") as extra:
                    extra["slow_network"] = slow_network
                    cloned = ctx.clone(
                        str(repo.url), checkout, revision=(getattr(repo, "revision", "") or None),
                        timeout=ctx.budget.phase_timeout(max(clone_timeout, DEGRADED_CLONE_TIMEOUT_S) if slow_network
                                                         else clone_timeout),
                        max_size_kb=opts.max_size_kb, size_kb=getattr(repo, "size_kb", None), allow_local=opts.local_only,
                        size_lookup=_size_lookup(ctx, name), runner=ctx.runner)
            except CloneError as err:
                result.outcome, result.retryable = _classify_clone_error(err)
                result.reason = "clone %s: %s" % (err.kind, _short(err.detail, 200))
                if err.kind in ("timeout", "network") and ctx.clone_health is not None \
                        and ctx.clone_health.record(timed_out=True):
                    result.retry_after_s = NETWORK_RETRY_S
                    result.reason += " (the run's network is degraded: retried later without spending an attempt)"
                    ctx.clone_health.note_deferred()
                return result
            if ctx.clone_health is not None:
                ctx.clone_health.record(timed_out=time.monotonic() - t0 > clone_timeout)
            result.revision = str(getattr(cloned, "sha", "") or "")
        result.timings["clone_s"] = round(time.monotonic() - t0, 4)
        check()
        duplicate = ctx.duplicate_source_of(checkout, name) if source_kind != "odoo_apps" else None
        if duplicate is not None:
            result.outcome, result.retryable = "skipped", False
            result.reason = "exact source tree already processed as %s" % duplicate
            return result
        # ---- contacts -----------------------------------------------------------------------
        gate_contacts = None
        if source_kind == "odoo_apps" and opts.analyze_contactable:
            from pyspector.online.odoo_apps import artifact_contacts

            gate_contacts = artifact_contacts(checkout)
            if not gate_contacts.reachable:
                result.outcome, result.retryable = "skipped", False
                result.reason = "no contact channel in the published addon archive"
                return result
        elif source_kind != "odoo_apps" and not opts.analyze_uncontactable \
                and ctx.github is not None and _GITHUB_NAME.match(name):
            ctx.phase = "contacts"
            with rlog.phase("contact_check") as extra:
                gate_contacts, uncontactable = _contact_skip(ctx, checkout, name)
                extra["skip"] = uncontactable[0] if uncontactable else None
            if uncontactable is not None:
                result.outcome, result.retryable, result.reason = uncontactable
                if result.outcome == "failed" and gate_contacts is not None:
                    result.retry_after_s = gate_contacts.retry_after
                return result
            check()
        # ---- scan ---------------------------------------------------------------------------
        t0 = time.monotonic()
        try:
            ctx.phase = "scan"
            with rlog.phase("scan"):
                scanned = ctx.scan(checkout, severity="LOW", use_recipes=opts.recipes,
                                   corpus_dir=ctx.evolution.write_dir or ctx.evolution.read_dir,
                                   parallel=ctx.plan.concurrency == 1, debug=opts.debug, trusted_tree=False)
        except Exception as exc:  # noqa: BLE001 - a scanner crash is this repository's failure
            result.outcome, result.retryable = "failed", False
            result.reason = "scan failed: %s: %s" % (type(exc).__name__, _short(exc, 200))
            return result
        result.timings["scan_s"] = round(time.monotonic() - t0, 4)
        result.files = scanned.files
        if source_kind == "odoo_apps":
            from pyspector.online.odoo_apps import parse_listing_url

            technical_name = parse_listing_url(result.source_url).technical_name
            all_issues = len(scanned.issues)
            scanned = replace(scanned, issues=[issue for issue in scanned.issues
                                               if _odoo_target_issue(issue, checkout, technical_name)])
            rlog.emit("scan.odoo_target", all_issues=all_issues, target_issues=len(scanned.issues),
                      sibling_issues=all_issues - len(scanned.issues))
        pre_s = time.monotonic() - started
        check()
        # ---- descriptors + verify + fix -----------------------------------------------------
        from pyspector.findings.enrich import descriptors_from_issues

        try:
            descriptors = descriptors_from_issues(list(scanned.issues), str(checkout.resolve()))
        except Exception as exc:  # noqa: BLE001
            result.outcome, result.retryable = "failed", False
            result.reason = "descriptors unavailable: %s: %s" % (type(exc).__name__, _short(exc, 200))
            return result
        heavy = [] if opts.verify_heavy_ml else heavy_ml_dependencies(checkout)
        if heavy:
            # its image would download hundreds of MB to GB (the PGX pulls ~4 MB/s, shared by every build): recorded,
            # not verified, so the bandwidth goes to applications that build in seconds (--verify-heavy-ml includes it)
            result.outcome, result.retryable = "done", False
            result.reason = "heavy ML dependencies (%s): not verified in this run" % ", ".join(heavy[:3])
            return result
        # an operator who names such a project (a demo, a benchmark) opts in with --verify-intentionally-vulnerable
        deliberate = None if opts.verify_intentionally_vulnerable else intentionally_vulnerable(checkout, name)
        if deliberate:
            # a training app, CTF or vulnerable-by-design demo: its findings are the point, nobody is to be warned
            result.outcome, result.retryable = "done", False
            result.reason = "intentionally vulnerable project (%s): not verified" % deliberate
            return result
        if not opts.verify_intentionally_vulnerable:
            # findings in a project's own vulnerable fixtures, benchmarks or vulnerable-by-name routes: not verified
            marked = 0
            for descriptor in descriptors:
                why = deliberate_code(descriptor, checkout) if getattr(descriptor, "classification", "") == "causal" \
                    else None
                if why:
                    descriptor.classification, descriptor.classification_reason = "static-only", (
                        "deliberately vulnerable code: %s" % why)
                    marked += 1
            if marked and not any(getattr(d, "classification", "") == "causal" for d in descriptors):
                result.outcome, result.retryable = "done", False
                result.reason = "every causal finding is in deliberately vulnerable code (%d): not verified" % marked
                return result
        acquired_verification_slot = _acquire_verification_slot(ctx, check, VERIFICATION_WAIT_PHASES[0])
        try:
            check()
            pr, pipeline_options = _run_verification(ctx, checkout, work, scanned, descriptors, repo_dir, result)
        finally:
            if acquired_verification_slot:
                ctx.verification_slots.release()
        check()
        summarize_pipeline(result, pr, pre_s=pre_s)
        result.framework = _dominant_framework(pr)
        facts = repository_facts(checkout)
        result.shape = anonymize.repository_shape(result.framework, facts)
        report_path = _write_evidence(repo_dir, checkout, scanned, descriptors, pr)
        result.result_path = str(report_path)
        if result.verified:
            check()
            ctx.phase = "contacts"
            with rlog.phase("contacts") as extra:
                _record_contacts(ctx, repo_dir, checkout, name, result, known=gate_contacts)
                extra["reachable"] = bool(result.contacts.get("reachable"))
        review_feedback: Optional[Dict[str, Mapping[str, Any]]] = None
        if result.verified and opts.peer_review_wanted():
            # An unavailable/failed review is not permission to teach a claimed exploit or fix to evolution.
            review_feedback = {}
            check()
            t0 = time.monotonic()
            ctx.phase = "peer review"
            with rlog.phase("peer_review") as extra:
                reviewed = _peer_review(ctx, repo_dir, checkout, name, result, report_path)
                extra["decisions"] = dict(result.peer_review)
            result.timings["review_s"] = round(time.monotonic() - t0, 4)
            if reviewed is not None:
                review_feedback = _peer_review_feedback(reviewed[0])
            retry_feedback: Dict[str, Mapping[str, Any]] = {}
            retry_number = 0
            while (reviewed is not None and _has_retry_fix(review_feedback)
                   and pipeline_options.fix_ai is not None and retry_number < MAX_PEER_FIX_RETRIES):
                retry_number += 1
                retry_feedback = _accumulate_retry_feedback(retry_feedback, review_feedback)
                check()
                retry_acquired = _acquire_verification_slot(ctx, check, VERIFICATION_WAIT_PHASES[1])
                try:
                    changed = _retry_peer_rejected_fixes(
                        ctx, checkout, repo_dir, pr, pipeline_options, retry_feedback)
                finally:
                    if retry_acquired:
                        ctx.verification_slots.release()
                if changed:
                    summarize_pipeline(result, pr, pre_s=pre_s)
                    report_path = _write_evidence(repo_dir, checkout, scanned, descriptors, pr)
                    ctx.phase = "peer review after fix retry"
                    retry_review_started = time.monotonic()
                    with rlog.phase("peer_review_retry") as extra:
                        reviewed = _peer_review(
                            ctx, repo_dir, checkout, name, result, report_path,
                            bundle_namespace="fix-retry-%d" % retry_number,
                        )
                        extra["decisions"] = dict(result.peer_review)
                    result.timings["review_retry_s"] = round(
                        float(result.timings.get("review_retry_s", 0.0) or 0.0)
                        + time.monotonic() - retry_review_started,
                        4,
                    )
                    if reviewed is not None:
                        review_feedback = _peer_review_feedback(reviewed[0])
                else:
                    break
            if reviewed is not None and _has_retry_fix(review_feedback):
                # no replacement fix was accepted (or none could be tried): the exploit the reviewer confirmed each
                # time is reported without a fix rather than held forever
                from pyspector.online.peer_review import held_exploits

                held = held_exploits(reviewed[0], retries=retry_number)
                if held:
                    approved = list(reviewed[1]) + held
                    atomic_write_json(repo_dir / "approved.json", {"repository": name, "revision": result.revision,
                                                                   "findings": approved})
                    reviewed = (reviewed[0], approved)
                    counts = dict(result.peer_review)
                    counts["retry_fix"] = int(counts.get("retry_fix", 0) or 0) - len(held)
                    counts["publish_unfixed"] = int(counts.get("publish_unfixed", 0) or 0) + len(held)
                    result.peer_review = {k: v for k, v in counts.items() if v}
            if reviewed is not None and reviewed[1] and opts.satori_sync:
                check()
                t0 = time.monotonic()
                ctx.phase = "satori sync"
                with rlog.phase("satori_sync") as extra:
                    _satori_sync(ctx, repo_dir, checkout, name, result, *reviewed)
                    extra["success"] = bool(result.satori.get("success"))
                result.timings["sync_s"] = round(time.monotonic() - t0, 4)
        if not opts.no_evolve:
            _record_fix_examples(checkout, descriptors, pr, pipeline_options, review_feedback, rlog)
        # One publisher's modules are one independent learning source, including
        # different 19/20 ZIPs.  Keep the listing identity in private result data;
        # seller-separated provenance prevents a recipe from teaching itself on
        # another module by the same author.
        learning_source = (result.publisher_id or "apps-module:" + name.partition("/")[2]) \
            if source_kind == "odoo_apps" else name
        partition = ctx.evolver.partition_of(learning_source) if ctx.evolver is not None else None
        derived = ctx.evolver.derived_recipes_of(learning_source) if ctx.evolver is not None else set()
        events = outcome_events(descriptors, pr.verification, pr.fixes, repository=learning_source, shape=result.shape,
                                run_id=ctx.run_id, partition=partition, skip_recipes=derived,
                                peer_reviews=review_feedback)
        _write_jsonl(repo_dir / "outcomes.jsonl", [e.to_dict() for e in events])
        # infrastructure trouble with nothing verified is a retryable failure, not a verdict
        if pr.infrastructure_errors and result.verified == 0 and result.causal > 0:
            result.outcome, result.retryable = "failed", True
            result.reason = "verification infrastructure: %s" % _short(pr.infrastructure_errors[0], 200)
        # ---- evolve -------------------------------------------------------------------------
        if ctx.evolver is not None and result.outcome == "done":
            t0 = time.monotonic()
            ctx.evolver.record_events(events, learning_source)
            runs = _run_evidence(name, descriptors, pr, result, ctx, partition, repo,
                                 peer_reviews=review_feedback, learning_source=learning_source)
            result.evolution = ctx.evolver.learn(learning_source, runs, ctx.run_id)
            result.timings["evolve_s"] = round(time.monotonic() - t0, 4)
        return result
    except _Stopped:
        result.outcome, result.retryable, result.reason = "stopped", True, "interrupted (stop or timeout)"
        return result
    except VerificationCancelled:
        result.outcome, result.retryable, result.reason = "stopped", True, "interrupted (stop or timeout)"
        return result
    except Exception as exc:  # noqa: BLE001 - failure isolation: this repository only
        result.outcome, result.retryable = "failed", True
        result.reason = "%s: %s" % (type(exc).__name__, _short(exc, 200))
        return result
    finally:
        result.duration_s = round(time.monotonic() - started, 4)
        if not ctx.keep_checkout:
            shutil.rmtree(str(checkout), ignore_errors=True)
            _remove_repo_images(repo_dir)
        shutil.rmtree(str(work), ignore_errors=True)
        rlog.emit("repo.result", outcome=result.outcome, reason=result.reason, duration_s=result.duration_s)
        rlog.close()
        try:
            write_repo_result(repo_dir, result)
        except OSError:
            pass


def _run_verification(ctx: RepoContext, checkout: Path, work: Path, scanned: ScanOutcome, descriptors: List[Any],
                      repo_dir: Path, result: RepoResult) -> Tuple[Any, Any]:
    from pyspector.verify.pipeline import PipelineOptions, run_pipeline

    opts = ctx.options
    work.mkdir(parents=True, exist_ok=True)
    vlog = EventLog(repo_dir / "pipeline-events.jsonl", component="pyspector.verify")
    try:
        book = build_recipe_book(opts, ctx.evolution, ctx.evolver.store if ctx.evolver is not None else None)
        normal, extended = opts.verify_budgets(ctx.plan)
        verify_budget = ctx.budget.phase_timeout(normal)
        fix_budget = ctx.budget.phase_timeout(ctx.plan.phase_timeouts.get("fix", 1200))

        def sink_signal(_finding_id: str) -> None:
            ctx.verify_extended.set()      # the controller's deadline of this job grows with the extended budget

        fix_examples = None
        if opts.fix:
            from pyspector.fix.examples import FixExampleStore

            fix_examples = FixExampleStore(ctx.run_dir.root / "evolve" / FIX_EXAMPLES_DIR)
        popts = PipelineOptions(
            verify=True, fix=opts.fix,
            verify_options=build_verify_options(opts, ctx.plan, work, lane=ctx.lane).with_(
                cancelled=ctx.cancelled, sink_signal=sink_signal),
            use_recipes=opts.recipes, corpus_dir=str(ctx.evolution.write_dir or ctx.evolution.read_dir or "") or None,
            recipes=book, events=vlog, verify_budget_s=verify_budget,
            verify_extended_budget_s=ctx.budget.phase_timeout(extended), fix_budget_s=fix_budget,
            tests_timeout_s=float(min(300, fix_budget)), fix_ai=opts.fix_ai(), fix_examples=fix_examples,
            skip_families=frozenset() if opts.verify_all_families else LOW_VALUE_FAMILIES)
        runner = ctx.pipeline or run_pipeline
        ctx.phase = "verify + fix"
        with vlog.phase("online.pipeline"):
            return runner(checkout, list(scanned.issues), popts, descriptors=descriptors), popts
    finally:
        vlog.close()


def _has_retry_fix(feedback: Optional[Mapping[str, Mapping[str, Any]]]) -> bool:
    return any(review.get("decision") == "retry_fix" for review in (feedback or {}).values())


def _accumulate_retry_feedback(history: Mapping[str, Mapping[str, Any]],
                               current: Mapping[str, Mapping[str, Any]]) -> Dict[str, Mapping[str, Any]]:
    """Keep every distinct peer rejection, in a compact form that fits the fix advisor prompt."""
    accumulated: Dict[str, Mapping[str, Any]] = dict(history)
    for finding_id, review in current.items():
        if review.get("decision") != "retry_fix":
            continue
        rejections = list((accumulated.get(finding_id) or {}).get("rejections") or [])
        agents = review.get("agents") or []
        conclusion = agents[0].get("conclusion", "") if agents and isinstance(agents[0], Mapping) else ""
        fix = review.get("fix") if isinstance(review.get("fix"), Mapping) else {}
        rejection = {
            "conclusion": str(conclusion)[:900],
            "bypasses_tested": [str(item)[:300] for item in (fix.get("bypasses_tested") or [])[:6]],
            "legitimate_behavior_preserved": fix.get("legitimate_behavior_preserved"),
        }
        if rejection not in rejections:
            rejections.append(rejection)
        accumulated[finding_id] = {"decision": "retry_fix", "rejections": rejections[-3:]}
    return accumulated


def _retry_peer_rejected_fixes(ctx: RepoContext, checkout: Path, repo_dir: Path, pr: Any, options: Any,
                               feedback: Mapping[str, Mapping[str, Any]]) -> int:
    from dataclasses import replace

    from pyspector.verify.pipeline import retry_peer_rejected_fixes

    retry_log = EventLog(repo_dir / "pipeline-events.jsonl", component="pyspector.verify")
    try:
        retry_options = replace(
            options,
            events=retry_log,
            fix_budget_s=ctx.budget.phase_timeout(ctx.plan.phase_timeouts.get("fix", 1200)),
        )
        ctx.phase = "retry rejected fixes"
        with retry_log.phase("online.pipeline.peer_retry") as extra:
            changed = retry_peer_rejected_fixes(checkout, pr, retry_options, dict(feedback))
            extra["changed"] = changed
        return changed
    finally:
        retry_log.close()


def _peer_review(ctx: RepoContext, repo_dir: Path, checkout: Path, name: str, result: RepoResult,
                 report_path: Path, *, bundle_namespace: Optional[str] = None
                 ) -> Optional[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    """Opus peer review of every verified finding (``online.peer_review``): each verdict (or error) is written
    into ``report.json`` and the findings it allows to publish into ``approved.json``.  A review that failed for a
    transient reason is kept in ``peer-review-retries.json`` and asked again later by the controller (the finding is
    not approved meanwhile).  Returns the reviewed document and the approved findings (``None`` when nothing was
    reviewed)."""
    from pyspector.online.peer_review import DeferredReviews, PrecedentStore, ReviewCache, review_report

    reviewer = ctx.options.reviewer()
    if reviewer is None:
        result.peer_review = {"unavailable": result.verified}
        return None
    try:
        document = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        result.peer_review = {"failed": result.verified}
        return None
    if not isinstance(document, dict) or not isinstance(document.get("issues"), list):
        result.peer_review = {"failed": result.verified}
        return None
    bundles_dir = repo_dir / "peer-reviews"
    if bundle_namespace:
        bundles_dir /= bundle_namespace
    else:
        # this processing's first review: what an interrupted earlier attempt staged here is stale, and a bundle is
        # never staged over another ("File exists" failed the review of a repository resumed after a hot swap)
        shutil.rmtree(bundles_dir, ignore_errors=True)
    summary = review_report(document, subject=checkout, repository=name, revision=result.revision or "unknown",
                            config=ctx.options.peer_review_config(), reviewer=reviewer,
                            cache=ReviewCache(ctx.run_dir.root / "peer-reviews.json"),
                            bundles_dir=bundles_dir, cancelled=ctx.cancelled, precedents=PrecedentStore())
    result.peer_review = summary.counts()
    atomic_write_json(report_path, document)
    atomic_write_json(repo_dir / "approved.json", {"repository": name, "revision": result.revision,
                                                   "findings": summary.approved})
    deferred = DeferredReviews(ctx.run_dir.root / REVIEW_RETRIES,
                               backoff_s=getattr(ctx.options, "retry_backoff_s", None))
    deferred.forget(summary.reviewed)          # a verdict now settles an earlier deferral of the same evidence
    for item in summary.deferred:
        deferred.defer(item, report=report_path, checkout=checkout)
    return document, summary.approved


def _peer_review_feedback(document: Mapping[str, Any]) -> Dict[str, Mapping[str, Any]]:
    """Validated per-finding verdicts (and review errors) that gate evolution after peer review."""
    feedback: Dict[str, Mapping[str, Any]] = {}
    for issue in document.get("issues") or []:
        if not isinstance(issue, Mapping):
            continue
        finding_id = issue.get("finding_id")
        review = issue.get("peer_review")
        if isinstance(finding_id, str) and finding_id and isinstance(review, Mapping):
            feedback[finding_id] = review
    return feedback


def _satori_sync(ctx: RepoContext, repo_dir: Path, checkout: Path, name: str, result: RepoResult,
                 document: Dict[str, Any], approved: List[Dict[str, Any]]) -> None:
    """Synchronize the peer-approved findings to Satori (:func:`sync_approved`) into ``result.satori``."""
    synced = sync_approved(ctx.options, ctx.run_dir, name, result.revision, checkout, result.contacts, document,
                           approved, source_kind=getattr(result, "source_kind", "git"),
                           source_url=getattr(result, "source_url", "") or None,
                           cancelled=ctx.cancelled, refusal=getattr(ctx, "satori_refused", None),
                           reported=getattr(ctx, "reported", None))
    if synced is not None:
        result.satori = synced.to_dict()


def sync_approved(options: Any, run_dir: Any, name: str, revision: str, checkout: Path,
                  contacts: Optional[Mapping[str, Any]], document: Mapping[str, Any], approved: List[Dict[str, Any]],
                  *, source_kind: str = "git", source_url: Optional[str] = None,
                  cancelled: Callable[[], bool], refusal: Optional[AccountRefusal] = None,
                  reported: Optional[Any] = None) -> Optional[Any]:
    """Synchronize the peer-approved findings of one repository to Satori (``online.satori``): the
    :class:`~pyspector.online.satori.SyncResult`, or ``None`` when the sync is off.  The sync stays pending in
    ``satori-sync.json`` until Satori confirmed it, so one that does not complete is resumed later; ``refusal`` is the
    run's account state (once Satori refused the account, no later sync of the run reaches it)."""
    from pyspector.online.satori import SyncResult, SyncState, synchronize

    client = options.satori()
    if client is None:
        return None
    if not revision:
        return SyncResult(success=False, error="no pinned revision")
    document, tags = _satori_payload(document, contacts)
    synced = synchronize(document, approved, repository=name if source_kind == "git" else "", revision=revision,
                         source_kind=source_kind, source_url=source_url, client=client,
                         state=SyncState(run_dir.root / SYNC_STATE, backoff_s=getattr(options, "retry_backoff_s", None)),
                         checkout=checkout, ref=revision if source_kind == "git" else None,
                         extra_tags=tags, cancelled=cancelled, refusal=refusal)
    if synced.success and reported is not None and source_kind == "git":
        reported.add(name)
    return synced


def _satori_payload(document: Mapping[str, Any], contacts: Optional[Mapping[str, Any]]
                    ) -> Tuple[Dict[str, Any], List[Tuple[str, str]]]:
    """The report a sync sends and its extra tags: how to reach the maintainers travels with the report and as tags
    (as JSSpector's sync); Satori shows the LinkedIn action from the repository_contact_socials tag."""
    from pyspector.online.contacts import socials_for_satori

    document = dict(document)
    contacts = contacts or {}
    tags: List[Tuple[str, str]] = []
    if contacts:
        document["security_advisories"] = contacts.get("security_advisories", "unknown")
        document["security_policy_url"] = contacts.get("security_policy_url")
        document["repository_contact_emails"] = list(contacts.get("contact_emails") or [])
        document["repository_contact_socials"] = socials_for_satori(contacts.get("contact_socials"))
        tags.append(("security_advisories", str(document["security_advisories"])))
        if document["security_policy_url"]:
            tags.append(("security_policy_url", str(document["security_policy_url"])))
        if document["repository_contact_emails"]:
            tags.append(("repository_contact_emails",
                         json.dumps(document["repository_contact_emails"], separators=(",", ":"))))
        if document["repository_contact_socials"]:
            tags.append(("repository_contact_socials",
                         json.dumps(document["repository_contact_socials"], separators=(",", ":"))))
    return document, tags


def apply_deferred_review(run_dir: RunDir, entry: Mapping[str, Any], payload: Mapping[str, Any], run: Any
                          ) -> Tuple[str, List[Dict[str, Any]]]:
    """Record the verdict a deferred review finally got in its repository's evidence (``report.json``,
    ``approved.json``, ``result.json``): ``("approved", findings to publish)``; ``("reviewed", [])`` for a verdict
    that publishes nothing; ``("obsolete", [])`` when ``report.json`` no longer holds the finding unreviewed as it
    was staged (the repository was processed again since).  A ``retry_fix`` verdict publishes the confirmed exploit
    without a fix, as :func:`process_repo` does when no replacement fix can be tried."""
    from pyspector.online.peer_review import (
        _relativize, checkout_prefixes, held_exploits, precedent_agreement, reviewed_finding,
    )

    verdict = run.verdict
    report_path = Path(str(payload.get("report") or ""))
    try:
        if run_dir.runs_dir.resolve() not in report_path.resolve().parents:
            return "obsolete", []
        document = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "obsolete", []
    evidence = payload.get("evidence") if isinstance(payload.get("evidence"), Mapping) else {}
    prefixes = checkout_prefixes(Path(str(payload.get("checkout") or "")))
    issue: Optional[Dict[str, Any]] = None
    for candidate in (document.get("issues") or []) if isinstance(document, dict) else []:
        if not isinstance(candidate, dict) or candidate.get("fingerprint") != verdict.fingerprint:
            continue
        review = candidate.get("peer_review")
        if not isinstance(review, Mapping) or not review.get("error") or review.get("decision"):
            continue
        if _relativize({k: v for k, v in candidate.items() if k != "peer_review"}, prefixes) == evidence.get("finding"):
            issue = candidate
            break
    if issue is None:
        return "obsolete", []
    issue["peer_review"] = dict(verdict.raw, cached=run.cached, deferred=True)
    agreement = precedent_agreement(evidence.get("precedents") or [], verdict.decision, run.bundle.fix_diff_sha256)
    if agreement is not None:
        issue["peer_review"]["precedent"] = agreement
    published = reviewed_finding(issue, verdict)
    approved = [published] if published is not None else (
        held_exploits({"issues": [issue]}, retries=0) if verdict.decision == "retry_fix" else [])
    atomic_write_json(report_path, document)
    repo_dir = report_path.parent
    if approved:
        current = read_json(repo_dir / "approved.json", None)
        current = current if isinstance(current, dict) else {}
        added = {f.get("fingerprint") for f in approved}
        kept = [f for f in current.get("findings") or [] if isinstance(f, dict) and f.get("fingerprint") not in added]
        atomic_write_json(repo_dir / "approved.json", {"repository": entry.get("repository"),
                                                       "revision": entry.get("revision"), "findings": kept + approved})
    stored = read_repo_result(repo_dir)
    if stored is not None:
        counts = dict(stored.peer_review)
        if counts.get("deferred"):
            counts["deferred"] = int(counts["deferred"]) - 1
        decision = "publish_unfixed" if approved and verdict.decision == "retry_fix" else verdict.decision
        counts[decision] = int(counts.get(decision, 0) or 0) + 1
        stored.peer_review = {k: v for k, v in counts.items() if v}
        write_repo_result(repo_dir, stored)
    return ("approved" if approved else "reviewed"), approved


_GITHUB_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")


def _contact_skip(ctx: RepoContext, checkout: Path, name: str) -> Tuple[Any, Optional[Tuple[str, bool, str]]]:
    """The channels found until the first one, and ``(outcome, retryable, reason)`` when an online run does not
    analyze ``name``: nobody could be told about what it finds, since its maintainers publish no channel
    (``skipped``), or GitHub did not answer whether they do (``failed`` and retried, as the channels exist
    independently of the commit); ``None`` when one is found."""
    from pyspector.online.contacts import contact_skip_reason, repository_contacts

    try:
        found = repository_contacts(name, checkout, ctx.github, first_channel=True)
    except Exception as exc:  # noqa: BLE001 - contact metadata never fails a repository for good
        return None, ("failed", True, "contactability unknown: %s: %s" % (type(exc).__name__, _short(exc, 200)))
    reason = contact_skip_reason(found)
    if reason == "no-contact-channel":
        return found, ("skipped", False,
                       "no contact channel: no email, LinkedIn profile, private vulnerability reporting or "
                       "security policy")
    if reason == "contactability-unknown":
        spent = (" (GitHub's API budget is spent: retried after its reset, in %ds)" % found.retry_after
                 if found.retry_after else "")
        return found, ("failed", True, "contactability unknown%s: %s" % (spent, _short("; ".join(found.errors), 200)))
    return found, None


def _record_contacts(ctx: RepoContext, repo_dir: Path, checkout: Path, name: str, result: RepoResult,
                     known: Any = None) -> None:
    """How to reach the maintainers of a repository with a verified finding (``online.contacts``): kept in the
    result and in ``contacts.json`` (Satori shows them with each synchronized issue) so a person can decide how to
    tell them.  ``known`` holds the channels the contact check already found: they stay when GitHub does not answer
    this later lookup."""
    from pyspector.online.contacts import repository_contacts

    if result.source_kind == "odoo_apps":
        from pyspector.online.odoo_apps import artifact_contacts

        result.contacts = artifact_contacts(checkout).to_dict()
        atomic_write_json(repo_dir / "contacts.json", result.contacts)
        return

    # GitHub is asked only for a remote GitHub repository (the controller passes its client); otherwise the
    # checkout's metadata alone
    client = ctx.github if _GITHUB_NAME.match(name) else None
    try:
        found = repository_contacts(name, checkout, client)
        if known is not None:
            found = found.merged_with(known)
    except Exception as exc:  # noqa: BLE001 - never fail a repository over contact metadata
        if known is None:
            result.contacts = {"error": "%s: %s" % (type(exc).__name__, _short(exc, 200))}
            return
        found = known
    result.contacts = found.to_dict()
    atomic_write_json(repo_dir / "contacts.json", result.contacts)


#: Distributions whose wheels are hundreds of MB to GB (and pull CUDA / large toolchains along).
HEAVY_ML = frozenset({"torch", "torchvision", "torchaudio", "tensorflow", "tensorflow-gpu", "tensorflow-cpu", "jax",
                      "jaxlib", "paddlepaddle", "paddlepaddle-gpu", "vllm", "xformers", "bitsandbytes", "deepspeed",
                      "onnxruntime-gpu", "mxnet", "cupy", "triton", "flash-attn", "sentence-transformers",
                      "transformers", "accelerate", "diffusers", "unsloth", "llama-cpp-python", "faiss-gpu"})


def heavy_ml_dependencies(checkout: Path) -> List[str]:
    """The heavy machine-learning distributions the project declares (see :data:`HEAVY_ML`)."""
    try:
        from pyspector.verify.adapters.common import collect_dependencies

        names = collect_dependencies(Path(checkout)).names
    except Exception:  # noqa: BLE001 - unknown dependencies never block verification
        return []
    norm = {re.sub(r"[-_.]+", "-", str(n).lower()) for n in names}
    return sorted(norm & HEAVY_ML)


_DELIBERATE = re.compile(
    r"intentionally (?:vulnerable|insecure)|deliberately (?:vulnerable|insecure)|purposely vulnerable|vulnerable by "
    r"design|(?:contains|includes|has) (?:intentional|deliberate) vulnerabilit|intentional(?:ly)? (?:security )?"
    r"(?:flaws|vulnerabilities|bugs)|damn vulnerable|\bDVWA\b|(?:is )?(?:to be used )?for testing only|testing only!|zero (?:actual |real )?authentication|no (?:actual |real )authentication|lets you fake authentication|mock (?:oauth|auth) server|vulnerable (?:web )?app(?:lication)?"
    r" for (?:training|learning|practice|education)|for educational purposes only|security training (?:lab|app)|"
    r"OWASP Juice|WebGoat|意図的に脆弱|故意に脆弱|故意引入|故意留下|有意留下的漏洞|靶场|"
    # as observed in the projects' own READMEs
    r"intentionally (?:\w+ ){0,3}insecure|classroom demonstration|testbed endpoints?|"
    r"(?:vulnerables?|explotables?) a prop[oó]sito|bewust (?:\w+ ){0,3}(?:kwetsba\w*|[\w-]*risico)|oefenomgeving|"
    r"banco de pruebas de seguridad|intentionally vuln\b|\bCTF_FLAG\b|"
    # a course lab's README and module docstring ("містить 13 навмисних вразливостей", "НАВМИСНО ВРАЗЛИВИЙ")
    r"навмисн\w*\s+вразлив\w*",
    re.I)
#: A repository named after the vulnerability it demonstrates (its name has an "sql-injection" part).
_DELIBERATE_NAME = re.compile(r"(?:^|[-_.])sql[-_]?injection(?:$|[-_.])", re.I)
#: A part of a finding's path that marks code vulnerable on purpose inside a project: a vulnerable module or fixture
#: ("app/routes_vuln.py", "benchmarks/repos/vuln_py/...").
_DELIBERATE_PART = re.compile(r"^vuln[-_.]|[-_]vuln(?:$|[-_.])|^benchmarks$", re.I)
#: A route of the app that is vulnerable by name ("/vuln/ping").
_DELIBERATE_ROUTE = re.compile(r"(?:^|/)vuln(?:/|$)", re.I)
#: A comment that labels the code it annotates as a vulnerability, the way a vulnerable-by-design app marks what it
#: plants ("# VULNERABILITY: Hardcoded application secret", "# Vulnerable: Reflects unescaped user input").
_VULNERABILITY_LABEL = re.compile(r"#[ \t]*(?:intentionally[ \t]+)?vulnerab(?:ility|le):|"
                                  # a numbered label of a course lab ("# ВРАЗЛИВІСТЬ 11 (CWE-502): ...")
                                  r"#[ \t]*вразливість[ \t]+\d+[ \t]*\(CWE-\d+\):", re.I)


def deliberate_code(descriptor: Any, checkout: Optional[Path] = None) -> Optional[str]:
    """Why a finding sits in code vulnerable on purpose (a fixture, benchmark or vulnerable-by-name module or route of
    an otherwise ordinary project, or a file of ``checkout`` that labels its own vulnerabilities), or ``None``."""
    path = str(getattr(descriptor, "file_path", "") or "").replace("\\", "/")
    for part in [p for p in path.split("/") if p not in ("", ".")]:
        if _DELIBERATE_PART.search(part):
            return "its file %s is in deliberately vulnerable code (%s)" % (path, part)
    entry = getattr(descriptor, "entry", None)
    route = getattr(getattr(entry, "route", None), "path", None) if entry is not None else None
    if route and _DELIBERATE_ROUTE.search(str(route)):
        return "its route %s is vulnerable by name" % route
    label = _vulnerability_label(checkout, path) if checkout is not None and path else None
    if label:
        return "its file %s labels its vulnerabilities (%r)" % (path, label)
    declared = _declared_deliberate(checkout, path) if checkout is not None and path else None
    if declared:
        return declared
    return None


def _declared_deliberate(checkout: Path, path: str) -> Optional[str]:
    """The app's own declaration that it is vulnerable on purpose, below the checkout root (read by
    intentionally_vulnerable): the module docstring of the finding's file, then the README/SECURITY files of each
    directory from the file's up to the root (a course repository: the lab's own README "містить 13 навмисних
    вразливостей" while the root README only indexes the labs; a CTF repository's box: "INTENTIONALLY VULNERABLE:
    insecure deserialization (Python pickle) in /api/process")."""
    import ast

    root = Path(checkout).resolve()
    try:
        target = (root / path).resolve()
        if root not in target.parents or not target.is_file() or target.stat().st_size > 512 * 1024:
            return None
        docstring = ast.get_docstring(ast.parse(target.read_text(encoding="utf-8", errors="replace"))) or ""
    except (OSError, ValueError, SyntaxError):
        return None
    found = _DELIBERATE.search(docstring)
    if found:
        return "its module %s says so (%r)" % (path, found.group(0))
    folder = target.parent
    while folder != root and root in folder.parents:
        try:
            names = sorted(os.listdir(str(folder)))
        except OSError:
            names = []
        for name in names:
            if not name.casefold().startswith(("readme", "security")):
                continue
            candidate = folder / name
            try:
                if not candidate.is_file() or candidate.stat().st_size > 512 * 1024:
                    continue
                found = _DELIBERATE.search(candidate.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if found:
                return "%s: %r" % (candidate.relative_to(root).as_posix(), found.group(0))
        folder = folder.parent
    return None


def _vulnerability_label(checkout: Path, path: str) -> Optional[str]:
    """The first comment of the file ``path`` (relative to ``checkout``) that labels its code as a vulnerability."""
    root = Path(checkout).resolve()
    try:
        target = (root / path).resolve()
        if root not in target.parents or not target.is_file() or target.stat().st_size > 512 * 1024:
            return None
        text = target.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    found = _VULNERABILITY_LABEL.search(text)
    if not found:
        return None
    end = text.find("\n", found.end())
    return text[found.start():end if end >= 0 else len(text)].strip()[:120]


def intentionally_vulnerable(checkout: Path, name: Optional[str] = None) -> Optional[str]:
    """Why the project is vulnerable on purpose - its name (``owner/repo``) is a vulnerability class or a vulnerable
    target, or its root README (or SECURITY.md) says so - or ``None``."""
    repository = str(name or "").rsplit("/", 1)[-1]
    if repository and _DELIBERATE_NAME.search(repository):
        return "its name %r is a vulnerability" % repository
    for name in sorted(os.listdir(str(checkout))) if checkout.is_dir() else []:
        if not name.casefold().startswith(("readme", "security")):
            continue
        path = checkout / name
        try:
            if not path.is_file() or path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = _DELIBERATE.search(text)
        if found:
            return "%s: %r" % (name, found.group(0))
    return None


_IMAGE_TAG = re.compile(r'"tag": "(pyspector-(?:verify|probe):[A-Za-z0-9_.-]{1,128})"')


def _remove_repo_images(repo_dir: Path) -> List[str]:
    """Remove the ``pyspector-verify`` / ``pyspector-probe`` images built for this repository's job (named by its
    pipeline events; ``docker rmi`` without force, so an image some container still uses stays).  Each repository
    built images of hundreds of MB to GB that nothing reused: a day of online runs left 666 of them (370 GB) and
    filled the disk until the governor held the run at its floor."""
    try:
        text = (repo_dir / "pipeline-events.jsonl").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    tags = sorted(set(_IMAGE_TAG.findall(text)))
    if not tags:
        return []
    try:
        subprocess.run(["docker", "rmi"] + tags, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    return tags


def _write_evidence(repo_dir: Path, checkout: Path, scanned: ScanOutcome, descriptors: List[Any], pr: Any) -> Path:
    """The private JSON v2 report (full descriptors, verification results, fixes, timings)."""
    from pyspector.reporting import Reporter

    path = repo_dir / "report.json"
    try:
        text = Reporter(list(scanned.issues), "json", scan_root=checkout.resolve(), descriptors=descriptors,
                        verification=pr.verification, fixes=pr.fixes, meta=pr.meta).generate()
        document = json.loads(text[text.index("{"):])
    except Exception as exc:  # noqa: BLE001 - the evidence file must still exist
        document = {"error": "report rendering failed: %s" % type(exc).__name__, "summary": pr.meta.get("summary"),
                    "verification": {k: v.to_dict() for k, v in pr.verification.items()},
                    "fixes": {k: f.to_dict() for k, f in pr.fixes.items()}, "timing": pr.meta.get("timing")}
    atomic_write_json(path, document)
    return path


def _write_jsonl(path: Path, rows: Iterable[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True, default=str) + "\n")


def _checkout_bytes(checkout: Path, rel: str) -> bytes:
    root = checkout.resolve()
    path = (root / rel).resolve()
    path.relative_to(root)                    # ValueError outside the checkout
    return path.read_bytes()


def _record_fix_examples(checkout: Path, descriptors: Sequence[Any], pr: Any, options: Any,
                         peer_reviews: Optional[Mapping[str, Mapping[str, Any]]], rlog: EventLog) -> None:
    """Keep the proven model-written fixes in the private replay store (``options.fix_examples``).

    With a peer review (``peer_reviews`` is not ``None``) only a fix it approved (``publish_fixed``) for its exact
    diff is kept, and a replayed fix it did not approve is forgotten, so the next run asks the model again.  The
    original bytes come from the checkout, which the proofs never modify.  Never raises."""
    store = getattr(options, "fix_examples", None)
    if store is None:
        return
    from pyspector.fix.examples import MODEL_LANES, STRATEGY_REPLAY, sha256_hex
    from pyspector.online.peer_review import text_sha256

    recorded = forgotten = 0
    for d in descriptors:
        fix = pr.fixes.get(d.finding_id)
        if fix is None or not fix.is_proven() or not fix.file or fix.operator not in MODEL_LANES + (STRATEGY_REPLAY,):
            continue
        review = peer_reviews.get(d.finding_id) if peer_reviews is not None else None
        decision = str(review.get("decision") or "") if isinstance(review, Mapping) else ""
        try:
            original = _checkout_bytes(checkout, fix.file)
            if fix.operator == STRATEGY_REPLAY:
                if decision and decision != "publish_fixed" and store.forget(d.family, d.finding_id,
                                                                             sha256_hex(original)):
                    forgotten += 1
                continue
            if peer_reviews is not None:
                approved = review.get("fix") if isinstance(review, Mapping) else None
                if decision != "publish_fixed" or not isinstance(approved, Mapping) \
                        or approved.get("diff_sha256") != text_sha256(fix.diff):
                    continue
            if store.record_proven(d, fix, original, reviewed=peer_reviews is not None) is not None:
                recorded += 1
        except Exception as exc:  # noqa: BLE001 - the replay store is an accelerator, never a requirement
            rlog.emit("fix.examples.error", finding_id=d.finding_id, error=type(exc).__name__)
    if recorded or forgotten:
        rlog.emit("fix.examples", recorded=recorded, forgotten=forgotten)


def _run_evidence(name: str, descriptors: Sequence[Any], pr: Any, result: RepoResult, ctx: RepoContext,
                  partition: Optional[str], repo: Any,
                  peer_reviews: Optional[Mapping[str, Mapping[str, Any]]] = None,
                  learning_source: Optional[str] = None) -> List[anonymize.RunEvidence]:
    runs: List[anonymize.RunEvidence] = []
    # only identity strings: they are the private terms no recipe may contain (structural facts are vocabulary)
    private_facts = {"repository": name, "url": str(getattr(repo, "url", "")), "revision": result.revision}
    for d in descriptors:
        v = pr.verification.get(d.finding_id)
        if v is None or v.outcome != "verified" or v.proof_errors():
            continue
        decision = ""
        if peer_reviews is not None:
            review = peer_reviews.get(d.finding_id)
            decision = str(review.get("decision") or "") if isinstance(review, Mapping) else ""
            if decision not in ("publish_fixed", "publish_unfixed", "retry_fix"):
                continue
        runs.append(anonymize.RunEvidence(
            descriptor=d, verification=v,
            fix=(pr.fixes.get(d.finding_id) if peer_reviews is None or decision == "publish_fixed" else None),
            repository_shape=result.shape,
            framework=result.framework, facts=private_facts, repository=learning_source or name, partition=partition,
            run_id=ctx.run_id))
    return runs
