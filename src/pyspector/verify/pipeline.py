"""The scan -> verify -> fix pipeline behind ``pyspector scan --verify [--fix]``.

Purpose
    :func:`run_pipeline` is the single orchestration entry point the CLI (and the online controller)
    use after a scan.  It turns the scanner's issues into :class:`~pyspector.findings.model.
    FindingDescriptor` objects, optionally verifies them with the :class:`~pyspector.verify.engine.
    VerificationEngine` and, for every *verified* finding, proposes and proves a deterministic fix
    (:mod:`pyspector.fix`).  The result (:class:`PipelineResult`) feeds ``Reporter`` (JSON v2).

Flow
    1. ``findings.enrich.descriptors_from_issues`` (skipped when the caller passes ``descriptors``).
    2. Verification (``options.verify``): findings whose classification is not ``causal`` get that
       classification as their outcome (with the catalog reason) and **never touch a sandbox**; the
       causal ones go to the engine (optionally in batches so ``verify_budget_s`` can be enforced
       between engine calls; the first finding that reaches its sink extends it once to
       ``verify_extended_budget_s``).  A runtime that cannot be provided (local runtime outside a disposable
       environment, Docker unreachable) is detected up front: every causal finding becomes
       ``inconclusive`` with the explanation and :attr:`PipelineResult.infrastructure_errors` records it.
    3. Fixing (``options.fix``): for each finding whose verification is *really* verified
       (``VerificationResult.is_verified``), ``FixEngine.propose`` -> ``fix.proof.prove_fix`` with an
       :class:`EngineExploitRunner` (``engine.replay`` on tree copies, judged by the oracle *effect*)
       and a sandbox-backed command executor for the project's own tests.  No applicable operator ->
       ``FixEngine.no_safe_fix_result``.  Fixes are reported as unified diffs; **the scanned tree is
       never modified**.  With a private example store (``options.fix_examples``) the model-written fix
       proven before for the same finding on the same file bytes is tried first (strategy ``replay``,
       the same proof); the AI fix lane is shown bounded proven examples of similar findings.

Invariants
    * ``verified`` is only ever produced by the engine (``proof_errors()`` enforced there); the pipeline
      additionally re-checks ``is_verified()`` before it spends a fix attempt.
    * An exception from the engine, the fix engine or the proof is contained: it becomes an
      ``inconclusive`` verification / ``unproven`` fix with the reason and an infrastructure error entry,
      never a crash and never a security verdict.
    * Events (phase timing, attribution) go to an :class:`~pyspector.telemetry.EventLog`: stderr JSONL when
      ``PYSPECTOR_VERIFY_PROGRESS=1``, and/or ``events_file``.
    * Project tests run inside the isolation boundary: Docker (no network, read-only root, capabilities
      dropped, resource limits) for the Docker runtime, host processes only where the local runtime is
      allowed (disposable environment).

Python 3.9 compatible.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import FrozenSet, Any, Callable, Dict, Iterator, List, Optional, Sequence

from pyspector.findings.enrich import descriptors_from_issues
from pyspector.findings.model import FindingDescriptor
from pyspector.telemetry import EventLog
from pyspector.verify.models import VerificationResult
from pyspector.verify.options import VerifyOptions

#: Reasons (``StartError.reason``) that mean "the isolation runtime itself is unusable".
INFRASTRUCTURE_REASONS = ("not-disposable", "docker-unavailable")

PROGRESS_ENV = "PYSPECTOR_VERIFY_PROGRESS"


# --------------------------------------------------------------------------------------------
# options / result
# --------------------------------------------------------------------------------------------

@dataclass
class PipelineOptions:
    """Everything :func:`run_pipeline` reads.  ``verify=False`` makes the pipeline a descriptor pass."""

    verify: bool = True
    fix: bool = False
    verify_options: Optional[VerifyOptions] = None
    use_recipes: bool = True                    # stable recipes from the corpus (False = native only)
    corpus_dir: Optional[str] = None            # override of the corpus location
    recipes: Optional[Any] = None               # an explicit RecipeBook (tests / controller); wins over corpus_dir
    events: Optional[EventLog] = None           # an explicit log; otherwise built from events_file/progress
    events_file: Optional[str] = None
    progress: Optional[bool] = None             # None: PYSPECTOR_VERIFY_PROGRESS=1
    verify_budget_s: Optional[float] = None     # wall-clock budget of the whole verification phase
    verify_extended_budget_s: Optional[float] = None  # ... once an attempt reached its sink (None: no extension)
    skip_families: FrozenSet[str] = frozenset()  # causal families recorded but not exploited (online throughput)
    verify_batch_size: int = 25                 # causal findings per engine call when a budget is set
    fix_budget_s: Optional[float] = None        # wall-clock budget of the whole fix phase
    tests_timeout_s: float = 300.0              # project test run timeout (per run)
    fix_ai: Optional[Any] = None                # a fix.ai_fix.FixAdvisor: LLM candidates when no codemod is proven
    fix_ai_options: Optional[Any] = None        # fix.ai_fix.FixAIOptions (attempts, budgets)
    fix_examples: Optional[Any] = None          # fix.examples.FixExampleStore: PRIVATE replay of proven model fixes
    # --- seams (tests / controller); production leaves them None ---
    engine_factory: Optional[Callable[..., Any]] = None
    fix_engine: Optional[Any] = None
    test_runner: Optional[Any] = None           # a fix.tests_runner.TestRunnerProtocol
    runtime_check: Optional[Callable[[VerifyOptions], None]] = None
    janitor: Optional[Callable[[VerifyOptions], None]] = None   # stale-resource sweep; None: the real one when a real engine runs

    def __post_init__(self) -> None:
        if self.fix and not self.verify:
            raise ValueError("fixing requires verification (fix=True needs verify=True)")
        if self.verify_batch_size < 1:
            raise ValueError("verify_batch_size must be >= 1")
        for name in ("verify_budget_s", "verify_extended_budget_s", "fix_budget_s"):
            value = getattr(self, name)
            if value is not None and value <= 0:
                raise ValueError("%s must be > 0" % name)


@dataclass
class PipelineResult:
    descriptors: List[FindingDescriptor]
    verification: Dict[str, VerificationResult] = field(default_factory=dict)
    fixes: Dict[str, Any] = field(default_factory=dict)             # finding_id -> FixResult
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def infrastructure_errors(self) -> List[str]:
        return list(self.meta.get("infrastructure_errors") or [])

    @property
    def ok(self) -> bool:
        return not self.infrastructure_errors


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

class _PhaseBudget:
    """The verification phase's wall-clock budget: ``budget_s`` from ``started``, extended once to ``extended_s`` when
    a finding first reaches its sink (JSSpector's repository budget after sink or canary evidence; a route that merely
    answers extends nothing).  Without ``budget_s`` the phase is unbounded."""

    def __init__(self, started: float, budget_s: Optional[float], extended_s: Optional[float] = None) -> None:
        self.started = started
        self.budget_s = budget_s
        self.extended_s = extended_s if budget_s and extended_s and extended_s > budget_s else None
        self.extended = False
        self._lock = threading.Lock()         # the apps of one phase may be verified on several threads

    @property
    def total_s(self) -> Optional[float]:
        return self.extended_s if self.extended else self.budget_s

    def deadline(self) -> Optional[float]:
        return None if not self.total_s else self.started + float(self.total_s)

    def expired(self) -> bool:
        deadline = self.deadline()
        return deadline is not None and time.monotonic() >= deadline

    def extend(self) -> bool:
        """Grant the extended budget (once); True when it was granted now."""
        with self._lock:
            if self.extended_s is None or self.extended:
                return False
            self.extended = True
            return True


def scan_root_of(scan_path: "str | Path") -> Path:
    """The directory finding paths are relative to: the scan path, or its parent for a single file."""
    path = Path(scan_path)
    return (path if path.is_dir() else path.parent).resolve()


def build_event_log(events_file: Optional[str] = None, progress: Optional[bool] = None) -> EventLog:
    """An :class:`EventLog` writing JSONL to ``events_file`` and/or stderr (``PYSPECTOR_VERIFY_PROGRESS=1``)."""
    if progress is None:
        progress = os.environ.get(PROGRESS_ENV, "").strip() == "1"
    return EventLog(events_file, stream=sys.stderr if progress else None, component="pyspector.verify")


def load_recipe_book(use_recipes: bool = True, corpus_dir: Optional[str] = None) -> Optional[Any]:
    """The runtime :class:`~pyspector.evolve.corpus.RecipeBook` (stable recipes only), or ``None``.

    ``use_recipes=False`` disables recipes entirely; ``corpus_dir`` overrides the packaged corpus.  A
    corpus that cannot be loaded is not fatal: native strategies/operators remain (``None`` returned)."""
    if not use_recipes:
        return None
    try:
        from pyspector.evolve.corpus import RecipeBook, load_corpus

        return RecipeBook(load_corpus(corpus_dir) if corpus_dir else load_corpus())
    except Exception:  # noqa: BLE001 - recipes are an accelerator, never a requirement
        return None


def explain_start_error(reason: str, detail: str = "") -> str:
    """A user-facing explanation of a sandbox/runtime failure, with how to fix it."""
    if reason == "not-disposable":
        return (
            "the local runtime executes the scanned project's code directly on this machine, without "
            "isolation, so it is only allowed inside an already-disposable environment. Set "
            "PYSPECTOR_DISPOSABLE=1 (only in a throw-away VM, container or CI job) or run inside a "
            "container (/.dockerenv), or use --runtime docker."
        )
    if reason == "docker-unavailable":
        return (
            "no usable Docker daemon was found for the verification sandbox (%s). Install/start Docker "
            "and retry, or - only inside a throw-away VM/container - set PYSPECTOR_DISPOSABLE=1 and use "
            "--runtime local." % (detail or "docker unreachable")
        )
    return "%s%s" % (reason, (": " + detail) if detail else "")


def check_runtime(options: VerifyOptions) -> None:
    """Raise :class:`~pyspector.verify.sandbox.base.StartError` when the requested runtime is unusable.

    Same decision the engine makes (``select_sandbox``) but before any project copy is made, so the
    user gets one clear message instead of one inconclusive result per finding."""
    from pyspector.verify.sandbox import select_sandbox

    select_sandbox(options.runtime, allow_unsafe=options.allow_unsafe_local,
                   install_deps=options.install_deps, python=options.python, work_root=options.work_root)


def summarize(descriptors: Sequence[FindingDescriptor], verification: Dict[str, VerificationResult],
              fixes: Dict[str, Any]) -> Dict[str, Any]:
    """Counts per exploitation outcome (``verified``, ``not-reproduced`` ...), per fix outcome and totals."""
    outcomes: Dict[str, int] = {}
    for descriptor in descriptors:
        result = verification.get(descriptor.finding_id)
        if result is None:
            continue
        outcome = result.outcome
        if outcome == "verified" and result.proof_errors():
            outcome = "inconclusive"             # exactly what the report emits
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    fix_outcomes: Dict[str, int] = {}
    for fix in fixes.values():
        outcome = fix.outcome
        if outcome == "proven" and fix.proof_errors():
            outcome = "unproven"
        fix_outcomes[outcome] = fix_outcomes.get(outcome, 0) + 1
    summary: Dict[str, Any] = {"total": len(descriptors), "verified": outcomes.get("verified", 0)}
    summary["outcomes"] = dict(sorted(outcomes.items()))
    if fixes:
        summary["fixes"] = dict(sorted(fix_outcomes.items()))
        summary["fixes_proven"] = fix_outcomes.get("proven", 0)
    return summary


# --------------------------------------------------------------------------------------------
# fix-proof collaborators
# --------------------------------------------------------------------------------------------

class EngineExploitRunner:
    """Adapts :meth:`VerificationEngine.replay` to the :class:`pyspector.fix.proof.ExploitRunner` protocol.

    The replay instruments its *own* copy of the tree it is given, so a patched tree whose planned
    sink no longer exists (the typical effect of a fix) is replayed uninstrumented; the proof is judged
    by the oracle *effect* (``oracle_effect``: ``evaluate`` re-run with the sink-binding requirement
    waived), not by sink binding, so a fix that merely moves the dangerous call cannot look "blocked".
    The vulnerable-tree steps additionally require the effect bound to the planned sink
    (``ReplayOutcome.bound_effect``).  Controls come from the replay itself, and so do the bypass variants the
    proof asks for (``variants``: replayed in the same sandbox, after the plan)."""

    def __init__(self, engine: Any, cancelled: Optional[Callable[[], bool]] = None) -> None:
        self.engine = engine
        self.cancelled = cancelled

    @property
    def replays_variants(self) -> bool:
        """Whether ``run`` can replay the plan's bypass variants (the engine's ``replay`` takes ``variants``)."""
        return getattr(self.engine, "replays_variants", False) is True

    def copy_exclude(self, tree: Path, descriptor: FindingDescriptor) -> List[str]:
        """What the application's adapter leaves out of its sandbox copies of ``tree`` (the engine's
        ``copy_exclude``): the proof leaves it out of its own copies too, so they stay within its copy limit."""
        find = getattr(self.engine, "copy_exclude", None)
        if not callable(find):
            return []
        try:
            return [str(path) for path in (find(tree, descriptor) or [])]
        except Exception:
            return []

    def run(self, tree: Path, plan: Any, descriptor: FindingDescriptor, variants: Optional[Sequence[str]] = None
            ) -> Any:
        from pyspector.fix.proof import ReplayOutcome
        from pyspector.verify.sandbox.base import VerificationCancelled

        if self.cancelled is not None and self.cancelled():
            raise VerificationCancelled("fix proof budget exhausted")
        engine_options = getattr(self.engine, "options", None)
        previous_cancelled = getattr(engine_options, "cancelled", None)
        if engine_options is not None and self.cancelled is not None:
            engine_options.cancelled = self.cancelled
        try:
            if variants and self.replays_variants:
                outcome = self.engine.replay(tree, plan, descriptor, variants=list(variants))
            else:
                outcome = self.engine.replay(tree, plan, descriptor)
        finally:
            if engine_options is not None and self.cancelled is not None:
                engine_options.cancelled = previous_cancelled
        if outcome.error:
            return ReplayOutcome(effect_observed=False, error="%s: %s" % (outcome.error, outcome.result.reason))
        controls = list(getattr(outcome, "controls", None) or outcome.result.controls)
        effect = bool(getattr(outcome, "oracle_effect", outcome.effect_observed))
        return ReplayOutcome(effect_observed=effect, bound_effect=bool(outcome.effect_observed),
                             sink_observed=bool(getattr(outcome, "sink_observed", False)), controls=controls,
                             variants=list(getattr(outcome, "variants", None) or []))


#: The project's own requirement files rarely list the test runner; without it the project's tests would be
#: silently skipped.  Installed at image *build* time only (the test container itself has no network).
_PYTEST_INSTALL = ("python", "-m", "pip", "install", "--no-cache-dir", "pytest")


class DockerCommandExecutor:
    """Runs the project's test commands in a throw-away Docker container (no network, read-only root).

    Implements :class:`pyspector.fix.tests_runner.CommandExecutor`.  The image is the verification
    project image (``pyspector-verify:<hash>``: the scrubbed copy of the tree being tested plus its
    dependencies, built with network access at *build* time only); the container itself runs with
    ``--network none``, ``--read-only`` (plus the app's writable and seeded dirs), all capabilities dropped, the engine's CPU/memory/pids limits,
    a non-root user and a minimal explicit environment.  Containers are named ``pyspector-tests-<id>``
    and always removed."""

    def __init__(self, limits: Any = None, events: Optional[EventLog] = None, cli: Any = None,
                 work_root: Optional[str] = None,
                 cancelled: Optional[Callable[[], bool]] = None) -> None:
        from pyspector.verify.sandbox.limits import ResourceLimits
        from pyspector.verify.sandbox.network import DockerCLI

        self.limits = limits or ResourceLimits()
        self.events = events
        self.cli = cli or DockerCLI()
        self.work_root = work_root
        self.cancelled = cancelled

    def _check_cancelled(self) -> None:
        if self.cancelled is not None and self.cancelled():
            from pyspector.verify.sandbox.base import VerificationCancelled

            raise VerificationCancelled("verification cancelled during fix tests")

    @staticmethod
    def container_python(argv: Sequence[str]) -> List[str]:
        """``argv`` with a host interpreter path replaced by the image's ``python``."""
        out = list(argv)
        if out and re.match(r"^python(3(\.\d+)?)?(\.exe)?$", os.path.basename(out[0])):
            out[0] = "python"
        return out

    def _launch(self, tree: Path) -> Any:
        from pyspector.verify.sandbox.base import LaunchSpec

        try:
            from pyspector.verify.adapters.detect import detect_framework

            detected = detect_framework(tree)
            if detected is not None:
                from pyspector.verify.adapters.depinfer import augment_app_dependencies

                adapter, detection = detected
                app = adapter.discover(tree, detection)
                augment_app_dependencies(app, tree)
                from pyspector.verify.adapters.environment import apply_declared_environment

                apply_declared_environment(app, tree)       # the tests build on the runtime the project declares
                launch = app.launch
                # the test image needs the dependencies only; never start the app.  Every runtime field the app's
                # own image builds on stays: the declared base image with its packages and package tool, the system
                # packages and the runtime alternatives (a project that declares debian:12-slim plus python3:
                # without its packages the image had no interpreter, "python -c import sys did not complete")
                from dataclasses import replace as _replace

                # nor its setup: the build-time steps that seed the running app (Django's migrate into a sqlite
                # seed, the sandbox account) ran here without the app's environment, and every fix proof of one
                # project stopped at "a modified file does not compile" on that migrate; the tests make their own
                # database
                return _replace(launch, command=["python", "-c", "pass"], workdir=".", env={}, services=[],
                                install_commands=[list(c) for c in launch.install_commands] + [list(_PYTEST_INSTALL)],
                                requirements_files=list(launch.requirements_files),
                                setup_commands=[],
                                extra_files=dict(launch.extra_files), writable_dirs=list(launch.writable_dirs),
                                seeded_dirs=list(launch.seeded_dirs))
        except Exception:  # noqa: BLE001 - fall back to a bare interpreter image
            pass
        return LaunchSpec(command=["python", "-c", "pass"], install_commands=[list(_PYTEST_INSTALL)])

    def _image(self, work: Path, launch: Any, run_id: str, cancel_kw: Dict[str, Any]) -> Any:
        """The test image on the declared runtime; when the dependencies do not install there, or its base image
        cannot be pulled, on each runtime alternative the project declares, in order, as the app's own start does."""
        from dataclasses import replace as _replace

        from pyspector.verify.adapters.environment import runtime_choice
        from pyspector.verify.sandbox.base import StartError
        from pyspector.verify.sandbox.image import ensure_project_image

        alternatives = list(getattr(launch, "runtime_alternatives", None) or [])
        while True:
            try:
                return ensure_project_image(self.cli, work, launch, self.limits, run_id, self.events, **cancel_kw)
            except StartError as exc:
                if exc.reason not in ("dependency-install-failed", "build-failed") or not alternatives:
                    raise
                self._check_cancelled()
                launch = _replace(launch, runtime_alternatives=alternatives[1:], **runtime_choice(alternatives[0]))
                alternatives = alternatives[1:]

    def run(self, argv: Sequence[str], cwd: Path, env: Dict[str, str], timeout_s: float) -> Any:
        from pyspector.fix.tests_runner import ExecResult
        from pyspector.verify.sandbox.base import StartError
        from pyspector.verify.sandbox.copytree import safe_copy_project
        from pyspector.verify.sandbox.base import mountable, safe_relative
        from pyspector.verify.sandbox.image import APP_UID, seeded_dirs, write_launch_files
        from pyspector.verify.sandbox.network import DockerError, label_args, new_run_id, resource_name

        run_id = new_run_id()
        name = resource_name("tests", run_id)
        if self.events is not None:
            self.events.emit("pipeline.tests.container", run=run_id, container=name)
        work = Path(tempfile.mkdtemp(prefix="pyspector-testctx-", dir=self.work_root))
        try:
            self._check_cancelled()
            safe_copy_project(Path(cwd), work / "app", max_mb=self.limits.max_copy_mb)
            try:
                launch = self._launch(Path(cwd))
                # the files the launch generates (a Dockerfile that installs /app/pyspector_requirements.txt, which
                # the test context lacked)
                write_launch_files(work / "app", launch)
                self._check_cancelled()
                cancel_kw = {"cancelled": self.cancelled} if self.cancelled is not None else {}
                image = self._image(work, launch, run_id, cancel_kw)
            except StartError as exc:
                return ExecResult(None, "cannot build the test image: %s: %s" % (exc.reason, exc.detail))
            container_env = {"HOME": "/tmp", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                             "PYTHONPATH": "/app", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
                             "PYTHONUNBUFFERED": "1", "PYTHONNOUSERSITE": "1",
                             # the tree is read-only: compileall (the build step) writes its bytecode here
                             "PYTHONPYCACHEPREFIX": "/tmp/pyspector-pycache"}
            args = ["run", "--rm", "--name", name] + label_args("tests", run_id) + [
                "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m,mode=1777"] + [
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", str(int(self.limits.pids)),
                "--memory", "%dm" % int(self.limits.memory_mb), "--memory-swap", "%dm" % int(self.limits.memory_mb),
                "--cpus", "%g" % float(self.limits.cpus), "--user", "%d:%d" % (APP_UID, APP_UID), "--init",
                "--workdir", "/app"]
            for rel in seeded_dirs(launch):     # a per-container copy, removed with it (as for the app)
                args += ["--mount", "type=volume,dst=/app" + ("" if rel == "." else "/" + rel)]
            for d in launch.writable_dirs:
                rel = safe_relative(d)
                if rel != "." and mountable(rel):
                    args += ["--tmpfs", "/app/%s:rw,nosuid,nodev,size=64m,mode=0777,uid=%d,gid=%d"
                             % (rel, APP_UID, APP_UID)]
            for key in sorted(container_env):
                args += ["-e", "%s=%s" % (key, container_env[key])]
            args.append(image.tag)
            args += self.container_python(argv)
            try:
                cancel_kw = {"cancelled": self.cancelled} if self.cancelled is not None else {}
                res = self.cli.run(args, timeout=float(timeout_s) + 30.0, check=False, **cancel_kw)
            except DockerError as exc:
                self._remove(name)
                if exc.timed_out:
                    return ExecResult(None, "test run timed out after %ds" % timeout_s, timed_out=True)
                return ExecResult(None, "docker failed: %s" % exc)
            return ExecResult(res.returncode, (res.out + res.err)[-64 * 1024:])
        finally:
            self._remove(name)
            shutil.rmtree(work, ignore_errors=True)

    def _remove(self, name: str) -> None:
        try:
            self.cli.run(["rm", "-f", "--volumes", name], timeout=60, check=False)
        except Exception:  # noqa: BLE001 - best effort cleanup
            pass


#: Verification order by impact and observed online yield (lower first).  Remote code execution stays first.  SSRF
#: and path traversal precede SQL because recent online passes repeatedly proved those families while spending most
#: SQL attempts without a reproduced effect.  Redirects are cheap to prove and must not starve behind a repository's
#: many SQL candidates.  Creating a directory, formatting and log forging remain last.
_IMPACT = {
    "command-injection": 0, "code-injection": 0, "deserialization": 0, "ssti": 0, "dynamic-import": 0,
    "path-traversal": 1, "file-operation": 1, "ssrf": 1, "xss": 1, "xxe": 1,
    "open-redirect": 2,
    "sql-injection": 3, "orm-injection": 3, "dynamic-attribute": 3, "symlink": 3, "cookie-file": 3,
    "unsafe-format": 4, "log-injection": 4, "plaintext-password": 4, "redos": 4,
    "nosql-injection": 3, "jwt-forgery": 1, "zip-slip": 1, "unrestricted-upload": 1, "cross-origin-access": 2,
    "mass-assignment": 3,
}
_LOW_IMPACT_SINKS = re.compile(r"(^|\.)(mkdir|makedirs)$")


def impact_rank(descriptor: FindingDescriptor) -> int:
    """Where ``descriptor`` comes in the verification order (a file operation that only creates a directory
    ranks with the low-impact families)."""
    rank = _IMPACT.get(descriptor.family or "", 3)
    call = (descriptor.sink.call if descriptor.sink is not None else "") or ""
    if descriptor.family == "file-operation" and _LOW_IMPACT_SINKS.search(call):
        rank = 4
    return rank


# --------------------------------------------------------------------------------------------
# the pipeline
# --------------------------------------------------------------------------------------------

def run_pipeline(scan_path: "str | Path", issues: Sequence[Any], options: PipelineOptions,
                 descriptors: Optional[List[FindingDescriptor]] = None) -> PipelineResult:
    """Descriptors -> (verify) -> (fix) for the issues of one scan.  See the module docstring."""
    owned_log = options.events is None
    events = options.events if options.events is not None else build_event_log(options.events_file, options.progress)
    try:
        with _terminate_as_exit():
            return _run(scan_path, issues, options, descriptors, events)
    finally:
        if owned_log:
            events.close()


@contextlib.contextmanager
def _terminate_as_exit() -> Iterator[None]:
    """Turn SIGTERM/SIGHUP into ``SystemExit`` for the duration of a pipeline run so every ``finally`` (stop the
    app, remove containers, networks and temp dirs) runs when a CI timeout or ``kill`` ends the scan.  A handler
    installed by the caller (the online controller's graceful-stop handler) is never replaced."""
    import signal
    import threading

    if threading.current_thread() is not threading.main_thread():
        yield
        return
    previous: Dict[int, Any] = {}

    def handler(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            if signal.getsignal(sig) == signal.SIG_DFL:
                previous[sig] = signal.signal(sig, handler)
        except (ValueError, OSError):  # pragma: no cover - not allowed here
            pass
    try:
        yield
    finally:
        for sig, old in previous.items():
            try:
                signal.signal(sig, old)
            except (ValueError, OSError):  # pragma: no cover
                pass


def sweep_stale_resources(vopts: VerifyOptions, events: Optional[EventLog] = None) -> None:
    """Best-effort janitor run at the start of every verification: stale ``pyspector-*`` Docker resources and
    stale local per-run directories/apps left by a run that was killed hard.  Never raises."""
    try:
        from pyspector.verify.sandbox import cleanup_stale, sweep_stale_workdirs

        removed: Dict[str, Any] = {}
        if vopts.runtime != "local":
            try:
                removed["docker"] = cleanup_stale()
            except Exception:  # noqa: BLE001 - no Docker is fine
                pass
        removed["local"] = sweep_stale_workdirs(tmp_root=getattr(vopts, "work_root", None))
        if events is not None:
            events.emit("pipeline.janitor", removed=removed)
    except Exception:  # noqa: BLE001
        pass


def _run(scan_path: "str | Path", issues: Sequence[Any], options: PipelineOptions,
         descriptors: Optional[List[FindingDescriptor]], events: EventLog) -> PipelineResult:
    started = time.monotonic()
    root = scan_root_of(scan_path)
    vopts = options.verify_options if options.verify_options is not None else VerifyOptions.from_env()
    vopts = vopts.with_(events=events)
    meta: Dict[str, Any] = {
        "mode": vopts.mode, "runtime": vopts.runtime, "requested_runtime": vopts.runtime,
        "verified": bool(options.verify), "fix": bool(options.fix),
        "infrastructure_errors": [], "timing": {},
    }
    events.emit("pipeline.start", issues=len(issues), verify=options.verify, fix=options.fix,
                mode=vopts.mode, runtime=vopts.runtime)

    t0 = time.monotonic()
    with events.phase("pipeline.descriptors", issues=len(issues)):
        if descriptors is None:
            descriptors = descriptors_from_issues(list(issues), str(root))
    meta["timing"]["descriptors_s"] = round(time.monotonic() - t0, 6)
    result = PipelineResult(descriptors=list(descriptors), meta=meta)

    book = options.recipes if options.recipes is not None else (
        load_recipe_book(options.use_recipes, options.corpus_dir) if options.verify else None)
    if book is not None and getattr(book, "corpus", None) is not None:
        meta["recipes"] = {"enabled": True, "errors": len(getattr(book.corpus, "errors", None) or [])}
    else:
        meta["recipes"] = {"enabled": book is not None}

    if options.verify:
        t0 = time.monotonic()
        phase = _PhaseBudget(t0, options.verify_budget_s, options.verify_extended_budget_s)
        base_cancelled = vopts.cancelled
        base_signal = vopts.sink_signal
        verify_active = [True]

        def verify_cancelled() -> bool:
            if base_cancelled is not None and base_cancelled():
                return True
            return bool(verify_active[0] and phase.expired())

        def sink_signal(finding_id: str) -> None:
            # a finding reached its sink: the repository is worth the extended budget (once)
            if verify_active[0] and phase.extend():
                events.emit("pipeline.verify.budget_extended", finding=finding_id, budget_s=phase.budget_s,
                            extended_s=phase.extended_s, elapsed_s=round(time.monotonic() - t0, 3))
            if base_signal is not None:
                base_signal(finding_id)

        verify_vopts = vopts.with_(cancelled=verify_cancelled, sink_signal=sink_signal)
        if options.janitor is not None:
            options.janitor(verify_vopts)
        elif options.engine_factory is None:
            sweep_stale_resources(verify_vopts, events)
        engine = _make_engine(options, root, verify_vopts, book, events)
        try:
            _verify_phase(result, options, verify_vopts, engine, events, phase, base_cancelled)
        finally:
            verify_active[0] = False
        meta["timing"]["verify_s"] = round(time.monotonic() - t0, 6)
        if phase.budget_s:
            meta["verify_budget"] = {"budget_s": phase.budget_s, "extended_s": phase.extended_s,
                                     "extended": phase.extended}
        used = sorted({r.runtime for r in result.verification.values() if r.runtime})
        meta["runtimes_used"] = used
        if len(used) == 1:
            meta["runtime"] = used[0]
        if options.fix:
            t0 = time.monotonic()
            _fix_phase(result, options, verify_vopts, engine, book, root, events)
            meta["timing"]["fix_s"] = round(time.monotonic() - t0, 6)
    meta["summary"] = summarize(result.descriptors, result.verification, result.fixes)
    meta["timing"]["total_s"] = round(time.monotonic() - started, 6)
    events.emit("pipeline.end", summary=meta["summary"], infrastructure_errors=meta["infrastructure_errors"],
                duration_s=meta["timing"]["total_s"])
    return result


def _make_engine(options: PipelineOptions, root: Path, vopts: VerifyOptions, book: Optional[Any],
                 events: EventLog) -> Any:
    if options.engine_factory is not None:
        return options.engine_factory(root, vopts, book, events)
    from pyspector.verify.engine import VerificationEngine

    return VerificationEngine(root, vopts, recipes=book, events=events)


def _infra_error(result: PipelineResult, message: str, events: EventLog) -> None:
    result.meta["infrastructure_errors"].append(message)
    events.emit("pipeline.infrastructure_error", message=message)


def _verify_phase(result: PipelineResult, options: PipelineOptions, vopts: VerifyOptions, engine: Any,
                  events: EventLog, phase: _PhaseBudget,
                  base_cancelled: Optional[Callable[[], bool]]) -> None:
    from pyspector.verify.sandbox.base import StartError, VerificationCancelled

    causal: List[FindingDescriptor] = []
    for descriptor in result.descriptors:
        if descriptor.classification == "causal":
            causal.append(descriptor)
            continue
        # classification gating: never touches a sandbox
        result.verification[descriptor.finding_id] = VerificationResult(
            finding_id=descriptor.finding_id, outcome=descriptor.classification,
            reason=descriptor.classification_reason or "classified %s by the rule catalog" % descriptor.classification,
            verifier=descriptor.verifier)
    if options.skip_families:
        kept = []
        for descriptor in causal:
            if (descriptor.family or "") in options.skip_families:
                result.verification[descriptor.finding_id] = VerificationResult(
                    finding_id=descriptor.finding_id, outcome="skipped", verifier=descriptor.verifier,
                    reason="family %r is not exploited in this run (rarely exploitable over HTTP; "
                           "--verify-all-families includes it)" % descriptor.family)
            else:
                kept.append(descriptor)
        causal = kept
    events.emit("pipeline.classified", causal=len(causal), other=len(result.descriptors) - len(causal))
    if not causal:
        return
    # the highest-impact findings first: when the phase budget runs out it is the low-impact ones that wait
    causal.sort(key=impact_rank)

    def fail_all(reason: str, message: str) -> None:
        _infra_error(result, message, events)
        for descriptor in causal:
            result.verification.setdefault(descriptor.finding_id, VerificationResult(
                finding_id=descriptor.finding_id, outcome="inconclusive", reason=reason,
                verifier=descriptor.verifier, framework=descriptor.normalized_framework))

    check = options.runtime_check if options.runtime_check is not None else check_runtime
    try:
        check(vopts)
    except VerificationCancelled:
        raise
    except StartError as exc:
        fail_all("%s: %s" % (exc.reason, explain_start_error(exc.reason, exc.detail)),
                 "verification runtime unavailable: " + explain_start_error(exc.reason, exc.detail))
        return
    except Exception as exc:  # noqa: BLE001
        fail_all("runtime check failed: %s" % exc, "verification runtime check failed: %s: %s" % (type(exc).__name__, exc))
        return

    batch_size = options.verify_batch_size if phase.budget_s else max(len(causal), 1)
    pool = getattr(engine, "instrument_pool", None)
    if pool is not None and len(causal) > batch_size:
        # every batch instruments the sinks of all the findings: each app's image is built once, not once per batch
        try:
            pool(causal)
        except VerificationCancelled:
            if (base_cancelled is not None and base_cancelled()) or not phase.expired():
                raise
            for descriptor in causal:
                result.verification.setdefault(descriptor.finding_id, VerificationResult(
                    finding_id=descriptor.finding_id, outcome="skipped", verifier=descriptor.verifier,
                    reason="the verification phase budget (%gs) was exhausted before this finding was completed"
                           % phase.total_s))
            return

    def exhaust(from_index: int) -> None:
        for descriptor in causal[from_index:]:
            result.verification.setdefault(descriptor.finding_id, VerificationResult(
                finding_id=descriptor.finding_id, outcome="skipped", verifier=descriptor.verifier,
                reason="the verification phase budget (%gs) was exhausted before this finding was completed"
                       % phase.total_s))
        events.emit("pipeline.verify.budget_exhausted", remaining=len(causal) - from_index, budget_s=phase.total_s,
                    extended=phase.extended)

    for start in range(0, len(causal), batch_size):
        batch = causal[start:start + batch_size]
        if phase.expired():
            exhaust(start)
            break
        try:
            partial = engine.verify(batch)
        except VerificationCancelled:
            if base_cancelled is not None and base_cancelled():
                raise
            if not phase.expired():
                raise
            exhaust(start)
            break
        except StartError as exc:
            message = explain_start_error(exc.reason, exc.detail)
            _infra_error(result, "verification infrastructure failed: " + message, events)
            for descriptor in batch:
                result.verification.setdefault(descriptor.finding_id, VerificationResult(
                    finding_id=descriptor.finding_id, outcome="inconclusive", verifier=descriptor.verifier,
                    reason="%s: %s" % (exc.reason, message)))
            continue
        except Exception as exc:  # noqa: BLE001 - contain engine crashes
            _infra_error(result, "verification engine crashed: %s: %s" % (type(exc).__name__, exc), events)
            for descriptor in batch:
                result.verification.setdefault(descriptor.finding_id, VerificationResult(
                    finding_id=descriptor.finding_id, outcome="inconclusive", verifier=descriptor.verifier,
                    reason="verification engine error: %s: %s" % (type(exc).__name__, exc)))
            continue
        for descriptor in batch:
            got = partial.get(descriptor.finding_id)
            if got is None:
                got = VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive",
                                         reason="the verification engine returned no result for this finding",
                                         verifier=descriptor.verifier)
            result.verification[descriptor.finding_id] = got
    # engine results whose reason names an unusable runtime are infrastructure failures too
    for descriptor in causal:
        got = result.verification.get(descriptor.finding_id)
        if got is not None and got.outcome == "inconclusive" and any(
                got.reason.startswith(r) for r in INFRASTRUCTURE_REASONS):
            code, _, detail = got.reason.partition(": ")
            message = "verification runtime unavailable: " + explain_start_error(code, detail)
            if message not in result.meta["infrastructure_errors"]:
                _infra_error(result, message, events)


def _tests_runner(options: PipelineOptions, vopts: VerifyOptions, runtime: Optional[str], events: EventLog) -> Any:
    if options.test_runner is not None:
        return options.test_runner
    from pyspector.fix.tests_runner import HostExecutor, TestsRunner

    if runtime == "docker":
        return TestsRunner(DockerCommandExecutor(vopts.limits, events, work_root=vopts.work_root,
                                                 cancelled=vopts.cancelled), python="python",
                           timeout_s=options.tests_timeout_s)
    from pyspector.verify.sandbox.local import host_python

    return TestsRunner(HostExecutor(allow_host=vopts.allow_unsafe_local), python=vopts.python or host_python(),
                       timeout_s=options.tests_timeout_s)


def finding_app_dir(engine: Any, descriptor: FindingDescriptor) -> str:
    """The repository-relative directory of the application that serves ``descriptor`` ("" for the root), as the
    engine resolved it to verify (and replay) the finding; "" when it cannot tell."""
    detect = getattr(engine, "_detect", None)
    if detect is None:
        return ""
    try:
        detected = detect(descriptor)
    except Exception:  # noqa: BLE001 - scoping is best effort; the repository root is always a valid scope
        return ""
    if not detected:
        return ""
    app_dir = str(getattr(detected[1], "app_dir", "") or "").replace("\\", "/").strip("/")
    if app_dir in ("", ".") or app_dir.startswith("..") or "/../" in "/%s/" % app_dir:
        return ""
    return app_dir


class _AppScopedTests:
    """Run the project's tests in the finding's own application directory.

    A repository of several applications (a monorepo, a set of labs) is verified per application, but its root
    may hold another project entirely: the root's build/tests say nothing about a patch to one sub-application
    and can fail for unrelated reasons.  When every modified file lies inside the finding's application
    directory, the tests (and the test image) are those of that directory, with the paths made relative to it;
    otherwise the repository root is used as before.  The vulnerable-tree baseline (no modified files) follows
    the scope of the patched run."""

    def __init__(self, runner: Any, app_dir: str) -> None:
        self.runner = runner
        self.app_dir = app_dir.strip("/")
        self._scoped = bool(self.app_dir)

    @staticmethod
    def _norm(path: str) -> str:
        path = path.replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        return path

    def _inside(self, path: str) -> bool:
        return self._norm(path).startswith(self.app_dir + "/")

    def run(self, tree: Path, modified_files: Sequence[str]) -> Any:
        if not self.app_dir:
            return self.runner.run(tree, modified_files)
        if modified_files:
            self._scoped = all(self._inside(f) for f in modified_files)
        scoped_tree = Path(tree) / self.app_dir
        if not self._scoped or not scoped_tree.is_dir():
            return self.runner.run(tree, modified_files)
        prefix = len(self.app_dir) + 1
        return self.runner.run(scoped_tree, [self._norm(f)[prefix:] for f in modified_files])


class _BaselineTestsCache:
    """Reuse one completed vulnerable-tree test result while proving candidates for one finding."""

    def __init__(self, runner: Any) -> None:
        self.runner = runner
        self._baseline: Optional[Any] = None

    def run(self, tree: Path, modified_files: Sequence[str]) -> Any:
        if not modified_files and self._baseline is not None:
            return self._baseline
        outcome = self.runner.run(tree, modified_files)
        if (not modified_files and not getattr(outcome, "timed_out", False)
                and not getattr(outcome, "inconclusive", False)):
            self._baseline = outcome
        return outcome


def same_source_siblings(descriptors: Sequence[FindingDescriptor], descriptor: FindingDescriptor
                         ) -> List[FindingDescriptor]:
    """The other findings of ``descriptor``'s family whose sinks are in its file and receive the same request value
    (the same source expression at the same place).  The request reaches them through other branches, so a fix that
    guards only the reproduced sink leaves the others open: one app sent one submitted URL to one of four fetches
    chosen by the text of the URL, and only the generic one was reproduced."""
    source = descriptor.source
    if source is None or source.location is None:
        return []
    key = (source.expression, source.name, source.location.file, source.location.line, source.location.col)
    siblings: List[FindingDescriptor] = []
    for other in descriptors:
        if (other.finding_id == descriptor.finding_id or other.family != descriptor.family
                or other.file_path != descriptor.file_path):
            continue
        theirs = other.source
        if theirs is not None and theirs.location is not None and key == (
                theirs.expression, theirs.name, theirs.location.file, theirs.location.line, theirs.location.col):
            siblings.append(other)
    return siblings


def _fix_phase(result: PipelineResult, options: PipelineOptions, vopts: VerifyOptions, engine: Any,
               book: Optional[Any], root: Path, events: EventLog) -> None:
    from pyspector.fix.engine import FixEngine, FixProposal, combine_proposals
    from pyspector.fix.models import FixResult
    from pyspector.fix.operators.base import NoSafeFix
    from pyspector.fix.proof import prove_fix
    from pyspector.verify.sandbox.base import VerificationCancelled

    fix_engine = options.fix_engine if options.fix_engine is not None else FixEngine(events=events)
    deadline = (time.monotonic() + options.fix_budget_s) if options.fix_budget_s else None
    base_cancelled = vopts.cancelled
    verified = [
        descriptor for descriptor in result.descriptors
        if (result.verification.get(descriptor.finding_id) is not None
            and result.verification[descriptor.finding_id].outcome == "verified"
            and result.verification[descriptor.finding_id].is_verified())
    ]
    proposals: Dict[str, Any] = {}

    def deterministic_proposal(descriptor: FindingDescriptor, verification: VerificationResult) -> Any:
        if descriptor.finding_id not in proposals:
            proposals[descriptor.finding_id] = fix_engine.propose(root, descriptor, verification, book)
        return proposals[descriptor.finding_id]

    for index, descriptor in enumerate(verified):
        verification = result.verification[descriptor.finding_id]
        fid = descriptor.finding_id
        if deadline is not None and time.monotonic() >= deadline:
            result.fixes[fid] = FixResult(
                finding_id=fid, outcome="not-attempted",
                reason="the fix phase budget (%gs) was exhausted before this finding was attempted" % options.fix_budget_s)
            continue
        finding_deadline = deadline
        allocation: Dict[str, Any] = {"remaining_findings": len(verified) - index}
        if deadline is not None:
            remaining = max(0.0, deadline - time.monotonic())
            finding_deadline = min(deadline, time.monotonic() + remaining / (len(verified) - index))
            allocation["budget_s"] = round(max(0.0, finding_deadline - time.monotonic()), 6)
            allocation["global_remaining_s"] = round(remaining, 6)

        def cancelled() -> bool:
            if base_cancelled is not None and base_cancelled():
                return True
            return finding_deadline is not None and time.monotonic() >= finding_deadline

        local_vopts = vopts.with_(cancelled=cancelled)
        runner = EngineExploitRunner(engine, cancelled=cancelled)
        tests = _BaselineTestsCache(_AppScopedTests(_tests_runner(options, local_vopts, verification.runtime, events),
                                                    finding_app_dir(engine, descriptor)))
        replayed: Optional[Any] = None
        if options.fix_examples is not None:
            try:
                replayed = _replay_example(options, root, descriptor, verification, runner, tests, events, cancelled)
            except VerificationCancelled:
                if base_cancelled is not None and base_cancelled():
                    raise
                if finding_deadline is None or time.monotonic() < finding_deadline:
                    raise
            except Exception as exc:  # noqa: BLE001 - a replay is an accelerator: the ordinary search still runs
                events.emit("fix.replay.error", finding_id=fid, error="%s: %s" % (type(exc).__name__, exc))
            if replayed is not None and replayed.is_proven():
                result.fixes[fid] = replayed
                continue
        with events.phase("pipeline.fix", finding_id=fid, **allocation) as extra:
            try:
                proposal = deterministic_proposal(descriptor, verification)
                companions: List[FixProposal] = []
                if isinstance(proposal, FixProposal) and descriptor.family == "ssrf":
                    # the same request value reaches sibling sinks of this file through other branches: a fix that
                    # guards only the reproduced one leaves the request a way around it
                    for other in same_source_siblings(result.descriptors, descriptor):
                        try:
                            candidate = deterministic_proposal(other, result.verification.get(other.finding_id))
                        except Exception as exc:  # a broken sibling fixer must not discard this finding's result
                            events.emit("fix.bundle.sibling_error", finding_id=fid,
                                        sibling_finding_id=other.finding_id,
                                        error="%s: %s" % (type(exc).__name__, exc))
                            continue
                        if isinstance(candidate, FixProposal):
                            companions.append(candidate)
                    if companions:
                        try:
                            bundle = combine_proposals(root, fid, [proposal] + companions)
                        except NoSafeFix as exc:
                            events.emit("fix.bundle.refused", finding_id=fid, reason=exc.reason,
                                        proposals=1 + len(companions))
                        else:
                            events.emit("fix.bundle.proposed", finding_id=fid, files=bundle.files,
                                        proposals=1 + len(companions), finding_ids=bundle.params["finding_ids"])
                            proposal = bundle
                if cancelled():
                    raise VerificationCancelled("fix proof budget exhausted")
                refusal: Optional[str] = None
                if isinstance(proposal, NoSafeFix):
                    fix = FixEngine.no_safe_fix_result(descriptor, proposal)
                    refusal = proposal.reason
                else:
                    fix = prove_fix(root, descriptor, verification, proposal, runner, tests, events=events,
                                    cancelled=cancelled)
                blocked_by_sibling = (
                    descriptor.family == "ssrf"
                    and isinstance(proposal, FixProposal)
                    and not fix.is_proven()
                    and any(step.name == "exploit-blocked" and not step.passed
                            and step.data.get("sink_observed") is False for step in fix.steps)
                )
                if blocked_by_sibling and not cancelled():
                    siblings: List[FixProposal] = []
                    for other in verified:
                        if other.family != descriptor.family:
                            continue
                        try:
                            candidate = deterministic_proposal(
                                other, result.verification[other.finding_id])
                        except Exception as exc:  # a broken sibling fixer must not discard this finding's result
                            events.emit("fix.bundle.sibling_error", finding_id=fid,
                                        sibling_finding_id=other.finding_id,
                                        error="%s: %s" % (type(exc).__name__, exc))
                            continue
                        if isinstance(candidate, FixProposal):
                            siblings.append(candidate)
                    known = {s.finding_id for s in siblings}
                    siblings.extend(c for c in companions if c.finding_id not in known)
                    if len(siblings) > 1:
                        try:
                            bundle = combine_proposals(root, fid, siblings)
                        except NoSafeFix as exc:
                            events.emit("fix.bundle.refused", finding_id=fid, reason=exc.reason,
                                        proposals=len(siblings))
                        else:
                            events.emit("fix.bundle.proposed", finding_id=fid, files=bundle.files,
                                        proposals=len(siblings), finding_ids=bundle.params["finding_ids"])
                            fix = prove_fix(root, descriptor, verification, bundle, runner, tests, events=events,
                                            cancelled=cancelled)
                if options.fix_ai is not None and not fix.is_proven():
                    fix = _ai_fix(options, local_vopts, root, descriptor, verification, fix, refusal, runner, tests,
                                  events, finding_deadline, book=book, replayed=replayed)
            except VerificationCancelled:
                if base_cancelled is not None and base_cancelled():
                    raise
                if finding_deadline is None or time.monotonic() < finding_deadline:
                    raise
                fix = FixResult(finding_id=fid, outcome="unproven",
                                reason="the per-finding fix budget was exhausted during proof")
                events.emit("fix.proof.cancelled", finding_id=fid, reason=fix.reason)
            except Exception as exc:  # noqa: BLE001 - never crash the report
                _infra_error(result, "fix of %s failed: %s: %s" % (fid, type(exc).__name__, exc), events)
                fix = FixResult(finding_id=fid, outcome="unproven",
                                reason="fix engine error: %s: %s" % (type(exc).__name__, exc))
            extra["outcome"] = fix.outcome
        result.fixes[fid] = fix


def retry_peer_rejected_fixes(scan_path: "str | Path", result: PipelineResult, options: PipelineOptions,
                              peer_reviews: Dict[str, Any]) -> int:
    """Try a different AI fix for every proven patch that the adversarial peer review rejected.

    The initial proof establishes that a patch blocks the recorded exploit, but the reviewer can still find a
    contract regression or a bypass outside that one replay.  Feed that review back as untrusted failure evidence,
    seed the search with the rejected diff, and run the complete proof sandwich again.  The caller reviews the new
    report once more before publication.  Returns the number of replaced fixes.
    """
    retry = {
        finding_id: review for finding_id, review in peer_reviews.items()
        if isinstance(review, dict) and review.get("decision") == "retry_fix"
    }
    if not retry or options.fix_ai is None:
        return 0
    owned_log = options.events is None
    events = options.events if options.events is not None else build_event_log(options.events_file, options.progress)
    root = scan_root_of(scan_path)
    vopts = options.verify_options if options.verify_options is not None else VerifyOptions.from_env()
    vopts = vopts.with_(events=events)
    book = options.recipes if options.recipes is not None else load_recipe_book(options.use_recipes,
                                                                                options.corpus_dir)
    engine = _make_engine(options, root, vopts, book, events)
    deadline = (time.monotonic() + options.fix_budget_s) if options.fix_budget_s else None
    base_cancelled = vopts.cancelled
    descriptors = {descriptor.finding_id: descriptor for descriptor in result.descriptors}
    replaced = 0
    started = time.monotonic()
    try:
        for index, (finding_id, review) in enumerate(retry.items()):
            descriptor = descriptors.get(finding_id)
            verification = result.verification.get(finding_id)
            previous = result.fixes.get(finding_id)
            if (descriptor is None or verification is None or not verification.is_verified()
                    or previous is None or not previous.is_proven()):
                continue

            finding_deadline = deadline
            if deadline is not None:
                remaining = max(0.0, deadline - time.monotonic())
                finding_deadline = min(
                    deadline,
                    time.monotonic() + remaining / max(1, len(retry) - index),
                )

            def cancelled() -> bool:
                if base_cancelled is not None and base_cancelled():
                    return True
                return finding_deadline is not None and time.monotonic() >= finding_deadline

            if cancelled():
                break
            local_vopts = vopts.with_(cancelled=cancelled)
            runner = EngineExploitRunner(engine, cancelled=cancelled)
            tests = _BaselineTestsCache(_AppScopedTests(
                _tests_runner(options, local_vopts, verification.runtime, events), finding_app_dir(engine, descriptor)))
            rejected = copy.deepcopy(previous)
            feedback = json.dumps(review, sort_keys=True, separators=(",", ":"))
            with events.phase("pipeline.fix.peer_retry", finding_id=finding_id) as extra:
                candidate = _ai_fix(options, local_vopts, root, descriptor, verification, rejected, None,
                                    runner, tests, events, finding_deadline, review_feedback=feedback, book=book)
                if candidate is not rejected and candidate.is_proven():
                    candidate.ai["peer_review_retry"] = True
                    result.fixes[finding_id] = candidate
                    replaced += 1
                else:
                    previous.ai["peer_review_retry"] = dict(rejected.ai)
                extra["replaced"] = result.fixes.get(finding_id) is candidate
    finally:
        elapsed = round(time.monotonic() - started, 6)
        timing = result.meta.setdefault("timing", {})
        timing["fix_retry_s"] = round(float(timing.get("fix_retry_s", 0.0) or 0.0) + elapsed, 6)
        timing["fix_s"] = round(float(timing.get("fix_s", 0.0) or 0.0) + elapsed, 6)
        result.meta["summary"] = summarize(result.descriptors, result.verification, result.fixes)
        if owned_log:
            events.close()
    return replaced


def _replay_example(options: PipelineOptions, root: Path, descriptor: FindingDescriptor,
                    verification: VerificationResult, runner: Any, tests: Any, events: EventLog,
                    cancelled: Callable[[], bool]) -> Optional[Any]:
    """The model-written fix the private store (``options.fix_examples``) holds for this finding on these exact file
    bytes, validated like a model candidate and proved by the complete sandwich again (strategy ``replay``); ``None``
    when there is none.  A replay that no longer applies or fails its proof is an unproven result (the AI fix lane is
    told about it as a rejected candidate)."""
    from pyspector.fix.ai_fix import FixAIRequest, make_proposal, read_target
    from pyspector.fix.examples import STRATEGY_REPLAY, sha256_hex
    from pyspector.fix.models import FixResult
    from pyspector.fix.operators.base import NoSafeFix
    from pyspector.fix.proof import prove_fix

    try:
        rel, raw, text = read_target(root, descriptor)
        found = options.fix_examples.lookup(descriptor.finding_id, descriptor.family, rel, raw)
    except (NoSafeFix, OSError):
        return None
    if found is None:
        return None
    example, new_text = found
    info = {"replay": {"lane": example.lane, "reviewed": example.reviewed, "diff_sha256": sha256_hex(example.diff)}}
    with events.phase("pipeline.fix.replay", finding_id=descriptor.finding_id) as extra:
        request = FixAIRequest(descriptor=descriptor, verification=verification, file=rel, original=text,
                               supplied=text, excerpt=None, rejected=[], lane=STRATEGY_REPLAY)
        try:
            # the stored diff carries a byte order mark the decoded text does not: make_proposal puts it back
            proposal = make_proposal(root, request, new_text[1:] if new_text.startswith("\ufeff") else new_text,
                                     STRATEGY_REPLAY, raw)
        except NoSafeFix as exc:
            fix = FixResult(finding_id=descriptor.finding_id, outcome="unproven", operator=STRATEGY_REPLAY,
                            reason="the recorded fix is no longer a valid candidate: %s" % exc.reason,
                            file=rel, files=[rel], diff=example.diff)
        else:
            fix = prove_fix(root, descriptor, verification, proposal, runner, tests, events=events,
                            cancelled=cancelled)
        fix.ai = info
        extra["outcome"] = fix.outcome
    return fix


def _ai_fix(options: PipelineOptions, vopts: VerifyOptions, root: Path, descriptor: FindingDescriptor,
            verification: VerificationResult, previous: Any, refusal: Optional[str], runner: Any,
            tests: Any, events: EventLog, deadline: Optional[float], review_feedback: Optional[str] = None,
            book: Optional[Any] = None, replayed: Optional[Any] = None) -> Any:
    """The AI fix lane (see :mod:`pyspector.fix.ai_fix`): the proven LLM fix, or ``previous`` with the
    lanes recorded in ``previous.ai``.  The prompt carries bounded proven examples of similar findings (``book``'s
    guidance fix recipes and ``options.fix_examples``); a ``replayed`` example that failed is a rejected candidate.
    A proven fix an allowlisted operator would have produced is recorded as ``ai["recognized"]``."""
    import dataclasses

    from pyspector.fix.ai_fix import (FixAIOptions, FixAttempt, read_target, recognize_operator, search,
                                      seed_rejections, unprovable)
    from pyspector.fix.examples import STRATEGY_REPLAY, prompt_examples
    from pyspector.fix.operators.base import NoSafeFix
    from pyspector.fix.proof import prove_fix

    why = unprovable(previous)
    if why:
        previous.ai = {"skipped": why}
        return previous
    ai_options = options.fix_ai_options or FixAIOptions()
    if deadline is not None:
        left = max(0.0, deadline - time.monotonic())
        primary_cap = ai_options.budget_s if ai_options.attempts > 0 else 0.0
        orchestrated_cap = ai_options.orchestrated_budget_s if ai_options.orchestrated_attempts > 0 else 0.0
        configured = primary_cap + orchestrated_cap
        primary = left * primary_cap / configured if configured else 0.0
        orchestrated = max(0.0, left - primary)
        ai_options = dataclasses.replace(
            ai_options,
            budget_s=min(primary_cap, primary),
            orchestrated_budget_s=min(orchestrated_cap, orchestrated),
        )
    def prove(proposal: Any) -> Any:
        return prove_fix(root, descriptor, verification, proposal, runner, tests, events=events,
                         cancelled=vopts.cancelled)

    seed = seed_rejections(None if refusal is not None else previous, refusal)
    if replayed is not None and not replayed.is_proven():
        seed.insert(0, FixAttempt(STRATEGY_REPLAY, "the fix proven before for this file: %s"
                                  % (replayed.reason or replayed.outcome), replayed.diff or None))
    try:
        original: Optional[bytes] = read_target(root, descriptor)[1]
    except (NoSafeFix, OSError):
        original = None
    examples = prompt_examples(descriptor, book=book, store=options.fix_examples, original=original)
    lane_budgets = {"primary_budget_s": round(ai_options.budget_s, 6),
                    "orchestrated_budget_s": round(ai_options.orchestrated_budget_s, 6)}
    with events.phase("pipeline.fix.ai", finding_id=descriptor.finding_id, examples=len(examples),
                      **lane_budgets) as extra:
        out = search(root, descriptor, verification, options.fix_ai, prove, seed, ai_options,
                     review_feedback=review_feedback, absolute_deadline=deadline, examples=examples)
        extra["attempts"] = out.info.get("attempts", 0)
        extra["winning_lane"] = out.info.get("winning_lane")
        extra["stopped"] = out.info.get("stopped")
    info = dict(out.info)
    info["rejected"] = [a.to_dict() for a in out.rejected]
    if examples:
        info["examples"] = {"corpus": sum(1 for e in examples if e.source == "corpus"),
                            "run": sum(1 for e in examples if e.source == "run")}
    if out.result is not None and out.result.is_proven():
        recognized = recognize_operator(root, descriptor, verification, out.proposal) if out.proposal else None
        if recognized is not None:
            info["recognized"] = recognized
            events.emit("fix.ai.recognized", finding_id=descriptor.finding_id, operator=recognized["operator"])
        out.result.ai = info
        return out.result
    previous.ai = info
    return previous


__all__ = [
    "DockerCommandExecutor", "EngineExploitRunner", "PipelineOptions", "PipelineResult", "build_event_log",
    "check_runtime", "explain_start_error", "load_recipe_book", "retry_peer_rejected_fixes", "run_pipeline",
    "scan_root_of", "summarize",
]
