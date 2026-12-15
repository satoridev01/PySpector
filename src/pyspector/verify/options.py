"""Options of the runtime verification engine (``pyspector scan --verify ...``).

Purpose
    :class:`VerifyOptions` is the single configuration object the :class:`~pyspector.verify.engine.
    VerificationEngine`, the family verifiers and the replay path read.  It can be built directly,
    from CLI-style keyword arguments (:meth:`VerifyOptions.from_cli`) or from the environment
    (:meth:`VerifyOptions.from_env`).

Invariants
    * Precedence is explicit argument > environment variable > built-in default; an explicit ``None``
      counts as "not given".
    * Every numeric value is validated on construction (positive, integers where integral); invalid
      values raise :class:`VerifyOptionsError` (a ``ValueError``) - never silently clamped.
    * ``mode`` is ``'strict'`` (default; only a complete causal proof may be ``verified``) or
      ``'lenient'`` (identical proof requirements, but a failed *legitimate* control - normal use that
      the app rejects - is recorded instead of blocking the verdict; the negative control and the sink
      binding are never relaxed).
    * ``runtime='local'`` is accepted by the options but the sandbox still refuses it outside a
      disposable environment unless ``allow_unsafe_local`` is set (tests only; never reachable from
      the CLI parser).
    * Environment variables (all optional): ``PYSPECTOR_VERIFY_MODE``, ``PYSPECTOR_VERIFY_RUNTIME``,
      ``PYSPECTOR_VERIFY_TIMEOUT`` (seconds per finding), ``PYSPECTOR_VERIFY_CANDIDATE_HARD_TIMEOUT`` (seconds per
      finding with no sink signal), ``PYSPECTOR_VERIFY_BUILD_TIMEOUT``,
      ``PYSPECTOR_VERIFY_START_TIMEOUT``, ``PYSPECTOR_VERIFY_REQUEST_TIMEOUT``,
      ``PYSPECTOR_VERIFY_ORACLE_WAIT``, ``PYSPECTOR_VERIFY_CONCURRENCY``,
      ``PYSPECTOR_VERIFY_MAX_ATTEMPTS``, ``PYSPECTOR_VERIFY_ALLOW_INCOMPLETE``,
      ``PYSPECTOR_VERIFY_KEEP_ARTIFACTS``, ``PYSPECTOR_VERIFY_SEED``, ``PYSPECTOR_VERIFY_INSTALL_DEPS``.
    * The time budgets of a finding (``exploit_timeout_s``, ``ai_attempt_timeout_s``, ``candidate_hard_timeout_s``)
      count from when its app is ready to serve it; :mod:`pyspector.verify.budget` says how a sink signal extends them.

Python 3.9 compatible.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Mapping, Optional

from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify.budget import DEFAULT_CANDIDATE_HARD_TIMEOUT_S
from pyspector.verify.recipes_runtime import RecipeBook
from pyspector.verify.sandbox.limits import ResourceLimits

MODES = ("strict", "lenient")
RUNTIMES = ("auto", "docker", "local")

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off", "")


class VerifyOptionsError(ValueError):
    """An option value is unusable."""


def _parse_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise VerifyOptionsError("%s must be a boolean, got %r" % (name, value))


def _parse_number(value: Any, name: str, *, integer: bool = False, minimum: float = 0.0) -> float:
    if isinstance(value, bool):
        raise VerifyOptionsError("%s must be a number, got %r" % (name, value))
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise VerifyOptionsError("%s must be a number, got %r" % (name, value))
    if number != number or number in (float("inf"), float("-inf")):
        raise VerifyOptionsError("%s must be finite, got %r" % (name, value))
    if integer and number != int(number):
        raise VerifyOptionsError("%s must be an integer, got %r" % (name, value))
    if number <= minimum:
        raise VerifyOptionsError("%s must be > %s, got %r" % (name, minimum, value))
    return int(number) if integer else number


@dataclass
class VerifyOptions:
    """Configuration of one verification run.  See the module docstring for the invariants."""

    mode: str = "strict"                       # 'strict' | 'lenient'
    runtime: str = "auto"                      # 'auto' | 'docker' | 'local'
    max_attempts: int = 4                      # exploit plans tried per finding (recipe + native)
    exploit_timeout_s: float = 120.0           # wall-clock budget per finding for the exploit phase (from app ready)
    candidate_hard_timeout_s: float = DEFAULT_CANDIDATE_HARD_TIMEOUT_S  # no plan/AI lane past this, no sink signal
    oracle_wait_s: float = 3.0                 # longest wait for a delayed effect after a request
    concurrency: int = 1                       # applications verified in parallel
    recipes: Optional[RecipeBook] = None       # exploit-recipe book (None = native strategies only)
    allow_incomplete: bool = False             # keep going when a planned sink cannot be instrumented
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    keep_artifacts: bool = False               # keep the instrumented copy / probe dir after the run
    events: EventLog = field(default_factory=NullEventLog)
    allow_unsafe_local: bool = False           # local runtime outside a disposable env (tests only)
    seed: Optional[int] = None                 # deterministic canaries (tests / reproducible runs)
    use_candidate_recipes: bool = False        # trusted evolution runs may use 'candidate' recipes
    install_deps: bool = True                  # local runtime: create a venv and install requirements
    python: Optional[str] = None               # local runtime: interpreter for the app
    work_root: Optional[str] = None            # parent directory for temp copies / sandbox work dirs
    clock_slack_s: float = 2.0                 # tolerated host/sandbox clock offset when binding events
    exploit_ai: Optional[Any] = None           # AI exploit lanes (verify.ai_exploit.ExploitAdvisor; None = off)
    ai_attempt_timeout_s: float = 120.0        # wall-clock budget for the plans of one AI lane
    cancelled: Optional[Callable[[], bool]] = None  # online controller cancellation, never serialized
    sink_signal: Optional[Callable[[str], None]] = None  # told a finding's id at its first sink signal; not serialized

    def __post_init__(self) -> None:
        self.validate()

    # -- validation -------------------------------------------------------------------------
    def validate(self) -> None:
        if self.mode not in MODES:
            raise VerifyOptionsError("mode must be one of %s, got %r" % (", ".join(MODES), self.mode))
        if self.runtime not in RUNTIMES:
            raise VerifyOptionsError("runtime must be one of %s, got %r" % (", ".join(RUNTIMES), self.runtime))
        self.max_attempts = int(_parse_number(self.max_attempts, "max_attempts", integer=True))
        self.concurrency = int(_parse_number(self.concurrency, "concurrency", integer=True))
        self.exploit_timeout_s = float(_parse_number(self.exploit_timeout_s, "exploit_timeout_s"))
        self.candidate_hard_timeout_s = float(_parse_number(self.candidate_hard_timeout_s, "candidate_hard_timeout_s"))
        self.oracle_wait_s = float(_parse_number(self.oracle_wait_s, "oracle_wait_s"))
        self.clock_slack_s = float(_parse_number(self.clock_slack_s, "clock_slack_s", minimum=-1.0))
        self.ai_attempt_timeout_s = float(_parse_number(self.ai_attempt_timeout_s, "ai_attempt_timeout_s"))
        if self.exploit_ai is not None and not (callable(getattr(self.exploit_ai, "advise", None))
                                                and callable(getattr(self.exploit_ai, "lane_enabled", None))):
            raise VerifyOptionsError("exploit_ai must provide advise() and lane_enabled()")
        if self.cancelled is not None and not callable(self.cancelled):
            raise VerifyOptionsError("cancelled must be callable")
        if self.sink_signal is not None and not callable(self.sink_signal):
            raise VerifyOptionsError("sink_signal must be callable")
        if self.seed is not None:
            try:
                self.seed = int(self.seed)
            except (TypeError, ValueError):
                raise VerifyOptionsError("seed must be an integer, got %r" % (self.seed,))
        if not isinstance(self.limits, ResourceLimits):
            raise VerifyOptionsError("limits must be a ResourceLimits instance")

    # -- derived views ----------------------------------------------------------------------
    @property
    def strict(self) -> bool:
        return self.mode == "strict"

    @property
    def build_timeout_s(self) -> int:
        return int(self.limits.build_timeout_s)

    @property
    def start_timeout_s(self) -> int:
        return int(self.limits.start_timeout_s)

    @property
    def request_timeout_s(self) -> int:
        return int(self.limits.request_timeout_s)

    def with_(self, **changes: Any) -> "VerifyOptions":
        """A validated copy with ``changes`` applied."""
        return replace(self, **changes)

    def to_dict(self) -> Dict[str, Any]:
        """JSON-compatible summary for reports and event logs (never includes the recipe book)."""
        return {
            "mode": self.mode,
            "runtime": self.runtime,
            "max_attempts": self.max_attempts,
            "exploit_timeout_s": self.exploit_timeout_s,
            "candidate_hard_timeout_s": self.candidate_hard_timeout_s,
            "oracle_wait_s": self.oracle_wait_s,
            "concurrency": self.concurrency,
            "recipes": self.recipes is not None,
            "allow_incomplete": self.allow_incomplete,
            "keep_artifacts": self.keep_artifacts,
            "seed": self.seed,
            "limits": self.limits.to_dict(),
            "exploit_ai": (self.exploit_ai.describe() if callable(getattr(self.exploit_ai, "describe", None))
                           else self.exploit_ai is not None),
        }

    # -- construction ---------------------------------------------------------------------
    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, **overrides: Any) -> "VerifyOptions":
        """Defaults from ``PYSPECTOR_VERIFY_*`` environment variables, then ``overrides``."""
        return cls.from_cli(env=env, **overrides)

    @classmethod
    def from_cli(cls, *, env: Optional[Mapping[str, str]] = None, **kwargs: Any) -> "VerifyOptions":
        """Build options from CLI-style keyword arguments.

        Accepted keys (``None`` means "not given" and falls through to the environment/default):
        every :class:`VerifyOptions` field name, plus the CLI spellings ``verify`` (the ``--verify``
        mode, ``'strict'``/``'lenient'``), ``local`` (``--local`` -> ``runtime='local'``),
        ``verify_timeout`` (``--verify-timeout`` -> ``exploit_timeout_s``), ``verify_candidate_hard_timeout``
        (``--verify-candidate-hard-timeout`` -> ``candidate_hard_timeout_s``), ``verify_concurrency``
        (``--verify-concurrency``), ``no_recipes`` (``--no-recipes`` -> recipes ``None``),
        ``build_timeout`` / ``start_timeout`` / ``request_timeout`` and ``docker_cpus`` /
        ``docker_memory`` / ``pids_limit`` (resource limits).  Unknown keys raise ``TypeError``.
        """
        environ = os.environ if env is None else env
        data = {k: v for k, v in kwargs.items() if v is not None}
        values: Dict[str, Any] = {}

        def pick(field_name: str, env_name: str, *aliases: str) -> Optional[Any]:
            found = [data.pop(key) for key in (field_name,) + aliases if key in data]
            if found:
                return found[0]
            raw_env = environ.get(env_name) if env_name else None
            return raw_env if raw_env not in (None, "") else None

        mode = pick("mode", "PYSPECTOR_VERIFY_MODE", "verify")
        if isinstance(mode, str):
            mode = mode.strip().lower()
        if mode is not None:
            values["mode"] = mode
        local = data.pop("local", None)
        runtime = pick("runtime", "PYSPECTOR_VERIFY_RUNTIME")
        if local and runtime is None:
            runtime = "local"
        if runtime is not None:
            values["runtime"] = str(runtime).strip().lower()
        for key, env_name, aliases, kind in (
            ("max_attempts", "PYSPECTOR_VERIFY_MAX_ATTEMPTS", (), "int"),
            ("exploit_timeout_s", "PYSPECTOR_VERIFY_TIMEOUT", ("verify_timeout", "timeout"), "float"),
            ("candidate_hard_timeout_s", "PYSPECTOR_VERIFY_CANDIDATE_HARD_TIMEOUT",
             ("verify_candidate_hard_timeout",), "float"),
            ("oracle_wait_s", "PYSPECTOR_VERIFY_ORACLE_WAIT", (), "float"),
            ("concurrency", "PYSPECTOR_VERIFY_CONCURRENCY", ("verify_concurrency",), "int"),
            ("seed", "PYSPECTOR_VERIFY_SEED", (), "int"),
        ):
            raw = pick(key, env_name, *aliases)
            if raw is None:
                continue
            number = _parse_number(raw, key, integer=(kind == "int"), minimum=-1.0 if key == "seed" else 0.0)
            values[key] = int(number) if kind == "int" else float(number)
        for key, env_name in (
            ("allow_incomplete", "PYSPECTOR_VERIFY_ALLOW_INCOMPLETE"),
            ("keep_artifacts", "PYSPECTOR_VERIFY_KEEP_ARTIFACTS"),
            ("install_deps", "PYSPECTOR_VERIFY_INSTALL_DEPS"),
        ):
            raw = pick(key, env_name)
            if raw is not None:
                values[key] = _parse_bool(raw, key)
        for key in ("allow_unsafe_local", "use_candidate_recipes"):
            if key in data:
                values[key] = _parse_bool(data.pop(key), key)
        for key in ("python", "work_root"):
            if key in data:
                values[key] = str(data.pop(key))
        if "clock_slack_s" in data:
            values["clock_slack_s"] = data.pop("clock_slack_s")
        if "ai_attempt_timeout_s" in data:
            values["ai_attempt_timeout_s"] = data.pop("ai_attempt_timeout_s")
        for key in ("events", "recipes", "exploit_ai", "cancelled", "sink_signal"):
            if key in data:
                values[key] = data.pop(key)
        if data.pop("no_recipes", False):
            values["recipes"] = None

        # resource limits: explicit limits object, then individual CLI spellings / environment
        limits = data.pop("limits", None)
        limit_changes: Dict[str, Any] = {}
        for key, env_name, aliases, integer in (
            ("build_timeout_s", "PYSPECTOR_VERIFY_BUILD_TIMEOUT", ("build_timeout",), True),
            ("start_timeout_s", "PYSPECTOR_VERIFY_START_TIMEOUT", ("start_timeout",), True),
            ("request_timeout_s", "PYSPECTOR_VERIFY_REQUEST_TIMEOUT", ("request_timeout",), True),
            ("cpus", "", ("docker_cpus",), False),
            ("memory_mb", "", ("docker_memory",), True),
            ("pids", "", ("pids_limit",), True),
        ):
            raw = pick(key, env_name, *aliases)
            if raw is None:
                continue
            limit_changes[key] = _parse_number(raw, key, integer=integer)
        if limits is not None or limit_changes:
            base = limits if limits is not None else ResourceLimits()
            if not isinstance(base, ResourceLimits):
                raise VerifyOptionsError("limits must be a ResourceLimits instance")
            try:
                values["limits"] = replace(base, **limit_changes) if limit_changes else base
            except ValueError as exc:
                raise VerifyOptionsError(str(exc))
        if data:
            raise TypeError("unknown verify options: %s" % ", ".join(sorted(data)))
        return cls(**values)
