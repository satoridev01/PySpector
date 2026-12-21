"""The runtime verification engine (ARCHITECTURE 5.1): adapter -> sandbox -> plan -> oracle -> verdict.

Purpose
    :class:`VerificationEngine` turns a list of :class:`~pyspector.findings.model.FindingDescriptor`
    into a :class:`~pyspector.verify.models.VerificationResult` per finding id.  It is the only place
    that wires together the rule catalog's classification, a :class:`~pyspector.verify.adapters.base.
    FrameworkAdapter`, a :mod:`pyspector.verify.sandbox` sandbox, the LibCST instrumentation of
    :mod:`pyspector.verify.instrument`, a :class:`~pyspector.verify.families.base.FamilyVerifier` and the
    exploit-recipe runtime of :mod:`pyspector.verify.recipes_runtime`.

Algorithm (one call to :meth:`verify`)
    1. **Classify**: a finding whose :attr:`FindingDescriptor.classification` is not ``'causal'`` gets
       that outcome directly (``static-only``/``unsupported-framework``), never touching a sandbox.
    2. **Discover**: causal findings are grouped by the application that serves them (adapter +
       ``app_dir``); detection failure downgrades every finding of that group to
       ``unsupported-framework``.  A database the sandbox cannot provide skips the whole group
       (``inconclusive``/``skipped``, ``needs-external-database``).
    3. **Resolve + select**: per finding, :meth:`FrameworkAdapter.resolve_route` (``None`` ->
       ``skipped``/``no-route``) and :func:`~pyspector.verify.families.base.verifier_for` (``None`` ->
       ``skipped``/``no-verifier``).
    4. **Build**: one instrumented copy of the project per app (every planned sink of every finding of
       that app, in one pass), one sandbox ``prepare``/``start``.
    5. **Plan**: native strategies plus (bounded, allowlisted) recipe-hinted ones, merged by
       :mod:`pyspector.verify.planning`.
    6. **Attempt**: for each plan - setup requests, mark the probe window, the malicious request, poll
       the oracle, bind the sink observation to *this* request, then controls.  The first plan whose
       oracle, sink binding and controls all pass completes the proof; others are recorded as attempts.
       The finding's :class:`~pyspector.verify.budget.ExploitClock` starts when its app is ready to serve it
       and refuses the plans its time budgets no longer allow (the first sink signal extends them once).
    7. **Verdict**: :meth:`~pyspector.verify.models.VerificationResult.proof_errors` is the single
       enforcement point - any error downgrades ``verified`` to ``inconclusive``.  No plan reproducing
       the effect (but the app ran and every plan was tried) is ``not-reproduced``; plans a time budget
       refused make it ``skipped``, with the budget named.
    8. Every sandbox/probe resource is released in ``finally``, whatever the outcome.

Invariants
    * HTTP 4xx/5xx alone is never evidence; only ``FamilyVerifier.evaluate`` (oracle + sink binding)
      decides ``effect_observed``.
    * Canary tokens are minted per plan from a per-app :class:`CanaryFactory` and never reused across
      plans/findings; any token minted after the app started is pushed live via
      :func:`~pyspector.verify.instrument.prepare.add_canaries` before it can appear in a request.
    * In ``strict`` mode only a complete proof can be ``verified``; in ``lenient`` mode a failing
      *legitimate* control is recorded but does not by itself block ``verified`` (the negative control
      and the sink binding are never relaxed).
    * ``replay`` re-executes one stored plan (with freshly re-minted canaries bound to the new sandbox)
      against another tree - used by the fix proof sandwich; it never mutates the original.  Asked for
      ``variants``, it also replays, in the same sandbox, the other spellings of the plan's request value its
      family derives (``FamilyVerifier.bypass_variants``), each with its own canaries and judged by the same oracle.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import hashlib
import http.client
import re
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace as _dc_replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from pyspector.findings.model import FindingDescriptor
from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify import callbacks
from pyspector.verify.budget import EXPLOIT, NO_SIGNAL, ExploitClock
from pyspector.verify.families.base import (
    EvalContext, EvalOutcome, FamilyVerifier, PlanContext, isolated_container, verifier_for)
from pyspector.verify.instrument.events import exec_call, observation_for
from pyspector.verify.instrument.prepare import InstrumentResult, add_canaries, prepare_probe
from pyspector.verify.models import (
    ALL_VARIANTS,
    AttemptRecord,
    RequestSpec,
    ControlResult,
    ControlSpec,
    ExploitPlan,
    OracleEvidence,
    ProbeObservation,
    RecipeAttribution,
    Reproduction,
    VariantResult,
    VerificationResult,
)
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.options import VerifyOptions
from pyspector.verify.planning import (
    StrategyBudget,
    assign_plan_ids,
    merge_plans,
    rebind_plan,
    sink_target_for,
    strategy_name,
    usable_hints,
)
from pyspector.verify.recipes_runtime import (
    OperatorContext,
    OperatorRefused,
    RecipeBook,
    RecipeOutcome,
    RequestRecipe,
    UnknownOperatorError,
    apply_hint,
    set_data_input,
)
from pyspector.verify.adapters.environment import (
    apply_declared_environment,
    apply_declared_init,
    describe_alternative,
    runtime_choice,
)
from pyspector.verify.seed_accounts import apply_seeded_accounts
from pyspector.verify.adapters.depinfer import (
    UNINFERRED_LAUNCH_ATTR,
    augment_app_dependencies,
    dist_for_missing_module,
    missing_module_name,
    with_install,
)
from pyspector.verify.sandbox import select_sandbox
from pyspector.verify.sandbox.base import LaunchSpec, PreparedApp, RunningApp, StartError, VerificationCancelled
from pyspector.verify.adapters._socketio import socket_refusal
from pyspector.verify.carriers import carrier_refusal
from pyspector.verify.sandbox.copytree import safe_copy_project
from pyspector.verify.services import add_services, attach_services, postgres_objects_for_failure, services_for_failure
from pyspector.verify.session import (Session, apply as apply_session, capture, created_id, csrf_token,
                                     host_refused, is_auth_challenge, login_steps, missing_header, origin_refused,
                                     with_csrf)
from pyspector.verify.start_remedies import project_module_missing, remedy, with_runtime_dirs

if TYPE_CHECKING:  # pragma: no cover
    from pyspector.verify.adapters.base import AppModel, Detection, FrameworkAdapter, RouteSpec

_POLL_INTERVAL_S = 0.05
_POC_OUTPUT_LIMIT = 16_000
_SENSITIVE_RESPONSE_HEADERS = frozenset({"set-cookie", "proxy-authenticate", "www-authenticate"})


#: Oracle kinds whose evidence binds the effect to the planned call without a canary in its argument: a distinctive
#: system file read (fixed pathname, two missing-file controls), and an archive member written outside its directory,
#: which the archive-escape oracle only counts when the audit hook saw it opened inside the extraction call itself.
SELF_BINDING_ORACLES = ("distinctive-system", "archive-escape")


def _binding_token(plan: ExploitPlan, token: Optional[str]) -> Optional[str]:
    """The token a sink event must carry to be this request's observation.  An archive's extraction call carries none
    in its arguments (the upload is behind the archive object): its event is bound by the request's time window, and
    the archive-escape oracle binds the effect itself, through the audit events inside that call carrying the token."""
    return None if plan.oracle.kind == "archive-escape" else token


def _bound_effect(plan: ExploitPlan, outcome: Any, observation: Optional[ProbeObservation]) -> bool:
    """Whether this response effect is tied to the planned sink.

    Most proofs carry a fresh canary into the sink.  A JSSpector-compatible ``/etc/shadow`` or
    ``/etc/passwd`` read instead uses distinctive response content plus two missing-file controls;
    its fixed pathname is deliberately not presented as a random canary.
    """
    return bool(outcome.effect_observed and observation is not None and observation.matched_planned_sink
                and (observation.carries_canary or plan.oracle.kind in SELF_BINDING_ORACLES))


def _http_transcript(response: Any, limit: int = _POC_OUTPUT_LIMIT) -> Tuple[str, str, int]:
    """Return a bounded curl-like transcript without authentication response headers."""
    error = str(getattr(response, "error", "") or "")
    status = int(getattr(response, "status", 0) or 0)
    if error or not status:
        return "", error or "no HTTP response", 1
    reason = http.client.responses.get(status, "")
    lines = ["HTTP/1.1 %d%s" % (status, " " + reason if reason else "")]
    pairs = list(getattr(response, "header_list", None) or [])
    if not pairs:
        pairs = sorted((str(k), str(v)) for k, v in (getattr(response, "headers", {}) or {}).items())
    for name, value in pairs:
        if str(name).casefold() not in _SENSITIVE_RESPONSE_HEADERS:
            lines.append("%s: %s" % (name, value))
    body = response.text() if hasattr(response, "text") else ""
    transcript = "\r\n".join(lines) + "\r\n\r\n" + body
    raw = transcript.encode("utf-8", "replace")
    if len(raw) > limit:
        transcript = raw[:limit].decode("utf-8", "ignore") + "\n[output truncated by PySpector]"
    return transcript, "", 0
#: Start retries per launch that add the distribution of a ``No module named 'x'`` failure.
MAX_DEPENDENCY_RETRIES = 5
#: Restarts of one app that remedy what its requests met while it served a finding's attempts: a directory it could
#: not write (``Read-only file system``: 34 repositories of run43-30d in two and a half days, after a start that wrote
#: nothing) or a table of its own that does not exist (40 repositories in a day, 27 of them at sign-in).
MAX_RUNTIME_REMEDIES = 2
#: The words of the failure alone: around them, a sign-in transcript ("POST /users/ -> 401: Could not validate
#: credentials; ...") would call for another remedy first.
_READ_ONLY_LINE = re.compile(r"Read-only file system: '[^'\n]+'")
_MISSING_TABLE_LINE = re.compile(r"no such table: \w+|relation \"[^\"\n]+\" does not exist|Table '[^'\n]+' doesn't exist")
#: The start remedies a request's failure may call for: the directory made writable, the schema initialised.
_RUNTIME_REMEDIES = ("writable-dir", "scratch-dir", "init-db", "migrate-schema")


def runtime_remedy(launch: LaunchSpec, result: "VerificationResult", logs: str,
                     root: Optional[Path]) -> Optional[Tuple[LaunchSpec, str]]:
    """``(launch, note)`` remedying what the app met while serving ``result``'s attempts (their responses, then the
    app's log), as the start remedies do for a start that fails on it: each directory it could not write made
    writable, its schema initialised when a table of its own did not exist (the project's ``init_db()``, or its Alembic
    migrations); ``None`` when it met neither, or the remedy is in place already."""
    texts = [a.body_excerpt + "\n" + a.detail for a in result.attempts] + [logs or ""]
    lines: List[str] = []
    for pattern in (_READ_ONLY_LINE, _MISSING_TABLE_LINE):
        for text in texts:
            for match in pattern.finditer(text):
                if match.group(0) not in lines:
                    lines.append(match.group(0))
    new, notes = launch, []
    for line in lines:
        # every directory the requests met (an export directory, then the uploads beside it) and the schema: one
        # restart for all
        found = remedy(new, line, root=root)
        if found is not None and found[1] in _RUNTIME_REMEDIES:
            new = found[0]
            notes.append(found[1])
    made = [d for d in list(new.seeded_dirs) + list(new.writable_dirs) + list(new.scratch_dirs)
            if d not in list(launch.seeded_dirs) + list(launch.writable_dirs) + list(launch.scratch_dirs)]
    said = []
    if made:
        said.append("requests make the app write %s; made it writable" % ", ".join(made))
    if "init-db" in notes or "migrate-schema" in notes:
        said.append("requests met a table of the app's own that does not exist; initialised its schema")
    if not said:
        return None
    return new, "verify: " + "; ".join(said)
#: Start failures that no other launch or extra dependency can fix.
_FATAL_START_REASONS = frozenset({"docker-unavailable", "not-disposable", "needs-external-database", "copy-failed"})
_DEFAULT_LEGIT_STATUSES = tuple(range(200, 400))


@dataclass
class ReplayOutcome:
    """Result of re-running one stored :class:`ExploitPlan` against another tree (the fix proof)."""

    finding_id: str
    plan_id: str
    outcome: str                           # VerificationResult.OUTCOMES value actually reached
    effect_observed: bool
    result: VerificationResult
    error: Optional[str] = None
    #: The oracle's raw verdict, independent of sink binding: True when the planned effect happened on
    #: the replay tree even if it was NOT produced through the planned (instrumented) sink - what the
    #: fix proof must judge a patched tree by (a fix that moves the sink must not look "blocked").
    oracle_effect: bool = False
    sink_observed: bool = False
    #: Controls evaluated on the replay tree (also when the exploit itself did not reproduce).
    controls: List[ControlResult] = field(default_factory=list)
    #: The bypass variants replayed with the plan (only when ``replay`` was asked for them).
    variants: List[VariantResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id, "plan_id": self.plan_id, "outcome": self.outcome,
            "effect_observed": self.effect_observed, "result": self.result.to_dict(), "error": self.error,
            "oracle_effect": self.oracle_effect, "sink_observed": self.sink_observed,
            "controls": [c.to_dict() for c in self.controls], "variants": [v.to_dict() for v in self.variants],
        }


@dataclass
class _AppGroup:
    key: Tuple[str, ...]
    adapter: "FrameworkAdapter"
    detection: "Detection"
    app: "AppModel"
    descriptors: List[FindingDescriptor] = field(default_factory=list)


def _start_failure_reason(adapter: Optional["FrameworkAdapter"], app: Optional["AppModel"], exc: StartError) -> str:
    """A finding's reason when its app did not start: the failure, what stopped it in a sentence when the adapter
    reads that from the framework's log, then the log."""
    summary = None
    if adapter is not None and app is not None:
        try:
            summary = adapter.start_failure_summary(app, exc.detail or "")
        except Exception:  # noqa: BLE001 - the log alone still says it
            summary = None
    return "%s: %s%s" % (exc.reason, summary + "\n" if summary else "", exc.detail)


def _plan_tokens(plan: ExploitPlan) -> List[str]:
    """The canary tokens of ``plan`` and of its controls: a request value carrying one is a payload."""
    params = getattr(getattr(plan, "oracle", None), "params", None) or {}
    tokens = [str(t) for t in params.get("tokens") or [] if t]
    for control in (params.get("controls") or {}).values():
        if isinstance(control, dict):
            tokens.extend(str(t) for t in control.get("tokens") or [] if t)
    return tokens


def _session_over_placeholders(spec: RequestSpec, session: Session, tokens: Sequence[str]) -> Dict[str, Set[str]]:
    """The session's credentials in place of the benign values ``spec`` filled the same cookies and headers with: a
    route whose dependency reads the session cookie itself (``request.cookies.get("admin_session")``) has it
    planned as a required input, filled with ``sample``, and a request's own values win over a session's - so the
    signed-in sandbox sent ``sample`` and the app answered 401.  A value carrying one of ``tokens`` is the payload
    and stays, and without tokens nothing tells a payload from a placeholder: the request's own values win then, as
    always; returns the names replaced."""
    replaced: Dict[str, Set[str]] = {"cookies": set(), "headers": set()}
    if not tokens:
        return replaced
    for name, value in session.cookies.items():
        current = (spec.cookies or {}).get(name)
        if current is not None and current != value and not any(t in str(current) for t in tokens):
            spec.cookies[name] = value
            replaced["cookies"].add(name)
    for name, value in session.headers.items():
        if name.lower() in ("host", "origin", "referer"):
            continue
        key = next((k for k in spec.headers if k.lower() == name.lower()), None)
        if key is not None and spec.headers[key] != value and not any(t in str(spec.headers[key]) for t in tokens):
            spec.headers[key] = value
            replaced["headers"].add(name)
    return replaced


def _keep_sign_in(running: Any, kept: Optional[Tuple[Session, List[RequestSpec]]]) -> None:
    """Remember on ``running`` the session its sandbox account signed in and the steps that minted it (``None``
    forgets it); an app object that takes no attribute keeps signing in for each plan."""
    try:
        running.sandbox_sign_in = kept
    except AttributeError:
        pass


def _signed_in(session: Optional[Session]) -> bool:
    """Whether ``session`` carries a login: a cookie, or a header other than the app's own address (``Host``,
    ``Origin``, ``Referer``, sent to pass a host or same-origin check), the custom ``X-*`` an app's clients send and
    the session id an MCP server hands every client at ``initialize`` (no credential: anyone gets one)."""
    if not session:
        return False
    return bool(session.cookies or [k for k in session.headers
                                    if k.lower() not in ("host", "origin", "referer", "mcp-session-id")
                                    and not k.lower().startswith("x-")])


def _own_page(step: RequestSpec, running: Any) -> Session:
    """Host, Origin and Referer of the app's own localhost address: the step's Host when it has one, else the port the
    app is served on."""
    host = next((v for k, v in step.headers.items() if k.lower() == "host"), None)
    if not host:
        try:
            port = urlsplit(str(running.base_url)).port or 8000
        except Exception:  # noqa: BLE001 - a running app without a base URL serves the default port
            port = 8000
        host = "localhost:%d" % port
    return Session(headers={"Host": host, "Origin": "http://" + host, "Referer": "http://%s/" % host})


_APP_EXCEPTION = re.compile(r"^(?:[A-Za-z_]\w*\.)*[A-Z]\w*(?:Error|Exception)\b[^\n]*$", re.M)


def _app_exception(running: Any) -> str:
    """The last exception the app logged (``sqlite3.OperationalError: no such table: users``): why a sign-in step
    answered 5xx, for the next improvement to act on."""
    try:
        logs = running.logs() or ""
    except Exception:  # noqa: BLE001 - the log is a hint, never a reason to fail the sign-in
        return ""
    found = _APP_EXCEPTION.findall(logs[-64 * 1024:])
    return found[-1].strip()[:160] if found else ""


class VerificationEngine:
    """Verify findings of one project.  See the module docstring for the algorithm."""

    #: ``replay`` takes ``variants`` (the fix proof's bypass variants, see ``FamilyVerifier.bypass_variants``).
    replays_variants = True

    def __init__(
        self,
        project_root: "str | Path",
        options: Optional[VerifyOptions] = None,
        *,
        recipes: Optional[RecipeBook] = None,
        events: Optional[EventLog] = None,
        adapters: Optional[Sequence["FrameworkAdapter"]] = None,
        resolver: Optional[Any] = None,
    ) -> None:
        """``adapters``/``resolver`` let tests substitute framework detection without the real adapter
        registry (``resolver(descriptor) -> Optional[(adapter, detection)]`` takes precedence; with
        neither given, :func:`pyspector.verify.adapters.detect.detect_framework` is used)."""
        self.project_root = Path(project_root).resolve()
        self.options = options or VerifyOptions()
        self.recipes = recipes if recipes is not None else self.options.recipes
        self.events = events or self.options.events or NullEventLog()
        self._adapters = list(adapters) if adapters is not None else None
        self._resolver = resolver
        self._app_cache: Dict[Tuple[str, ...], Tuple["FrameworkAdapter", "Detection", "AppModel"]] = {}
        self._detections: Optional[List[Any]] = None
        self._start_failures: Dict[Tuple[str, ...], StartError] = {}
        #: per app, the findings whose sinks every verification of the app instruments (``instrument_pool``)
        self._instrument_pool: Dict[Tuple[str, ...], List[FindingDescriptor]] = {}

    def instrument_pool(self, descriptors: Sequence[FindingDescriptor]) -> None:
        """Have each app instrument the sinks of all of ``descriptors`` (the findings a pipeline verifies in batches),
        not only those of the batch at hand.  The instrumented copy, and with it the app's image, is then the same
        for every batch: it is built once and reused, instead of rebuilt for each batch."""
        groups: Dict[Tuple[str, str], _AppGroup] = {}
        for descriptor in descriptors:
            self._check_cancelled()
            self._classify_and_group(descriptor, groups)      # a finding it refuses simply adds no sink
        self._instrument_pool = {key: list(group.descriptors) for key, group in groups.items()}

    def _check_cancelled(self) -> None:
        if self.options.cancelled is not None and self.options.cancelled():
            raise VerificationCancelled("verification cancelled")

    def _sink_signal(self, finding_id: str) -> None:
        """Tell ``options.sink_signal`` (the pipeline's phase budget) that a finding first reached its sink."""
        listener = self.options.sink_signal
        if listener is None:
            return
        try:
            listener(finding_id)
        except Exception:  # noqa: BLE001 - a listener never fails the finding
            pass

    # ------------------------------------------------------------------------------------
    # detection
    # ------------------------------------------------------------------------------------

    def _detect(self, descriptor: FindingDescriptor) -> Optional[Tuple["FrameworkAdapter", "Detection"]]:
        if self._resolver is not None:
            return self._resolver(descriptor)
        if self._adapters is not None:
            best: Optional[Tuple["FrameworkAdapter", "Detection"]] = None
            for adapter in self._adapters:
                detected = adapter.detect(self.project_root)
                if detected is not None and (best is None or detected.confidence > best[1].confidence):
                    best = (adapter, detected)
            return best
        try:
            from pyspector.verify.adapters.detect import detect_all, rank_detections
        except ImportError:
            return None
        # every adapter walks the project to detect its apps: once per project (a repository with a hundred
        # causal findings spent minutes re-detecting per finding); only the ranking depends on the finding
        if self._detections is None:
            self._detections = detect_all(self.project_root)
        ranked = rank_detections(list(self._detections), descriptor)
        finding_file = (getattr(descriptor, "file_path", None) or getattr(getattr(getattr(descriptor, "sink", None),
                        "location", None), "file", None) or "").replace("\\", "/")
        for adapter, detection in ranked:
            # an app under a test / fixture / sample directory (a deliberately vulnerable demo app of a scanner's
            # test suite) only stands for findings inside that same directory
            app_dir = (detection.app_dir or ".").strip("/")
            if _TEST_DIR.search("/" + app_dir + "/") and not ("/" + finding_file).find("/" + app_dir + "/") >= 0:
                continue
            return adapter, detection
        return None

    def _attach_services(self, app: "AppModel", root: Path) -> None:
        """Databases and caches the app needs start as Docker sidecars (the repository's Compose services when
        it ships them, else the detected engines) instead of the app being skipped; the local runtime cannot."""
        if self.options.runtime == "local":
            return
        try:
            attach_services(app, Path(root))
        except Exception as exc:  # noqa: BLE001 - planning is best effort; the app is still tried
            app.notes.append("services: planning failed (%s: %s)" % (type(exc).__name__, exc))

    def _app_for(self, adapter: "FrameworkAdapter", detection: "Detection") -> "AppModel":
        key = (adapter.name, detection.app_dir, getattr(detection, "entry", None) or "")
        cached = self._app_cache.get(key)
        if cached is not None:
            return cached[2]
        app = adapter.discover(self.project_root, detection)
        augment_app_dependencies(app, self.project_root)
        apply_declared_environment(app, self.project_root)
        apply_seeded_accounts(app, self.project_root)       # the account the app seeds signs in with our credentials
        apply_declared_init(app, self.project_root)         # the init steps the project runs before its server
        self._attach_services(app, self.project_root)
        self._app_cache[key] = (adapter, detection, app)
        return app

    def _prepare_and_start(self, sandbox: Any, copy_dir: Path, app: "AppModel", instrumented: InstrumentResult,
                           events: EventLog, run_id: str,
                           adapter: Optional["FrameworkAdapter"] = None) -> Tuple[PreparedApp, RunningApp]:
        """Build and start ``app``: its primary launch, then each fallback launch, then (when dependency
        inference added packages) the primary launch without them.  A launch whose app exits with
        ``No module named 'x'`` is retried with x's curated distribution installed (bounded by
        :data:`MAX_DEPENDENCY_RETRIES`), one that fails otherwise with a generic remedy, else with what the
        ``adapter``'s own repair changes (``FrameworkAdapter.repair_start``, which the AI lane's model may inform).
        A dependency install failure skips the fallbacks that share the same dependencies.  On success
        ``app.launch`` becomes the launch that started; on failure the first launch's last :class:`StartError` is
        raised."""
        uninferred = getattr(app, UNINFERRED_LAUNCH_ATTR, None)
        candidates = [app.launch] + list(app.alt_launches)
        first_error: Optional[StartError] = None
        # when the dependencies do not install on the runtime the project declares, its *other* declared runtimes
        # are tried in their declared order - never a list of versions (Docker only: the local runtime has one
        # interpreter)
        runtime_alternatives = (list(getattr(app.launch, "runtime_alternatives", []) or [])
                                if getattr(sandbox, "kind", "") == "docker" else [])
        index = 0
        timed_out: set = set()          # dependency sets whose image build hit the timeout (never cached)
        while index < len(candidates) + (1 if uninferred is not None else 0):
            self._check_cancelled()
            candidate = candidates[index] if index < len(candidates) else uninferred
            index += 1
            if _deps_key(candidate) in timed_out:
                # the same dependencies would build the same image for another full timeout
                continue
            launch = with_runtime_dirs(candidate, copy_dir) if getattr(sandbox, "kind", "") == "docker" else candidate
            last: Optional[StartError] = None
            index_retried = False
            image_retried = False
            for _ in range(MAX_DEPENDENCY_RETRIES + 1):
                self._check_cancelled()
                prepared: Optional[PreparedApp] = None
                try:
                    prepared = sandbox.prepare(copy_dir, launch, probe_dir=instrumented.probe_dir,
                                               probe_env=instrumented.env, limits=self.options.limits,
                                               events=events, run_id=run_id,
                                               cancelled=self.options.cancelled)
                    self._check_cancelled()
                    running = prepared.start()
                except StartError as exc:
                    if prepared is not None:
                        prepared.cleanup()
                    created = (postgres_objects_for_failure(exc.detail, launch.services)
                               if getattr(sandbox, "kind", "") == "docker" else None)
                    if created is not None:
                        # the app connects as a role or to a database its own settings name, which the sandbox's
                        # Postgres (trusting any client) does not have yet: it is created when the service starts
                        launch = _dc_replace(launch, services=created[0])
                        events.emit("verify.start.remedy", reason=exc.reason, remedy="postgres-objects")
                        note = "services: the app connects to Postgres with %s; created" % ", ".join(created[1])
                        if note not in app.notes:
                            app.notes.append(note)
                        continue
                    if exc.reason == "needs-external-database" and getattr(sandbox, "kind", "") == "docker":
                        missing = services_for_failure(exc.detail, {s.kind for s in launch.services})
                        if missing:
                            launch = add_services(launch, missing)
                            app.services_provided = sorted(set(app.services_provided) | set(missing))
                            events.emit("verify.start.remedy", reason=exc.reason, remedy="services:" + ",".join(missing))
                            note = "services: the app needs %s at startup; started it" % ", ".join(missing)
                            if note not in app.notes:
                                app.notes.append(note)
                            continue
                    if exc.reason in _FATAL_START_REASONS:
                        raise
                    last = exc
                    dist = None if project_module_missing(exc.detail, copy_dir) else dist_for_missing_module(exc.detail)
                    retry = with_install(launch, [dist]) if dist else launch
                    if retry is launch:
                        remedied = remedy(launch, exc.detail, root=copy_dir, index_retried=index_retried,
                                          reason=exc.reason, image_retried=image_retried)
                        if remedied is None and adapter is not None:
                            repaired = adapter.repair_start(app, launch, copy_dir, exc.detail or "",
                                                           self.options.exploit_ai, events)
                            if repaired is not None:
                                remedied = (repaired[0], "adapter", repaired[1])
                        if remedied is None:
                            break
                        launch, kind, note = remedied
                        index_retried = index_retried or kind == "index-retry"
                        image_retried = image_retried or kind == "image-retry"
                        events.emit("verify.start.remedy", reason=exc.reason, remedy=kind)
                        if note not in app.notes:
                            app.notes.append(note)
                        continue
                    events.emit("verify.start.retry", reason=exc.reason, install=dist)
                    note = "deps: installed %s after the app failed with No module named %r" % (
                        dist, missing_module_name(exc.detail))
                    if note not in app.notes:
                        app.notes.append(note)
                    launch = retry
                    continue
                app.launch = launch
                return prepared, running
            assert last is not None
            if first_error is None or (_build_timeout(first_error) and not _build_timeout(last)):
                # report what stopped the app: a lighter launch that built and then failed says more than the
                # heavy build that only timed out
                first_error = last
            if last.reason == "build-failed" and "timed out" in (last.detail or ""):
                timed_out.add(_deps_key(launch))
            unavailable = _base_unavailable(last)
            if unavailable or (last.reason == "dependency-install-failed"
                               and dist_for_missing_module(last.detail) is None):
                # the dependencies themselves do not install (every fallback shares them), or the declared image
                # cannot be pulled (every fallback builds on it)
                if not unavailable and candidate is not uninferred and uninferred is not None:
                    index = len(candidates)
                    continue
                if runtime_alternatives:
                    alternative = runtime_alternatives.pop(0)
                    events.emit("verify.start.runtime_alternative", image=alternative.get("image"),
                                source=alternative.get("source"))
                    failed_on = getattr(launch, "base_image", None) or getattr(launch, "python_version", None)
                    note = ("runtime: the image %s cannot be pulled; retried on %s" if unavailable else
                            "runtime: the dependencies do not install on %s; retried on %s") % (
                        failed_on or "the declared runtime", describe_alternative(alternative))
                    app.notes = [n for n in app.notes
                                 if not n.startswith(("runtime: the dependencies", "runtime: the image"))] + [note]
                    candidates = [_dc_replace(app.launch, runtime_alternatives=list(runtime_alternatives),
                                              **runtime_choice(alternative))]
                    uninferred = None
                    index = 0
                    continue
                raise first_error
        assert first_error is not None
        raise first_error

    # ------------------------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------------------------

    def verify(self, descriptors: Sequence[FindingDescriptor]) -> Dict[str, VerificationResult]:
        """Verify every finding in ``descriptors``; always returns one entry per finding id."""
        self._check_cancelled()
        results: Dict[str, VerificationResult] = {}
        groups: Dict[Tuple[str, str], _AppGroup] = {}
        with self.events.phase("verify.classify", findings=len(descriptors)):
            for descriptor in descriptors:
                self._check_cancelled()
                outcome = self._classify_and_group(descriptor, groups)
                if outcome is not None:
                    results[descriptor.finding_id] = outcome

        if self.options.concurrency > 1 and len(groups) > 1:
            with ThreadPoolExecutor(max_workers=self.options.concurrency) as pool:
                # _run_group never raises (it converts failures into per-finding results); results of the
                # groups that completed are therefore always kept
                for partial in pool.map(self._run_group, list(groups.values())):
                    results.update(partial)
        else:
            for group in groups.values():
                results.update(self._run_group(group))
        return results

    def _detect_on(self, root: Path, descriptor: FindingDescriptor) -> Optional[Tuple[Any, Any]]:
        """``(adapter, detection)`` of the application in the tree ``root`` (as the replay detects it), or ``None``."""
        detected = self._resolver(descriptor) if self._resolver is not None else None
        if detected is None and self._adapters is not None:
            for adapter in self._adapters:
                found = adapter.detect(root)
                if found is not None:
                    detected = (adapter, found)
                    break
        if detected is None and self._resolver is None and self._adapters is None:
            try:
                from pyspector.verify.adapters.detect import detect_framework
                detected = detect_framework(root, descriptor=descriptor)
            except ImportError:
                detected = None
        return detected

    def _replay_app(self, adapter: "FrameworkAdapter", detection: "Detection", root: Path) -> "AppModel":
        """The app of ``detection`` discovered on the replay tree ``root``, prepared as :meth:`_app_for` prepares the
        verified one."""
        app = adapter.discover(root, detection)
        augment_app_dependencies(app, root)
        apply_declared_environment(app, root)   # the replay builds on the same declared runtime
        apply_seeded_accounts(app, root)        # and seeds the same sandbox account
        apply_declared_init(app, root)          # after the same init steps
        self._attach_services(app, root)        # the replay starts the same backing services
        return app

    def copy_exclude(self, project_root: "str | Path", descriptor: FindingDescriptor) -> List[str]:
        """The project-relative paths the application's adapter leaves out of its sandbox copies (``copy_exclude``),
        for a proof's copies of ``project_root``: ``[]`` when no adapter detects the application or its discovery
        fails (the copies then hold the whole project, as before)."""
        root = Path(project_root).resolve()
        try:
            detected = self._detect_on(root, descriptor)
            if detected is None:
                return []
            adapter, detection = detected
            app = adapter.discover(root, detection)
        except Exception:
            return []
        return [str(path) for path in (getattr(app, "copy_exclude", None) or [])]

    def replay(self, project_root: "str | Path", plan: ExploitPlan, descriptor: FindingDescriptor,
               variants: Optional[Sequence[str]] = None) -> ReplayOutcome:
        """Re-run ``plan`` (a plan previously produced for ``descriptor``) against ``project_root``.

        ``variants`` names the bypass variants to replay after it in the same sandbox (``ALL_VARIANTS``: every one the
        family derives); their results are ``ReplayOutcome.variants``."""
        self._check_cancelled()
        root = Path(project_root).resolve()
        detected = self._detect_on(root, descriptor)
        empty = VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive")
        if detected is None:
            empty.reason = "no adapter detected the application framework on the replay tree"
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, "inconclusive", False, empty,
                                 error="detection-failed")
        adapter, detection = detected
        try:
            app = self._replay_app(adapter, detection, root)
            try:
                route = adapter.resolve_route(app, descriptor)
            except Exception:  # noqa: BLE001 - the detected entry still replays what it serves
                route = None
            wanted = self._wanted_entry(detection, app, route) if route is not None else None
            if wanted is not None:
                # the finding's route belongs to an entry the detected one does not serve (an Odoo addon its default
                # entry does not install): the replay starts the entry the verification started
                detection = _dc_replace(detection, entry=wanted)
                app = self._replay_app(adapter, detection, root)
        except Exception as exc:
            empty.reason = "discover() failed on the replay tree: %s" % exc
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, "inconclusive", False, empty,
                                 error="discover-failed")
        verifier = verifier_for(descriptor)
        if verifier is None:
            empty.reason = "no family verifier registered for %r" % (descriptor.verifier or descriptor.family)
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, "inconclusive", False, empty,
                                 error="no-verifier")
        run_id = uuid.uuid4().hex[:12]   # docker resource names need [a-z0-9]{4,32}
        copy_dir = Path(tempfile.mkdtemp(prefix="pyspector-verify-", dir=self.options.work_root))
        probe_dir = Path(tempfile.mkdtemp(prefix="pyspector-probe-", dir=self.options.work_root))
        prepared: Optional[PreparedApp] = None
        try:
            self._check_cancelled()
            safe_copy_project(self.project_root if root == self.project_root else root, copy_dir,
                              max_mb=self.options.limits.max_copy_mb, include=getattr(app, "copy_paths", None),
                              exclude=getattr(app, "copy_exclude", None))
            sink = plan.sink
            instrumented = prepare_probe(copy_dir, [sink], canaries=[], probe_dir=probe_dir,
                                        out_path=str(probe_dir / "probe-events.jsonl"), run_id=run_id)
            sandbox = select_sandbox(self.options.runtime, allow_unsafe=self.options.allow_unsafe_local,
                                    install_deps=self.options.install_deps, python=self.options.python,
                                    work_root=self.options.work_root)
            prepared, running = self._prepare_and_start(sandbox, copy_dir, app, instrumented,
                                                        self.events.child(run=run_id), run_id, adapter=adapter)
            try:
                self._check_cancelled()
                factory = CanaryFactory(seed=_derived_seed(self.options.seed, "replay", plan.plan_id))
                rebound = self._rebind_canaries(plan, factory, running, verifier)
                add_canaries(instrumented.probe_dir, factory.issued)
                running.push_canaries(factory.issued)
                self._prepare_replay(adapter, app, rebound, running)
                attempt, observation, outcome, controls = self._run_plan(verifier, rebound, running, factory,
                                                                         raw=True, app=app)
                raw_effect = bool(getattr(outcome, "raw_effect", None) or outcome.effect_observed)
                reached_sink = _bound_effect(rebound, outcome, observation)
                if not reached_sink:
                    if attempt.error == "odoo-csrf-token-unavailable":
                        result = VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive",
                                                    reason="odoo-csrf-token-unavailable", attempts=[attempt],
                                                    framework=app.framework)
                        return ReplayOutcome(descriptor.finding_id, plan.plan_id, "inconclusive", False, result,
                                             error="odoo-csrf-token-unavailable")
                    if not controls:  # controls only ran for a reproduced exploit: evaluate them anyway
                        controls = []
                        for control in rebound.controls:
                            self._check_cancelled()
                            controls.append(self._run_control(verifier, rebound, control, running, factory, raw=True))
                    replayed = self._replay_variants(verifier, rebound, descriptor, running, factory, instrumented,
                                                     app, variants)
                    result = VerificationResult(finding_id=descriptor.finding_id, outcome="not-reproduced",
                                               reason="the replayed exploit no longer reaches the planned sink",
                                               verifier=verifier.id, framework=app.framework,
                                               runtime=prepared.runtime, attempts=[attempt], controls=controls)
                    return ReplayOutcome(descriptor.finding_id, plan.plan_id, "not-reproduced", False, result,
                                         oracle_effect=raw_effect,
                                         sink_observed=bool(attempt.sink_observed), controls=controls,
                                         variants=replayed)
                result = self._candidate_result(descriptor, verifier.id, app.framework, rebound, [attempt],
                                               observation, outcome, controls, prepared, running)
                errors = result.proof_errors()
                if errors and (self.options.strict or _non_legitimate_errors(errors, controls)):
                    result.outcome = "inconclusive"
                    result.reason = str(getattr(outcome, "inconclusive_reason", None) or "; ".join(errors))
                final = result.outcome
                replayed = self._replay_variants(verifier, rebound, descriptor, running, factory, instrumented, app,
                                                 variants)
                return ReplayOutcome(descriptor.finding_id, plan.plan_id, final, outcome.effect_observed, result,
                                     oracle_effect=raw_effect, sink_observed=True,
                                     controls=controls, variants=replayed)
            finally:
                running.stop()
        except StartError as exc:
            empty.reason = _start_failure_reason(adapter, app, exc)
            return ReplayOutcome(descriptor.finding_id, plan.plan_id, "inconclusive", False, empty,
                                 error=exc.reason)
        finally:
            if prepared is not None:
                prepared.cleanup()
            if not self.options.keep_artifacts:
                _rmtree_quiet(copy_dir)
                _rmtree_quiet(probe_dir)

    # ------------------------------------------------------------------------------------
    # classification + grouping
    # ------------------------------------------------------------------------------------

    def _classify_and_group(self, descriptor: FindingDescriptor,
                            groups: Dict[Tuple[str, str], _AppGroup]) -> Optional[VerificationResult]:
        if descriptor.classification != "causal":
            return VerificationResult(
                finding_id=descriptor.finding_id, outcome=descriptor.classification,
                reason=descriptor.classification_reason or "classified %s by the rule catalog" % descriptor.classification,
            )
        detected = self._detect(descriptor)
        if detected is None:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="unsupported-framework",
                                      reason="no adapter detected the project's web framework")
        adapter, detection = detected
        try:
            app = self._app_for(adapter, detection)
        except Exception as exc:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive",
                                      reason="static discovery failed: %s: %s" % (type(exc).__name__, exc))
        if app.needs_external_database:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive",
                                      reason="needs-external-database", framework=app.framework)
        if getattr(app, "unlaunchable", None):
            # nothing could start it: no image is built for a command that cannot find the app
            return VerificationResult(finding_id=descriptor.finding_id, outcome="inconclusive",
                                      reason="no-entry-point: %s" % app.unlaunchable, framework=app.framework)
        verifier = verifier_for(descriptor)
        if verifier is None:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="skipped",
                                      reason="no family verifier registered for %r" % (descriptor.verifier
                                                                                       or descriptor.family),
                                      framework=app.framework)
        refused = verifier.static_refusal(descriptor, self.project_root)
        if refused:
            # planning would refuse it from the source alone: no app is built and started for it, and no route is
            # looked for (a finding no route reaches says why no plan can exist for it, not only that none was found)
            return VerificationResult(finding_id=descriptor.finding_id, outcome="skipped", verifier=verifier.id,
                                      reason="no exploit plan could be built; %s" % refused, framework=app.framework)
        try:
            route = adapter.resolve_route(app, descriptor)
        except Exception as exc:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="skipped",
                                      reason="resolve_route failed: %s: %s" % (type(exc).__name__, exc),
                                      framework=app.framework)
        guessed = False
        if route is None:
            # no route was resolved statically: start from the route nearest the flow (its handler in the sink's or a
            # trace file); a wrong guess cannot verify (the proof needs the planned sink to carry this run's canary),
            # and with the AI lanes on they choose among every discovered route as well
            route = _nearest_route(app, descriptor)
            guessed = route is not None
        if route is None:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="skipped", reason="no-route",
                                      framework=app.framework)
        serving = self._entry_serving(adapter, detection, app, route)
        if serving is not None:
            detection, app = serving
            route = adapter.resolve_route(app, descriptor) or route
        # a Socket.IO event drives only the families its driver serves, and only from the handler's own route
        refusal = (None if guessed else carrier_refusal(route, descriptor)) or socket_refusal(route, descriptor)
        if refusal:
            return VerificationResult(finding_id=descriptor.finding_id, outcome="skipped", reason=refusal,
                                      framework=app.framework)
        key = (adapter.name, detection.app_dir, getattr(detection, "entry", None) or "")
        group = groups.get(key)
        if group is None:
            group = _AppGroup(key=key, adapter=adapter, detection=detection, app=app)
            groups[key] = group
        descriptor._pyspector_route = route  # type: ignore[attr-defined]
        descriptor._pyspector_verifier = verifier  # type: ignore[attr-defined]
        group.descriptors.append(descriptor)
        return None

    @staticmethod
    def _wanted_entry(detection: "Detection", app: "AppModel", route: Any) -> Optional[str]:
        """The entry that serves ``route`` when the launched entry does not (``served`` false: its root file,
        scope and app name an entry of ``app.entries``), else ``None``."""
        extras = getattr(route, "extras", None) or {}
        if extras.get("served", True) is not False or getattr(detection, "entry", None):
            return None
        wanted = (getattr(app, "entries", None) or {}).get(
            "|".join(str(extras.get(k)) for k in ("root_file", "root_scope", "root_app")))
        if not wanted or wanted == getattr(app, "entry", None):
            return None
        return wanted

    def _entry_serving(self, adapter: "FrameworkAdapter", detection: "Detection", app: "AppModel",
                       route: Any) -> Optional[Tuple["Detection", "AppModel"]]:
        """A directory with several application objects (FastAPI or Flask apps of sibling modules, five in one
        project): the finding's route belongs to one the launched entry does not serve, which answered every
        request 404 or with its own route of the same path - the detection and app model of the entry that serves
        it, else ``None``."""
        wanted = self._wanted_entry(detection, app, route)
        if wanted is None:
            return None
        other = _dc_replace(detection, entry=wanted)
        try:
            return other, self._app_for(adapter, other)
        except Exception:  # noqa: BLE001 - the main entry still verifies what it serves
            return None

    # ------------------------------------------------------------------------------------
    # per-app execution
    # ------------------------------------------------------------------------------------

    def _run_group(self, group: _AppGroup) -> Dict[str, VerificationResult]:
        """Verify one app group.  Failure containment: nothing raised while verifying one group (a verifier
        bug, a sandbox timeout, an invalid launch spec) may discard the results of other findings or groups -
        every finding of the group that has no result yet becomes ``inconclusive`` with the reason."""
        results: Dict[str, VerificationResult] = {}
        try:
            self._check_cancelled()
            self._run_group_impl(group, results)
        except VerificationCancelled:
            raise
        except StartError as exc:
            reason = "%s: %s" % (exc.reason, exc.detail)
            self._fill_inconclusive(group, results, reason)
        except Exception as exc:  # noqa: BLE001 - containment boundary
            self._fill_inconclusive(group, results, "verifier-error: %s: %s" % (type(exc).__name__, exc))
        return results

    @staticmethod
    def _fill_inconclusive(group: _AppGroup, results: Dict[str, VerificationResult], reason: str) -> None:
        for descriptor in group.descriptors:
            if descriptor.finding_id not in results:
                results[descriptor.finding_id] = VerificationResult(
                    finding_id=descriptor.finding_id, outcome="inconclusive", reason=reason,
                    framework=group.app.framework)

    def _run_group_impl(self, group: _AppGroup, results: Dict[str, VerificationResult]) -> None:
        run_id = uuid.uuid4().hex[:12]   # docker resource names need [a-z0-9]{4,32}
        events = self.events.child(run=run_id, app=group.key[1])
        copy_dir = Path(tempfile.mkdtemp(prefix="pyspector-verify-", dir=self.options.work_root))
        probe_dir = Path(tempfile.mkdtemp(prefix="pyspector-probe-", dir=self.options.work_root))
        prepared: Optional[PreparedApp] = None
        try:
            self._check_cancelled()
            with events.phase("verify.build", app=group.key[1], findings=len(group.descriptors)):
                safe_copy_project(self.project_root, copy_dir, max_mb=self.options.limits.max_copy_mb,
                                  include=getattr(group.app, "copy_paths", None),
                                  exclude=getattr(group.app, "copy_exclude", None))
                sinks = []
                sink_by_finding = {}
                for descriptor in group.descriptors:
                    self._check_cancelled()
                    verifier = getattr(descriptor, "_pyspector_verifier")
                    targets = verifier.sink_targets(descriptor)
                    sink_by_finding[descriptor.finding_id] = targets
                    sinks.extend(targets)
                for descriptor in self._instrument_pool.get(group.key, []):
                    if descriptor.finding_id in sink_by_finding:
                        continue
                    try:                                  # the sinks of the app's other batches
                        sinks.extend(getattr(descriptor, "_pyspector_verifier").sink_targets(descriptor))
                    except Exception:  # noqa: BLE001 - an extra sink never fails this batch
                        continue
                # one stable order, so the same findings always give the same instrumented copy
                sinks = sorted({s.sink_id: s for s in sinks}.values(),
                               key=lambda s: (s.file, s.line, s.col or 0, s.sink_id))
                instrumented = prepare_probe(copy_dir, sinks, canaries=[], probe_dir=probe_dir,
                                            out_path=str(probe_dir / "probe-events.jsonl"), run_id=run_id,
                                            py_version=_py_version(group.app))
                for descriptor in group.descriptors:
                    missing = [s.sink_id for s in sink_by_finding[descriptor.finding_id]
                              if s.sink_id in dict(instrumented.failed)]
                    if missing and not self.options.allow_incomplete:
                        reason = dict(instrumented.failed).get(missing[0], "sink could not be instrumented")
                        results[descriptor.finding_id] = VerificationResult(
                            finding_id=descriptor.finding_id, outcome="inconclusive",
                            reason="instrumentation failed: %s" % reason, framework=group.app.framework)
            sandbox = select_sandbox(self.options.runtime, allow_unsafe=self.options.allow_unsafe_local,
                                    install_deps=self.options.install_deps, python=self.options.python,
                                    work_root=self.options.work_root)
            with events.phase("verify.start", app=group.key[1]) as extra:
                try:
                    known = self._start_failures.get(group.key)
                    if known is not None:
                        # this app already failed to start with every remedy in an earlier batch: same result
                        raise known
                    prepared, running = self._prepare_and_start(sandbox, copy_dir, group.app, instrumented,
                                                                events, run_id, adapter=group.adapter)
                except StartError as exc:
                    self._start_failures.setdefault(group.key, exc)
                    extra["error"] = exc.reason
                    for descriptor in group.descriptors:
                        if descriptor.finding_id in results:
                            continue
                        results[descriptor.finding_id] = VerificationResult(
                            finding_id=descriptor.finding_id, outcome="inconclusive",
                            reason=_start_failure_reason(group.adapter, group.app, exc), framework=group.app.framework,
                            runtime=sandbox.kind)
                    return
            try:
                with events.phase("verify.routes", app=group.key[1]) as extra:
                    extra["aligned"] = self._align_routes(group.app, group.descriptors, running)
                    extra["aligned"] += self._adapter_alignment(group.adapter, group.app, running)
                gated: List[Tuple[str, str]] = []   # (gate, route) of each consecutive finding stopped at a gate
                writable_restarts = 0
                for descriptor in group.descriptors:
                    self._check_cancelled()
                    if descriptor.finding_id in results:
                        continue
                    streak = gated[-GATE_STREAK:]
                    if len(streak) == GATE_STREAK and len({g for g, _ in streak}) == 1 \
                            and len({r for _, r in streak}) >= GATE_ROUTES:
                        # every request of the last findings was refused by the same gate of the app: the rest of
                        # its findings would only meet it again
                        results[descriptor.finding_id] = VerificationResult(
                            finding_id=descriptor.finding_id, outcome="skipped", framework=group.app.framework,
                            reason="the app refused every request of %d findings in a row (%s)" % (
                                GATE_STREAK, gated[-1][0]))
                        continue
                    verifier = getattr(descriptor, "_pyspector_verifier")
                    route = getattr(descriptor, "_pyspector_route")
                    with events.phase("verify.plan", finding=descriptor.finding_id) as extra:
                        result = self._verify_guarded(descriptor, verifier, group, route, running, instrumented,
                                                      prepared, events)
                        extra["outcome"] = result.outcome
                    while result.outcome != "verified" and writable_restarts < MAX_RUNTIME_REMEDIES:
                        remedied = runtime_remedy(group.app.launch, result, _recent_logs(running), copy_dir)
                        if remedied is None:
                            break
                        # the app could not write a directory while it served the attempts: it restarts with that
                        # directory writable (the image is the same) and the finding is tried again
                        writable_restarts += 1
                        previous = group.app.launch
                        running.stop()
                        prepared.cleanup()
                        group.app.launch = remedied[0]
                        events.emit("verify.runtime.remedy", app=group.key[1], remedy="runtime")
                        try:
                            prepared, running = self._prepare_and_start(sandbox, copy_dir, group.app, instrumented,
                                                                        events, run_id, adapter=group.adapter)
                        except StartError:
                            group.app.launch = previous
                            prepared, running = self._prepare_and_start(sandbox, copy_dir, group.app, instrumented,
                                                                        events, run_id, adapter=group.adapter)
                            break
                        if remedied[1] not in group.app.notes:
                            group.app.notes.append(remedied[1])
                        with events.phase("verify.plan", finding=descriptor.finding_id) as extra:
                            result = self._verify_guarded(descriptor, verifier, group, route, running,
                                                          instrumented, prepared, events)
                            extra["outcome"] = result.outcome
                    results[descriptor.finding_id] = result
                    gate = _gate_of(result)
                    gated = gated + [(gate, str(getattr(route, "path", "")))] if gate else []
            finally:
                running.stop()
        finally:
            if prepared is not None:
                prepared.cleanup()
            if not self.options.keep_artifacts:
                _rmtree_quiet(copy_dir)
                _rmtree_quiet(probe_dir)

    def _verify_guarded(self, descriptor: FindingDescriptor, verifier: FamilyVerifier, group: "_AppGroup",
                        route: Any, running: RunningApp, instrumented: InstrumentResult, prepared: PreparedApp,
                        events: EventLog) -> VerificationResult:
        """:meth:`_verify_one`, with an unexpected error of the verifier as this finding's inconclusive result."""
        try:
            return self._verify_one(descriptor, verifier, group.app, route, group.adapter, running, instrumented,
                                    prepared, events)
        except VerificationCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - one bad finding must not sink the others
            return VerificationResult(
                finding_id=descriptor.finding_id, outcome="inconclusive",
                reason="verifier-error: %s: %s" % (type(exc).__name__, exc),
                verifier=verifier.id, framework=group.app.framework)

    @staticmethod
    def _adapter_alignment(adapter: Any, app: Any, running: RunningApp) -> int:
        """What the started app tells its adapter about itself (an MCP server's endpoint and tool schemas,
        ``FrameworkAdapter.align_running``); best effort: a failure leaves the static model as it was."""
        hook = getattr(adapter, "align_running", None)
        if not callable(hook):
            return 0
        try:
            aligned = hook(app, running)
        except Exception as exc:  # noqa: BLE001 - the attempts still run on the static model
            notes = getattr(app, "notes", None)
            if isinstance(notes, list):
                notes.append("align: %s: %s" % (type(exc).__name__, exc))
            return 0
        return aligned if isinstance(aligned, int) else 0

    @staticmethod
    def _prepare_replay(adapter: Any, app: Any, plan: ExploitPlan, running: RunningApp) -> int:
        """Prepare the freshly started app of a replay as the verified one was prepared (``FrameworkAdapter.
        prepare_replay``: an Odoo database's administrator-created records); best effort: a failure is noted and the
        replay runs as it is."""
        hook = getattr(adapter, "prepare_replay", None)
        if not callable(hook):
            return 0
        try:
            sent = hook(app, plan, running)
        except Exception as exc:  # noqa: BLE001 - the replay still runs, and reports what it observes
            notes = getattr(app, "notes", None)
            if isinstance(notes, list):
                notes.append("prepare replay: %s: %s" % (type(exc).__name__, exc))
            return 0
        return sent if isinstance(sent, int) else 0

    @staticmethod
    def _align_routes(app: Any, descriptors: Sequence[FindingDescriptor], running: RunningApp) -> int:
        """Correct the statically resolved paths with the route table the running app publishes (its OpenAPI
        document, ``verify.route_table``): a prefix added at runtime is applied, nothing is guessed.  Returns how
        many routes moved."""
        if getattr(app, "framework", "") != "fastapi":
            return 0
        from dataclasses import replace as _replace

        from pyspector.verify import route_table as RT

        health = str(getattr(app, "health_path", "") or "")
        table = RT.fetch_route_table(running, [health if health.endswith("openapi.json") else "", "/openapi.json"])
        if not table:
            return 0
        moved = 0
        cache: Dict[int, Any] = {}
        for descriptor in descriptors:
            route = getattr(descriptor, "_pyspector_route", None)
            if route is None:
                continue
            if id(route) not in cache:
                path = RT.served_path(route.path, route.methods, table)
                cache[id(route)] = route if path is None else _replace(
                    route, path=path, extras=dict(route.extras, static_path=route.path, path_from="openapi"))
            aligned = cache[id(route)]
            if aligned is not route:
                setattr(descriptor, "_pyspector_route", aligned)
                moved += 1
        routes = getattr(app, "routes", None)
        if isinstance(routes, list):
            for index, route in enumerate(routes):
                path = RT.served_path(route.path, route.methods, table)
                if path is not None:
                    routes[index] = _replace(route, path=path,
                                             extras=dict(route.extras, static_path=route.path, path_from="openapi"))
        return moved

    def _verify_one(self, descriptor: FindingDescriptor, verifier: FamilyVerifier, app: "AppModel",
                    route: "RouteSpec", adapter: "FrameworkAdapter", running: RunningApp,
                    instrumented: InstrumentResult, prepared: Optional[PreparedApp],
                    events: EventLog) -> VerificationResult:
        self._check_cancelled()
        # the app is serving: the finding's time starts now, whatever building and starting it took
        clock = ExploitClock(self.options.candidate_hard_timeout_s)
        factory = CanaryFactory(seed=_derived_seed(self.options.seed, descriptor.finding_id))
        sink = sink_target_for(descriptor)
        native_ctx = PlanContext(descriptor=descriptor, app=app, route=route, adapter=adapter,
                                 canary_factory=factory, canary_dir=running.canary_dir,
                                 oracle_url=running.oracle_url, seed=self.options.seed, sink=sink,
                                 recipe=RequestRecipe(), limit=self.options.max_attempts,
                                 project_root=self.project_root, system_files=isolated_container(running))
        try:
            native_plans = verifier.build_plans(native_ctx)
        except Exception as exc:
            native_plans = []
            native_ctx.notes.append("build_plans raised %s: %s" % (type(exc).__name__, exc))

        hinted_plans: List[ExploitPlan] = []
        hint_maturity: Dict[str, str] = {}
        recipe_roles: Dict[str, str] = {}
        if self.recipes is not None:
            try:
                hints = self.recipes.exploit_hints(descriptor, app.framework)
            except Exception:
                hints = []
            usable, rejected = usable_hints(hints, allow_candidate=self.options.use_candidate_recipes)
            for hint, reason in rejected:
                recipe_roles[hint.recipe_id] = "rejected"
            for hint in usable:
                self._check_cancelled()
                hint_maturity[hint.recipe_id] = hint.maturity
                op_ctx = OperatorContext(descriptor=descriptor, app=app, route=route, adapter=adapter,
                                        project_root=self.project_root)
                try:
                    recipe = apply_hint(hint, op_ctx)
                except (OperatorRefused, UnknownOperatorError) as exc:
                    recipe_roles[hint.recipe_id] = "rejected"
                    native_ctx.notes.append("recipe %s rejected: %s" % (hint.recipe_id, exc))
                    continue
                hctx = PlanContext(descriptor=descriptor, app=app, route=route, adapter=adapter,
                                  canary_factory=factory, canary_dir=running.canary_dir,
                                  oracle_url=running.oracle_url, hints=[hint], seed=self.options.seed,
                                  sink=sink, recipe=recipe, limit=self.options.max_attempts,
                                  project_root=self.project_root, system_files=isolated_container(running))
                try:
                    plans = verifier.build_plans(hctx)
                except Exception as exc:
                    recipe_roles[hint.recipe_id] = "rejected"
                    native_ctx.notes.append("recipe %s: build_plans raised %s" % (hint.recipe_id, exc))
                    continue
                hinted_plans.extend(plans)
                if plans:
                    recipe_roles.setdefault(hint.recipe_id, "accelerated")

        budget = StrategyBudget(max(self.options.max_attempts, 1))
        merged = assign_plan_ids(merge_plans(native_plans, hinted_plans, budget))
        add_canaries(instrumented.probe_dir, factory.issued)
        running.push_canaries(factory.issued)       # no-op locally; the Docker probe plan is baked, so push live

        attempts: List[AttemptRecord] = []
        complete: Optional[Tuple[ExploitPlan, VerificationResult]] = None     # full proof, proof_errors() clean
        partial: Optional[Tuple[ExploitPlan, VerificationResult, List[str]]] = None   # effect seen, proof incomplete

        tried: set = set()

        def cut(name: str, seconds: float, untried: int) -> None:
            """A time budget refused the finding's next plan: the event, once per budget, and a note for the AI."""
            if clock.cut(name, seconds):
                events.emit("verify.budget.cut", finding=descriptor.finding_id, budget=name, budget_s=seconds,
                            elapsed_s=clock.elapsed(), untried=untried, signal=clock.signal_at is not None)
                native_ctx.notes.append("exploit time budget exhausted (%s, %gs)" % (name, seconds))

        def run(plans: Sequence[ExploitPlan], lap: str, budget_s: float, plan_budget: StrategyBudget,
                from_start: bool = False, optional: bool = False) -> bool:
            """Try ``plans`` in order (a plan already tried is skipped) within the ``lap`` time budget of the
            finding's clock, ``budget_s`` from its start or from now; True once a complete proof is found.
            ``optional`` plans (an AI lane's follow-up) are extra tries: a budget that stops them is no cut, and the
            verdict stands on the plans that ran."""
            nonlocal complete, partial
            clock.begin(lap, budget_s, from_start=from_start)
            for index, plan in enumerate(plans):
                self._check_cancelled()
                if plan.plan_id and plan.plan_id in tried:
                    continue
                refused = clock.refusal()
                if refused is not None:
                    if not optional:
                        untried = sum(1 for p in plans[index:] if not (p.plan_id and p.plan_id in tried))
                        cut(refused[0], refused[1], untried)
                    return False
                tried.add(plan.plan_id)
                if not plan_budget.consume():
                    return False
                with events.phase("verify.attempt", finding=descriptor.finding_id, strategy=strategy_name(plan)):
                    attempt, observation, outcome, controls = self._run_plan(verifier, plan, running, factory,
                                                                             app=app)
                if plan.shape.get("ai_suggestion"):
                    attempt.suggestion = int(plan.shape["ai_suggestion"])   # the AI suggestion it sent
                attempts.append(attempt)
                signal = clock.observe(attempt)
                if signal:
                    self._sink_signal(descriptor.finding_id)
                if _bound_effect(plan, outcome, observation):
                    candidate = self._candidate_result(descriptor, verifier.id, app.framework, plan, attempts,
                                                      observation, outcome, controls, prepared, running)
                    errors = candidate.proof_errors()
                    if not errors or (not self.options.strict and not _non_legitimate_errors(errors, controls)):
                        complete = (plan, candidate)
                        if plan.recipes:
                            recipe_roles[plan.recipes[0]] = "enabled"
                        return True
                    if partial is None:
                        why = getattr(outcome, "inconclusive_reason", None)
                        partial = (plan, candidate, [str(why)] if why else errors)
                if plan.recipes:
                    recipe_roles.setdefault(plan.recipes[0], "accelerated")
                if signal:
                    # the attempt reached the sink without completing the proof: the plans get more time, once
                    deadline_s = clock.extend()
                    events.emit("verify.budget.extended", finding=descriptor.finding_id, lap=lap, budget_s=budget_s,
                                signal_s=clock.elapsed(clock.signal_at), deadline_s=deadline_s)
            return False

        def lanes_spent() -> bool:
            """Whether the finding, with no sink signal, is past its limit: no AI lane is asked then."""
            if not clock.unsignaled_spent():
                return False
            cut(NO_SIGNAL, self.options.candidate_hard_timeout_s, 0)
            return True

        run(merged, EXPLOIT, self.options.exploit_timeout_s, budget, from_start=True)
        ai_info: Dict[str, Any] = {}
        if complete is None and self.options.exploit_ai is not None:
            ai_info = self._ai_lanes(descriptor, verifier, app, route, adapter, running, instrumented, factory,
                                     sink, attempts, native_ctx.notes, run, lambda: partial is not None,
                                     lambda: complete is not None, lanes_spent, clock.unsignaled_left)

        timing = {"exploit_s": clock.elapsed()}
        if complete is not None:
            plan, result = complete
            result.timing = timing
            self._adapter_reproduction(adapter, app, plan, result, running)
            with events.phase("verify.present", finding=descriptor.finding_id):
                self._present(verifier, descriptor, app, route, plan, result, running)
        elif partial is not None:
            plan, result, errors = partial
            result.outcome = "inconclusive"
            result.reason = "; ".join(errors)
            result.timing = timing
        else:
            plan = None
            infra = _infrastructure_reason(attempts, running)
            reasons = (["tried %d plan(s); none reproduced the effect" % len(attempts)]
                      if attempts else ["no exploit plan could be built"] + list(native_ctx.notes))
            if infra:
                reasons = [infra]
            result = VerificationResult(
                finding_id=descriptor.finding_id,
                outcome=("inconclusive" if infra else "not-reproduced") if attempts else "skipped",
                reason="; ".join(reasons), verifier=verifier.id, framework=app.framework,
                runtime=(prepared.runtime if prepared is not None else running.__class__.__name__),
                attempts=attempts, timing=timing,
            )
        # plans a time budget refused: a negative verdict is no evidence, the finding is skipped with the budget named
        clock.qualify(result)

        if ai_info:
            result.ai = ai_info
        if self.recipes is not None:
            recipes_list = [RecipeAttribution(id=rid, kind="exploit",
                                             maturity=hint_maturity.get(rid, "stable"), role=role)
                            for rid, role in recipe_roles.items()]
            result.recipes = recipes_list
            try:
                self.recipes.record_outcome(RecipeOutcome(
                    finding_id=descriptor.finding_id, family=descriptor.family, framework=app.framework,
                    outcome=result.outcome, recipe_ids=sorted(recipe_roles), attempts=attempts,
                    winning_recipe_id=(plan.recipes[0] if plan is not None and plan.recipes else None),
                    hint_roles=dict(recipe_roles), duration_s=timing["exploit_s"]))
            except Exception:
                pass
        return result

    # ------------------------------------------------------------------------------------
    # AI exploit lanes (after native + recipe plans; never decide an outcome)
    # ------------------------------------------------------------------------------------

    def _ai_lanes(self, descriptor: FindingDescriptor, verifier: FamilyVerifier, app: "AppModel",
                  route: "RouteSpec", adapter: "FrameworkAdapter", running: RunningApp,
                  instrumented: InstrumentResult, factory: CanaryFactory, sink: Any,
                  attempts: List[AttemptRecord], notes: List[str], run: Any,
                  has_partial: Any, has_complete: Any, spent: Any = None, left: Any = None) -> Dict[str, Any]:
        """Ask the alternative lane (once more when the app answered each of its shapes without reaching the sink,
        :meth:`_follows_up`), then (only after positive evidence) the rescue lane; every shape a lane suggests is
        validated, turned into a request recipe and planned/proved by the family verifier exactly like a native plan,
        within the lane's own time budget.  ``spent()`` is true once the finding may ask no further lane (past its
        limit with no sink signal); ``left()`` is the time left before that limit.  Returns the ``ai`` record of
        the result."""
        from pyspector.verify import ai_exploit

        advisor = self.options.exploit_ai
        info: Dict[str, Any] = {"lanes": [], "winning_lane": None}
        previous: List[ai_exploit.AIPlanHint] = []
        try:
            # what only the running app knows (an Odoo install's own groups and models), for the model to name
            # preconditions with
            context = adapter.ai_context(app, route, running) or {}
        except Exception:  # noqa: BLE001 - the lanes still run without it
            context = {}
        for lane in ai_exploit.LANES:
            self._check_cancelled()
            if has_complete():
                break
            try:
                if not advisor.lane_enabled(lane):
                    continue
            except Exception:
                continue
            evidence = ai_exploit.positive_evidence(attempts, has_partial())
            if lane == ai_exploit.LANE_RESCUE and not evidence:
                break
            if spent is not None and spent():
                break
            last: Optional[Dict[str, Any]] = None
            for round_index in range(1 + (ai_exploit.FOLLOW_UPS if lane == ai_exploit.LANE_ALTERNATIVE else 0)):
                if last is not None and not self._follows_up(last, attempts, has_partial, has_complete, left):
                    break
                last = self._ask_lane(lane, round_index, descriptor, verifier, app, route, adapter, running,
                                      instrumented, factory, sink, attempts, notes, run, has_partial, advisor, info,
                                      previous, context)
        return info if info["lanes"] else {}

    @staticmethod
    def _follows_up(last: Dict[str, Any], attempts: List[AttemptRecord], has_partial: Any, has_complete: Any,
                    left: Any) -> bool:
        """Whether an AI lane is asked once more, shown what the app answered to each shape of its round (``last``):
        every shape was sent (none left untried) and none reached the sink - the app refused it, or found no record it
        named - with no positive evidence (the rescue lane's case) and at least ``FOLLOW_UP_MIN_S`` left before the
        limit of a finding with no sink signal."""
        from pyspector.verify import ai_exploit

        count = int(last.get("attempts") or 0)
        sent = attempts[len(attempts) - count:] if count else []
        remaining = left() if left is not None else None
        return (bool(sent) and count >= int(last.get("plans") or 0) and not any(a.sink_observed for a in sent)
                and not has_complete() and not ai_exploit.positive_evidence(attempts, has_partial())
                and (remaining is None or remaining >= ai_exploit.FOLLOW_UP_MIN_S))

    def _ask_lane(self, lane: str, round_index: int, descriptor: FindingDescriptor, verifier: FamilyVerifier,
                  app: "AppModel", route: "RouteSpec", adapter: "FrameworkAdapter", running: RunningApp,
                  instrumented: InstrumentResult, factory: CanaryFactory, sink: Any, attempts: List[AttemptRecord],
                  notes: List[str], run: Any, has_partial: Any, advisor: Any, info: Dict[str, Any],
                  previous: List[Any], context: Dict[str, Any]) -> Dict[str, Any]:
        """One round of an AI lane: ask, set up each suggestion's preconditions, then plan and run its shapes within
        the lane's budget (a follow-up's as optional tries); returns the round's record, also added to ``info``."""
        from pyspector.verify import ai_exploit

        evidence = ai_exploit.positive_evidence(attempts, has_partial())
        lane_started = time.monotonic()
        record: Dict[str, Any] = {"lane": lane, "hints": 0, "plans": 0, "attempts": 0}
        if round_index:
            record["round"] = round_index + 1
        request = ai_exploit.ExploitAIRequest(
            lane=lane, descriptor=descriptor, app=app, route=route, attempts=list(attempts),
            notes=list(notes), project_root=self.project_root, positive_evidence=evidence,
            previous=list(previous), context=context, follow_up=bool(round_index))
        with self.events.phase("verify.ai", finding=descriptor.finding_id, lane=lane) as extra:
            try:
                advice = advisor.advise(request)
            except Exception as exc:  # noqa: BLE001 - a lane failure keeps the deterministic result
                advice = ai_exploit.AIAdvice(notes=["ai-%s: %s: %s" % (lane, type(exc).__name__, exc)])
            extra["hints"] = len(advice.hints)
        record.update({"model": advice.model, "hints": len(advice.hints), "notes": list(advice.notes[:12]),
                       "suggestions": [h.to_dict() for h in advice.hints]})
        if advice.cost_usd is not None:
            record["cost_usd"] = advice.cost_usd
        first = len(previous)
        previous.extend(advice.hints)
        plans: List[ExploitPlan] = []
        for number, hint in enumerate(advice.hints, start=first):
            self._check_cancelled()
            recipe = ai_exploit.recipe_for(hint, descriptor, app, route, adapter, self.project_root)
            record["notes"].extend(n for n in recipe.notes if " skipped: " in n)
            applied: Optional[Dict[str, Any]] = None
            if hint.preconditions:
                # what the attacker needs before the request (a group of the install, a record of its own): set
                # up by the adapter as the app's administrator, then sent again before every attempt and replay
                from pyspector.verify.adapters.base import PreconditionRefused

                try:
                    applied = adapter.apply_preconditions(app, recipe.route or route, running, hint.preconditions)
                except PreconditionRefused as exc:
                    record["notes"].append("ai-%s: preconditions refused: %s" % (lane, exc))
                    continue
                except Exception as exc:  # noqa: BLE001
                    record["notes"].append("ai-%s: preconditions failed: %s: %s" % (lane, type(exc).__name__, exc))
                    continue
                recipe.siblings.update(applied.get("siblings") or {})
                recipe.setup.extend(RequestSpec.from_dict(s) for s in applied.get("setup") or [])
                record.setdefault("preconditions", []).append(applied.get("summary", ""))
            hctx = PlanContext(descriptor=descriptor, app=app, route=recipe.route or route, adapter=adapter,
                              canary_factory=factory, canary_dir=running.canary_dir,
                              oracle_url=running.oracle_url, seed=self.options.seed, sink=sink,
                              recipe=recipe, limit=self.options.max_attempts, project_root=self.project_root,
                              system_files=isolated_container(running))
            try:
                built = verifier.build_plans(hctx)
            except Exception as exc:  # noqa: BLE001
                record["notes"].append("ai-%s: build_plans raised %s" % (lane, type(exc).__name__))
                continue
            for plan in built:
                plan.shape["ai_lane"] = lane
                plan.shape["ai_suggestion"] = str(number)   # which suggestion an attempt sent, for a follow-up
                if applied is not None:
                    plan.shape["preconditions"] = applied.get("summary", "")
            plans.extend(built)
        plans = assign_plan_ids(plans)
        record["plans"] = len(plans)
        if plans:
            add_canaries(instrumented.probe_dir, factory.issued)
            running.push_canaries(factory.issued)
            before = len(attempts)
            won = run(plans, "ai-" + lane, self.options.ai_attempt_timeout_s,
                      StrategyBudget(max(self.options.max_attempts, 1)), optional=bool(round_index))
            record["attempts"] = len(attempts) - before
            if won:
                info["winning_lane"] = lane
        record["duration_s"] = round(time.monotonic() - lane_started, 3)
        info["lanes"].append(record)
        return record

    # ------------------------------------------------------------------------------------
    # one plan: exploit request + controls
    # ------------------------------------------------------------------------------------

    def _run_plan(self, verifier: FamilyVerifier, plan: ExploitPlan, running: RunningApp,
                 factory: CanaryFactory, raw: bool = False, app: Any = None
                 ) -> Tuple[AttemptRecord, Optional[ProbeObservation], Any, List[ControlResult]]:
        self._check_cancelled()
        self._drop_carried_session(plan)
        session = self._run_setup(plan.setup, running)
        if session:
            self._carry_session(plan, session)
        if plan.request.csrf_page and plan.request.method.upper() not in ("GET", "HEAD", "OPTIONS", "TRACE"):
            # Odoo protects HTTP POST routes by default.  Its own page issues a token for this session; fetch it
            # anew on every run, including a fix proof's fresh database, before sending the exploit and controls.
            page = running.request(apply_session(RequestSpec(method="GET", path=plan.request.csrf_page), session))
            session.merge(capture(page))
            _field, token_value = csrf_token(page, session)
            if not token_value:
                why = "odoo-csrf-token-unavailable"
                attempt = AttemptRecord(strategy=strategy_name(plan), effect_observed=False, sink_observed=False,
                                        error=why, detail="Odoo's own page did not issue a CSRF token")
                return attempt, None, EvalOutcome(False, OracleEvidence(kind=plan.oracle.kind, observed=False,
                                                                         detail=why)), []
            plan.request = with_csrf(plan.request, "csrf_token", token_value, replace=True,
                                     include_headers=False)
            for control in plan.controls:
                if control.request.method.upper() not in ("GET", "HEAD", "OPTIONS", "TRACE"):
                    control.request = with_csrf(control.request, "csrf_token", token_value, replace=True,
                                                include_headers=False)
            self._carry_session(plan, session)
        token = (plan.oracle.params.get("tokens") or [None])[0]
        pre_ctx = EvalContext(plan=plan, responses=[], run=running, observation=None, events=[])
        stale = verifier.precheck(pre_ctx)
        if stale:
            attempt = AttemptRecord(strategy=strategy_name(plan), effect_observed=False, sink_observed=False,
                                    error=stale, recipe_id=plan.recipes[0] if plan.recipes else None)
            return attempt, None, EvalOutcome(False, OracleEvidence(kind=plan.oracle.kind, observed=False,
                                                                     detail=stale)), []

        attempt_start = time.monotonic()
        ts = time.time()
        self._check_cancelled()
        response = running.request(plan.request)
        if host_refused(response.status, response.body):
            # the app accepts only its configured hosts: present the request as addressed to localhost
            host = Session(headers={"Host": "localhost:%d" % int(getattr(app.launch, "port", 8000) if app else 8000)})
            plan.setup = [apply_session(step, host) for step in plan.setup]
            session = session or Session()
            session.headers.update(host.headers)
            self._carry_session(plan, host)
            ts = time.time()
            response = running.request(plan.request)
        if origin_refused(response.status, response.body) \
                and not {"origin", "referer"} & {k.lower() for k in plan.request.headers}:
            # the app takes requests only from its own pages: send it as a browser on the app's page does, its own
            # address in Host, Origin and Referer
            own = "localhost:%d" % int(getattr(app.launch, "port", 8000) if app else 8000)
            page = Session(headers={"Host": own, "Origin": "http://" + own, "Referer": "http://%s/" % own})
            plan.setup = [apply_session(step, page) for step in plan.setup]
            session = session or Session()
            session.headers.update(page.headers)
            self._carry_session(plan, page)
            ts = time.time()
            response = running.request(plan.request)
        header = missing_header(response.status, response.body)
        if header and header.lower() not in {k.lower() for k in plan.request.headers}:
            # the app requires a custom header every one of its own clients sends (anti-CSRF): send it as well
            extra = Session(headers={header: "1"})
            plan.setup = [apply_session(step, extra) for step in plan.setup]
            session = session or Session()
            session.headers.update(extra.headers)
            self._carry_session(plan, extra)
            ts = time.time()
            response = running.request(plan.request)
        authenticated = _signed_in(session)
        signin = ""
        kept = getattr(running, "sandbox_sign_in", None)
        if not authenticated and isinstance(kept, tuple) and is_auth_challenge(response.status, response.headers):
            # the account this app instance already signed in: send the request with its session.  Signing in again
            # for every plan registered and logged in the account anew each time until the app's own limits refused
            # it - one app was signed in 104 times ("Rate limit exceeded"), another's ninth sign-in answered "Too
            # many attempts" and every plan after it stayed anonymous
            before = (copy.deepcopy(plan.request), [copy.deepcopy(c.request) for c in plan.controls],
                      copy.deepcopy(getattr(plan, "session", None)), ts)
            reused = Session(cookies=dict(kept[0].cookies), headers=dict(kept[0].headers))
            self._carry_session(plan, reused)
            ts = time.time()
            again = running.request(plan.request)
            if is_auth_challenge(again.status, again.headers):
                # the app no longer takes it (an exploit logged the account out, changed or deleted it): the plan
                # goes back to its own requests and signs in anew
                plan.request, plan.session, ts = before[0], before[2], before[3]
                for control, request in zip(plan.controls, before[1]):
                    control.request = request
                _keep_sign_in(running, None)
            else:
                self.events.emit("verify.signin", route=plan.request.path, signed_in=True, reused=True, steps=[])
                session, response, authenticated = reused, again, True
                plan.setup = list(plan.setup) + copy.deepcopy(list(kept[1]))     # the fix proof replays them
        if not authenticated and is_auth_challenge(response.status, response.headers):
            # the route wants a logged-in visitor: register and log in a sandbox-only account through the app's
            # own routes, keep the login steps in the plan (the fix proof replays them) and send it again
            steps = login_steps(app)
            # the login goes to the app as the request did: its own address, and its own page when it checks origins
            own = {k: v for k, v in (session.headers if session else {}).items() if k in ("Host", "Origin", "Referer")}
            steps = [apply_session(step, Session(headers=own)) for step in steps]
            trace: List[str] = []
            minted = self._run_setup(steps, running, trace) if steps else None
            self.events.emit("verify.signin", route=plan.request.path, signed_in=bool(minted), steps=trace)
            if not minted:
                # why the visitor stays anonymous: the next improvement needs what the app answered
                signin = ("signing in as a sandbox-only user failed (%s); " % "; ".join(trace) if trace
                          else "the app has no login route the sandbox could use; ")
            if minted:
                session = minted
                plan.setup = list(plan.setup) + steps
                self._carry_session(plan, session)
                authenticated = True
                ts = time.time()
                response = running.request(plan.request)
                if not is_auth_challenge(response.status, response.headers):
                    # a session the app took: the instance's later plans send their requests with it
                    _keep_sign_in(running, (Session(cookies=dict(minted.cookies), headers=dict(minted.headers)),
                                            copy.deepcopy(steps)))
        deadline = time.monotonic() + max(self.options.oracle_wait_s, 0.0)
        observation: Optional[ProbeObservation] = None
        outcome = None
        while True:
            self._check_cancelled()
            events = running.probe_events()
            observation = observation_for(plan.sink, events, factory.issued,
                                          after_ts=self._window_start(ts, token, plan),
                                          token=_binding_token(plan, token))
            ectx = EvalContext(plan=plan, responses=[response], run=running, observation=observation,
                              events=events, request_ts=self._window_start(ts, token, plan),
                              canaries=factory.issued)
            outcome = verifier.evaluate(ectx)
            if outcome.effect_observed or time.monotonic() >= deadline:
                break
            time.sleep(getattr(running, "poll_interval_s", _POLL_INTERVAL_S))

        if raw:
            # Replay: the planned call may have moved or been renamed (a patched tree), so the bound
            # verdict above can be False although the exploit still works.  Judge the *oracle* alone.
            outcome.raw_effect = bool(outcome.effect_observed) or self._raw_effect(
                verifier, plan, response, running, factory, ts, events)

        # an exploit answered 5xx: the exception the app logged says why (an app's login crashed after decoding the
        # forged token, and the report kept only the generic 500 body), as a sign-in step records it
        crashed = _app_exception(running) if (response.status or 0) >= 500 else ""
        attempt = AttemptRecord(
            strategy=strategy_name(plan), status=response.status, effect_observed=outcome.effect_observed,
            sink_observed=bool(observation and observation.matched_planned_sink),
            duration_s=round(time.monotonic() - attempt_start, 4),
            error=response.error, recipe_id=plan.recipes[0] if plan.recipes else None,
            request="%s %s (%s)" % (plan.request.method, plan.request.path, plan.request.encoding),
            carries_canary=bool(observation and observation.matched_planned_sink and observation.carries_canary),
            detail=("authenticated as a sandbox-only user; " if authenticated else signin) + _short(
                getattr(outcome.evidence, "detail", "") if outcome.evidence else "", 200)
            + (" [app: %s]" % crashed if crashed else ""),
            body_excerpt=_error_excerpt(response), authenticated=bool(authenticated),
            answer=_answer_excerpt(response),
        )
        attempt.stdout, attempt.stderr, attempt.exit_code = _http_transcript(response)
        controls: List[ControlResult] = []
        if _bound_effect(plan, outcome, observation):
            controls = [self._run_control(verifier, plan, c, running, factory) for c in plan.controls]
        return attempt, observation, outcome, controls

    def _window_start(self, ts: float, token: Optional[str], plan: Optional[ExploitPlan] = None) -> float:
        """Start of the event window of a request sent at host time ``ts``.  Probe and oracle timestamps come
        from the sandbox clock, which may lag the host's (Docker Desktop VM drift): events are bound by
        ``clock_slack_s`` earlier.  A token normally pins the event to this request.  The only unmarked
        exception is a distinctive system-file read, which is independently pinned by returned contents
        and two same-route missing-file controls."""
        if token is None and (plan is None or plan.oracle.kind != "distinctive-system"):
            return ts
        return ts - max(float(getattr(self.options, "clock_slack_s", 0.0) or 0.0), 0.0)

    @staticmethod
    def _raw_effect(verifier: FamilyVerifier, plan: ExploitPlan, response: Any, running: RunningApp,
                    factory: CanaryFactory, ts: float, events: Any, control: Optional[ControlSpec] = None) -> bool:
        """The oracle's verdict with the sink-binding requirement waived (see ``replay``)."""
        ectx = EvalContext(plan=plan, responses=[response], run=running, observation=_waived_observation(plan),
                          events=events, request_ts=ts, control=control, canaries=factory.issued)
        try:
            return bool(verifier.evaluate(ectx).effect_observed)
        except Exception:
            return True   # cannot judge: the proof must not call the exploit blocked

    def _run_setup(self, steps: Sequence[RequestSpec], running: RunningApp,
                   trace: Optional[List[str]] = None) -> Session:
        """Send the plan's setup requests in order, carrying the session each one hands out to the next; ``trace``
        receives what the app answered to each one (``POST /auth/login -> 401: {"detail": ...}``)."""
        session = Session()
        for step in steps:
            self._check_cancelled()
            try:
                if step.method.upper() == "POST" and (step.form is not None or isinstance(step.json, dict)):
                    # a form POST behind an anti-CSRF check (Django, Flask-WTF): load the form first, like a browser,
                    # and send back the token it carries
                    address = {k: v for k, v in step.headers.items() if k.lower() in ("host", "origin", "referer")}
                    page = running.request(apply_session(RequestSpec(method="GET", path=step.path, headers=address),
                                                         session))
                    session.merge(capture(page))
                    field, token = csrf_token(page, session)
                    if token:
                        step = with_csrf(step, field or "csrfmiddlewaretoken", token)
                answer = running.request(apply_session(step, session))
                if origin_refused(answer.status, answer.body) and "origin" not in {k.lower() for k in step.headers}:
                    # a state-changing step refused for not coming from the app's own page (a GET the exploit sent
                    # passed the same check): send it, and the steps after it, as the app's page does
                    session.headers.update(_own_page(step, running).headers)
                    answer = running.request(apply_session(step, session))
                session.merge(capture(answer))
                if step.result_into:
                    # the record this step created, as this run's database numbered it, names the exploit's input
                    created = created_id(answer)
                    if created is not None:
                        session.inputs[step.result_into] = created
                if trace is not None:
                    refused = _error_excerpt(answer, 120)
                    crashed = _app_exception(running) if answer.status >= 500 else ""
                    trace.append("%s %s -> %s%s%s" % (step.method.upper(), step.path, answer.status,
                                                      ": " + refused if refused else "",
                                                      " [app: %s]" % crashed if crashed else ""))
            except Exception as exc:  # noqa: BLE001 - one failing setup request leaves the session as it is
                if trace is not None:
                    trace.append("%s %s -> %s" % (step.method.upper(), step.path, type(exc).__name__))
        return session

    @staticmethod
    def _carry_session(plan: ExploitPlan, session: Session) -> None:
        """Send the session with the exploit and its controls, and record the credentials it gave them (the headers
        but ``Host``, ``Origin``, ``Referer`` and ``X-*``, the cookies) that the requests did not set themselves: a
        payload is never one."""
        headers = {h.lower() for h in plan.request.headers}
        cookies = set(plan.request.cookies or {})
        tokens = _plan_tokens(plan)
        plan.request = apply_session(plan.request, session)
        replaced = _session_over_placeholders(plan.request, session, tokens)
        for control in plan.controls:
            control.request = apply_session(control.request, session)
            _session_over_placeholders(control.request, session, tokens)
        for name, value in session.inputs.items():
            # the record a setup step created (a replay's database numbers it anew): the exploit and its controls name it
            set_data_input(plan.request, name, value)
            for control in plan.controls:
                set_data_input(control.request, name, value)
        recorded = getattr(plan, "session", None) or {}
        carried = {"headers": set(recorded.get("headers") or []), "cookies": set(recorded.get("cookies") or [])}
        carried["headers"] |= {h for h in session.headers
                               if (h.lower() not in headers or h in replaced["headers"])
                               and h.lower() not in ("host", "origin", "referer") and not h.lower().startswith("x-")}
        carried["cookies"] |= {c for c in session.cookies if c not in cookies or c in replaced["cookies"]}
        plan.session = {k: sorted(v) for k, v in carried.items() if v}

    @staticmethod
    def _drop_carried_session(plan: ExploitPlan) -> None:
        """Remove the credentials an earlier run's session left in ``plan``'s requests (a replay of a stored plan):
        the setup mints this sandbox's own, and a request's own values win over a session's, so the earlier run's
        bearer token or session cookie would be sent instead and refused (a fix proof replayed the exploit with the
        verification sandbox's JWT, ``the original exploit did not reproduce``)."""
        recorded = getattr(plan, "session", None) or {}
        names = {h.lower() for h in recorded.get("headers") or []}
        cookies = set(recorded.get("cookies") or [])
        if not names and not cookies:
            return
        for spec in [plan.request] + [control.request for control in plan.controls]:
            for header in [h for h in spec.headers if h.lower() in names]:
                del spec.headers[header]
            for cookie in [c for c in (spec.cookies or {}) if c in cookies]:
                del spec.cookies[cookie]

    def _run_control(self, verifier: FamilyVerifier, plan: ExploitPlan, control: ControlSpec,
                     running: RunningApp, factory: CanaryFactory, raw: bool = False) -> ControlResult:
        self._check_cancelled()
        control_token = ((plan.oracle.params.get("controls") or {}).get(control.name) or {}).get("tokens", [None])
        token = control_token[0] if control_token else None
        ts = time.time()
        response = running.request(control.request)
        if control.kind == "negative":
            deadline = time.monotonic() + max(self.options.oracle_wait_s, 0.0)
            effect = False
            detail = ""
            while True:
                self._check_cancelled()
                events = running.probe_events()
                observation = observation_for(plan.sink, events, factory.issued,
                                              after_ts=self._window_start(ts, token, plan),
                                              token=_binding_token(plan, token))
                ectx = EvalContext(plan=plan, responses=[response], run=running, observation=observation,
                                  events=events, request_ts=self._window_start(ts, token, plan), control=control,
                                  canaries=factory.issued)
                result = verifier.evaluate(ectx)
                effect, detail = result.effect_observed, result.evidence.detail
                if effect or time.monotonic() >= deadline:
                    break
                time.sleep(getattr(running, "poll_interval_s", _POLL_INTERVAL_S))
            if raw and not effect and self._raw_effect(verifier, plan, response, running, factory, ts, events,
                                                       control):
                effect, detail = True, "effect observed with the sink binding waived: %s" % detail
            return ControlResult(name=control.name, kind="negative", passed=not effect, effect_observed=effect,
                                 status=response.status, detail=detail)
        expect = control.expect_status or list(_DEFAULT_LEGIT_STATUSES)
        passed = response.ok and response.status in expect
        compare = verifier.legitimate_response_stable or getattr(control, "compare_response", False)
        canaries = factory.issued if factory is not None else ()
        call, missing = None, None
        if getattr(verifier, "id", "") == "command":
            # what the request asked the system to run, the fix proof's evidence when the program is not installed
            try:
                call = exec_call(running.probe_events(), plan.sink, after_ts=self._window_start(ts, None, plan))
                missing = missing_program(response.text())
            except Exception:  # noqa: BLE001 - evidence only; the control's verdict stands without it
                call, missing = None, None
        return ControlResult(name=control.name, kind="legitimate", passed=passed, effect_observed=False,
                             status=response.status, detail="" if passed else "unexpected status %r" % response.status,
                             fingerprint=response_fingerprint(response, canaries) if compare else None,
                             exec_call=call, missing_program=missing)

    # ------------------------------------------------------------------------------------
    # presentation (the evidence standard; never part of the verdict)
    # ------------------------------------------------------------------------------------

    def _present(self, verifier: FamilyVerifier, descriptor: FindingDescriptor, app: Any, route: Any,
                 plan: ExploitPlan, result: VerificationResult, running: RunningApp) -> None:
        """Shape how the verified proof reads (``verify.presentation``): the payload in words, the observed effect
        with the canary content, the negative control beside it, a harmless ``id`` demonstration where the sink
        executes code, and the app's documented use of the input replayed as a legitimate control whose response
        must survive a fix.  Every step is best effort and can only add evidence, never change the outcome."""
        from pyspector.verify import presentation as P

        base_url = getattr(running, "base_url", "http://127.0.0.1:8000")
        shown: Dict[str, Any] = {}
        try:
            shown["payload"] = P.explain_payload(verifier, plan, descriptor)
            canary_text = None
            marker = plan.oracle.params.get("marker_path")
            if marker and result.oracle is not None and result.oracle.kind == "canary-file":
                data = running.read_file(str(marker))
                if data:
                    canary_text = data.decode("utf-8", "replace")[:800]
                    shown["canary"] = {"path": str(marker), "content": canary_text}
            shown["observed"] = P.observed_effect(result, canary_text)
            negative = P.negative_summary(result, base_url)
            if negative:
                shown["negative_control"] = negative
        except Exception as exc:  # noqa: BLE001
            shown.setdefault("notes", []).append("presentation: %s: %s" % (type(exc).__name__, exc))
        try:
            demo = self._demonstrate(verifier, plan, running, base_url)
            if demo:
                shown["demonstration"] = demo
        except Exception as exc:  # noqa: BLE001
            shown.setdefault("notes", []).append("demonstration: %s: %s" % (type(exc).__name__, exc))
        try:
            token = str((plan.oracle.params.get("tokens") or [""])[0])
            if result.oracle is not None and result.oracle.kind == "http-callback":
                hits = running.oracle_hits(token) if token else []
                if hits:
                    shown["oracle_log"] = P.oracle_log(hits)        # what the isolated oracle recorded
                host = urlsplit(str(plan.oracle.params.get("oracle_url") or "")).hostname
                relayed = P.relay_public_callback(hits[-1], token, host) if hits and callbacks.is_callback_host(
                    host) else None
                if relayed:
                    shown["public_callback"] = relayed
            elif result.oracle is not None and result.oracle.kind == "served-upload":
                # where the application serves the upload back: what a victim's browser opens
                served = (result.oracle.data or {}).get("served") or {}
                if served.get("path"):
                    shown["served_upload"] = {k: served.get(k) for k in ("path", "status", "content_type")}
            elif result.oracle is not None and result.oracle.kind == "redirect-location" and token:
                # the redirect named the registered callback host: what a victim's browser opens next
                location = str((result.oracle.data or {}).get("location") or "")
                target = urlsplit(location if "://" in location else "http:" + location)
                if callbacks.is_callback_host(target.hostname) and token in target.path:
                    relayed = P.relay_public_callback(
                        {"path": target.path, "method": "GET", "user_agent": "a browser following the redirect"},
                        token, target.hostname, what="the redirect target was opened at")
                    if relayed:
                        shown["public_callback"] = relayed
        except Exception as exc:  # noqa: BLE001
            shown.setdefault("notes", []).append("oracle log: %s: %s" % (type(exc).__name__, exc))
        try:
            documented = self._documented_control(descriptor, app, route, plan, result, running)
            if documented:
                shown["documented_usage"] = documented
        except Exception as exc:  # noqa: BLE001
            shown.setdefault("notes", []).append("documented usage: %s: %s" % (type(exc).__name__, exc))
        result.presentation = shown

    @staticmethod
    def _demonstrate(verifier: FamilyVerifier, plan: ExploitPlan, running: RunningApp, base_url: str
                     ) -> Optional[Dict[str, Any]]:
        """One harmless follow-up request on the verified sink that shows its power in readable form (the output of
        ``id`` from inside the sandbox), as the family verifier defines it; ``None`` when it does not apply or the
        output does not show."""
        from pyspector.verify import presentation as P

        hook = getattr(verifier, "demonstration", None)
        spec = hook(plan) if callable(hook) else None
        if not spec or not spec.get("replace"):
            return None
        demo_plan = rebind_plan(plan, [tuple(pair) for pair in spec["replace"]])
        response = running.request(demo_plan.request)
        expect = str(spec.get("expect") or "uid=")
        marker = spec.get("marker_path")
        if marker:
            data = running.read_file(str(marker))
            output = data.decode("utf-8", "replace")[:800] if data else ""
        else:
            stdout, _err, _code = _http_transcript(response)
            output = P.transcript_excerpt(stdout, [expect], limit=900)
        if expect not in output:
            return None
        return {"what": str(spec.get("what") or ""), "command": demo_plan.request.curl(base_url), "output": output}

    def _documented_control(self, descriptor: FindingDescriptor, app: Any, route: Any, plan: ExploitPlan,
                            result: VerificationResult, running: RunningApp) -> Optional[Dict[str, Any]]:
        """Replay the app's own documented use of the tainted input (``presentation.documented_examples``) twice;
        when it answers the same normal response both times it joins the plan as a legitimate control whose
        response (not only its status) the fix proof compares before and after the fix."""
        from pyspector.verify import presentation as P

        tainted = next((spec for spec in (descriptor.required_inputs or []) if getattr(spec, "role", "") == "tainted"),
                       None)
        legit = next((c for c in plan.controls if c.kind == "legitimate"), None)
        if tainted is None or legit is None or route is None or any(c.name == "documented" for c in plan.controls):
            return None
        examples = P.documented_examples(self.project_root, app, route, tainted.name, tainted.location)
        base_url = getattr(running, "base_url", "http://127.0.0.1:8000")
        kept: List[Dict[str, Any]] = []
        for value, source in examples[:4]:
            if len(kept) >= 2:
                break
            request = P.with_input_value(legit.request, tainted.name, tainted.location, value)
            if request is None:
                continue
            first, second = running.request(request), running.request(request)
            if not (first.ok and second.ok and 200 <= first.status < 400 and first.status == second.status):
                continue
            canaries = _plan_canaries(plan)
            print_first, print_second = response_fingerprint(first, canaries), response_fingerprint(second, canaries)
            if not print_first or print_first != print_second:
                continue                                   # the response varies by itself: nothing to compare
            name = "documented" if not kept else "documented-%d" % (len(kept) + 1)
            plan.controls.append(ControlSpec(name=name, kind="legitimate", request=request,
                                             expect_status=[first.status], compare_response=True))
            result.controls.append(ControlResult(
                name=name, kind="legitimate", passed=True, effect_observed=False, status=first.status,
                detail="the app's documented use %r (%s)" % (value, source), fingerprint=print_first))
            stdout, _err, _code = _http_transcript(first)
            kept.append({"value": value, "source": source, "status": first.status, "command": request.curl(base_url),
                         "response": P.transcript_excerpt(stdout, [value], limit=700)})
        if not kept:
            return None
        return dict(kept[0], **({"others": kept[1:]} if len(kept) > 1 else {}))

    # ------------------------------------------------------------------------------------
    # result assembly
    # ------------------------------------------------------------------------------------

    def _candidate_result(self, descriptor: FindingDescriptor, verifier_id: str, framework: Optional[str],
                          plan: ExploitPlan, attempts: Sequence[AttemptRecord],
                          observation: Optional[ProbeObservation], outcome: Any,
                          controls: List[ControlResult], prepared: Optional[PreparedApp],
                          running: RunningApp) -> VerificationResult:
        """A provisional ``outcome='verified'`` result for a plan whose exploit request reached the
        planned sink with this run's canary.  The caller must check :meth:`VerificationResult.
        proof_errors` - this only assembles the evidence, it never decides the verdict."""
        env = prepared.environment() if prepared is not None else {"runtime": running.__class__.__name__}
        requests = list(plan.setup) + [plan.request] + [c.request for c in plan.controls]
        return VerificationResult(
            finding_id=descriptor.finding_id, outcome="verified", verifier=verifier_id, framework=framework,
            runtime=(prepared.runtime if prepared is not None else running.__class__.__name__),
            plan=plan, attempts=list(attempts), controls=controls, sink_observation=observation,
            oracle=outcome.evidence,
            reproduction=Reproduction(
                requests=requests,
                curl=[r.curl(running.base_url) for r in requests],
                target=running.base_url,
                environment=env,
                stdout=attempts[-1].stdout if attempts else "",
                stderr=attempts[-1].stderr if attempts else "",
                exit_code=attempts[-1].exit_code if attempts else None,
            ),
        )

    @staticmethod
    def _adapter_reproduction(adapter: Any, app: Any, plan: ExploitPlan, result: VerificationResult,
                              running: RunningApp) -> None:
        """The adapter's own reproduction of a verified plan, when ``curl`` of its requests cannot replay it (an MCP
        session, a stdio server: ``FrameworkAdapter.reproduction``)."""
        hook = getattr(adapter, "reproduction", None)
        if not callable(hook) or result.reproduction is None:
            return
        try:
            commands = hook(app, plan, getattr(running, "base_url", "http://127.0.0.1:8000"))
        except Exception:  # noqa: BLE001 - the requests' curl stays the reproduction
            return
        if isinstance(commands, list) and commands and all(isinstance(c, str) for c in commands):
            result.reproduction.curl = list(commands)

    # ------------------------------------------------------------------------------------
    # replay helpers
    # ------------------------------------------------------------------------------------

    def _replay_variants(self, verifier: FamilyVerifier, plan: ExploitPlan, descriptor: FindingDescriptor,
                         running: RunningApp, factory: CanaryFactory, instrumented: InstrumentResult, app: Any,
                         wanted: Optional[Sequence[str]]) -> List[VariantResult]:
        """Replay, in this sandbox, the bypass variants of the replayed ``plan`` named by ``wanted`` (``ALL_VARIANTS``:
        every one its family derives): each with freshly minted canaries, without controls (the plan's own ran
        already), judged by the oracle like the plan - ``effect_observed`` with the sink binding waived, as a patched
        tree is judged.  A variant that cannot be sent or prepared carries ``error``; one the family no longer derives
        is absent, and the fix proof refuses to call it blocked."""
        if not wanted:
            return []
        everything = any(name in ALL_VARIANTS for name in wanted)
        try:
            derived = [v for v in verifier.bypass_variants(plan, running) if everything or v.variant_id in wanted]
        except Exception as exc:  # noqa: BLE001 - a family that cannot derive its variants derives none
            self.events.emit("verify.replay.variants_failed", finding_id=descriptor.finding_id,
                             error="%s: %s" % (type(exc).__name__, exc))
            return []
        prepared: List[Tuple[Any, ExploitPlan]] = []
        for variant in derived:
            replay_plan = self._rebind_canaries(variant.plan, factory, running, verifier)
            replay_plan.controls = []
            prepared.append((variant, replay_plan))
        if prepared:
            add_canaries(instrumented.probe_dir, factory.issued)
            running.push_canaries(factory.issued)
        results: List[VariantResult] = []
        for variant, replay_plan in prepared:
            self._check_cancelled()
            try:
                attempt, observation, outcome, _ = self._run_plan(verifier, replay_plan, running, factory, raw=True,
                                                                  app=app)
            except Exception as exc:  # noqa: BLE001 - one variant that cannot run is unchecked, not blocked
                results.append(VariantResult(variant.variant_id, variant.label, variant.advice,
                                             error="%s: %s" % (type(exc).__name__, exc)))
                continue
            effect = bool(getattr(outcome, "raw_effect", None) or outcome.effect_observed)
            error = None if effect else (getattr(outcome, "inconclusive_reason", None) or attempt.error or None)
            results.append(VariantResult(variant.variant_id, variant.label, variant.advice, effect_observed=effect,
                                         bound_effect=_bound_effect(replay_plan, outcome, observation),
                                         sink_observed=bool(attempt.sink_observed), error=error))
        self.events.emit("verify.replay.variants", finding_id=descriptor.finding_id,
                         variants=[{"id": r.variant_id, "effect": r.effect_observed, "bound": r.bound_effect,
                                    "error": r.error} for r in results])
        return results

    def _rebind_canaries(self, plan: ExploitPlan, factory: CanaryFactory, running: RunningApp,
                         verifier: Any = None) -> ExploitPlan:
        """Re-mint every token/canary-dir/oracle-url of ``plan`` for a replay run (and, through the verifier's
        ``rebind_payloads``, every request value that carries them only in encoded form)."""
        # values the verifier keeps (an Odoo threshold: an integer in the requests, which no text replacement
        # reaches) are this run's canaries as they are; every other one is minted again
        keep = getattr(verifier, "replay_keeps", None)
        kept = [str(token) for token in (keep(plan) or [])] if callable(keep) else []
        factory.adopt(kept)
        replacements: List[Tuple[str, str]] = [(old, factory.token("replay").token) for old in _plan_canaries(plan)
                                               if old not in kept]
        old_dir = plan.oracle.params.get("canary_dir")
        if old_dir:
            replacements.append((str(old_dir), running.canary_dir))
        old_url = plan.oracle.params.get("oracle_url")
        if old_url:
            replacements.append((str(old_url), running.oracle_url))
        # the oracle may have had another name in the run that made the plan (a callback host registered for that
        # sandbox): payloads also carry it as a bare authority and a redirect plan checks it as its target
        new_netloc = urlsplit(running.oracle_url).netloc
        for key in ("oracle_url", "target_netloc"):
            value = str(plan.oracle.params.get(key) or "")
            old_netloc = urlsplit(value).netloc if "://" in value else value
            if old_netloc and new_netloc and old_netloc != new_netloc:
                replacements.append((old_netloc, new_netloc))
        hook = getattr(verifier, "rebind_payloads", None)
        if hook is not None:
            ordered = sorted(replacements, key=lambda p: len(p[0]), reverse=True)

            def rebind(text: str) -> str:
                for old, new in ordered:
                    text = text.replace(old, new)
                return text

            replacements.extend(hook(plan, rebind))
        return rebind_plan(plan, replacements)


_VOLATILE = re.compile(r"[0-9]+|[0-9a-f]{8,}", re.I)


def _plan_canaries(plan: ExploitPlan) -> List[str]:
    """The canary tokens ``plan`` carries, its oracle's and its controls', each once."""
    tokens = list(plan.oracle.params.get("tokens") or [])
    for control in (plan.oracle.params.get("controls") or {}).values():
        tokens.extend(control.get("tokens") or [])
    return [token for token in dict.fromkeys(tokens) if token]


#: How an answer reports that the program it runs is not installed, as apps print it: the shell's
#: ``/bin/sh: 1: dig: not found`` and Python's ``[Errno 2] No such file or directory: 'dig'``.
_PROGRAM_MISSING = (re.compile(r"\bsh: \d+: ([\w.+-]+): not found"),
                    re.compile(r"No such file or directory: '([\w.+/-]+)'"))


def missing_program(text: str) -> Optional[str]:
    """The program an answer says is not installed, or ``None``."""
    import html as _html

    plain = _html.unescape(text or "")
    for pattern in _PROGRAM_MISSING:
        found = pattern.search(plain)
        if found:
            return found.group(1).rsplit("/", 1)[-1]
    return None


def response_fingerprint(response: Any, canaries: Sequence[str] = ()) -> Optional[str]:
    """``status|content-type|digest`` of a response with volatile tokens (the run's ``canaries``, digit runs, long
    hex ids) removed: two replays of the same benign request on the same behaviour yield the same fingerprint.

    A replay mints canaries of its own, and a response that echoes one (``value: pys3fa2...``) must not differ from
    the replay that echoed another: digit and hex runs alone reduce ``pys3fa2c9e1b7d5a0c4`` and
    ``pysa1b2c3d4e5f6a7b8`` differently, so the canaries are taken out whole first."""
    try:
        ctype = str(response.header("content-type") or "").split(";")[0].strip().lower()
        text = response.text()[:65536]
        for canary in sorted({str(c) for c in canaries if c}, key=len, reverse=True):
            text = text.replace(canary, "#")
        text = " ".join(_VOLATILE.sub("#", text).split())
        return "%s|%s|%s" % (response.status, ctype, hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20])
    except Exception:  # noqa: BLE001
        return None


def _derived_seed(seed: Optional[int], *parts: str) -> Optional[int]:
    """A per-finding (per-replay) seed derived from the run seed, so findings of one app never reuse the same
    token / marker stream (a reused marker path makes ``precheck`` discard the later finding's attempts)."""
    if seed is None:
        return None
    import hashlib

    digest = hashlib.sha256(("%s:%s" % (seed, ":".join(parts))).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def _infrastructure_reason(attempts: Sequence[AttemptRecord], running: RunningApp) -> Optional[str]:
    """Why "no plan reproduced the effect" must NOT be read as a security verdict, or ``None``.

    Infrastructure uncertainty is ``inconclusive`` (ARCHITECTURE invariant 3): the application died or was
    unreachable, no exploit request got any HTTP response, or every response was a server error caused by a
    missing database/service."""
    if not attempts:
        return None
    if all(a.error == "odoo-csrf-token-unavailable" for a in attempts):
        return "odoo-csrf-token-unavailable: Odoo's own page did not issue a token for these requests"
    try:
        alive = running.is_running()
    except Exception:  # noqa: BLE001
        alive = True
    if not alive:
        return "app-unreachable: the application exited during the exploit attempts"
    responded = [a for a in attempts if isinstance(a.status, int) and a.status > 0]
    if not responded and any(a.status == 0 for a in attempts):
        err = next((a.error for a in attempts if a.status == 0 and a.error), "")
        return "app-unreachable: no exploit request received an HTTP response (%s)" % (str(err)[:120] or "no detail")
    if responded and all(500 <= int(a.status or 0) < 600 for a in responded):
        try:
            tail = (running.logs() or "")[-6000:]
        except Exception:  # noqa: BLE001
            tail = ""
        from pyspector.verify.sandbox.base import classify_start_failure
        if classify_start_failure(tail, exited=False) == "needs-external-database":
            return "needs-external-service: every response was a server error and the log shows a missing database/service"
    return None


def _waived_observation(plan: ExploitPlan) -> ProbeObservation:
    """A synthetic observation that satisfies every verifier's sink-binding gate, so ``evaluate`` reports
    the oracle's raw verdict.  Used only to judge a *patched* tree (never to produce ``verified``)."""
    sink = plan.sink
    return ProbeObservation(sink_id=sink.sink_id, file=sink.file, line=sink.line, call=sink.call,
                            matched_planned_sink=True, carries_canary=True, ts=time.time())


def _non_legitimate_errors(errors: Sequence[str], controls: Sequence[ControlResult]) -> List[str]:
    """``errors`` (from :meth:`VerificationResult.proof_errors`) with "a legitimate control failed"
    entries removed - what ``lenient`` mode tolerates.  The negative control, the oracle and the sink
    binding are never excused; a legitimate control failing only means the benign value the verifier
    picked did not suit this particular route, not that the exploit is unproven."""
    legitimate_names = {c.name for c in controls if c.kind == "legitimate"}
    excused = {"control %r failed" % (name,) for name in legitimate_names}
    return [e for e in errors if e not in excused]


def _short(text: Any, limit: int) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _answer_excerpt(response: Any, limit: int = 200) -> str:
    """The start of any response's body, control characters removed: what the app said (a JSON-RPC route answers a
    refusal with 200 and the reason in its result)."""
    try:
        text = response.text()
    except Exception:  # noqa: BLE001
        return ""
    return _short(re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text or ""), limit)


def _error_excerpt(response: Any, limit: int = 240) -> str:
    """The start of a refused response (4xx/5xx), control characters removed: usually says why (a 422 names the
    missing field, a 401 the missing credential, a 500 the exception).  Empty for any other response."""
    status = int(getattr(response, "status", 0) or 0)
    if status < 400:
        return ""
    try:
        text = response.text()
    except Exception:  # noqa: BLE001
        return ""
    return _short(re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text), limit)


_TEST_DIR = re.compile(r"/(?:tests?|testing|test_?files|test_?data|testdata|fixtures?|samples?|vulnerable[\w-]*|"
                       r"vuln[\w-]*|benchmarks?|e2e)/", re.I)


GATE_STREAK = 4       # consecutive findings refused by the same gate of the app ...
GATE_ROUTES = 3       # ... on at least this many different routes, before its other findings are skipped
_LOCAL_ONLY = re.compile(r"local_peer|loopback|localhost only|only (?:reachable|accessible|available) from|this "
                         r"computer|local (?:requests|clients|connections) only|requêtes locales|lokale", re.I)


def _recent_logs(running: RunningApp, limit: int = 20000) -> str:
    """The end of the running app's log (empty when the sandbox cannot read it)."""
    try:
        return (running.logs() or "")[-limit:]
    except Exception:  # noqa: BLE001 - a log is evidence, never a reason to stop
        return ""


def _gate_of(result: Any) -> Optional[str]:
    """The gate that refused every attempt of ``result`` - ``authentication`` (401/403, no session obtainable) or
    ``local clients only`` - or ``None`` when some attempt got past it (or there was none)."""
    attempts = list(getattr(result, "attempts", []) or [])
    if not attempts or getattr(result, "outcome", "") == "verified":
        return None
    statuses = {a.status for a in attempts}
    bodies = " ".join(str(getattr(a, "body_excerpt", "") or "") for a in attempts)
    if statuses <= {401, 403, 421} and _LOCAL_ONLY.search(bodies):
        return "local clients only"
    if statuses <= {401, 403} and not any("authenticated as a sandbox-only user" in (a.detail or "") for a in attempts):
        return "authentication required, no session obtainable"
    return None


def _build_timeout(error: Any) -> bool:
    return getattr(error, "reason", "") == "build-failed" and "timed out" in (getattr(error, "detail", "") or "")


def _base_unavailable(error: Any) -> bool:
    """The build failed on its ``FROM``: the declared image cannot be pulled (built locally by the project, kept in
    a private registry), as BuildKit reports it."""
    return getattr(error, "reason", "") == "build-failed" and \
        "failed to resolve source metadata for" in (getattr(error, "detail", "") or "")


def _deps_key(launch: Any) -> Tuple[Any, ...]:
    """What the image build of ``launch`` depends on (two launches with the same key build the same image)."""
    return (getattr(launch, "python_version", None), getattr(launch, "base_image", None),
            tuple(getattr(launch, "requirements_files", []) or []),
            tuple(tuple(c) for c in getattr(launch, "install_commands", []) or []),
            tuple(getattr(launch, "system_packages", []) or []))


def _nearest_route(app: Any, descriptor: Any) -> Optional[Any]:
    """The discovered route nearest the finding's flow: one whose handler lives in the sink's file, else in a file of
    the trace (nearest the source first), else ``None`` (the app has no routes, or none near the flow)."""
    routes = [r for r in getattr(app, "routes", []) or [] if getattr(r, "path", None)]
    if not routes:
        return None
    files: List[str] = []
    sink_loc = getattr(getattr(descriptor, "sink", None), "location", None)
    if sink_loc is not None and getattr(sink_loc, "file", None):
        files.append(sink_loc.file)
    for step in getattr(descriptor, "trace", []) or []:
        loc = getattr(step, "location", None)
        if loc is not None and getattr(loc, "file", None) and loc.file not in files:
            files.append(loc.file)
    for rel in files:
        for route in routes:
            rfile = str(getattr(route, "file", "") or "")
            if rfile and (rfile == rel or rfile.endswith("/" + rel) or rel.endswith("/" + rfile)):
                return route
    return None


def _py_version(app: "AppModel") -> Tuple[int, int]:
    text = (getattr(app, "python_version", None) or "").strip()
    if text:
        parts = text.split(".")
        try:
            major, minor = int(parts[0]), int(parts[1])
            if (major, minor) >= (3, 9):
                return (major, minor)
        except (ValueError, IndexError):
            pass
    return (3, 9)


def _rmtree_quiet(path: Path) -> None:
    import shutil
    import stat

    def _onerror(func: Any, p: str, _exc: Any) -> None:
        try:
            import os
            os.chmod(p, stat.S_IWUSR | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    try:
        shutil.rmtree(path, onerror=_onerror)
    except OSError:
        pass
