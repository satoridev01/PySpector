"""Family-verifier contract: how one vulnerability family turns a finding into exploit plans and decides
whether the effect was observed.

Purpose
    A :class:`FamilyVerifier` knows *what to send* (``build_plans``: ordered native strategies, each with a
    fresh oracle, a negative control and a legitimate control) and *how to tell the effect happened*
    (``evaluate``).  Everything generic - starting the app, binding the probe observation to one request,
    running controls, the verdict and ``proof_errors`` - lives in :mod:`pyspector.verify.engine`.

Invariants
    * Verifiers are auto-discovered: every module of this package (except ``base`` and ``_*``) exposing a
      module-level ``VERIFIER`` instance (or a ``register()`` returning one / an iterable of them) is
      registered; **never edit a registry file to add a verifier**.  A module that fails to import is
      recorded in :func:`registry_errors` and skipped - it can never break the other families.
    * ``build_plans`` is pure with respect to the repository (it may read project files statically through
      :meth:`PlanContext.read_project_file`, never execute them).  It draws every per-run value
      (marker tokens, operands, callback URLs) from ``ctx.canary_factory``: nothing is reused across plans
      or runs, so evidence cannot pre-exist.
    * Every plan returned by ``build_plans`` records its fresh values in ``plan.oracle.params``:
      ``tokens`` (every canary token used by the plan, controls included), ``canary_dir`` and
      ``oracle_url`` when used.  The engine registers ``tokens`` with the probe and uses the lists to
      re-key a stored plan for replay.
    * ``evaluate`` is idempotent and cheap (the engine polls it); it only observes - it never changes
      application state.  HTTP statuses are never evidence by themselves.
    * Plans honour ``ctx.recipe`` (variant, value encoding, siblings, payload family) so recipe-driven
      plans reuse the verifier unchanged; with a native recipe they enumerate ``ctx.variants()``.
    * At most ``ctx.limit`` plans are returned (bounds canary use); more are never needed because the
      engine's attempt budget truncates anyway.
    * ``bypass_variants`` (optional) rewrites a *verified* plan's request value in the other spellings the family
      knows, each aimed at the same oracle: the fix proof requires every one that reproduces on the original tree to
      be blocked on the patched tree.  The engine re-mints each variant's canaries before replaying it.

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import copy
import importlib
import pkgutil
import re
import shlex
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.models import (
    ControlSpec,
    ExploitPlan,
    OracleEvidence,
    OracleSpec,
    ProbeObservation,
    RequestSpec,
    SinkTarget,
)
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.planning import StrategyHint, order_variants, sink_target_for
from pyspector.verify.recipes_runtime import RequestRecipe, materialize_request
from pyspector.verify.sandbox.base import HttpResult, RunningApp

if TYPE_CHECKING:  # pragma: no cover
    from pyspector.verify.adapters.base import AppModel, FrameworkAdapter, RouteSpec

_SKIP_MODULES = ("base",)


# --------------------------------------------------------------------------------------------
# contexts
# --------------------------------------------------------------------------------------------


def isolated_container(run: Any) -> bool:
    """Whether ``run`` is the disposable Linux container (the Docker sandbox) rather than the host."""
    return run.__class__.__module__.endswith(".docker")


@dataclass
class PlanContext:
    """Everything ``build_plans`` may use.  ``canary_dir`` / ``oracle_url`` are as the *app* sees them."""

    descriptor: FindingDescriptor
    app: "AppModel"
    route: "RouteSpec"
    adapter: "FrameworkAdapter"
    canary_factory: CanaryFactory
    canary_dir: str
    oracle_url: str
    hints: List[StrategyHint] = field(default_factory=list)
    seed: Optional[int] = None
    sink: Optional[SinkTarget] = None
    recipe: RequestRecipe = field(default_factory=RequestRecipe)
    limit: int = 8
    project_root: Optional[Path] = None
    notes: List[str] = field(default_factory=list)     # reasons a verifier could not plan (surfaced by the engine)
    #: whether the app runs in the disposable Linux container, whose own system files (``/etc/passwd``) a proof may
    #: read; the local runtime is the host itself and refuses those proofs, so they are not planned there
    system_files: bool = True

    @property
    def sink_target(self) -> SinkTarget:
        return self.sink if self.sink is not None else sink_target_for(self.descriptor)

    @property
    def active_route(self) -> "RouteSpec":
        return self.recipe.route or self.route

    def variants(self) -> List[str]:
        """Ordered request variants to try: the recipe's forced variant, else the adapter's native
        variants with recipe-preferred ones first.  Falls back to the finding's request encoding."""
        if self.recipe.variant:
            return [self.recipe.variant]
        native = list(self.adapter.variants(self.app, self.active_route, self.descriptor))
        if not native:
            enc = self.descriptor.request_encoding
            native = [enc] if enc and enc != "unknown" else ["query"]
        if self.recipe.preferred_variants:
            return order_variants(native, [StrategyHint(recipe_id="-", variants=self.recipe.preferred_variants)])
        return native

    def request(self, value: str, variant: str) -> RequestSpec:
        """The request carrying ``value`` through ``variant`` (adapter + recipe aware).  A path parameter that matches
        one segment cannot carry a ``/``: the server decodes it, the segment splits and no route matches (open
        redirect, path traversal and SSRF findings of run43-30d's guessed routes answered 404 for it), so such a
        value raises like a variant the adapter cannot express, and the family plans its other shapes and variants."""
        from pyspector.verify.carriers import single_segment_path_input

        if variant == "path" and "/" in str(value) and single_segment_path_input(self.active_route, self.descriptor):
            raise ValueError("a path parameter that matches one segment cannot carry a '/'")
        return materialize_request(self, self.recipe, value, variant)

    def read_project_file(self, rel: Optional[str], limit: int = 1024 * 1024) -> Optional[str]:
        """Static read of a project file (``None`` when unavailable or outside the root)."""
        return read_project_file(self.project_root, rel, limit)


def read_project_file(project_root: Optional[Any], rel: Optional[str], limit: int = 1024 * 1024) -> Optional[str]:
    """Static read of a project file (``None`` when unavailable or outside ``project_root``)."""
    if project_root is None or not rel:
        return None
    try:
        base = Path(project_root).resolve()
        target = (base / rel).resolve()
        target.relative_to(base)
        with open(target, "rb") as fh:
            return fh.read(limit).decode("utf-8-sig", "replace")       # a byte order mark is no part of the text
    except (OSError, ValueError):
        return None


@dataclass
class EvalContext:
    """Observations handed to ``evaluate`` for the malicious request or for one control request."""

    plan: ExploitPlan
    responses: List[HttpResult]                       # responses of the evaluated request (setup excluded)
    run: RunningApp
    observation: Optional[ProbeObservation] = None    # sink observation bound to THIS request
    control: Optional[ControlSpec] = None             # set when a control request is evaluated
    events: List[Dict[str, Any]] = field(default_factory=list)   # probe events of the window
    request_ts: Optional[float] = None
    canaries: List[str] = field(default_factory=list)

    @property
    def response(self) -> Optional[HttpResult]:
        return self.responses[-1] if self.responses else None

    @property
    def params(self) -> Dict[str, Any]:
        return self.plan.oracle.params

    def control_params(self) -> Dict[str, Any]:
        """The oracle parameters recorded for the control being evaluated (``{}`` for the exploit)."""
        if self.control is None:
            return {}
        return dict((self.plan.oracle.params.get("controls") or {}).get(self.control.name) or {})


@dataclass
class EvalOutcome:
    effect_observed: bool
    evidence: OracleEvidence
    notes: List[str] = field(default_factory=list)
    # Set by a verifier when it could NOT decide for an infrastructure reason (e.g. no usable
    # browser).  The engine then reports ``inconclusive`` with exactly this reason - never a
    # security verdict - instead of ``not-reproduced``.
    inconclusive_reason: Optional[str] = None
    # Set by the engine on a replay: the oracle's verdict with the sink-binding requirement waived.
    raw_effect: Optional[bool] = None


@dataclass
class BypassVariant:
    """Another spelling of a verified exploit that a fix must stop as well (see ``FamilyVerifier.bypass_variants``).

    ``plan`` is the verified plan with its request value written this way and aimed at the same oracle; ``label``
    and ``advice`` are the words a rejected fix is explained with, never the value (a model shown the sandbox's
    names could refuse those names instead of the class of input)."""

    variant_id: str
    label: str
    advice: str
    plan: ExploitPlan


# --------------------------------------------------------------------------------------------
# the verifier ABC
# --------------------------------------------------------------------------------------------

class FamilyVerifier(ABC):
    """One vulnerability family's exploit planning and oracle evaluation."""

    id: str = ""                                      # module name, e.g. "command"
    families: Tuple[str, ...] = ()                    # finding families served, e.g. ("command-injection",)
    oracle_kinds: Tuple[str, ...] = ()                # ORACLE_KINDS values this verifier may emit
    #: The legitimate control's response is deterministic and must survive a fix unchanged (the fix proof compares
    #: a fingerprint before/after).  False for families whose benign input is legitimately rejected or echoed
    #: per run (SSRF/redirect targets, generated usernames...): they keep the status check only.
    legitimate_response_stable: bool = False

    def supports(self, descriptor: FindingDescriptor) -> bool:
        return descriptor.verifier == self.id or descriptor.family in self.families

    def sink_targets(self, descriptor: FindingDescriptor) -> List[SinkTarget]:
        """The call sites that must be instrumented for this finding (default: the sink call)."""
        return [sink_target_for(descriptor)]

    @abstractmethod
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        """Ordered native strategies (``plan_id`` is assigned by the engine)."""

    @abstractmethod
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        """Did the expected effect happen for the evaluated request?"""

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Path) -> Optional[str]:
        """Why no exploit plan can exist for ``descriptor``, decided from its source alone, so no app is built and
        started for it; ``None`` when only planning against the running app can tell (the default)."""
        return None

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        """Return a reason when the oracle is *already* satisfied before the request is sent (stale or
        pre-existing evidence); the engine then discards the attempt.  Default: no such state."""
        return None

    def legitimate_expect(self) -> Optional[List[int]]:
        """Acceptable statuses for legitimate controls of this family (``None`` = engine default 2xx/3xx)."""
        return None

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        """The payload of ``plan`` in words, for the report (``verify.presentation``); ``None``: the generic
        description (the field and the value it carries)."""
        return None

    def demonstration(self, plan: ExploitPlan) -> Optional[Dict[str, Any]]:
        """A harmless follow-up of a *verified* ``plan`` that shows the sink's power readably (the output of ``id``
        from inside the sandbox): ``{"replace": [(old, new)], "expect": "uid=", "marker_path": optional,
        "what": text}``.  It never decides anything.  Default: none."""
        return None

    def rebind_payloads(self, plan: ExploitPlan, rebind: Callable[[str], str]) -> List[Tuple[str, str]]:
        """Extra ``(old, new)`` request-value replacements for a replay of ``plan``.

        A replay re-mints the plan's tokens, canary directory and oracle URL by substring replacement
        (``rebind`` maps one old string to its rebound form).  That cannot reach inside an *encoded*
        payload (a base64 pickle carries the token and the marker path only in encoded form), so a family
        whose request values encode them rebuilds those values here.  Default: none."""
        return []

    def replay_keeps(self, plan: ExploitPlan) -> List[str]:
        """Canary tokens a replay of ``plan`` keeps as they are (registered as the replay's own) instead of minting
        them again: values no text replacement of the plan reaches, such as an integer the requests compare.  Default:
        none (every token is minted again)."""
        return []

    def bypass_variants(self, plan: ExploitPlan, run: RunningApp) -> List[BypassVariant]:
        """The other spellings of the verified ``plan`` (already rebound to ``run``) that a fix must stop too.

        A fix commonly blocks only the spelling that reproduced (rejects ``..`` while an absolute path reads the same
        file, rejects ``//`` while ``https://`` still leaves the app): the fix proof replays these on the original
        tree and requires every one that reproduces there to be blocked on the patched tree.  Each variant changes
        only the request value, stays harmless and is observed by this family's own oracle.  Default: none."""
        return []


# --------------------------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------------------------

_SAFE_SHELL_RE = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")


def shell_quote(text: str) -> str:
    """POSIX shell quoting (single quotes unless the text is already inert)."""
    if text and _SAFE_SHELL_RE.match(text):
        return text
    return shlex.quote(text)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def new_plan(ctx: PlanContext, *, verifier: "FamilyVerifier", request: RequestSpec,
             oracle: OracleSpec, controls: Sequence[ControlSpec] = (),
             shape: Optional[Dict[str, str]] = None) -> ExploitPlan:
    """An :class:`ExploitPlan` for ``ctx`` with the recipe's operators/attribution/setup applied.

    ``plan_id`` is left empty (the engine assigns it from the fingerprint).  ``shape`` receives the
    applicability facts every plan carries (flow shape, source kind, entry encoding, variant).
    """
    facts = {
        "flow_shape": ctx.descriptor.flow_shape,
        "source_kind": ctx.descriptor.source.kind if ctx.descriptor.source is not None else "unknown",
        "variant": request.encoding,
    }
    facts.update(shape or {})
    descriptor = ctx.descriptor
    # a protocol served over HTTP (MCP) adds its handshake before the plan's own setup, and its facts to the shape
    adapter_setup: List[RequestSpec] = []
    hook = getattr(ctx.adapter, "setup_requests", None)
    steps = hook(ctx.app, ctx.active_route, descriptor) if callable(hook) else None
    if isinstance(steps, (list, tuple)):
        adapter_setup = [s for s in steps if isinstance(s, RequestSpec)]
    describe = getattr(ctx.adapter, "plan_facts", None)
    extra = describe(ctx.app, ctx.active_route) if callable(describe) else None
    if isinstance(extra, dict):
        facts.update({str(k): str(v) for k, v in extra.items()})
    return ExploitPlan(
        plan_id="",
        finding_id=descriptor.finding_id,
        family=descriptor.family,
        verifier=verifier.id,
        framework=ctx.app.framework or (descriptor.normalized_framework or ""),
        sink=ctx.sink_target,
        request=request,
        controls=list(controls),
        oracle=oracle,
        setup=[RequestSpec.from_dict(r.to_dict()) for r in list(adapter_setup) + list(ctx.recipe.setup)],
        operators=list(ctx.recipe.operators),
        recipes=list(ctx.recipe.recipe_ids),
        shape={str(k): str(v) for k, v in facts.items()},
    )


def negative_control(ctx: PlanContext, value: str, variant: str, name: str = "negative") -> ControlSpec:
    """Benign ``value`` in the same slot as the exploit: must NOT produce the effect."""
    return ControlSpec(name=name, kind="negative", request=ctx.request(value, variant))


def legitimate_control(ctx: PlanContext, value: str, variant: str, name: str = "legitimate",
                       expect_status: Optional[List[int]] = None) -> ControlSpec:
    """Normal use of the same route: must keep working (status in ``expect_status``, default 2xx/3xx)."""
    return ControlSpec(name=name, kind="legitimate", request=ctx.request(value, variant),
                       expect_status=list(expect_status) if expect_status else None)


def canary_plan_params(factory: CanaryFactory, tokens: Iterable[str], **extra: Any) -> Dict[str, Any]:
    """Standard ``OracleSpec.params`` skeleton (``tokens`` first)."""
    params: Dict[str, Any] = {"tokens": list(dict.fromkeys(str(t) for t in tokens if t))}
    params.update(extra)
    return params


def _swap_request_value(spec: RequestSpec, old: str, new: str) -> bool:
    """Put ``new`` in place of every value of ``spec`` that is exactly ``old``; ``True`` when one was."""
    changed = [False]

    def swap(value: Any) -> Any:
        if isinstance(value, str) and value == old:
            changed[0] = True
            return new
        if isinstance(value, list):
            return [swap(v) for v in value]
        if isinstance(value, dict):
            return {k: swap(v) for k, v in value.items()}
        return value

    spec.query = swap(spec.query)
    spec.headers = swap(spec.headers)
    spec.cookies = swap(spec.cookies)
    if spec.form is not None:
        spec.form = swap(spec.form)
    if spec.json is not None:
        spec.json = swap(spec.json)
    if spec.body is not None:
        spec.body = swap(spec.body)
    for part in (spec.files or {}).values():
        for key in ("filename", "content"):
            if isinstance(part, dict) and part.get(key) == old:
                part[key] = new
                changed[0] = True
    # the path is URL-encoded: a parameter keeps ``/`` literal only behind a ``path`` converter
    for safe in ("/", ""):
        quoted = quote(old, safe=safe)
        if quoted and quoted in spec.path:
            spec.path = spec.path.replace(quoted, quote(new, safe=safe))
            changed[0] = True
            break
    return changed[0]


def with_request_value(plan: ExploitPlan, old: str, new: str) -> Optional[ExploitPlan]:
    """A copy of ``plan`` whose request and setup requests carry ``new`` wherever they carried exactly ``old`` (a query,
    form, JSON, header, cookie, raw body or upload value, or the URL-encoded path); ``None`` when none carried it (a
    recipe encoded the value, or the request built it some other way).  The controls are left as they are."""
    if not old or old == new:
        return None
    out = copy.deepcopy(plan)
    changed = _swap_request_value(out.request, old, new)
    for step in out.setup:
        changed = _swap_request_value(step, old, new) or changed
    return out if changed else None


# --------------------------------------------------------------------------------------------
# registry (pkgutil auto-discovery)
# --------------------------------------------------------------------------------------------

_LOCK = threading.Lock()
_REGISTRY: Optional[Dict[str, FamilyVerifier]] = None
_ERRORS: Dict[str, str] = {}


def _collect(module: Any) -> List[FamilyVerifier]:
    found: List[FamilyVerifier] = []
    candidate = getattr(module, "VERIFIER", None)
    if candidate is None and callable(getattr(module, "register", None)):
        candidate = module.register()
    if candidate is None:
        return found
    items = candidate if isinstance(candidate, (list, tuple, set)) else [candidate]
    for item in items:
        if isinstance(item, FamilyVerifier) and item.id:
            found.append(item)
    return found


def _module_names() -> List[str]:
    import pyspector.verify.families as pkg

    names = {m.name for m in pkgutil.iter_modules(pkg.__path__) if not m.ispkg}
    try:  # frozen builds may not list modules; fall back to the catalog's verifier ids
        from pyspector.findings.catalog import ALLOWED_VERIFIERS
        names.update(ALLOWED_VERIFIERS)
    except Exception:  # pragma: no cover - catalog import problems must not break discovery
        pass
    return sorted(n for n in names if n not in _SKIP_MODULES and not n.startswith("_"))


def registry() -> Dict[str, FamilyVerifier]:
    """All discovered verifiers by id (built once; see :func:`reset_registry`)."""
    global _REGISTRY
    with _LOCK:
        if _REGISTRY is not None:
            return _REGISTRY
        found: Dict[str, FamilyVerifier] = {}
        _ERRORS.clear()
        for name in _module_names():
            full = "pyspector.verify.families.%s" % name
            try:
                module = importlib.import_module(full)
            except ModuleNotFoundError as exc:
                if exc.name == full:   # a catalog id without a module (yet): not an error
                    continue
                _ERRORS[name] = "%s: %s" % (type(exc).__name__, exc)
                continue
            except Exception as exc:
                _ERRORS[name] = "%s: %s" % (type(exc).__name__, exc)
                continue
            try:
                for verifier in _collect(module):
                    found.setdefault(verifier.id, verifier)
            except Exception as exc:
                _ERRORS[name] = "register failed: %s: %s" % (type(exc).__name__, exc)
        _REGISTRY = found
        return found


def reset_registry() -> None:
    """Forget the discovered verifiers (tests; modules are re-imported lazily from ``sys.modules``)."""
    global _REGISTRY
    with _LOCK:
        _REGISTRY = None


def registry_errors() -> Dict[str, str]:
    registry()
    return dict(_ERRORS)


def all_verifiers() -> List[FamilyVerifier]:
    return [v for _, v in sorted(registry().items())]


def get_verifier(verifier_id: str) -> Optional[FamilyVerifier]:
    return registry().get(verifier_id)


def verifier_for(descriptor: FindingDescriptor) -> Optional[FamilyVerifier]:
    """The verifier named by ``descriptor.verifier``, else the first one serving ``descriptor.family``."""
    reg = registry()
    if descriptor.verifier and descriptor.verifier in reg:
        return reg[descriptor.verifier]
    for verifier in all_verifiers():
        if descriptor.family in verifier.families:
            return verifier
    return None
