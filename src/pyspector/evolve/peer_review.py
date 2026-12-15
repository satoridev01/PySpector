"""Deterministic peer review of a staged recipe set.

Port of the reviewer idea of the reference tooling *without any model*: a fixed battery of checks
that a human could re-run and that always gives the same answer.  The reviewer is a tool; its result
is a :class:`ReviewReport` and (always) an attestation bound to the exact staged artifact
(:mod:`pyspector.evolve.attestation`), with ``decision == "approve"`` only when there is **no
blocking finding**.

Checks (``ReviewReport.checks`` / attestation ``checks``)

====================  ======================================================================
schema                ``evolve.schema.validate`` is clean (closed vocabularies, operator allowlists)
canonical_id          the id is the canonical content hash; no duplicates in the staged set
privacy               ``evolve.privacy.lint_recipe`` (+ caller ``private_terms``) is clean
applicability         class/sink family present, not a catch-all, shapes mutually consistent,
                      exploit recipes are request-driven
abstraction           no over-specific atoms: literals, identifiers, routes, repository shapes
                      (detection callees must belong to a public module, no hash/number-laden names)
operators             allowlisted exploit/fix operators only, operator can fix the class, params
                      validate against the fix registry's ``param_schema`` when importable; an inert
                      fix recipe's transformation is in the closed vocabulary of its class, without params
preconditions         preconditions AND negative constraints present (detection: structural predicates)
proof_gates           required controls / proof gates present and not weakened vs. comparable recipes
fixtures              >= 1 passing positive and >= 1 passing negative fixture, none failing
stats                 persisted stats/gates/evidence never claim more than the evidence supports
maturity              the claimed maturity never exceeds the *calculated* maturity
====================  ======================================================================

Decision: any *fatal* blocking finding (privacy, schema, forged maturity/stats/gates, weakened
proof, disallowed operator, a negative fixture that matched ...) -> ``reject``; other blocking
findings (missing fixtures, missing constraints, a catch-all applicability ...) -> ``needs-work``;
otherwise ``approve``.  An empty staged set never approves.

Fixtures are run through a :class:`FixtureRunner`.  :class:`RecordedEvidenceRunner` replays stored
evidence (bound to the recipe's canonical SHA-256, so evidence for an older version of the recipe
never counts); :class:`EngineFixtureRunner` evaluates a *runnable fixture app* through the
verification engine (exploit recipes) or the fix engine (fix recipes).  Fixture counts in the
attestation are the numbers the runner actually observed, never numbers claimed by the caller.

Invariants: deterministic; findings never echo recipe string values (only vocabulary-safe codes and
sanitised key paths), so a report can be logged; the review never writes to the corpus.

Python 3.9 compatible.
"""
from __future__ import annotations

import copy
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

try:  # pragma: no cover - typing.Protocol exists on 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore[assignment,misc]

from pyspector.evolve import attestation as att_mod
from pyspector.evolve import governance, operator_ids as ids, privacy, schema, stats as stats_mod
from pyspector.evolve.canonical import canonical_sha256, has_canonical_id
from pyspector.evolve.stats import OutcomeEvent

REVIEWER_VERSION = "1"
SEVERITIES = ("blocking", "warning", "info")
DECISIONS = ("approve", "reject", "needs-work")
CHECK_NAMES = (
    "schema", "canonical_id", "privacy", "applicability", "abstraction", "operators", "preconditions",
    "proof_gates", "fixtures", "stats", "maturity",
)

#: Codes that make a blocking finding *fatal* (decision ``reject``); other blocking codes are fixable
#: gaps (decision ``needs-work``).
FATAL_CODES = frozenset({
    "schema-invalid", "id-not-canonical", "duplicate-recipe", "privacy-violation", "operator-not-allowlisted",
    "operator-class-mismatch", "params-invalid", "proof-gates-weakened", "proof-gates-missing",
    "negative-fixture-matched", "stats-inconsistent", "gates-inflated", "maturity-forged",
    "evidence-quarantine-trigger", "callee-not-public", "overspecific-identifier",
})

_STDLIB_FALLBACK = frozenset(
    """abc argparse array ast asyncio base64 binascii bisect builtins bz2 calendar cgi codecs collections
    concurrent configparser contextlib copy csv ctypes datetime decimal difflib dis email encodings enum errno
    fcntl fileinput fnmatch fractions ftplib functools gc getpass gettext glob gzip hashlib heapq hmac html http
    imaplib importlib inspect io ipaddress itertools json keyword linecache locale logging lzma mailbox marshal
    math mimetypes mmap multiprocessing netrc numbers operator os pathlib pdb pickle pipes pkgutil platform plistlib
    poplib posix pprint profile pty pwd queue random re readline reprlib resource runpy sched secrets select
    selectors shelve shlex shutil signal site smtplib socket socketserver sqlite3 ssl stat statistics string
    struct subprocess sys sysconfig syslog tarfile telnetlib tempfile textwrap threading time timeit tkinter
    token tokenize trace traceback types typing unicodedata unittest urllib uuid venv warnings weakref webbrowser
    wsgiref xml xmlrpc zipfile zipimport zlib zoneinfo""".split()
)
#: Well-known public third-party packages whose API names may appear in detection recipes.
PUBLIC_PACKAGES = frozenset(
    """flask werkzeug jinja2 markupsafe django rest_framework fastapi starlette pydantic aiohttp requests httpx
    urllib3 yaml pyyaml lxml bs4 sqlalchemy psycopg2 pymysql sqlite3 pymongo redis celery click paramiko fabric
    jwt cryptography tornado bottle falcon sanic pyramid cherrypy flask_sqlalchemy flask_login peewee markdown
    mako pexpect sh plumbum docker boto3 botocore""".split()
)
PUBLIC_MODULES = frozenset(getattr(sys, "stdlib_module_names", ())) | _STDLIB_FALLBACK | PUBLIC_PACKAGES

#: entry shapes a source kind can produce (``None`` = any)
SOURCE_ENTRY_SHAPES: Dict[str, Optional[Set[str]]] = {
    "http": None,
    "http-any": None,
    "http-query": {"query-field"},
    "http-form": {"form-field", "multipart-field"},
    "http-json": {"json-field", "json-body"},
    "http-body": {"raw-body", "json-body"},
    "http-header": {"header-field"},
    "http-cookie": {"cookie-field"},
    "http-path": {"path-field"},
    "http-file": {"multipart-field"},
}

_NOISY_SEGMENT = re.compile(r"[0-9]{4,}|[0-9a-f]{8,}|^__|_[0-9a-f]{6,}$", re.IGNORECASE)
_PARAM_NOISY = re.compile(r"[0-9]{3,}|[0-9a-f]{8,}")

__all__ = [
    "Finding", "ReviewReport", "ReviewEvidence", "FixtureSpec", "FixtureResult", "FixtureRunner",
    "RecordedEvidenceRunner", "EngineFixtureRunner", "DefaultFixtureRunner", "coerce_evidence", "review",
    "is_public_module", "PUBLIC_MODULES", "FATAL_CODES", "CHECK_NAMES",
]


# --------------------------------------------------------------------------------------------
# data classes
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Finding:
    """One review finding.  ``path`` is ``<recipe id>`` or ``<recipe id>:<sanitised field path>``;
    ``detail`` never contains recipe string values."""

    code: str
    severity: str
    path: str
    detail: str
    check: str = ""

    @property
    def blocking(self) -> bool:
        return self.severity == "blocking"

    @property
    def fatal(self) -> bool:
        return self.blocking and self.code in FATAL_CODES

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "severity": self.severity, "path": self.path, "detail": self.detail,
                "check": self.check}


@dataclass
class ReviewReport:
    decision: str
    findings: List[Finding] = field(default_factory=list)
    checks: List[Dict[str, Any]] = field(default_factory=list)
    attestation: Optional[Dict[str, Any]] = None
    fixture_counts: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    recipe_ids: List[str] = field(default_factory=list)

    @property
    def approved(self) -> bool:
        return self.decision == "approve"

    @property
    def blocking(self) -> List[Finding]:
        return [f for f in self.findings if f.blocking]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "findings": [f.to_dict() for f in self.findings],
            "checks": [dict(c) for c in self.checks],
            "attestation": self.attestation,
            "fixture_counts": {k: list(v) for k, v in sorted(self.fixture_counts.items())},
            "recipe_ids": list(self.recipe_ids),
        }


@dataclass
class FixtureSpec:
    """One stored fixture of a recipe: ``polarity`` is ``positive`` (the recipe must succeed) or
    ``negative`` (it must not).  ``kind`` selects the runner: ``recorded`` or ``app``."""

    name: str
    polarity: str
    kind: str = "recorded"
    data: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FixtureSpec":
        data = raw.get("data")
        return cls(name=str(raw.get("name", "")), polarity=str(raw.get("polarity", "")),
                   kind=str(raw.get("kind", "recorded")), data=dict(data) if isinstance(data, Mapping) else {})

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "polarity": self.polarity, "kind": self.kind, "data": dict(self.data)}


@dataclass
class FixtureResult:
    passed: bool
    detail: str = ""


class FixtureRunner(Protocol):
    """Evaluates one fixture against one recipe.  Must be deterministic and must not raise for an
    ordinary failure (return ``FixtureResult(False, reason)``); an exception counts as a failure."""

    def run(self, recipe: Mapping[str, Any], fixture: FixtureSpec) -> FixtureResult: ...


@dataclass
class ReviewEvidence:
    """Everything private the review and the promotion decision consume."""

    events: List[Any] = field(default_factory=list)                 # OutcomeEvent | mapping
    fixtures: Dict[str, List[FixtureSpec]] = field(default_factory=dict)
    stable_regressions: List[str] = field(default_factory=list)
    release_quarantine: Set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ReviewEvidence":
        fixtures: Dict[str, List[FixtureSpec]] = {}
        raw_fixtures = raw.get("fixtures")
        if isinstance(raw_fixtures, Mapping):
            for rid, items in raw_fixtures.items():
                if isinstance(items, list):
                    fixtures[str(rid)] = [FixtureSpec.from_dict(i) for i in items if isinstance(i, Mapping)]
        return cls(
            events=[e for e in (raw.get("events") or []) if isinstance(e, (Mapping, OutcomeEvent))],
            fixtures=fixtures,
            stable_regressions=[str(x) for x in (raw.get("stable_regressions") or []) if x],
            release_quarantine={str(x) for x in (raw.get("release_quarantine") or [])},
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "events": [e.to_dict() if isinstance(e, OutcomeEvent) else dict(e) for e in self.events],
            "fixtures": {k: [f.to_dict() for f in v] for k, v in sorted(self.fixtures.items())},
            "stable_regressions": list(self.stable_regressions),
            "release_quarantine": sorted(self.release_quarantine),
        }

    def events_for(self, recipe_id: str) -> List[OutcomeEvent]:
        return [e for e in stats_mod.as_events(self.events) if e.recipe_id == recipe_id]


def coerce_evidence(evidence: Any) -> ReviewEvidence:
    """``None`` | :class:`ReviewEvidence` | ``governance.EvidenceBundle`` | mapping | list of events."""
    if evidence is None:
        return ReviewEvidence()
    if isinstance(evidence, ReviewEvidence):
        return evidence
    if isinstance(evidence, governance.EvidenceBundle):
        return ReviewEvidence(events=list(evidence.events), stable_regressions=list(evidence.stable_regressions),
                              release_quarantine={"*"} if evidence.release_quarantine else set())
    if isinstance(evidence, Mapping):
        return ReviewEvidence.from_dict(evidence)
    if isinstance(evidence, (list, tuple)):
        return ReviewEvidence(events=list(evidence))
    raise TypeError("evidence must be None, ReviewEvidence, EvidenceBundle, a mapping or a list of events")


# --------------------------------------------------------------------------------------------
# fixture runners
# --------------------------------------------------------------------------------------------

_SUCCESS_OUTCOME = {"exploit": ("verified",), "fix": ("proven",), "detection": ("detected",)}
_NEGATIVE_OUTCOMES = ("not-reproduced", "no-safe-fix", "not-matched", "rejected", "static-only")


class RecordedEvidenceRunner:
    """Replays stored fixture evidence.  ``data`` = ``{recipe_sha256, outcome}``; the evidence counts only
    when ``recipe_sha256`` equals the recipe's current canonical SHA-256.  A positive fixture passes on
    the kind's success outcome (exploit ``verified``, fix ``proven``, detection ``detected``); a negative
    fixture passes on an explicit non-success outcome (never on ``inconclusive``/unknown)."""

    def run(self, recipe: Mapping[str, Any], fixture: FixtureSpec) -> FixtureResult:
        data = fixture.data
        if data.get("recipe_sha256") != canonical_sha256(recipe):
            return FixtureResult(False, "evidence-not-bound-to-this-recipe-version")
        outcome = data.get("outcome")
        success = _SUCCESS_OUTCOME.get(str(recipe.get("kind")), ())
        if fixture.polarity == "positive":
            return FixtureResult(outcome in success, "positive-outcome" if outcome in success else "positive-not-reproduced")
        if fixture.polarity == "negative":
            if outcome in success:
                return FixtureResult(False, "negative-fixture-matched")
            ok = outcome in _NEGATIVE_OUTCOMES
            return FixtureResult(ok, "negative-outcome" if ok else "negative-outcome-unknown")
        return FixtureResult(False, "unknown-polarity")


class EngineFixtureRunner:
    """Evaluates a *runnable fixture app* with the real engines.

    ``fixture.data``: ``{"app_dir": <directory>, "descriptor": <FindingDescriptor dict>}``.

    * exploit recipes: :class:`pyspector.verify.engine.VerificationEngine` is run on the app with the
      recipe as the only hint (candidate hints allowed); a positive fixture passes when the finding is
      ``verified`` (complete causal proof), a negative one when it is not.
    * fix recipes: :func:`pyspector.fix.engine.propose_fix` with the recipe as the provider; a positive
      fixture passes when the recipe's operator produced a validated proposal, a negative one when the
      engine refused (``no-safe-fix``) or the recipe's operator was not applied.
    * detection recipes are evaluated through recorded evidence only.

    ``engine_factory(app_dir, options, book) -> engine`` and ``fix_proposer`` are injectable for tests.
    """

    def __init__(self, *, verify_options: Any = None, engine_factory: Optional[Callable[..., Any]] = None,
                 fix_proposer: Optional[Callable[..., Any]] = None) -> None:
        self.verify_options = verify_options
        self.engine_factory = engine_factory
        self.fix_proposer = fix_proposer

    def run(self, recipe: Mapping[str, Any], fixture: FixtureSpec) -> FixtureResult:
        if fixture.polarity not in ("positive", "negative"):
            return FixtureResult(False, "unknown-polarity")
        app_dir = fixture.data.get("app_dir")
        descriptor_raw = fixture.data.get("descriptor")
        if not isinstance(app_dir, str) or not isinstance(descriptor_raw, Mapping):
            return FixtureResult(False, "fixture-needs-app_dir-and-descriptor")
        from pyspector.findings.model import FindingDescriptor

        descriptor = FindingDescriptor.from_dict(dict(descriptor_raw))
        kind = recipe.get("kind")
        if kind == "exploit":
            success = self._exploit(recipe, Path(app_dir), descriptor)
        elif kind == "fix":
            success = self._fix(recipe, Path(app_dir), descriptor)
        else:
            return FixtureResult(False, "unsupported-recipe-kind")
        if fixture.polarity == "positive":
            return FixtureResult(success, "positive-pass" if success else "positive-not-reproduced")
        return FixtureResult(not success, "negative-pass" if not success else "negative-fixture-matched")

    def _exploit(self, recipe: Mapping[str, Any], app_dir: Path, descriptor: Any) -> bool:
        from dataclasses import replace

        from pyspector.verify.options import VerifyOptions
        from pyspector.verify.planning import StrategyHint
        from pyspector.verify.recipes_runtime import ListRecipeBook

        hint = StrategyHint(
            recipe_id=str(recipe["id"]), operators=[str(o) for o in recipe.get("operators", [])],
            maturity="candidate",
            payload_family=recipe.get("payload_family") if recipe.get("payload_family") != "native" else None,
            oracle_family=recipe.get("oracle_family") if recipe.get("oracle_family") != "native" else None)
        book = ListRecipeBook([hint])
        options = replace(self.verify_options or VerifyOptions(), recipes=book, use_candidate_recipes=True)
        if self.engine_factory is not None:
            engine = self.engine_factory(app_dir, options, book)
        else:
            from pyspector.verify.engine import VerificationEngine

            engine = VerificationEngine(app_dir, options, recipes=book)
        results = engine.verify([descriptor])
        result = results.get(descriptor.finding_id)
        return bool(result is not None and result.outcome == "verified" and not result.proof_errors())

    def _fix(self, recipe: Mapping[str, Any], app_dir: Path, descriptor: Any) -> bool:
        from pyspector.fix.engine import FixCandidate, FixProposal, propose_fix

        if schema.is_transformation_fix(recipe):
            return False                  # inert guidance: there is no operator to materialize it
        candidate = FixCandidate(operator=str(recipe.get("operator")), params=dict(recipe.get("params") or {}),
                                 recipe_id=str(recipe.get("id")), maturity="candidate")

        class _Provider:
            def fix_candidates(self, _descriptor: Any) -> List[Any]:
                return [candidate]

        proposer = self.fix_proposer or propose_fix
        proposal = proposer(app_dir, descriptor, None, _Provider())
        return isinstance(proposal, FixProposal) and getattr(proposal, "operator", None) == candidate.operator


class DefaultFixtureRunner:
    """Dispatch on ``fixture.kind``: ``recorded`` -> :class:`RecordedEvidenceRunner`, ``app`` -> the engines."""

    def __init__(self, recorded: Optional[FixtureRunner] = None, app: Optional[FixtureRunner] = None) -> None:
        self.recorded = recorded or RecordedEvidenceRunner()
        self.app = app or EngineFixtureRunner()

    def run(self, recipe: Mapping[str, Any], fixture: FixtureSpec) -> FixtureResult:
        if fixture.kind == "recorded":
            return self.recorded.run(recipe, fixture)
        if fixture.kind == "app":
            return self.app.run(recipe, fixture)
        return FixtureResult(False, "unknown-fixture-kind")


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def is_public_module(name: str, extra: Iterable[str] = ()) -> bool:
    root = str(name).split(".", 1)[0]
    return root in PUBLIC_MODULES or root in set(extra)


def _safe_path(path: str) -> str:
    """Key path with every non-vocabulary key replaced (keys of a malicious recipe may be private)."""
    out = []
    for part in path.split("."):
        out.append(part if part.isdigit() or part in privacy.KNOWN_KEYS else "<key>")
    return ".".join(out)


def _scrub(message: str) -> str:
    """Schema messages may list unknown (possibly private) key names: report only how many there were."""
    marker = "unknown fields:"
    if marker in message:
        head, _, tail = message.partition(marker)
        return "%s%s %d" % (head, marker, len([t for t in tail.split(",") if t.strip()]))
    return message


def _catalog_sink_families() -> Set[str]:
    try:
        from pyspector.findings import catalog

        return {e.sink_family for e in catalog.load_catalog().values()}
    except Exception:  # pragma: no cover - catalog unavailable
        return set()


def _gate_set(recipe: Mapping[str, Any]) -> Set[str]:
    key = "controls" if recipe.get("kind") == "exploit" else "proof"
    values = recipe.get(key)
    return {v for v in values if isinstance(v, str)} if isinstance(values, list) else set()


def _identity(recipe: Mapping[str, Any]) -> Tuple[str, str, str, str]:
    kind = str(recipe.get("kind"))
    if kind == "exploit":
        core = ",".join(sorted(recipe.get("operators") or []))
    elif schema.is_transformation_fix(recipe):
        core = "transformation:%s" % recipe.get("transformation")
    else:
        core = str(recipe.get("operator"))
    app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
    return kind, stats_mod.applicability_signature(app), core, str(recipe.get("oracle_family") or "")


class _Ctx:
    def __init__(self, recipe: Mapping[str, Any], findings: List[Finding]) -> None:
        self.recipe = recipe
        self.findings = findings
        self.rid = str(recipe.get("id", "<no-id>")) if schema.ID_RE.match(str(recipe.get("id", ""))) else "<invalid-id>"

    def add(self, check: str, code: str, severity: str, detail: str, path: str = "") -> None:
        self.findings.append(Finding(code, severity, self.rid + (":" + _safe_path(path) if path else ""), detail, check))

    def block(self, check: str, code: str, detail: str, path: str = "") -> None:
        self.add(check, code, "blocking", detail, path)

    def warn(self, check: str, code: str, detail: str, path: str = "") -> None:
        self.add(check, code, "warning", detail, path)


# --------------------------------------------------------------------------------------------
# individual checks
# --------------------------------------------------------------------------------------------

def _check_schema(ctx: _Ctx) -> None:
    errors = [e for e in schema.validate(ctx.recipe) if not e.startswith("id ")]
    for err in errors[:12]:
        ctx.block("schema", "schema-invalid", _scrub(err)[:200])
    if len(errors) > 12:
        ctx.block("schema", "schema-invalid", "%d further schema errors" % (len(errors) - 12))


def _check_canonical(ctx: _Ctx) -> None:
    try:
        ok = has_canonical_id(ctx.recipe)
    except (TypeError, ValueError):
        ok = False
    if not ok:
        ctx.block("canonical_id", "id-not-canonical", "the id is not the canonical content hash", "id")


def _check_privacy(ctx: _Ctx, private_terms: Sequence[str]) -> None:
    for violation in privacy.lint_recipe(ctx.recipe, private_terms=private_terms)[:25]:
        ctx.block("privacy", "privacy-violation", "%s: %s" % (violation.code, violation.message), violation.path)


def _check_applicability(ctx: _Ctx) -> None:
    recipe = ctx.recipe
    kind = recipe.get("kind")
    app = recipe.get("applicability")
    if not isinstance(app, Mapping):
        ctx.block("applicability", "applicability-incomplete", "applicability is missing", "applicability")
        return
    for name in ("class", "sink_family"):
        if not app.get(name):
            ctx.block("applicability", "applicability-incomplete", "applicability.%s is missing" % name,
                      "applicability." + name)
    source_kind, entry, flow = app.get("source_kind"), app.get("entry_shape"), app.get("flow_shape")
    if kind == "exploit":
        if source_kind is not None and source_kind not in ids.HTTP_SOURCE_KIND_NAMES and source_kind != "http":
            ctx.block("applicability", "exploit-not-request-driven",
                      "exploit recipes apply to request-driven sources only", "applicability.source_kind")
        if flow == "unknown":
            ctx.block("applicability", "applicability-too-broad",
                      "a recipe for unanalysed flows applies to everything", "applicability.flow_shape")
        if app.get("framework") is None:
            ctx.warn("applicability", "framework-unspecified", "no framework is named", "applicability.framework")
    elif kind == "fix":
        constrained = [n for n in ("source_kind", "flow_shape", "framework") if app.get(n) is not None]
        if not constrained or flow == "unknown":
            ctx.block("applicability", "applicability-too-broad",
                      "a fix recipe must constrain the source kind, flow shape or framework", "applicability")
    allowed = SOURCE_ENTRY_SHAPES.get(str(source_kind)) if source_kind is not None else None
    if entry is not None and allowed is not None and entry not in allowed:
        ctx.block("applicability", "applicability-inconsistent",
                  "entry_shape cannot be produced by this source_kind", "applicability.entry_shape")


def _check_abstraction(ctx: _Ctx, public_modules: Sequence[str], families: Set[str]) -> None:
    recipe = ctx.recipe
    app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
    family = app.get("sink_family")
    if isinstance(family, str):
        if _NOISY_SEGMENT.search(family):
            ctx.block("abstraction", "overspecific-identifier", "sink_family looks identifier- or hash-specific",
                      "applicability.sink_family")
        elif families and family not in families:
            # a free-form family name is an open channel for customer/repository identifiers: only catalogued
            # (public) families may enter a recipe
            if recipe.get("kind") == "detection":     # a new public sink may legitimately predate the catalog
                ctx.warn("abstraction", "sink-family-uncatalogued",
                         "sink_family is not a catalogued sink family", "applicability.sink_family")
            else:
                ctx.block("abstraction", "sink-family-uncatalogued",
                          "sink_family is not a catalogued sink family", "applicability.sink_family")
    if recipe.get("kind") == "detection":
        cap = recipe.get("capability") if isinstance(recipe.get("capability"), Mapping) else {}
        callee = cap.get("callee")
        if isinstance(callee, str):
            segments = callee.split(".")
            if any(_NOISY_SEGMENT.search(s) for s in segments) or len(segments) > 5:
                ctx.block("abstraction", "overspecific-identifier",
                          "callee looks repository-specific (hash/number-laden or too deep)", "capability.callee")
            elif not is_public_module(callee, public_modules):
                ctx.block("abstraction", "callee-not-public",
                          "callee does not belong to a public module; internal names never enter recipes",
                          "capability.callee")
        for index, pred in enumerate(recipe.get("predicates") or []):
            module = pred.get("module") if isinstance(pred, Mapping) else None
            if isinstance(module, str) and not is_public_module(module, public_modules):
                ctx.block("abstraction", "callee-not-public", "predicate module is not a public module",
                          "predicates.%d.module" % index)
    params = recipe.get("params")
    if isinstance(params, Mapping):
        for key, value in params.items():
            values = value if isinstance(value, list) else [value]
            if any(isinstance(v, str) and _PARAM_NOISY.search(v) for v in values):
                ctx.warn("abstraction", "param-looks-specific", "a parameter value looks like an identifier or hash",
                         "params.%s" % key)


def _fix_registry() -> Any:
    try:
        from pyspector.fix import registry

        return registry.default_registry()
    except Exception:  # pragma: no cover - registry not importable
        return None


def _check_operators(ctx: _Ctx) -> None:
    recipe = ctx.recipe
    kind = recipe.get("kind")
    if kind == "exploit":
        for op in recipe.get("operators") or []:
            if not ids.is_exploit_operator(op):
                ctx.block("operators", "operator-not-allowlisted", "operator is not on the exploit allowlist", "operators")
    elif kind == "fix" and schema.is_transformation_fix(recipe):
        # inert guidance: a closed-vocabulary kind of transformation that nothing executes
        transformation = recipe.get("transformation")
        if not ids.is_fix_transformation(transformation):
            ctx.block("operators", "operator-not-allowlisted", "transformation is not in the closed vocabulary",
                      "transformation")
            return
        app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
        cls = app.get("class")
        if cls in ids.RECIPE_CLASS_SET and cls not in ids.FIX_TRANSFORMATION_CLASSES[str(transformation)]:
            ctx.block("operators", "operator-class-mismatch", "the transformation does not fix this class",
                      "transformation")
        if "params" in recipe:
            ctx.block("operators", "params-invalid", "a transformation recipe takes no parameters", "params")
    elif kind == "fix":
        op = recipe.get("operator")
        if not ids.is_fix_operator(op):
            ctx.block("operators", "operator-not-allowlisted", "operator is not on the fix allowlist", "operator")
            return
        app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
        cls = app.get("class")
        if cls in ids.RECIPE_CLASS_SET and cls not in ids.FIX_OPERATOR_CLASSES[str(op)]:
            ctx.block("operators", "operator-class-mismatch", "the operator cannot fix this class", "operator")
        registry = _fix_registry()
        if registry is not None:
            if str(op) not in registry:
                ctx.block("operators", "operator-unregistered",
                          "the operator is allowlisted but not (yet) implemented by the fix registry", "operator")
            else:
                try:
                    registry.validate_params(str(op), dict(recipe.get("params") or {}))
                except Exception:
                    ctx.block("operators", "params-invalid", "params do not satisfy the operator's param_schema", "params")


def _check_constraints(ctx: _Ctx) -> None:
    recipe = ctx.recipe
    kind = recipe.get("kind")
    if kind == "detection":
        types = [p.get("type") for p in recipe.get("predicates") or [] if isinstance(p, Mapping)]
        cap = recipe.get("capability") if isinstance(recipe.get("capability"), Mapping) else {}
        structural = ids.STRUCTURAL_PREDICATES_BY_CAPABILITY.get(str(cap.get("type")), ())
        if not any(t in structural for t in types):
            ctx.block("preconditions", "predicates-not-structural",
                      "a detection recipe needs a structural predicate, an API name alone is never enough", "predicates")
        return
    if not recipe.get("preconditions"):
        ctx.block("preconditions", "preconditions-missing", "no preconditions are stated", "preconditions")
    if not recipe.get("negative_constraints"):
        ctx.block("preconditions", "negative-constraints-missing", "no negative constraints are stated",
                  "negative_constraints")
    pre = [p for p in recipe.get("preconditions") or [] if p in ids.DESCRIPTOR_PRECONDITIONS]
    if recipe.get("preconditions") and not pre:
        ctx.warn("preconditions", "deferred-preconditions-only",
                 "no precondition can be evaluated from the finding alone", "preconditions")


def _check_proof_gates(ctx: _Ctx, peers: Sequence[Mapping[str, Any]]) -> None:
    recipe = ctx.recipe
    kind = recipe.get("kind")
    if kind == "detection":
        return
    gates = _gate_set(recipe)
    required = ids.EXPLOIT_REQUIRED_CONTROLS if kind == "exploit" else ids.FIX_REQUIRED_PROOF_GATES
    field_name = "controls" if kind == "exploit" else "proof"
    missing = [g for g in required if g not in gates]
    if missing:
        ctx.block("proof_gates", "proof-gates-missing", "required gates missing: %s" % ", ".join(missing), field_name)
    if kind == "fix":
        for gate in ids.FIX_PROOF_GATES:
            if gate not in gates and gate not in required:
                ctx.warn("proof_gates", "proof-gate-optional-missing", "proof gate %s is not demanded" % gate, field_name)
    me = _identity(recipe)
    for peer in peers:
        if peer is recipe or peer.get("id") == recipe.get("id") or _identity(peer) != me:
            continue
        theirs = _gate_set(peer)
        if gates < theirs:
            ctx.block("proof_gates", "proof-gates-weakened",
                      "a comparable recipe demands strictly more gates (%s)" % ", ".join(sorted(theirs - gates)),
                      field_name)
            break


def _provisional_attestation(recipe: Mapping[str, Any]) -> Dict[str, Any]:
    return {"schema_version": governance.ATTESTATION_SCHEMA, "policy": governance.ATTESTATION_POLICY, "approved": True,
            "recipe_sha256": canonical_sha256(recipe), "reviewer": {"id": "provisional"},
            "checks": {name: True for name in governance.ATTESTATION_CHECKS}}


def _check_stats_and_maturity(ctx: _Ctx, events: List[OutcomeEvent], pos: int, neg: int, existing: Optional[Mapping[str, Any]],
                              ev: ReviewEvidence) -> None:
    recipe = ctx.recipe
    kind = str(recipe.get("kind"))
    bundle = governance.EvidenceBundle(
        events=events, positive_fixtures=pos, negative_fixtures=neg, attestation=_provisional_attestation(recipe),
        stable_regressions=list(ev.stable_regressions),
        release_quarantine=("*" in ev.release_quarantine or str(recipe.get("id")) in ev.release_quarantine))
    claimed = recipe.get("maturity")
    # --- stats / gates / evidence never claim more than the evidence supports -----------------
    baseline = stats_mod.aggregate(events, collapse=True).get(str(recipe.get("id")))
    base_stats = baseline.to_dict() if baseline is not None else {}
    base_stats["independent_shapes"] = stats_mod.independent_shape_count(events, kind)
    prior = existing.get("stats") if isinstance(existing, Mapping) and isinstance(existing.get("stats"), Mapping) else {}
    claimed_stats = recipe.get("stats")
    if isinstance(claimed_stats, Mapping):
        for name, value in claimed_stats.items():
            if name in ("rejected", "duration_s", "docker_minutes"):
                continue
            limit = max(int(base_stats.get(name, 0) or 0), int(prior.get(name, 0) or 0))
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value > limit:
                ctx.block("stats", "stats-inconsistent", "stats.%s exceeds what the evidence shows" % name, "stats")
    summary = governance.compute_maturity(dict(recipe, maturity="guidance"), bundle).summary
    gates = recipe.get("gates")
    if isinstance(gates, Mapping):
        prior_gates = existing.get("gates") if isinstance(existing, Mapping) and isinstance(existing.get("gates"), Mapping) else {}
        for name, observed in (("positive_fixtures", pos), ("negative_fixtures", neg)):
            if int(gates.get(name, 0) or 0) > max(observed, int(prior_gates.get(name, 0) or 0)):
                ctx.block("stats", "gates-inflated", "gates.%s exceeds the fixtures that actually pass" % name, "gates")
        if gates.get("holdout_passed") is True and summary.holdout_passes < 1 and not prior_gates.get("holdout_passed"):
            ctx.block("stats", "gates-inflated", "holdout_passed is claimed without a holdout pass", "gates")
        if gates.get("peer_reviewed") is True and gates.get("review_sha256") != canonical_sha256(recipe):
            ctx.block("stats", "gates-inflated", "peer_reviewed is claimed for a different artifact", "gates")
    evidence_claim = recipe.get("evidence")
    if isinstance(evidence_claim, Mapping):
        observed_counts = {
            "events": summary.events, "positive_passes": summary.positive_passes,
            "negative_passes": summary.negative_passes, "holdout_positive_passes": summary.holdout_passes,
            "independent_repositories": summary.independent_repositories,
        }
        prior_ev = existing.get("evidence") if isinstance(existing, Mapping) and isinstance(existing.get("evidence"), Mapping) else {}
        for name, observed in observed_counts.items():
            value = evidence_claim.get(name, 0)
            if isinstance(value, int) and value > max(observed, int(prior_ev.get(name, 0) or 0)):
                ctx.block("stats", "stats-inconsistent", "evidence.%s exceeds what the events show" % name, "evidence")
    # --- maturity -----------------------------------------------------------------------------
    if claimed == "quarantined":
        ctx.warn("maturity", "staged-recipe-quarantined", "a quarantined recipe is being staged", "maturity")
        return
    result = governance.compute_maturity(recipe, bundle)
    if result.earned == "quarantined":
        ctx.block("maturity", "evidence-quarantine-trigger",
                  "the evidence triggers quarantine: %s" % ", ".join(result.reasons[:4]))
        return
    if governance.R_NOT_EARNED in result.reasons:
        ctx.block("maturity", "maturity-forged",
                  "claimed maturity %s exceeds the calculated maturity %s" % (result.claimed, result.earned), "maturity")


# --------------------------------------------------------------------------------------------
# review
# --------------------------------------------------------------------------------------------

def review(
    staged: Any,
    evidence: Any = None,
    runner: Optional[FixtureRunner] = None,
    *,
    existing: Sequence[Mapping[str, Any]] = (),
    public_modules: Sequence[str] = (),
    private_terms: Sequence[str] = (),
    base_manifest_sha256: Optional[str] = None,
    key: Optional[bytes] = None,
    now: Optional[float] = None,
    kind: str = "promotion",
) -> ReviewReport:
    """Review ``staged`` (a recipe list or an object with ``.recipes``/``.base_manifest_sha256``).

    ``existing`` are the live corpus recipes (for the weakened-proof comparison and stats baselines);
    ``public_modules`` extends the public-module allowlist for detection callees; ``private_terms``
    are run-specific strings that must not appear anywhere.  Always returns an attestation: approving
    only when there is no blocking finding (a rejecting one otherwise, which promotion refuses)."""
    recipes = [r for r in (getattr(staged, "recipes", staged) or [])]
    base = base_manifest_sha256 or getattr(staged, "base_manifest_sha256", None)
    ev = coerce_evidence(evidence)
    run = runner or DefaultFixtureRunner()
    existing_by_id = {str(r.get("id")): r for r in existing if isinstance(r, Mapping)}
    families = _catalog_sink_families()
    findings: List[Finding] = []
    counts: Dict[str, Tuple[int, int]] = {}

    seen: Set[str] = set()
    for recipe in recipes:
        rid = str(recipe.get("id", ""))
        if rid in seen:
            findings.append(Finding("duplicate-recipe", "blocking", rid or "<no-id>", "the staged set lists a recipe twice",
                                    "canonical_id"))
        seen.add(rid)
    if not recipes:
        findings.append(Finding("no-recipes", "blocking", "<set>", "nothing is staged", "schema"))
    peers = list(recipes) + [r for r in existing_by_id.values() if str(r.get("id")) not in seen]

    for recipe in recipes:
        ctx = _Ctx(recipe, findings)
        _check_schema(ctx)
        _check_canonical(ctx)
        _check_privacy(ctx, private_terms)
        _check_applicability(ctx)
        _check_abstraction(ctx, public_modules, families)
        _check_operators(ctx)
        _check_constraints(ctx)
        _check_proof_gates(ctx, peers)
        pos = neg = 0
        specs = ev.fixtures.get(str(recipe.get("id")), [])
        for spec in specs:
            try:
                result = run.run(recipe, spec)
            except Exception as exc:
                result = FixtureResult(False, "fixture-error:%s" % type(exc).__name__)
            if result.passed:
                if spec.polarity == "positive":
                    pos += 1
                elif spec.polarity == "negative":
                    neg += 1
            elif result.detail == "negative-fixture-matched":
                ctx.block("fixtures", "negative-fixture-matched", "a negative fixture was matched by the recipe", "fixtures")
            else:
                ctx.block("fixtures", "fixture-failed", "a %s fixture failed (%s)" % (spec.polarity, result.detail[:60]),
                          "fixtures")
        if pos < 1:
            ctx.block("fixtures", "fixtures-missing", "no passing positive fixture", "fixtures")
        if neg < 1:
            ctx.block("fixtures", "fixtures-missing", "no passing negative fixture", "fixtures")
        counts[str(recipe.get("id"))] = (pos, neg)
        _check_stats_and_maturity(ctx, ev.events_for(str(recipe.get("id"))), pos, neg,
                                  existing_by_id.get(str(recipe.get("id"))), ev)

    checks: List[Dict[str, Any]] = []
    for name in CHECK_NAMES:
        failed = [f for f in findings if f.check == name and f.blocking]
        checks.append({"name": name, "passed": not failed,
                       "detail": "%d recipe(s) reviewed, %d blocking finding(s)" % (len(recipes), len(failed))})
    # check names the findings did not attribute (no-recipes / duplicates) still fail the set
    blocking = [f for f in findings if f.blocking]
    if not recipes:
        decision = "needs-work"
    elif any(f.fatal for f in blocking):
        decision = "reject"
    elif blocking:
        decision = "needs-work"
    else:
        decision = "approve"
    attestation: Optional[Dict[str, Any]] = att_mod.create_attestation(
        recipes, checks, "approve" if decision == "approve" else "reject", base_manifest_sha256=base, kind=kind,
        fixtures=counts, key=key, now=now, reviewer_version=REVIEWER_VERSION)
    findings.sort(key=lambda f: (f.severity != "blocking", f.path, f.code, f.detail))
    return ReviewReport(decision, findings, checks, attestation, counts, sorted(str(r.get("id")) for r in recipes))
