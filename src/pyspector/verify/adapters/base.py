"""Framework-adapter contract of the verification engine.

An adapter turns a *repository* plus a :class:`~pyspector.findings.model.FindingDescriptor` into
everything the engine needs to drive a request at the finding: how the app is launched
(:class:`AppModel.launch`), which route reaches the vulnerable handler (:meth:`resolve_route`), which
native request strategies exist (:meth:`variants`) and the concrete request for one strategy
(:meth:`build_request`).

Invariants
----------
* ``detect`` and ``discover`` are **static**: they read files and parse them with :mod:`ast`; they
  never import, exec or run repository code on the host.  Execution only ever happens later, inside
  a sandbox.
* Every path in an :class:`AppModel` / :class:`RouteSpec` is POSIX and relative to the project root
  (``app_dir`` is ``"."`` for a single-app repository).
* ``build_request`` is a pure function of its arguments: same inputs, same :class:`RequestSpec`.
* Adapters are discovered by :mod:`pyspector.verify.adapters` (a module-level ``ADAPTER`` instance);
  adding a framework means adding one file.

Python 3.9 compatible.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor, InputSpec, to_plain
from pyspector.verify.models import RequestSpec
from pyspector.verify.sandbox.base import LaunchSpec

if TYPE_CHECKING:  # pragma: no cover
    from pyspector.verify.models import ExploitPlan

#: Strategy names accepted by :meth:`FrameworkAdapter.build_request` (``socketio``: the event of a Socket.IO route).
VARIANTS = ("query", "form", "json", "path", "header", "cookie", "multipart", "body", "socketio")


@dataclass
class DbInfo:
    """A database the application talks to.  ``external`` means a server that the offline sandbox
    cannot provide (everything except sqlite files / in-memory sqlite)."""

    kind: str                              # sqlite|postgres|mysql|mongo|other|none
    detail: Optional[str] = None
    external: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class RouteSpec:
    """One HTTP route as the framework will serve it (a fully expanded path)."""

    path: str                                          # framework syntax, blueprint prefixes applied
    methods: List[str]
    handler: str                                       # function / method name
    handler_qualname: str                              # "UserAPI.post", "create_app.<locals>.index" is "index"
    file: Optional[str] = None                         # handler definition file (POSIX, project-relative)
    line: Optional[int] = None                         # handler ``def`` line
    end_line: Optional[int] = None
    module: Optional[str] = None
    params: List[InputSpec] = field(default_factory=list)
    body_kind: Optional[str] = None                    # json|form|multipart|raw|none
    auth_required: Optional[bool] = None
    extras: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    def input(self, name: str, location: Optional[str] = None) -> Optional[InputSpec]:
        for p in self.params:
            if p.name == name and (location is None or p.location == location):
                return p
        return None


@dataclass
class Detection:
    """Result of :meth:`FrameworkAdapter.detect`: which adapter, how sure, and why."""

    adapter: str
    confidence: float
    evidence: List[str] = field(default_factory=list)
    app_dir: str = "."
    #: the application object to launch when the directory has several (an adapter's entry id, ``module.py:attr``);
    #: ``None``: the adapter's best
    entry: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class AppModel:
    """Static model of a web application, enough to launch it and to address its routes."""

    framework: str
    project_root: str
    app_dir: str
    routes: List[RouteSpec]
    launch: LaunchSpec
    health_path: str = "/"
    databases: List[DbInfo] = field(default_factory=list)
    python_version: Optional[str] = None
    entrypoint: Optional[str] = None                   # "module:attr" or "module:factory()"
    notes: List[str] = field(default_factory=list)
    #: Fallback launch plans to try (in order) when ``launch`` fails to start.
    alt_launches: List[LaunchSpec] = field(default_factory=list)
    #: Engines the Docker sandbox starts as backing services for this app (``verify.services``).
    services_provided: List[str] = field(default_factory=list)
    #: The runtime the project declares for this app and its alternatives (``adapters.environment``).
    environment: Optional[Dict[str, Any]] = None
    #: Why nothing can start the app (no application object found statically, no command the project declares, and
    #: the server's own default cannot find one either); ``None`` when it can be launched.
    unlaunchable: Optional[str] = None
    #: The entry launched (``module.py:attr``) and, for a directory with several application objects, the entry that
    #: serves each of them (``file|scope|name`` of the object -> its entry id): a route another object serves is
    #: verified on that object's own launch.
    entry: Optional[str] = None
    entries: Dict[str, str] = field(default_factory=dict)
    #: The settings the sandbox set to its throw-away account (``verify.seed_accounts``): a project script that reads
    #: them creates that account (``adapters.environment.declared_seed_scripts``).
    seeded_settings: List[str] = field(default_factory=list)
    #: The parts of the project the app runs from (project-relative files and directories, the rest is not copied into
    #: the sandbox); empty: all of it.  An Odoo tree serves the modules of one addon's install from its core and those
    #: addons.
    copy_paths: List[str] = field(default_factory=list)
    #: Directories inside those parts the app never reads (project-relative): not copied into the sandbox either.  A
    #: database an Odoo tree creates in English reads none of its addons' translation catalogs.
    copy_exclude: List[str] = field(default_factory=list)
    #: The runtime the project declares ships every dependency the app imports (the official image of an Odoo series):
    #: none is inferred or installed.
    runtime_dependencies: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @property
    def needs_external_database(self) -> bool:
        """True when only external servers were found: a sqlite fallback means the sandbox can run
        (the app picks it when the external settings are absent).  A server the detection could not name, whose
        URL the app reads from the environment (``env:DATABASE_URL``), is provided once the sandbox started the
        project's services and the launch sets that variable (an app that got Postgres and its DATABASE_URL was
        still skipped as needing an external database)."""
        if any(d.kind == "sqlite" and not d.external for d in self.databases):
            return False
        env = getattr(self.launch, "env", None) or {}

        def provided(db: Any) -> bool:
            if db.kind in self.services_provided:
                return True
            detail = str(getattr(db, "detail", "") or "")
            return bool(self.services_provided) and detail.startswith("env:") and detail[4:] in env

        return any(d.external and not provided(d) for d in self.databases)


class PreconditionRefused(Exception):
    """A hint's preconditions the adapter will not set up (see :meth:`FrameworkAdapter.apply_preconditions`)."""


class FrameworkAdapter(ABC):
    """Static discovery + request construction for one web framework."""

    name: str = ""

    @abstractmethod
    def detect(self, project_root: Path) -> Optional[Detection]:
        """Static framework detection (dependencies and imports); ``None`` when not this framework."""

    def detect_all(self, project_root: Path) -> List[Detection]:
        """One detection per application directory of a multi-app repository (default: ``detect``)."""
        found = self.detect(project_root)
        return [found] if found is not None else []

    @abstractmethod
    def discover(self, project_root: Path, detection: Detection) -> AppModel:
        """STATIC ONLY: build the :class:`AppModel`.  Never import or execute repository code."""

    @abstractmethod
    def resolve_route(self, app: AppModel, descriptor: FindingDescriptor) -> Optional[RouteSpec]:
        """The route whose handler (or a function it calls) contains the finding, or ``None``."""

    @abstractmethod
    def variants(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[str]:
        """Ordered native request strategies (subset of :data:`VARIANTS`) the route can take."""

    @abstractmethod
    def build_request(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor,
                      value: str, variant: str) -> RequestSpec:
        """Put ``value`` into the tainted input, fill required siblings with benign values and set
        method / content type / encoding for ``variant``."""

    # -- protocol hooks (a plain HTTP framework keeps the defaults) ----------------------------------
    def setup_requests(self, app: AppModel, route: RouteSpec, descriptor: FindingDescriptor) -> List[RequestSpec]:
        """Requests every exploit plan for ``route`` sends first, before its own setup: the handshake a protocol
        served over HTTP requires (MCP's ``initialize``).  What they hand out (a session header, cookies) is carried
        to the exploit and its controls (``verify.session``)."""
        return []

    def plan_facts(self, app: AppModel, route: RouteSpec) -> Dict[str, str]:
        """Facts every plan for ``route`` records in its ``shape`` (the MCP tool and how the sandbox reached its
        server, which the CVSS rating reads)."""
        return {}

    def ai_context(self, app: AppModel, route: RouteSpec, running: Any) -> Dict[str, Any]:
        """What the running app says that an AI lane may name in a hint's preconditions (an Odoo install's own groups
        and models); ``{}`` when the framework offers none."""
        return {}

    def apply_preconditions(self, app: AppModel, route: RouteSpec, running: Any,
                            preconditions: Dict[str, Any]) -> Dict[str, Any]:
        """Set up, as the app's administrator, what an AI lane's hint says the attacker needs before the request
        (``ai_exploit.preconditions``): ``{"siblings": {input: value}, "setup": [request dicts sent again before every
        attempt], "summary": what was set up}``; raise :class:`PreconditionRefused` when the framework cannot, or
        the preconditions would make the attacker an administrator."""
        raise PreconditionRefused("the %s adapter sets up no preconditions" % self.name)

    def start_failure_summary(self, app: AppModel, detail: str) -> Optional[str]:
        """What stopped the app from starting, in a sentence, when the framework's own log says it plainly (the log
        ``detail`` follows it in the finding's reason)."""
        return None

    def repair_start(self, app: AppModel, launch: Any, copy_dir: Path, detail: str, advisor: Any,
                     events: Any) -> Optional[Tuple[Any, str]]:
        """After the app failed to start with ``detail`` and no generic remedy applied: a changed launch (and copy) to
        start instead, with a note saying what changed, or None.  ``advisor`` is the AI lane's model client (None
        outside the AI lane)."""
        return None

    def align_running(self, app: AppModel, running: Any) -> int:
        """Correct the static model with what the started app itself says (an MCP server's tool schemas); returns how
        many routes changed."""
        return 0

    def prepare_replay(self, app: AppModel, plan: "ExploitPlan", running: Any) -> int:
        """Prepare a freshly started app, before a replay of ``plan``, the way :meth:`align_running` prepared the app
        the plan was verified on (records an administrator created, which the plan's requests rely on); returns how
        many requests were sent."""
        return 0

    def reproduction(self, app: AppModel, plan: "ExploitPlan", base_url: str) -> Optional[List[str]]:
        """The commands a reader runs to reproduce a verified ``plan`` when ``curl`` of its requests cannot (a
        protocol session); ``None``: the requests' ``curl``."""
        return None
