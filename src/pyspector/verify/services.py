"""The backing services an app needs before it serves, and how it reaches them (as JSSpector's ``services.rs``).

Many applications exit at startup, or fail every request, without their database: a connection pool that raises,
an ORM ``create_all()`` that cannot connect, a cache client that refuses.  Instead of skipping such an app the
Docker sandbox reproduces the precondition honestly: it starts throwaway service containers on the sandbox's
internal network and tells the app where they are.  What to start comes, in order, from:

1. the repository's own Compose files (from the app's directory up to the repository root; the main file, its
   variants, a dev container's): the database services the app's service depends on - or every database service
   when no service builds the app - with the image tag, environment and init scripts the project ships,
   reachable under the service name the app's configuration already uses (``db``, ``postgres``, ``redis``);
2. the databases static analysis found (URLs, Django ``ENGINE``, drivers such as ``psycopg2``, ``pymongo``,
   ``redis``), when no Compose file names one.

Only official images are ever started (``postgres``, ``postgis/postgis``, ``pgvector/pgvector``, ``mysql``,
``mariadb``, ``mongo``, ``redis``, ``valkey/valkey``), never an arbitrary service a Compose file lists; init scripts are taken only from
inside the repository (and baked into a derived image, never bind-mounted).  The app's environment is completed
by naming convention (``DATABASE_URL``, ``POSTGRES_HOST``, ``DB_PASSWORD``, ``REDIS_URL``, ``MONGODB_URI``...)
for every variable the app reads, plus the common URL names settings libraries read implicitly.  Nothing names a
specific application.

Python 3.9 compatible.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

#: The engines the sandbox can provide: port, default image, default aliases.
ENGINES: Dict[str, Tuple[int, str, Tuple[str, ...]]] = {
    "postgres": (5432, "postgres:16-alpine", ("postgres", "db", "postgresql", "database")),
    "mysql": (3306, "mysql:8.4", ("mysql", "db", "mariadb", "database")),
    "mongo": (27017, "mongo:7", ("mongo", "mongodb")),
    "redis": (6379, "redis:7-alpine", ("redis",)),
}
SANDBOX_USER = "pyspector"
SANDBOX_PASSWORD = "pyspector"
SANDBOX_DATABASE = "pyspector"
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
#: Environment keys the sandbox owns for the app (never copied from a Compose service).
SANDBOX_OWNED = frozenset({"PORT", "HOST", "PYTHONPATH", "HOME", "PATH", "TMPDIR"})
_INTERP = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_SAFE_DEST = re.compile(r"^/docker-entrypoint-initdb\.d/[A-Za-z0-9_.\-/]+$")


@dataclass
class ServiceSpec:
    """One service container to start before the app."""

    kind: str                                   # postgres | mysql | mongo | redis
    image: str
    aliases: List[str] = field(default_factory=list)       # network names the app reaches it by (first: canonical)
    env: Dict[str, str] = field(default_factory=dict)      # the service container's own environment
    files: Dict[str, str] = field(default_factory=dict)    # image path -> repository-relative file (init scripts)
    # Postgres roles and databases the app's own settings name and the service lacks, created at its initialization
    # (:func:`postgres_objects_for_failure`, :func:`postgres_init_sql`)
    roles: List[str] = field(default_factory=list)
    databases: List[str] = field(default_factory=list)
    user: str = SANDBOX_USER
    password: str = SANDBOX_PASSWORD
    database: str = SANDBOX_DATABASE
    #: Postgres also speaks TLS (``sandbox.docker.POSTGRES_TLS_COMMAND``) for an app whose settings may demand it; a
    #: runtime that declares how it connects without (the official Odoo image) needs no certificate image built
    tls: bool = True

    @property
    def host(self) -> str:
        return self.aliases[0] if self.aliases else self.kind

    @property
    def port(self) -> int:
        return ENGINES[self.kind][0]

    def url(self, scheme: Optional[str] = None) -> str:
        if self.kind == "redis":
            return "redis://%s:%d/0" % (self.host, self.port)
        if self.kind == "mongo":
            return "mongodb://%s:%d/%s" % (self.host, self.port, self.database)
        scheme = scheme or ("postgresql" if self.kind == "postgres" else "mysql")
        return "%s://%s:%s@%s:%d/%s" % (scheme, self.user, self.password, self.host, self.port, self.database)

    def data_dir(self) -> str:
        """The data directory the official image declares as a VOLUME (replaced by a tmpfs: nothing is left behind)."""
        if self.kind == "mysql":
            return "/var/lib/mysql"
        if self.kind == "mongo":
            return "/data/db"
        if self.kind == "redis":
            return "/data"
        major = _postgres_major(self.image)
        return "/var/lib/postgresql/data" if major is not None and major < 18 else "/var/lib/postgresql"

    def to_dict(self) -> Dict[str, Any]:
        out = {"kind": self.kind, "image": self.image, "aliases": list(self.aliases), "env": dict(self.env),
               "files": dict(self.files), "roles": list(self.roles), "databases": list(self.databases)}
        if not self.tls:
            out["tls"] = False
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ServiceSpec":
        spec = cls(kind=str(data["kind"]), image=str(data["image"]), aliases=[str(a) for a in data.get("aliases", [])],
                   env={str(k): str(v) for k, v in (data.get("env") or {}).items()},
                   files={str(k): str(v) for k, v in (data.get("files") or {}).items()},
                   roles=[str(r) for r in data.get("roles") or []],
                   databases=[str(d) for d in data.get("databases") or []], tls=bool(data.get("tls", True)))
        spec.user, spec.password, spec.database = _credentials(spec.kind, spec.env)
        return spec


@dataclass
class ServicePlan:
    services: List[ServiceSpec] = field(default_factory=list)
    app_env: Dict[str, str] = field(default_factory=dict)
    source: str = ""                             # "compose:<file>" | "detected" | ""
    notes: List[str] = field(default_factory=list)

    def kinds(self) -> Set[str]:
        return {s.kind for s in self.services}


def _postgres_major(image: str) -> Optional[int]:
    name = image.split("@", 1)[0].rsplit("/", 1)[-1]
    if ":" not in name:
        return None
    tag = name.split(":", 1)[1]
    # pgvector names the PostgreSQL major "pg<major>", alone or after its own version ("pg17", "0.8.7-pg18-trixie")
    labelled = re.search(r"(?:^|-)pg(\d+)", tag)
    if labelled:
        return int(labelled.group(1))
    digits = re.match(r"^(\d+)", tag)
    return int(digits.group(1)) if digits else None


def setup_environment(launch: Any) -> Dict[str, str]:
    """The settings a launch's setup commands get while its image builds (Django's build-time migrate imports the
    project's settings, which may refuse to load without DATABASE_URL or POSTGRES_DB): the app's own environment, as a
    project's Dockerfile hands its build steps the settings they need - the build settings migrate every database
    alias into a sqlite file, so no server is reached - except the variables the sandbox sets itself and values
    with the port the app listens on, which exists only once it starts; plus what a start remedy set for the setup."""
    out: Dict[str, str] = {}
    for key, value in (getattr(launch, "env", None) or {}).items():
        if key in SANDBOX_OWNED or "{port}" in str(value):
            continue
        out[key] = str(value)
    out.update(getattr(launch, "setup_env", None) or {})
    return out


def image_engine(image: str) -> Optional[str]:
    """The engine an OFFICIAL image runs (``postgres:14-alpine``, ``library/mysql:8``, ``mariadb``, ``mongo:7``,
    ``redis``), or ``None``: anything else is never started."""
    repo = image.strip().split("@", 1)[0]
    repo = repo.rsplit(":", 1)[0] if ":" in repo.rsplit("/", 1)[-1] else repo
    for prefix in ("docker.io/", "library/"):
        if repo.startswith(prefix):
            repo = repo[len(prefix):]
    return {"postgres": "postgres", "postgis/postgis": "postgres", "pgvector/pgvector": "postgres", "mysql": "mysql",
            "mariadb": "mysql",
            "mongo": "mongo", "redis": "redis", "valkey/valkey": "redis"}.get(repo)


def _interpolate(value: str, env: Dict[str, str], depth: int = 0) -> str:
    """Compose variable interpolation, the same the application's own settings get
    (:func:`pyspector.verify.adapters.common.compose_interpolate`): a required variable the project leaves unset
    resolves to the same stand-in in every service."""
    from pyspector.verify.adapters.common import compose_interpolate

    return compose_interpolate(value, env, depth)


#: A dotenv value as python-dotenv and Docker Compose read it: a quoted value up to its closing quote, an unquoted
#: one up to an inline comment (whitespace then ``#``).
_QUOTED_VALUE = re.compile(r"""^(?:"((?:[^"\\]|\\.)*)"|'([^']*)')""")
_INLINE_COMMENT = re.compile(r"\s#")


def _env_value(raw: str) -> str:
    """``dev`` for ``dev   # dev | staging | prod``, ``""`` for ``   # empty disables...``: an example file's inline
    comment is not part of the value, as the project's own dotenv loader or Compose reads it."""
    quoted = _QUOTED_VALUE.match(raw.strip())
    if quoted:
        return quoted.group(1) if quoted.group(1) is not None else quoted.group(2)
    comment = _INLINE_COMMENT.search(raw)          # on the raw value: "KEY=   # note" is empty, "KEY=#fff" is not
    if comment:
        raw = raw[:comment.start()]
    return raw.strip().strip('"').strip("'")


def _read_env_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[7:].strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            out[key] = _env_value(value)
    return out


def _inside(root: Path, path: Path) -> bool:
    try:
        Path(os.path.realpath(str(path))).relative_to(Path(os.path.realpath(str(root))))
        return True
    except ValueError:
        return False


def _compose_files(root: Path, app_root: Path) -> List[Tuple[Path, Dict[str, Any], str]]:
    """``(directory, document, name)`` of Compose files from ``app_root`` up to ``root`` (nearest first; per
    directory the main file, then its variants, then a dev container's)."""
    import yaml

    out: List[Tuple[Path, Dict[str, Any], str]] = []
    current: Optional[Path] = app_root
    while current is not None:
        try:
            variants = sorted(p for p in current.iterdir() if p.is_file()
                              and (p.name.startswith("docker-compose.") or p.name.startswith("compose."))
                              and p.suffix in (".yml", ".yaml") and p.name not in COMPOSE_NAMES)
        except OSError:
            variants = []
        for path in [current / n for n in COMPOSE_NAMES] + variants + [current / ".devcontainer" / n
                                                                        for n in COMPOSE_NAMES]:
            if not path.is_file() or not _inside(root, path):
                continue
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
            except Exception:  # noqa: BLE001 - a broken Compose file is simply not used
                continue
            if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
                out.append((path.parent, doc, str(path.relative_to(root))))
        if current == root:
            break
        parent = current.parent
        current = parent if _inside(root, parent) and parent != current else None
    return out


def _service_env(root: Path, compose_dir: Path, service: Dict[str, Any], dotenv: Dict[str, str]) -> Dict[str, str]:
    """A service's environment as Compose runs it: its ``env_file`` entries, then its ``environment``, whose values
    Compose interpolates from the project's variables only (``dotenv``), never from the service's own entries. A
    ``DB_PASSWORD: ${DB_PASSWORD:?...}`` of the app's service is thus the same value its database service gets from
    ``MYSQL_PASSWORD: ${DB_PASSWORD:?...}``, not a stand-in of its own."""
    files: Dict[str, str] = {}
    env_files = service.get("env_file")
    for item in ([env_files] if isinstance(env_files, (str, dict)) else list(env_files or [])):
        rel = item.get("path") if isinstance(item, dict) else item
        if not isinstance(rel, str):
            continue
        path = compose_dir / rel
        if not path.is_file():                     # a missing env file: the template the project commits
            for suffix in (".example", ".sample", ".template", ".dist"):
                if Path(str(path) + suffix).is_file():
                    path = Path(str(path) + suffix)
                    break
        if path.is_file() and _inside(root, path):
            files.update(_read_env_file(path))
    env = {k: _interpolate(v, {**dotenv, **files}) for k, v in files.items()}
    environment = service.get("environment")
    if isinstance(environment, dict):
        for key, value in environment.items():
            env[str(key)] = _interpolate("" if value is None else str(value), dotenv)
    elif isinstance(environment, list):
        for item in environment:
            key, sep, value = str(item).partition("=")
            env[key.strip()] = _interpolate(value, dotenv) if sep else dotenv.get(key.strip(), "")
    return {k: v for k, v in env.items() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k)}


def _init_files(root: Path, compose_dir: Path, service: Dict[str, Any]) -> Dict[str, str]:
    """Repository files a service mounts into ``/docker-entrypoint-initdb.d`` (to bake into a derived image)."""
    out: Dict[str, str] = {}
    for volume in service.get("volumes") or []:
        if isinstance(volume, dict):
            source, target = volume.get("source"), volume.get("target")
        else:
            parts = str(volume).split(":")
            if len(parts) < 2:
                continue
            source, target = parts[0], parts[1]
        if not isinstance(source, str) or not isinstance(target, str) or not source.startswith((".", "/")):
            continue
        path = (compose_dir / source) if not source.startswith("/") else Path(source)
        if not _inside(root, path) or not target.startswith("/docker-entrypoint-initdb.d"):
            continue
        if path.is_file() and _SAFE_DEST.match(target):
            out[target] = str(Path(os.path.realpath(str(path))).relative_to(Path(os.path.realpath(str(root)))))
        elif path.is_dir():
            for child in sorted(path.iterdir())[:50]:
                dest = target.rstrip("/") + "/" + child.name
                if child.is_file() and child.suffix in (".sql", ".sh", ".gz", ".js") and _SAFE_DEST.match(dest):
                    out[dest] = str(Path(os.path.realpath(str(child))).relative_to(Path(os.path.realpath(str(root)))))
    return out


def _credentials(kind: str, env: Dict[str, str]) -> Tuple[str, str, str]:
    if kind == "postgres":
        user = env.get("POSTGRES_USER") or "postgres"
        return user, env.get("POSTGRES_PASSWORD") or SANDBOX_PASSWORD, env.get("POSTGRES_DB") or user
    if kind == "mysql":
        user = env.get("MYSQL_USER") or env.get("MARIADB_USER") or "root"
        password = (env.get("MYSQL_PASSWORD") or env.get("MARIADB_PASSWORD") if user != "root" else
                    env.get("MYSQL_ROOT_PASSWORD") or env.get("MARIADB_ROOT_PASSWORD")) or SANDBOX_PASSWORD
        return user, password, env.get("MYSQL_DATABASE") or env.get("MARIADB_DATABASE") or SANDBOX_DATABASE
    if kind == "mongo":
        return "", "", env.get("MONGO_INITDB_DATABASE") or SANDBOX_DATABASE
    return "", "", ""


def _sidecar(kind: str, image: str, aliases: Sequence[str], env: Dict[str, str],
             files: Optional[Dict[str, str]] = None) -> ServiceSpec:
    """A service with a complete, working environment (the project's own settings kept where it set them)."""
    env = dict(env)
    if kind == "postgres":
        env.setdefault("POSTGRES_PASSWORD", SANDBOX_PASSWORD)
        env.setdefault("POSTGRES_HOST_AUTH_METHOD", "trust")      # any credentials the app's settings use connect
    elif kind == "mysql":
        root_key = "MARIADB_ROOT_PASSWORD" if any(k.startswith("MARIADB_") for k in env) else "MYSQL_ROOT_PASSWORD"
        if not (env.get("MYSQL_ROOT_PASSWORD") or env.get("MARIADB_ROOT_PASSWORD")
                or env.get("MYSQL_ALLOW_EMPTY_PASSWORD") or env.get("MYSQL_RANDOM_ROOT_PASSWORD")):
            env[root_key] = SANDBOX_PASSWORD
        if not (env.get("MYSQL_DATABASE") or env.get("MARIADB_DATABASE")):    # unset or left empty (``${MYSQL_DB}``)
            env["MYSQL_DATABASE"] = SANDBOX_DATABASE                          # the database _credentials reports
        # an account the project names with its password left empty (a template's ``MYSQL_PASSWORD=``): the image skips
        # creating it ("MYSQL_USER specified, but missing MYSQL_PASSWORD"), while the app gets the password
        # :func:`_credentials` reports for it, and is refused; that password creates it
        for user_key, password_key in (("MYSQL_USER", "MYSQL_PASSWORD"), ("MARIADB_USER", "MARIADB_PASSWORD")):
            if env.get(user_key) and env[user_key] != "root" and not env.get(password_key):
                env[password_key] = SANDBOX_PASSWORD
    elif kind == "mongo":
        env = {k: v for k, v in env.items() if not k.startswith("MONGO_INITDB_ROOT_")}   # no auth: any client connects
    # The official images also read a variable from the file its "<VAR>_FILE" names (a secret mounted from outside the
    # repository, which the sandbox does not have) and refuse to start when both are set: the value set here wins.
    env = {k: v for k, v in env.items() if not (k.endswith("_FILE") and k[:-len("_FILE")] in env)}
    spec = ServiceSpec(kind=kind, image=image, aliases=list(dict.fromkeys(a for a in aliases if a)), env=env,
                       files=dict(files or {}))
    spec.user, spec.password, spec.database = _credentials(kind, env)
    return spec


def _plan_from_compose(root: Path, app_root: Path, compose_dir: Path, doc: Dict[str, Any]) -> ServicePlan:
    plan = ServicePlan()
    services = doc.get("services") or {}
    # the variables Compose interpolates from - the same source the application's own settings use
    from pyspector.verify.adapters.common import compose_variables

    dotenv = compose_variables(compose_dir) if _inside(root, compose_dir) else {}
    app_real = os.path.realpath(str(app_root))
    app_service: Optional[Tuple[str, Dict[str, Any]]] = None
    for name, service in services.items():
        if not isinstance(service, dict):
            continue
        build = service.get("build")
        context = build if isinstance(build, str) else (build.get("context") if isinstance(build, dict) else None)
        if isinstance(context, str) and os.path.realpath(str(compose_dir / context)) == app_real:
            app_service = (str(name), service)
            break
    depends: Optional[List[str]] = None
    if app_service is not None:
        dep = app_service[1].get("depends_on")
        depends = [str(d) for d in dep] if isinstance(dep, list) else [str(d) for d in dep] if isinstance(dep, dict) else []
    seen: Set[str] = set()
    # a password the project leaves empty (its template's ``MYSQL_PASSWORD=``) that the sandbox fills for the
    # database: the app gets the same value wherever it shares it, by the same name or through the same variable
    filled: Dict[str, str] = {}
    variables = dict(dotenv)
    for name, service in services.items():
        if not isinstance(service, dict) or (depends and str(name) not in depends):
            continue
        image = service.get("image")
        if not isinstance(image, str):
            continue
        image = _interpolate(image, dotenv)
        kind = image_engine(image)
        if kind is None or kind in seen:
            continue
        seen.add(kind)
        aliases = [str(name)] + [a for a in (service.get("container_name"),) if isinstance(a, str)]
        aliases += list(ENGINES[kind][2])
        env = _service_env(root, compose_dir, service, dotenv)
        spec = _sidecar(kind, image, aliases, env, _init_files(root, compose_dir, service))
        plan.services.append(spec)
        for key, value in spec.env.items():
            if env.get(key) == "" and value:
                filled[key] = value
                variable = _VARIABLE_REFERENCE.match(_raw_environment(service).get(key, ""))
                if variable and not variables.get(variable.group(1) or variable.group(2)):
                    variables[variable.group(1) or variable.group(2)] = value
    if app_service is not None:
        for key, value in _service_env(root, compose_dir, app_service[1], variables).items():
            if key not in SANDBOX_OWNED:
                plan.app_env[key] = filled.get(key, value) if value == "" else value
    return plan


#: An ``environment`` value that is one Compose variable as a whole (``${MYSQL_PASSWORD}``).
_VARIABLE_REFERENCE = re.compile(r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$")


def _raw_environment(service: Dict[str, Any]) -> Dict[str, str]:
    """A service's ``environment`` entries as written, before interpolation."""
    environment = service.get("environment")
    if isinstance(environment, dict):
        return {str(k): "" if v is None else str(v) for k, v in environment.items()}
    out: Dict[str, str] = {}
    for item in environment if isinstance(environment, list) else []:
        key, sep, value = str(item).partition("=")
        if sep:
            out[key.strip()] = value
    return out


#: Driver distributions -> engine (when nothing else names the database).
_DRIVERS = {
    "psycopg2": "postgres", "psycopg2-binary": "postgres", "psycopg": "postgres", "psycopg-binary": "postgres",
    "asyncpg": "postgres", "pg8000": "postgres", "psycopg-pool": "postgres",
    "pymysql": "mysql", "mysqlclient": "mysql", "aiomysql": "mysql", "mysql-connector-python": "mysql",
    "asyncmy": "mysql", "mariadb": "mysql",
    "pymongo": "mongo", "motor": "mongo", "mongoengine": "mongo", "beanie": "mongo", "odmantic": "mongo",
    "redis": "redis", "aioredis": "redis", "django-redis": "redis", "rq": "redis", "flask-caching": None,
}


def plan_services(root: Path, app_dir: str, databases: Sequence[Any] = (), dependencies: Iterable[str] = (),
                  env_reads: Iterable[str] = ()) -> ServicePlan:
    """The services to start for the app in ``app_dir`` (see the module docstring)."""
    root = Path(os.path.realpath(str(root)))
    app_root = (root / app_dir) if app_dir not in ("", ".") else root
    plan = ServicePlan()
    chosen: Optional[Tuple[ServicePlan, str]] = None
    for index, (compose_dir, doc, name) in enumerate(_compose_files(root, app_root)):
        candidate = _plan_from_compose(root, app_root, compose_dir, doc)
        if candidate.services:
            chosen = (candidate, name)
            break
        if index == 0:
            chosen = (candidate, name)
    if chosen is not None:
        plan, name = chosen
        plan.source = "compose:%s" % name if plan.services else ""
    wanted: List[str] = []
    for db in databases:
        kind = getattr(db, "kind", "")
        if getattr(db, "external", False) and kind in ENGINES and kind not in wanted:
            wanted.append(kind)
    for dist in dependencies:
        kind = _DRIVERS.get(str(dist).lower().replace("_", "-"))
        if kind and kind not in wanted:
            wanted.append(kind)
    present = plan.kinds()
    for kind in wanted:
        if kind not in present:
            port, image, aliases = ENGINES[kind]
            plan.services.append(_sidecar(kind, image, aliases, {}))
            plan.source = plan.source or "detected"
    complete_env(plan, env_reads, dependencies)
    if plan.services:
        plan.notes.append("services: %s (%s)" % (", ".join("%s %s" % (s.kind, s.image) for s in plan.services),
                                                 plan.source or "detected"))
    return plan


def _sql_scheme(kind: str, dependencies: Set[str]) -> str:
    if kind == "postgres":
        if "asyncpg" in dependencies and not ({"psycopg2", "psycopg2-binary", "psycopg", "psycopg-binary"}
                                              & dependencies):
            return "postgresql+asyncpg"
        return "postgresql"
    if "pymysql" in dependencies and "mysqlclient" not in dependencies:
        return "mysql+pymysql"
    if "aiomysql" in dependencies:
        return "mysql+aiomysql"
    return "mysql"


#: URL names settings libraries read implicitly (pydantic ``BaseSettings`` fields, dj-database-url, Celery).
_COMMON_URLS = {"sql": ("DATABASE_URL", "SQLALCHEMY_DATABASE_URI", "SQLALCHEMY_DATABASE_URL", "DB_URL"),
                "mongo": ("MONGO_URL", "MONGODB_URL", "MONGO_URI", "MONGODB_URI"),
                "redis": ("REDIS_URL", "CELERY_BROKER_URL", "BROKER_URL", "CACHE_REDIS_URL", "RQ_REDIS_URL")}


def complete_env(plan: ServicePlan, env_reads: Iterable[str], dependencies: Iterable[str] = ()) -> None:
    """Fill the app environment for the planned services by naming convention (never overriding a value the
    project's own Compose service sets)."""
    deps = {str(d).lower().replace("_", "-") for d in dependencies}
    by_kind = {s.kind: s for s in plan.services}
    sql = by_kind.get("postgres") or by_kind.get("mysql")
    values: Dict[str, str] = {}
    if sql is not None:
        url = sql.url(_sql_scheme(sql.kind, deps))
        for name in _COMMON_URLS["sql"]:
            values[name] = url
        prefixes = ("POSTGRES", "POSTGRESQL", "PG", "DB", "DATABASE") if sql.kind == "postgres" else \
            ("MYSQL", "MARIADB", "DB", "DATABASE")
        for prefix in prefixes:
            values.update({prefix + "_HOST": sql.host, prefix + "_PORT": str(sql.port), prefix + "_USER": sql.user,
                           prefix + "_PASSWORD": sql.password, prefix + "_NAME": sql.database,
                           prefix + "_DB": sql.database})
        values.update({"PGHOST": sql.host, "PGPORT": str(sql.port), "PGUSER": sql.user, "PGPASSWORD": sql.password,
                       "PGDATABASE": sql.database} if sql.kind == "postgres" else {"MYSQL_DATABASE": sql.database})
        # read by the generated Django settings override, which points the project's DATABASES at the service
        values.update({"PYSPECTOR_SQL_KIND": sql.kind, "PYSPECTOR_SQL_HOST": sql.host,
                       "PYSPECTOR_SQL_PORT": str(sql.port), "PYSPECTOR_SQL_NAME": sql.database,
                       "PYSPECTOR_SQL_USER": sql.user, "PYSPECTOR_SQL_PASSWORD": sql.password})
    mongo = by_kind.get("mongo")
    if mongo is not None:
        for name in _COMMON_URLS["mongo"]:
            values[name] = mongo.url()
        values.update({"MONGO_HOST": mongo.host, "MONGO_PORT": str(mongo.port), "MONGO_DB": mongo.database,
                       "MONGODB_DB": mongo.database, "MONGO_DATABASE": mongo.database})
    redis = by_kind.get("redis")
    if redis is not None:
        for name in _COMMON_URLS["redis"]:
            values[name] = redis.url()
        values.update({"REDIS_HOST": redis.host, "REDIS_PORT": str(redis.port),
                       "CELERY_RESULT_BACKEND": redis.url()})
    # a variable the app reads by another name, matched by its suffix (APP_DB_HOST, MAIN_DATABASE_URL...)
    for name in env_reads:
        upper = str(name).upper()
        if upper in values or not re.match(r"^[A-Z_][A-Z0-9_]*$", upper):
            continue
        target = None
        if sql is not None and re.search(r"(DATABASE|DB|SQL|POSTGRES|PG|MYSQL)_?(URL|URI|DSN)$", upper):
            target = values["DATABASE_URL"]
        elif mongo is not None and re.search(r"MONGO(DB)?_?(URL|URI)$", upper):
            target = mongo.url()
        elif redis is not None and re.search(r"(REDIS|BROKER|CACHE)_?(URL|URI)$", upper):
            target = redis.url()
        elif sql is not None and re.search(r"(DB|DATABASE|POSTGRES|PG|MYSQL)_?HOST$", upper):
            target = sql.host
        if target is not None:
            values[upper] = target
    for key, value in values.items():
        plan.app_env.setdefault(key, value)


_ENV_READ = re.compile(r"""(?:environ\.get|getenv|environ\[|env\.str|env\.url|env\.db|env\()\s*\(?\s*['"]([A-Za-z_][A-Za-z0-9_]{1,80})['"]""")


def env_reads(root: Path, app_dir: str = ".", limit: int = 400) -> List[str]:
    """Environment variable names the app's code reads (``os.environ.get('X')``, ``getenv('X')``,
    ``environ['X']``, django-environ ``env.str('X')``), from its Python files and ``.env`` templates."""
    from pyspector.verify.adapters.common import iter_python_files

    base = (Path(root) / app_dir) if app_dir not in ("", ".") else Path(root)
    found: List[str] = []
    for path in iter_python_files(base, limit=limit):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name in _ENV_READ.findall(text):
            if name not in found:
                found.append(name)
    for template in (".env.example", ".env.sample", ".env.template", "env.example", ".env.dist"):
        for key in _read_env_file(base / template):
            if key not in found:
                found.append(key)
    return found


def declared_service(kind: str, aliases: Sequence[str], env: Dict[str, str], tls: bool = True) -> ServiceSpec:
    """The service a declared runtime connects to with its own settings: the default official image of ``kind``,
    reachable under ``aliases``, with the environment the runtime's documentation gives it (the official Odoo image
    connects to ``db`` as ``odoo``/``odoo``, without TLS: ``tls=False``)."""
    spec = _sidecar(kind, ENGINES[kind][1], list(aliases) + list(ENGINES[kind][2]), env)
    spec.tls = tls
    return spec


def attach_services(app: Any, root: Path) -> ServicePlan:
    """Plan the app's backing services and attach them to every launch (Docker only; the caller decides).  The
    app then no longer "needs an external database" for the engines the plan provides.  Services the adapter
    declared already (the database the official image of the runtime it declares connects to) are kept as they
    are."""
    from pyspector.verify.adapters.common import collect_dependencies

    declared = list(getattr(getattr(app, "launch", None), "services", None) or [])
    if declared:
        app.services_provided = sorted(set(getattr(app, "services_provided", None) or []) | {s.kind for s in declared})
        return ServicePlan(services=declared, source="adapter")

    try:
        deps = sorted(collect_dependencies(Path(root), app.app_dir or ".").names)
    except Exception:  # noqa: BLE001 - dependency parsing is best effort here
        deps = []
    plan = plan_services(Path(root), app.app_dir or ".", app.databases, deps, env_reads(Path(root), app.app_dir or "."))
    if not plan.services:
        return plan
    sql = plan.kinds() & {"postgres", "mysql"}
    for launch in [app.launch] + list(app.alt_launches):
        launch.services = list(plan.services)
        launch.env = {**plan.app_env, **launch.env}
        if getattr(app, "framework", "") == "django" and sql:
            _migrate_first(launch)
        elif sql:
            _alembic_first(launch, Path(root), app.app_dir or ".")
    app.services_provided = sorted(plan.kinds())
    app.notes.extend(n for n in plan.notes if n not in app.notes)
    return plan


def _alembic_versions(ini: Path) -> bool:
    """Whether the Alembic project ``ini`` configures has migrations (``<script_location>/versions/*.py``)."""
    import configparser

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(str(ini), encoding="utf-8")
        location = parser.get("alembic", "script_location", fallback="alembic")
    except (configparser.Error, OSError, UnicodeDecodeError):
        location = "alembic"
    location = location.replace("%(here)s", str(ini.parent)).strip()
    scripts = Path(location) if os.path.isabs(location) else ini.parent / location
    versions = scripts / "versions"
    return versions.is_dir() and any(p.suffix == ".py" for p in versions.iterdir())


def _alembic_first(launch: Any, root: Path, app_dir: str = ".") -> None:
    """A launch on a SQL service whose project ships Alembic migrations: the empty database gets the project's schema
    right before the app starts (``alembic upgrade head``), as its deployment does.  In run43-30d the sandbox-only
    sign-in of such apps failed on ``UndefinedTable`` (three repositories).  A project's own declared init step,
    which wraps the command already, wins; a failing migration never keeps the app from starting."""
    import shlex

    from pyspector.verify.sandbox.base import safe_relative

    command = list(launch.command or [])
    if not command or command[:2] == ["sh", "-c"]:
        return
    workdir = safe_relative(getattr(launch, "workdir", ".") or ".")
    chain = list(dict.fromkeys([workdir, safe_relative(app_dir or "."), "."]))      # where the app runs, its code, root
    config = next((rel for rel in chain
                   if (Path(root) / rel / "alembic.ini").is_file() and _alembic_versions(Path(root) / rel / "alembic.ini")),
                  None)
    if config is None:
        return
    cd = "" if config == workdir else "cd %s && " % shlex.quote("/app" if config == "." else "/app/" + config)
    back = "cd %s && " % shlex.quote("/app" if workdir == "." else "/app/" + workdir) if cd else ""
    launch.command = ["sh", "-c", "%salembic upgrade head; %sexec %s" % (cd, back, " ".join(shlex.quote(c) for c in command))]
    launch.health_timeout_s = int(getattr(launch, "health_timeout_s", 60) or 60) + 60


def _migrate_first(launch: Any) -> None:
    """A Django launch on a SQL service: the build-time ``migrate`` only seeds sqlite, so the schema is created in
    the service when the container starts, right before the project's own command - and the build-time one goes
    (the image builds without the service, and a project's migrations may be the server's own SQL, such as
    ``CREATE EXTENSION``, which no sqlite stand-in runs)."""
    import shlex

    from pyspector.verify.adapters._django_launch import BUILD_SETTINGS_NAME

    build_migrate = "--settings=" + BUILD_SETTINGS_NAME
    launch.setup_commands = [list(c) for c in launch.setup_commands if build_migrate not in c]
    command = list(launch.command)
    if not command or command[:2] == ["sh", "-c"]:
        return
    from pyspector.verify.adapters._django_launch import account_code

    manage = next((c for c in command if c.endswith("manage.py")), None)
    django = "python %s" % shlex.quote(manage) if manage else "python -m django"
    migrate = "%s migrate --noinput --run-syncdb" % django
    # the sandbox's ordinary account, in the schema just created (``_django_launch.account_code``)
    account = "%s shell -c %s" % (django, shlex.quote(account_code()))
    launch.command = ["sh", "-c", "%s; %s; exec %s" % (migrate, account, " ".join(shlex.quote(c) for c in command))]


def add_services(launch: Any, kinds: Sequence[str], dependencies: Iterable[str] = ()) -> Any:
    """A copy of ``launch`` that also starts default services of ``kinds`` (a start-failure remedy)."""
    from dataclasses import replace

    present = {s.kind for s in launch.services}
    services = list(launch.services) + [_sidecar(k, ENGINES[k][1], ENGINES[k][2], {}) for k in kinds
                                        if k in ENGINES and k not in present]
    plan = ServicePlan(services=services)
    complete_env(plan, list(launch.env), dependencies)
    return replace(launch, services=services, env={**plan.app_env, **launch.env})


def services_for_failure(log: str, present: Set[str]) -> List[str]:
    """Engines a startup log shows the app tried to reach but the plan does not provide yet."""
    text = log or ""
    found: List[str] = []
    checks = (("redis", r"redis\.exceptions\.ConnectionError|Error \d+ connecting to [\w.-]*:6379|Connection refused.*6379"),
              ("postgres", r"psycopg2?\.OperationalError|asyncpg|could not connect to server|connection to server at"
                           r"|Name or service not known.*postgres|:5432"),
              ("mysql", r"Can't connect to (local )?MySQL|MySQLdb\.OperationalError|pymysql\.err\.OperationalError"
                        r"|:3306"),
              ("mongo", r"pymongo\.errors\.ServerSelectionTimeoutError|:27017"))
    for kind, pattern in checks:
        if kind not in present and re.search(pattern, text, re.I):
            found.append(kind)
    return found


#: A Postgres server refusing the role or the database the app connects with: psycopg and psycopg2 ``FATAL:  role
#: "..." does not exist``, asyncpg ``role "..." does not exist``, pony ``FATAL:  database "audit_db" does not
#: exist``. The app's own settings name them (the user and the database of a ``postgresql://`` URL, a database name
#: setting's default), and the sandbox's server trusts any client, so it can create them.
_PG_MISSING = re.compile(r'\b(role|database) "([A-Za-z_][A-Za-z0-9_.-]{0,62})" does not exist')


def postgres_objects_for_failure(log: str, services: Sequence[ServiceSpec]) -> Optional[Tuple[List[ServiceSpec], List[str]]]:
    """The services with the Postgres roles and databases a startup log shows the app asked for and the service does
    not have yet, and their descriptions (``role`` or ``database`` and the name); ``None`` when it names none, or no
    Postgres service runs."""
    postgres = next((s for s in services if s.kind == "postgres"), None)
    if postgres is None:
        return None
    roles, databases = list(postgres.roles), list(postgres.databases)
    added: List[str] = []
    for kind, name in _PG_MISSING.findall(log or ""):
        bucket = roles if kind == "role" else databases
        if name not in bucket:
            bucket.append(name)
            added.append("%s %s" % (kind, name))
    if not added:
        return None
    spec = ServiceSpec(kind=postgres.kind, image=postgres.image, aliases=list(postgres.aliases), env=dict(postgres.env),
                       files=dict(postgres.files), roles=roles, databases=databases, tls=postgres.tls)
    spec.user, spec.password, spec.database = postgres.user, postgres.password, postgres.database
    return [spec if s is postgres else s for s in services], added


def postgres_init_sql(spec: ServiceSpec) -> str:
    """The initialization script creating ``spec``'s extra roles (login superusers: the server trusts any client) and
    databases, each only when absent, so it never fails on what the project's own scripts already made."""
    lines: List[str] = []
    for role in spec.roles:
        if _PG_MISSING.match('role "%s" does not exist' % role):
            lines.append('DO $pyspector$ BEGIN CREATE ROLE "%s" LOGIN SUPERUSER; '
                         'EXCEPTION WHEN duplicate_object THEN NULL; END $pyspector$;' % role)
    for database in spec.databases:
        if _PG_MISSING.match('database "%s" does not exist' % database):
            lines.append("SELECT 'CREATE DATABASE \"%s\"' WHERE NOT EXISTS "
                         "(SELECT FROM pg_database WHERE datname = '%s')\\gexec" % (database, database))
    return "\n".join(lines) + "\n" if lines else ""


__all__ = ["ENGINES", "ServicePlan", "ServiceSpec", "complete_env", "declared_service", "image_engine", "plan_services",
           "postgres_init_sql", "postgres_objects_for_failure", "services_for_failure"]
