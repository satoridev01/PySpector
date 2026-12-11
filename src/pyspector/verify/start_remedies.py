"""Generic remedies for an application that fails to build or start in the sandbox.

The engine already retries ``No module named 'x'`` with x's curated distribution
(:func:`pyspector.verify.adapters.depinfer.dist_for_missing_module`).  These are the other failures seen on real
repositories that a changed :class:`~pyspector.verify.sandbox.base.LaunchSpec` fixes, each tried at most once:

* **read-only directory** - the app creates or writes a directory under the project at startup
  (``Read-only file system: '/app/blobs'``): the directory becomes writable (an empty tmpfs when the project has no
  files there, a seeded copy when it has);
* **an absolute directory the app writes** (``Read-only file system: '/data'``): an empty tmpfs is mounted there,
  never over a system or sandbox location;
* **a newer interpreter** - the app imports a name the standard library gained later (``cannot import name
  'translate' from 'glob' (/usr/local/lib/python3.12/glob.py)``): retried with Python 3.13;
* **database client headers** - a driver builds from source and needs its client library (``pg_config executable
  not found`` for psycopg2, ``mysql_config not found`` for mysqlclient): ``libpq-dev`` or
  ``default-libmysqlclient-dev`` + ``pkg-config`` with ``build-essential`` (the fixed allowlist);
* **build tools** - a dependency builds a C extension from source and the slim image has no compiler
  (``Failed to build installable wheels``, ``command 'gcc' failed``, ``Python.h: No such file``): the image installs
  ``build-essential`` (a fixed allowlist, never repository data) before the dependencies;
* **package index hiccup** - pip saw no versions at all for a package (``from versions: none``) or the connection to
  the index broke: the same build is retried once (a real missing package fails again the same way);
* **the project itself is not installed** - the app reads its own package metadata or a generated version module
  (``PackageNotFoundError: No package metadata was found for x``, ``No module named 'pkg._version'``): the
  project is installed into the image (``pip install --no-deps``, with a pretend version for setuptools-scm since
  the sandbox copy has no git history);
* **a secret the app refuses** - the app stops because a secret setting is missing or a known weak default
  (``SECRET_KEY ... known-weak default``, ``KeyError: 'JWT_SECRET'``): those settings get strong random values;
* **a sync database driver for an async engine** - ``create_async_engine`` refuses the URL of the database the
  sandbox started (``The asyncio extension requires an async driver ... 'psycopg2' is not async``): the URLs take
  the async driver (``postgresql+asyncpg``, ``mysql+aiomysql``, ``sqlite+aiosqlite``), which is installed;
* **a setting the app requires** - the app stops because an environment variable is not set: ``KeyError: 'X'``
  from ``os.environ``, a pydantic settings field reported ``Field required``, a ``... X is not set`` message, or a
  crash on the line that reads it (``ast.literal_eval(os.getenv("X"))`` with ``None``, ``int(os.getenv("X"))``).
  Each named setting gets a harmless test value: the repository's ``.env.example`` value when it has a real one,
  else one shaped by the field's declared type or the name (``*_PORT`` -> ``8080``, ``*_URL`` -> a local URL,
  booleans ``false``, secrets random), a Python literal when the line parses it.  Every ``os.environ["X"]`` the
  code reads without a default is set at the same time, so one retry usually suffices.

Nothing here executes repository data: the remedies only change the launch specification, and every proof still
runs unchanged.  Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
import secrets
from dataclasses import replace
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from pyspector.verify.sandbox.base import LaunchSpec, safe_relative, safe_scratch_dir

#: The only system packages a remedy may add (Debian names, installed with apt at image build time).
BUILD_TOOLS = ("build-essential",)

_READ_ONLY = re.compile(r"Read-only file system: '/app/([^'\n]+)'")
_SUGGESTED_INSTALL = re.compile(r"pip3? install ((?:[A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[A-Za-z0-9_,\-]+\])?"
                                r"(?:[<>=!~]=?[A-Za-z0-9_.*]+)? ?){1,8})")
_DIST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*(?:\[[A-Za-z0-9_,\-]+\])?(?:[<>=!~]=?[A-Za-z0-9_.*]+)?$")
_NO_SCHEMA = re.compile(r'relation "[^"]+" does not exist|no such table: \w+|Table \'[^\']+\' doesn\'t exist|'
                        r"UndefinedTable|alembic_version is missing|schema is not initiali[sz]ed|schema is at no "
                        r"revision|[Tt]arget database is not up to date|[Rr]un .{0,20}alembic upgrade|"
                        r"[Dd]atabase schema is (?:out of date|behind)|pending migrations? (?:found|detected)")
_SHADOWING = re.compile(r"partially initialized module '(\w+)' \(most likely due to a circular import\) "
                        r"\(/app/([^()\s]+)/\1(?:\.py|/__init__\.py)\)")
_SYS_PATH_LINE = re.compile(r"^SYS_PATH = (\[.*\])$", re.M)
_LIBPQ = re.compile(r"libpq library not found|no pq wrapper available|libpq\.so\.5: cannot open")
_GRAPHICS_LIBS = ("libgl1", "libglib2.0-0", "libxcb1", "libsm6", "libxext6", "libxrender1")
_MISSING_SHARED = re.compile(r"lib(?:GL|xcb|gthread-2\.0|glib-2\.0|SM|Xext|Xrender)\.so[.\d]*: cannot open shared object file")
_CLIENT_HEADERS = (
    (re.compile(r"pg_config executable not found|pg_config is required|libpq-fe\.h: No such file"), ("libpq-dev",),
     "psycopg2"),
    (re.compile(r"mysql_config not found|mysql_config: not found|Can not find valid pkg-config name|mysqlclient.*"
                r"pkg-config"), ("default-libmysqlclient-dev", "pkg-config"), "mysqlclient"),
    (re.compile(r"Failed building wheel for python-ldap|lber\.h: No such file|ldap\.h: No such file|sasl/sasl\.h: No "
                r"such file|\(python-ldap\)"), ("libldap-dev", "libsasl2-dev"), "python-ldap"),
)
_READ_ONLY_REL = re.compile(r"Read-only file system: '((?![/~])[^'\n]+)'")
_READ_ONLY_ABS = re.compile(r"Read-only file system: '(/(?!app/)[^'\n]+)'")
#: The app needs a newer interpreter: a name its standard library gained later (``glob.translate`` is 3.13).
_NEWER_STDLIB = re.compile(r"(?:cannot import name '\w+' from '[\w.]+'|module '[\w.]+' has no attribute '\w+')"
                           r"[^\n]*\(?/usr/local/lib/python3\.(\d+)/")
_BUILD_TOOLS = re.compile(
    r"Failed to build installable wheels|Failed building wheel for|command '(?:[\w./-]*/)?(?:gcc|cc|g\+\+|c\+\+)' "
    r"failed|(?:gcc|cc|g\+\+): (?:not found|No such file)|unable to execute '(?:gcc|cc)'|Python\.h: No such file|"
    r"error: command '[^']*(?:gcc|cc)' failed|You need a C compiler|Microsoft Visual C\+\+ .* is required")
_INDEX_HICCUP = re.compile(
    r"\(from versions: none\)|ReadTimeoutError|ConnectTimeoutError|Connection reset by peer|"
    r"Temporary failure in name resolution|Max retries exceeded with url|IncompleteRead")


_NOT_INSTALLED = re.compile(r"PackageNotFoundError: No package metadata was found for|No module named '[\w.]+\._?version'")
_SECRET_NAME = re.compile(r"\b([A-Z][A-Z0-9_]{1,60}(?:SECRET|_KEY|TOKEN|SALT|PASSWORD)[A-Z0-9_]{0,30})\b")
_SECRET_REFUSAL = re.compile(r"weak|insecure|default|not set|must be set|missing|required|KeyError|is empty|too short",
                             re.I)
_PROJECT_FILES = ("pyproject.toml", "setup.py", "setup.cfg")
#: Settings a remedy never invents a value for (credentials of real services are not ours to make up).
_NOT_OURS = re.compile(r"AWS|GITHUB|STRIPE|SLACK|TWILIO|SENDGRID|OPENAI|ANTHROPIC|GOOGLE|AZURE|GCP|API_KEY")


def _project_dir(launch: LaunchSpec, root: Optional[Path]) -> Optional[str]:
    """``/app``-relative directory holding the project's packaging metadata (the workdir first, then the root)."""
    if root is None:
        return None
    workdir = safe_relative(launch.workdir)
    for rel in ([workdir] if workdir != "." else []) + ["."]:
        base = Path(root) / rel if rel != "." else Path(root)
        if any((base / name).is_file() for name in _PROJECT_FILES):
            return rel
    return None


def _writable_rel(path: str, root: Optional[Path], workdir: str) -> Optional[Tuple[str, bool]]:
    """``(relative directory, populated)`` for an absolute ``/app/...`` path the app could not write, or ``None``."""
    rel = posixpath.normpath(path.strip().rstrip("/"))
    if not rel or rel.startswith("..") or rel == ".":
        return None
    last = rel.rsplit("/", 1)[-1]
    if "." in last.strip(".") and "/" in rel:          # a file (``data/app.db``): its directory
        rel = rel.rsplit("/", 1)[0]
    elif "." in last.strip("."):                       # a file directly in the project: the project directory
        rel = safe_relative(workdir)
    try:
        rel = safe_relative(rel)
    except ValueError:
        return None
    if root is None:
        return rel, False
    target = (Path(root) / rel) if rel != "." else Path(root)
    populated = target.is_dir() and any(target.iterdir())
    return rel, populated


# -------------------------------------------------------------------------------------------- missing settings

_ENV_KEYERROR = re.compile(r"KeyError: '([A-Za-z_][A-Za-z0-9_]{1,80})'")
_ENVIRON_FRAME = re.compile(r"<frozen os>|/os\.py\b|environ\[|os\.environ|getenv")
_PYDANTIC = re.compile(r"(\d+) validation errors? for (\w+)\n(.*?)(?:\n\S[^\n]*Error|\Z)", re.S)
_INVALID_CHOICE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,80})\n\s+Input should be '([^']*)'(?:, '[^']*')*(?: or '[^']*')?"
                             r" \[type=(?:literal_error|enum)", re.M)
_BAD_SCALAR = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,80})\n\s+Input should be a valid (integer|number|boolean)[^\n]*"
                         r"\[type=(?:int|float|bool)_(?:parsing|type)", re.M)
_SCALAR_VALUE = {"integer": "1", "number": "1.0", "boolean": "false"}
_UNINTERPOLATED = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,80})\n[^\n]*input_value='\$\{([A-Za-z_][A-Za-z0-9_]*)"
                             r"(?::?-([^}']*))?\}'", re.M)
_PYDANTIC_FIELD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,80})\n\s+Field required", re.M | re.I)
#: A value the app refuses as too short (a field constraint, or a validator naming the setting in its message), and
#: a key that must have a fixed format: the setting gets a value long enough / of that format.
_TOO_SHORT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{0,80})\n\s+(?:String|Value) should have at least (\d{1,4}) characters",
                        re.M)
_AT_LEAST = re.compile(r"\b([A-Z][A-Z0-9_]{2,80}(?:\s*(?:,|/|(?i:and|or|y|e|und|et|ou))\s*[A-Z][A-Z0-9_]{2,80})*)\s+"
                       r"(?i:must|should|needs to|has to|debe|deben|deve|devem|muss|müssen|doit|doivent)\b[^\n]{0,60}?"
                       r"(?i:at least|al menos|pelo menos|mindestens|au moins|a minimum of)\s+(\d{1,4})\s*"
                       r"(?i:characters|chars|caracteres|zeichen|caract\u00e8res|bytes|letters)")
#: A setting limited to listed values (``BRIDGE_ENV must be one of ['development', 'production']``).
_ONE_OF = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,80}) must be one of (\[[^\]\n]{1,400}\])")
#: Values a sandbox prefers among the allowed ones (never a production mode it cannot satisfy).
_SANDBOX_CHOICES = ("development", "local", "test")
#: A key that must be (URL-safe) Base64: it gets 32 random bytes in that form.
_BASE64_KEY = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,80}) must be URL-safe Base64")
_FERNET = re.compile(r"\b([A-Z][A-Z0-9_]{2,80})\s+(?i:must be|should be|is not|isn't|debe ser|n'est pas)\b[^\n]{0,40}?"
                     r"(?i:fernet)")
#: An imperative naming the setting: ``Set RESEARCH_DATABASE_URL``, ``Set SESSION_SECRET to at least 32 ...``.
_SET_IMPERATIVE = re.compile(r"(?:^|[:\"'(]\s*|\.\s+)Set ([A-Z][A-Z0-9_]{2,80})\b(?!\w)", re.M)
_NOT_SET = re.compile(
    r"(?:setting|set|provide|define|export) (?:the )?[`'\"]?([A-Z][A-Z0-9_]{2,80})[`'\"]? (?:environment|env) "
    r"var(?:iable)?|"
    r"(?:environment variable|env(?:ironment)? var(?:iable)?|setting)s?\b\s*[:'\"`]?\s*([A-Z][A-Z0-9_]{2,80})\b|"
    r"\b([A-Z][A-Z0-9_]{2,80})['\"`]?\s+(?:(?:environment |env )?var(?:iable)?\s+)?(?:is not set|must be set|is "
    r"required|is missing|not set|not found in (?:the )?environment|is undefined|ist nicht gesetzt|nicht gesetzt|"
    r"fehlt|no est[aá] definid[ao]|no definid[ao]|n'est pas d[ée]finie|non d[ée]finie|manquante|"
    r"ortam de[gğ]i[sş]keni zorunlu|n[aã]o (?:est[aá] )?definid[ao]|"
    r"未设置|未配置|が設定されていません)|(?:Umgebungsvariable|variable de entorno|variable d'environnement|"
    r"vari[aá]vel de ambiente|环境变量)\s*[:'\"`]?\s*([A-Z][A-Z0-9_]{2,80})", re.I)
_APP_FRAME = re.compile(r'File "/app/([^"]+)", line (\d+)')
_LINE_ENV = re.compile(r"""(?:environ\.get|getenv|environ\[|env\.\w+|env)\s*\(?\s*['"]([A-Za-z_][A-Za-z0-9_]{1,80})['"]""")
_SUBSCRIPT_ENV = re.compile(r"""os\.environ\[\s*['"]([A-Za-z_][A-Za-z0-9_]{1,80})['"]\s*\]""")
_CRASH = re.compile(r"\b(?:TypeError|ValueError|AttributeError|KeyError|SyntaxError)\b")
_PLACEHOLDER = re.compile(r"^$|^<.*>$|your[_-]|changeme|change[_-]me|xxx|placeholder|replace|todo|example\.com$",
                          re.I)
_THIRD_PARTY_VALUE = "pyspector-placeholder-not-a-real-key"
MAX_ENV_NAMES = 12


def _annotation(root: Optional[Path], field: str, limit: int = 400) -> Optional[str]:
    """The declared type of a settings field ``field: int = ...`` in the project's Python files."""
    if root is None:
        return None
    from pyspector.verify.adapters.common import iter_python_files

    pattern = re.compile(r"^\s+%s\s*:\s*([^=\n#]+)" % re.escape(field), re.M)
    for path in iter_python_files(Path(root), limit=limit):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "BaseSettings" not in text and "BaseModel" not in text:
            continue
        match = pattern.search(text)
        if match:
            return match.group(1).strip()
    return None


def _env_prefix(root: Optional[Path], limit: int = 400) -> str:
    if root is None:
        return ""
    from pyspector.verify.adapters.common import iter_python_files

    prefixes = set()
    for path in iter_python_files(Path(root), limit=limit):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        prefixes.update(re.findall(r"env_prefix\s*[=:]\s*['\"]([A-Za-z0-9_]{1,40})['\"]", text))
    return prefixes.pop() if len(prefixes) == 1 else ""


def _template_values(root: Optional[Path], workdir: str) -> Dict[str, str]:
    from pyspector.verify.services import _read_env_file

    out: Dict[str, str] = {}
    if root is None:
        return out
    bases = [Path(root)]
    if safe_relative(workdir) != ".":
        bases.insert(0, Path(root) / safe_relative(workdir))
    for base in bases:
        for name in (".env.example", ".env.sample", ".env.template", "env.example", ".env.dist", "example.env"):
            for key, value in _read_env_file(base / name).items():
                value = value.strip().strip("'\"")
                if key not in out and not _PLACEHOLDER.search(value) and "://localhost" not in value \
                        and "://127.0.0.1" not in value and "${" not in value:
                    out[key] = value
    return out


def test_value(name: str, annotation: Optional[str] = None, literal: bool = False) -> str:
    """A harmless value for setting ``name`` (``annotation``: its declared type, or ``=value`` for a value the
    repository itself gives; ``literal``: the code parses it with ``ast.literal_eval``/``json.loads``)."""
    if annotation and annotation.startswith("="):
        return annotation[2:] if annotation.startswith("=!") else annotation[1:]
    upper = name.upper()
    kind = (annotation or "").replace(" ", "")
    lowered = kind.lower()
    if lowered.startswith(("optional[", "union[")):
        lowered = lowered.split("[", 1)[1]
    if lowered.startswith(("list", "set", "tuple", "sequence")) or (literal and re.search(
            r"(?:LIST|ALLOWED|[A-Z]S)$", upper)):            # a plural setting parsed as a literal: a list
        return "[]"
    if lowered.startswith(("dict", "mapping")):
        return "{}"
    if lowered.startswith("bool") or re.search(r"^(?:DEBUG|TESTING)$|^(?:ENABLE|USE|IS|ALLOW|DISABLE)_|_(?:ENABLED|"
                                               r"DEBUG|ON|FLAG)$", upper):
        return "False" if literal else "false"
    if lowered.startswith("int") or re.search(r"_(?:PORT|TIMEOUT|SIZE|COUNT|LIMIT|WORKERS|RETRIES|TTL|SECONDS|"
                                              r"MINUTES|HOURS|DAYS|MAX|MIN|NUM|INTERVAL|ID)$", upper):
        return "8080" if upper.endswith("_PORT") else "1"
    if lowered.startswith("float"):
        return "1.0"
    if literal:
        return "''"
    if "redis" in lowered or "REDIS" in upper:
        return "redis://redis:6379/0" if upper.endswith(("_URL", "_URI", "_DSN")) else "redis"
    if "email" in lowered or upper.endswith("EMAIL"):
        return "pyspector@example.com"
    if re.search(r"(?:DATABASE|(?:^|_)DB)\w*_(?:URL|URI|DSN)$|^DATABASE_URL$", upper):
        return "sqlite:////tmp/pyspector.db"          # a database the sandbox always has (/tmp is writable)
    if re.search(r"_(?:URL|URI|ENDPOINT|DSN)$", upper) or "url" in lowered or "dsn" in lowered:
        return "http://localhost:9"
    if re.search(r"_(?:HOST|HOSTNAME|SERVER|ADDR|ADDRESS)$", upper):
        return "localhost"
    if re.search(r"_(?:PATH|DIR|DIRECTORY|FOLDER|FILE|ROOT)$", upper):
        return "/tmp/pyspector"
    if re.search(r"(?:^|_)TIMEZONE$", upper):
        return "UTC"                                    # a time zone every zone database knows
    if _NOT_OURS.search(upper):
        return _THIRD_PARTY_VALUE
    from pyspector.verify.seed_accounts import account_value

    account = account_value(upper)
    if account is not None:
        return account                                  # the seeded login signs in with it
    if re.search(r"SECRET|_KEY$|TOKEN|SALT|PASSWORD|PASSWD|PEPPER", upper) or "secret" in lowered:
        return secrets.token_hex(32)
    return "pyspector"


#: Values generated for a setting, kept for the process: a retry offers the same value, so a remedy that did not
#: satisfy the app is not offered again as if it were new.
_GENERATED: Dict[Tuple[str, str], str] = {}


def long_value(minimum: int, name: str = "") -> str:
    """A random value of at least ``minimum`` characters (and never fewer than 64), stable per setting name.  A
    password setting the minimum allows keeps the sandbox's password, so an account the app seeds from it still
    signs in (``verify.seed_accounts``)."""
    from pyspector.verify.recipes_runtime import SANDBOX_PASSWORD

    if re.search(r"PASS(?:WORD|WD)?$", name.upper()) and int(minimum) <= len(SANDBOX_PASSWORD):
        return SANDBOX_PASSWORD
    key = (name, "long:%d" % int(minimum))
    if key not in _GENERATED or not name:
        _GENERATED[key] = secrets.token_hex(max(32, (int(minimum) + 1) // 2 + 8))
    return _GENERATED[key]


def fernet_key(name: str = "") -> str:
    """A valid Fernet key (32 random bytes, URL-safe base64), stable per setting name."""
    import base64

    key = (name, "fernet")
    if key not in _GENERATED or not name:
        _GENERATED[key] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    return _GENERATED[key]


def missing_settings(detail: str, root: Optional[Path]) -> List[Tuple[str, bool, Optional[str]]]:
    """``(name, parsed as a literal, declared type)`` of each setting ``detail`` says the app requires."""
    found: Dict[str, Tuple[bool, Optional[str]]] = {}
    defaults: Dict[str, str] = {}
    overrides: Dict[str, str] = {}
    text = detail or ""
    if _ENVIRON_FRAME.search(text):
        for name in _ENV_KEYERROR.findall(text):
            found.setdefault(name, (False, None))
    for match in _PYDANTIC.finditer(text):
        prefix = None
        for field in _PYDANTIC_FIELD.findall(match.group(3)):
            if prefix is None:
                prefix = _env_prefix(root)
            found.setdefault((prefix + field).upper(), (False, _annotation(root, field)))
        for field, kind in _BAD_SCALAR.findall(match.group(3)):
            if prefix is None:
                prefix = _env_prefix(root)
            overrides[(prefix + field).upper()] = _SCALAR_VALUE[kind]
        for field, allowed in _INVALID_CHOICE.findall(match.group(3)):
            # a value the field does not accept (our test value, or the template's): its first allowed choice
            if prefix is None:
                prefix = _env_prefix(root)
            overrides[(prefix + field).upper()] = allowed
        for field, minimum in _TOO_SHORT.findall(match.group(3)):
            if prefix is None:
                prefix = _env_prefix(root)
            name = (prefix + field).upper()
            overrides[name] = long_value(int(minimum), name)
        for field, _var, default in _UNINTERPOLATED.findall(match.group(3)):
            # the repository's .env is written for Docker Compose (``X=${APP_X:-dev}``) and pydantic reads it
            # literally; the environment wins over the file, so the field gets the expression's default
            if prefix is None:
                prefix = _env_prefix(root)
            defaults[(prefix + field).upper()] = default
    for names, minimum in _AT_LEAST.findall(text):
        for name in re.findall(r"[A-Z][A-Z0-9_]{2,80}", names):
            overrides[name] = long_value(int(minimum), name)
    for name in _FERNET.findall(text):
        overrides[name] = fernet_key(name)
    prefix_for_fields = None
    for name, choices_text in _ONE_OF.findall(text):
        choices = re.findall(r"['\"]([^'\"\n]{1,60})['\"]", choices_text)
        if not choices:
            continue
        preferred = next((c for c in _SANDBOX_CHOICES if c in choices), choices[0])
        if name != name.upper():
            prefix_for_fields = _env_prefix(root) if prefix_for_fields is None else prefix_for_fields
            name = (prefix_for_fields + name).upper()
        overrides[name] = preferred
    for name in _BASE64_KEY.findall(text):
        if name != name.upper():
            prefix_for_fields = _env_prefix(root) if prefix_for_fields is None else prefix_for_fields
            name = (prefix_for_fields + name).upper()
        overrides[name] = fernet_key(name)
    for names in _NAME_LIST.findall(text):
        listed = re.findall(r"[A-Z][A-Z0-9_]{2,80}", names)
        if any("_" in n for n in listed):              # a list of settings, not of words
            for name in listed:
                found.setdefault(name, (False, None))
    for name in _PROBLEM_LINE.findall(text):
        found.setdefault(name, (False, None))
    if _STILL_EXAMPLE.search(text):
        from pyspector.verify.seed_accounts import SERVICE_CREDENTIAL

        for name in _STILL_EXAMPLE.findall(text):
            # a fresh secret; never another service's credential (it must match that service) nor a third party's
            if _SECRET_NAME.fullmatch(name) and not _NOT_OURS.search(name) and not SERVICE_CREDENTIAL.search(name):
                overrides[name] = secrets.token_hex(32)
    for name in _SET_IMPERATIVE.findall(text):
        if name not in ("THE", "AND", "NOT", "FOR", "ENV", "VAR"):
            found.setdefault(name, (False, None))
    for match in _NOT_SET.finditer(text):
        name = next((g for g in match.groups() if g), None)
        if name and name.upper() == name and name not in ("THE", "AND", "NOT", "FOR", "ENV", "VAR"):
            found.setdefault(name, (False, None))
    if root is not None and _CRASH.search(text):
        frames = _APP_FRAME.findall(text)
        for rel, line in reversed(frames[-3:]):
            try:
                path = (Path(root) / safe_relative(rel))
                source = path.read_text(encoding="utf-8", errors="replace").splitlines()[int(line) - 1]
            except (OSError, ValueError, IndexError):
                continue
            if "Fernet key must be" in text:
                # cryptography refuses the key without naming the setting: the setting on the line that built it
                # (``Fernet(ENCRYPTION_KEY.encode())``, ``Fernet(settings.fernet_key)``) gets a valid key
                call = re.search(r"Fernet\((.*)\)", source)
                argument = call.group(1) if call else source
                keyed = re.findall(r"\b([A-Z][A-Z0-9_]{2,80})\b", argument) + [
                    n.upper() for n in re.findall(r"\.([A-Za-z_][A-Za-z0-9_]{2,80})\b", argument) if "key" in n.lower()]
                keyed = [n for n in keyed if n not in ("FERNET",)]
                if keyed:
                    for name in keyed[:2]:
                        overrides[name] = fernet_key(name)
                    break
            names = _LINE_ENV.findall(source)
            if names:
                literal = bool(re.search(r"literal_eval|json\.loads", source))
                for name in names:
                    found.setdefault(name, (literal, None))
                break
    for name, default in defaults.items():
        if name not in found and default:
            found[name] = (False, "=" + default)          # an explicit value (see test_value)
    for name, value in overrides.items():
        found[name] = (False, "=!" + value)               # replaces a value already set
    from pyspector.verify.services import SANDBOX_OWNED

    # the sandbox sets these itself (the interpreter's PATH, the port to listen on): never a setting the app lacks
    return [(name, literal, kind) for name, (literal, kind) in found.items() if name not in SANDBOX_OWNED]


def _required_reads(root: Optional[Path], limit: int = 400) -> List[str]:
    """``os.environ["X"]`` reads without a default: each one stops the app when X is not set."""
    if root is None:
        return []
    from pyspector.verify.adapters.common import iter_python_files

    names: List[str] = []
    for path in iter_python_files(Path(root), limit=limit):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name in _SUBSCRIPT_ENV.findall(text):
            if name not in names:
                names.append(name)
    from pyspector.verify.services import SANDBOX_OWNED

    return [name for name in names if name not in SANDBOX_OWNED]       # set by the sandbox itself


def settings_remedy(launch: LaunchSpec, detail: str, root: Optional[Path]) -> Optional[Tuple[LaunchSpec, str, str]]:
    missing = [(n, lit, kind) for n, lit, kind in missing_settings(detail, root)
               if not str(launch.env.get(n) or "").strip()      # absent, or set empty by a template
               or (kind and kind.startswith("=!") and launch.env.get(n) != kind[2:])]
    if not missing:
        return None
    templates = _template_values(root, launch.workdir)
    env = dict(launch.env)
    named = []
    database_url = launch.env.get("DATABASE_URL")
    from pyspector.verify.seed_accounts import account_value

    services: Set[str] = set()                  # reaches a service the sandbox starts: not there while the image builds
    for name, literal, kind in missing[:MAX_ENV_NAMES]:
        account = account_value(name) if not literal and not str(kind or "").startswith("=") else None
        # a seeded account's settings sign in with the sandbox's login, whatever the template suggests
        value = account if account is not None else (templates.get(name) if not literal else None)
        if value is None and database_url and re.search(r"(?:DATABASE|DB)\w*_(?:URL|URI|DSN)", name.upper()):
            # another spelling of the database the sandbox started (a sync driver for *_SYNC)
            value = re.sub(r"\+(?:asyncpg|aiosqlite|aiomysql|asyncmy|psycopg_async)", "", database_url) \
                if "SYNC" in name.upper() else database_url
            services.add(name)
        env[name] = value if value is not None else test_value(name, kind, literal)
        named.append(name)
    for name in _required_reads(root):
        if len(env) - len(launch.env) >= MAX_ENV_NAMES:
            break
        if name not in env:
            env[name] = templates.get(name) or test_value(name)
    # the app's settings load in its build-time setup too (Django's migrate): it needs the same values there
    added = {k: v for k, v in env.items() if k not in launch.env and k not in services}
    return (replace(launch, env=env, setup_env={**launch.setup_env, **added}), "missing-env",
            "start: the app requires %s; set test values" % ", ".join(sorted(named)))


#: A startup message that ends by listing the settings it lacks, in whatever language it is written
#: ("Fehlende Pflicht-Umgebungsvariablen: APP_TIMEZONE, STORAGE_BUCKET"): setting names after the last colon.
_NAME_LIST = re.compile(r":[ \t]*([A-Z][A-Z0-9_]{2,80}(?:[ \t]*,[ \t]*[A-Z][A-Z0-9_]{2,80})+)[ \t]*\.?[ \t]*$", re.M)
#: One problem per line that names the setting ("- PROJECT_NAME: Field required", "- SECRET_KEY is missing ...").
_PROBLEM_LINE = re.compile(r"^[ \t]*-[ \t]*([A-Z][A-Z0-9_]{2,80})(?::[ \t]*Field required\b|[ \t]+is missing\b)", re.M)
#: A secret the app refuses as the example's ("SECRET_KEY is missing or still set to the example value"): it gets a
#: fresh one even when a template gave it.
_STILL_EXAMPLE = re.compile(r"\b([A-Z][A-Z0-9_]{2,80})\b[^\n]{0,60}?\bstill set to the example value")
#: An instruction to put settings in the app's ``.env`` (``add ADMIN_1_USERNAME and ADMIN_1_PASSWORD to .env``): some
#: apps read such settings only from that file, never from the environment.
_TO_DOTENV = re.compile(r"\badd ([A-Z][A-Z0-9_]{2,80}(?: and [A-Z][A-Z0-9_]{2,80})*) to \.env(?!\w|\.\w)")


def _dotenv_value(value: str) -> str:
    return value if re.fullmatch(r"[\w.@:/+=,-]*", value) else "'%s'" % value.replace("'", "")


def dotenv_remedy(launch: LaunchSpec, detail: str, root: Optional[Path]) -> Optional[Tuple[LaunchSpec, str, str]]:
    """Settings the app says to add to its ``.env`` (some apps read them only from that file): written into the
    copy's ``.env``, keeping what the repository's own ``.env`` says, and into the environment, with test values; a
    seeded account's settings get the sandbox's login."""
    from pyspector.verify.seed_accounts import account_value

    names = list(dict.fromkeys(n for group in _TO_DOTENV.findall(detail or "")
                               for n in re.findall(r"[A-Z][A-Z0-9_]{2,80}", group)))[:MAX_ENV_NAMES]
    if not names:
        return None
    workdir = safe_relative(launch.workdir)
    target = posixpath.join(workdir, ".env") if workdir != "." else ".env"
    current = launch.extra_files.get(target)
    if current is None:
        try:
            current = (Path(root) / target).read_text(encoding="utf-8", errors="replace")[:64 * 1024] if root else ""
        except OSError:
            current = ""
    values = {n: account_value(n) or str(launch.env.get(n) or "").strip() or test_value(n) for n in names}
    assigns = re.compile(r"^\s*(?:export\s+)?(?:%s)\s*=" % "|".join(map(re.escape, names)))
    kept = [line for line in current.splitlines() if not assigns.match(line)]
    content = "\n".join(kept + ["%s=%s" % (n, _dotenv_value(v)) for n, v in values.items()]) + "\n"
    env = {**launch.env, **values}
    if launch.extra_files.get(target) == content and env == dict(launch.env):
        return None                                    # already written: the failure is about something else
    return (replace(launch, env=env, extra_files={**launch.extra_files, target: content}), "env-file",
            "start: the app reads %s from its .env; wrote test values there" % ", ".join(names))


_ASYNC_DRIVER = re.compile(r"requires an async driver to be used\. The loaded '(\w+)' is not async")
_ASYNC_SCHEMES = (
    (re.compile(r"^(?:postgresql|postgres)(?:\+psycopg2|\+pg8000|\+psycopg)?://"), "postgresql+asyncpg://", "asyncpg"),
    (re.compile(r"^mysql(?:\+pymysql|\+mysqldb|\+mysqlconnector)?://"), "mysql+aiomysql://", "aiomysql"),
    (re.compile(r"^sqlite(?:\+pysqlite)?://"), "sqlite+aiosqlite://", "aiosqlite"),
)


def async_driver_remedy(launch: LaunchSpec, detail: str) -> Optional[Tuple[LaunchSpec, str, str]]:
    if not _ASYNC_DRIVER.search(detail or ""):
        return None
    from pyspector.verify.adapters.depinfer import with_install

    env = dict(launch.env)
    drivers: List[str] = []
    for key, value in launch.env.items():
        if "SYNC" in key.upper():                      # the app's explicitly synchronous URL stays synchronous
            continue
        for pattern, scheme, driver in _ASYNC_SCHEMES:
            if isinstance(value, str) and pattern.match(value):
                env[key] = pattern.sub(scheme, value, count=1)
                if driver not in drivers:
                    drivers.append(driver)
    if not drivers:
        return None
    new = with_install(replace(launch, env=env), drivers)
    return new, "async-driver", "start: the app uses an async database engine; switched to %s" % ", ".join(drivers)


def _package_root(root: Path, parts: List[str], max_depth: int = 4, skip_root: bool = False) -> Optional[str]:
    """The project directory under which ``parts`` (``['mmisp', 'api']``) exist as nested directories or a module."""
    skip = {".git", "node_modules", ".venv", "venv", "site-packages", "tests", "test", "docs", "build", "dist"}
    frontier = [(root, 0)]
    while frontier:
        base, depth = frontier.pop(0)
        target = base.joinpath(*parts)
        if (target.is_dir() or target.with_suffix(".py").is_file()) and not (skip_root and base == root):
            rel = base.relative_to(root).as_posix()
            return "." if rel in ("", ".") else rel
        if depth >= max_depth:
            continue
        try:
            children = sorted(p for p in base.iterdir() if p.is_dir() and p.name not in skip and not p.name.startswith("."))
        except OSError:
            continue
        frontier.extend((c, depth + 1) for c in children[:40])
    return None


#: Directories apps commonly write while serving requests (uploads, generated output, caches, logs).
RUNTIME_DIR_NAMES = ("uploads", "upload", "outputs", "output", "media", "downloads", "results", "temp", "tmp",
                     "logs", "cache", "generated", "exports")


def with_runtime_dirs(launch: LaunchSpec, root: Optional[Path]) -> LaunchSpec:
    """``launch`` with an empty writable directory for each common runtime directory the project does not ship with
    content (relative to the working directory): a request that saves an upload or writes its output must not fail
    on the read-only project tree (run 18: ``Read-only file system`` answers to every path-traversal attempt)."""
    if root is None:
        return launch
    workdir = safe_relative(launch.workdir)
    extra: List[str] = []
    for name in RUNTIME_DIR_NAMES:
        rel = name if workdir == "." else posixpath.join(workdir, name)
        if rel in launch.writable_dirs or rel in launch.seeded_dirs:
            continue
        target = Path(root) / rel
        try:
            if target.exists() and (not target.is_dir() or any(target.iterdir())):
                continue                       # a file of that name, or a directory with project content
        except OSError:
            continue
        extra.append(rel)
    return replace(launch, writable_dirs=list(launch.writable_dirs) + extra) if extra else launch


def project_module_missing(detail: str, root: Optional[Path] = None) -> bool:
    """``No module named 'x'`` for a module the project itself contains (a traceback frame runs from it, or - with
    ``root`` - a dotted name whose packages exist in the project)."""
    found = re.search(r"No module named '([A-Za-z_][\w]*)'", detail or "")
    if found and re.search(r'File "/app/[^"]+?/%s/[^"]+\.py"' % re.escape(found.group(1)), detail):
        return True
    dotted = re.search(r"No module named '([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)'", detail or "")
    return bool(dotted and root is not None and _package_root(Path(root), dotted.group(1).split("."),
                                                              skip_root=True) is not None)


#: A directory the app serves that the repository does not ship (Starlette's ``StaticFiles`` checks it at startup:
#: a frontend build output, a generated assets folder).
_MISSING_DIR = re.compile(r"RuntimeError: Directory '([^'\n]{1,200})' does not exist")
#: pydantic-settings reads a complex field (a list, a dict) from the environment as JSON.
_SETTINGS_PARSE = re.compile(r'SettingsError: error parsing value for field "([A-Za-z_][A-Za-z0-9_]{0,80})" from source')


def missing_dir_remedy(launch: LaunchSpec, detail: str) -> Optional[Tuple[LaunchSpec, str, str]]:
    """The app refuses to start without a directory it serves and the repository does not ship: it is mounted empty
    (inside the project)."""
    workdir = safe_relative(launch.workdir)
    for path in reversed(_MISSING_DIR.findall(detail or "")):
        if path.startswith("/app/"):
            joined = posixpath.normpath(path[len("/app/"):])
        elif path.startswith("/"):
            continue
        else:
            joined = posixpath.normpath(posixpath.join(workdir, path)) if workdir != "." else posixpath.normpath(path)
        if joined.startswith("..") or joined in (".", ""):
            continue
        try:
            rel = safe_relative(joined)
        except ValueError:
            continue
        if rel in launch.writable_dirs or rel in launch.seeded_dirs:
            continue
        new = replace(launch, writable_dirs=list(launch.writable_dirs) + [rel])
        return new, "missing-dir", "start: the app serves %s, which the repository does not ship; mounted it empty" % rel
    return None


def settings_json_remedy(launch: LaunchSpec, detail: str, root: Optional[Path]) -> Optional[Tuple[LaunchSpec, str, str]]:
    """A list or dict setting pydantic-settings could not parse (it reads them as JSON): the value given as JSON - the
    items of a comma-separated value, else the empty value of its declared type."""
    import json as _json

    names = _SETTINGS_PARSE.findall(detail or "")
    if not names:
        return None
    env = dict(launch.env)
    changed: List[str] = []
    templates = _template_values(root, launch.workdir)
    for field in dict.fromkeys(names):
        name = (_env_prefix(root) + field).upper()
        current = env.get(name) or templates.get(name) or env.get(field) or ""
        kind = (_annotation(root, field) or _annotation(root, field.lower()) or "").replace(" ", "").lower()
        try:
            _json.loads(current)
            continue                                   # already JSON: the failure is about something else
        except ValueError:
            pass
        if kind.startswith(("dict", "mapping", "optional[dict", "optional[mapping")):
            value = "{}"
        else:
            items = [item.strip() for item in current.split(",") if item.strip()]
            value = _json.dumps(items)
        if env.get(name) != value:
            env[name] = value
            changed.append(name)
    if not changed:
        return None
    return (replace(launch, env=env), "settings-json",
            "start: pydantic-settings reads %s as JSON; gave the value as JSON" % ", ".join(changed))


def remedy(launch: LaunchSpec, detail: str, *, root: Optional[Path] = None, index_retried: bool = False,
           reason: str = ""
           ) -> Optional[Tuple[LaunchSpec, str, str]]:
    """``(new launch, kind, note)`` for the first remedy ``detail`` calls for, or ``None``.  ``kind`` is
    ``writable-dir``, ``build-tools``, ``install-project``, ``strong-secret``, ``missing-env`` or ``index-retry``; ``index_retried`` says the one index retry was used."""
    text = detail or ""
    for found_remedy in (missing_dir_remedy(launch, text), settings_json_remedy(launch, text, root)):
        if found_remedy is not None:
            return found_remedy
    for path in reversed(_READ_ONLY.findall(text)):
        found = _writable_rel(path, root, launch.workdir)
        if found is None:
            continue
        rel, populated = found
        if rel in launch.writable_dirs or rel in launch.seeded_dirs or "." in launch.seeded_dirs:
            continue
        if populated or rel == ".":
            new = replace(launch, seeded_dirs=list(launch.seeded_dirs) + [rel])
        else:
            new = replace(launch, writable_dirs=list(launch.writable_dirs) + [rel])
        return new, "writable-dir", "start: the app writes %s at startup; made it writable" % (rel or ".")
    workdir = safe_relative(launch.workdir)
    for path in reversed(_READ_ONLY_REL.findall(text)):
        # a path relative to the app's working directory (``open('data/x.json', 'w')``, ``os.makedirs('data')``)
        joined = posixpath.normpath(posixpath.join(workdir, path)) if workdir != "." else posixpath.normpath(path)
        found = _writable_rel(joined, root, launch.workdir) if not joined.startswith("..") else None
        if found is None:
            continue
        rel, populated = found
        if rel in launch.writable_dirs or rel in launch.seeded_dirs or "." in launch.seeded_dirs:
            continue
        if populated or rel == ".":
            new = replace(launch, seeded_dirs=list(launch.seeded_dirs) + [rel])
        else:
            new = replace(launch, writable_dirs=list(launch.writable_dirs) + [rel])
        return new, "writable-dir", "start: the app writes %s at startup; made it writable" % (rel or ".")
    for path in reversed(_READ_ONLY_ABS.findall(text)):
        directory = path.rstrip("/")
        last = directory.rsplit("/", 1)[-1]
        if "." in last.strip(".") and directory.count("/") > 1:      # a file: its directory
            directory = directory.rsplit("/", 1)[0]
        try:
            directory = safe_scratch_dir(directory)
        except ValueError:
            continue
        if directory in launch.scratch_dirs:
            continue
        new = replace(launch, scratch_dirs=list(launch.scratch_dirs) + [directory])
        return new, "scratch-dir", "start: the app writes %s at startup; mounted an empty scratch directory" % directory
    newer = _NEWER_STDLIB.search(text)
    if newer:
        # only a runtime the project itself declares (see adapters.environment), never a guessed version
        running = (3, int(newer.group(1)))
        alternatives = list(getattr(launch, "runtime_alternatives", []) or [])
        for position, alternative in enumerate(alternatives):
            numbers = tuple(int(x) for x in re.findall(r"\d+", str(alternative.get("python") or ""))[:2])
            if len(numbers) == 2 and numbers > running:
                from pyspector.verify.adapters.environment import describe_alternative, runtime_choice

                rest = alternatives[:position] + alternatives[position + 1:]
                return (replace(launch, runtime_alternatives=rest, **runtime_choice(alternative)), "newer-python",
                        "start: the app uses a standard-library name Python 3.%s lacks; retried on %s"
                        % (newer.group(1), describe_alternative(alternative)))
    if re.search(r"(?:[Cc]opy|[Rr]ename|[Cc]reate)\s+[`'\"]?\.env\.(?:example|sample|template)[`'\"]?\s+(?:to|as|into)\s+"
                 r"[`'\"]?\.env|\.env file (?:not found|is missing|missing|does not exist)|No such file or directory: "
                 r"['\"](?:[^'\"]*/)?\.env['\"]", text) and root is not None:
        # the app wants a .env next to it: its own template, as a developer would copy it
        workdir = safe_relative(launch.workdir)
        for base in ([workdir] if workdir != "." else []) + ["."]:
            for name in (".env.example", ".env.sample", ".env.template", "env.example"):
                source = Path(root) / base / name
                target = posixpath.join(base, ".env") if base != "." else ".env"
                if source.is_file() and target not in launch.extra_files and not (Path(root) / target).exists():
                    try:
                        text_env = source.read_text(encoding="utf-8", errors="replace")[:64 * 1024]
                    except OSError:
                        continue
                    new = replace(launch, extra_files={**launch.extra_files, target: text_env})
                    return new, "env-file", "start: the app wants a .env; copied its %s" % name
    build_log = "failed to solve" in text or 'RUN ["' in text or bool(re.search(r"^#\d+ ", text, re.M))
    suggested = _SUGGESTED_INSTALL.search(text) if reason != "build-failed" and not build_log else None
    if suggested:
        # the app says which packages it needs ("missing dependency, run: pip install mcp fastapi"): the same trust as
        # its requirements file, installed at image build time
        from pyspector.verify.adapters.depinfer import with_install

        dists = [d for d in suggested.group(1).split() if _DIST_NAME.match(d) and not d.startswith("-")
                 and d.lower() not in ("-r", "requirements.txt", "-e", ".", "failed", "error", "and", "or", "the",
                                       "then", "to", "with", "first", "please")]
        new = with_install(launch, dists[:8]) if dists else launch
        if new is not launch:
            return new, "suggested-install", "deps: the app asked for %s; installed them" % " ".join(dists[:8])
    if _NO_SCHEMA.search(text) and root is not None and launch.command and launch.command[:2] != ["sh", "-c"]:
        # the database the sandbox started is empty: run the project's Alembic migrations right before the app
        config = next((rel for rel in ([safe_relative(launch.workdir)] if launch.workdir != "." else []) + ["."]
                       if (Path(root) / rel / "alembic.ini").is_file()), None)
        if config is not None:
            cd = "" if config == safe_relative(launch.workdir) or (config == "." and launch.workdir == ".") else \
                "cd /app/%s && " % config if config != "." else "cd /app && "
            back = "cd /app/%s && " % safe_relative(launch.workdir) if cd and launch.workdir != "." else (
                "cd /app && " if cd else "")
            import shlex as _shlex
            command = "%salembic upgrade head; %sexec %s" % (cd, back, " ".join(_shlex.quote(c) for c in launch.command))
            new = replace(launch, command=["sh", "-c", command])
            return new, "migrate-schema", "start: the database had no schema; ran the project's Alembic migrations"
    dotted = re.search(r"No module named '([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)'", text)
    if dotted and root is not None and ("." in dotted.group(1) or not re.search(
            r'File "/app/[^"]+?/%s/' % re.escape(dotted.group(1)), text)):
        # a dotted module of the project in a src layout imported by name (``uvicorn mmisp.api.main:app``): the
        # directory holding its top package joins PYTHONPATH
        parts = dotted.group(1).split(".")
        found_root = _package_root(Path(root), parts)
        if found_root is not None:
            entry = "/app" if found_root == "." else "/app/" + found_root
            current = [p for p in (launch.env.get("PYTHONPATH") or "").split(":") if p]
            if entry not in current:
                new = replace(launch, env={**launch.env, "PYTHONPATH": ":".join(current + [entry])})
                return new, "package-root", "start: %s lives under %s (src layout); added it to PYTHONPATH" % (
                    dotted.group(1), found_root)
    missing_pkg = re.search(r"No module named '([A-Za-z_][\w]*)'", text)
    if missing_pkg:
        # a src layout: the module lives in the project (a traceback frame runs from /app/<root>/<module>/...) but
        # <root> is not on the launcher's sys.path
        module = missing_pkg.group(1)
        roots = [m.group(1) for m in re.finditer(r'File "/app/([^"]+?)/%s/[^"]+\.py"' % re.escape(module), text)]
        for root_dir in roots[:1]:
            changed = {}
            for name, body in launch.extra_files.items():
                match = _SYS_PATH_LINE.search(body) if name.endswith(".py") else None
                if not match:
                    continue
                try:
                    entries = list(ast.literal_eval(match.group(1)))
                except (ValueError, SyntaxError):
                    continue
                base = posixpath.dirname(name)
                rel = posixpath.relpath(root_dir, base or ".")
                if rel not in entries and not rel.startswith(".."):
                    changed[name] = body[:match.start(1)] + repr(entries + [rel]) + body[match.end(1):]
            if changed:
                new = replace(launch, extra_files={**launch.extra_files, **changed})
                return new, "package-root", "start: %s lives under %s (src layout); added it to sys.path" % (
                    module, root_dir)
    shadow = _SHADOWING.search(text)
    if shadow:
        # a project file named like an installed package imports that package: with its directory on the launcher's
        # sys.path it imports itself; the project reaches it through its package path, so drop that directory
        module, directory = shadow.group(1), shadow.group(2).strip("/")
        changed = {}
        for name, body in launch.extra_files.items():
            match = _SYS_PATH_LINE.search(body) if name.endswith(".py") else None
            if not match:
                continue
            try:
                entries = ast.literal_eval(match.group(1))
            except (ValueError, SyntaxError):
                continue
            base = posixpath.dirname(name)
            kept = [e for e in entries if posixpath.normpath(posixpath.join(base, e)).strip("./") != directory]
            if len(kept) != len(entries):
                changed[name] = body[:match.start(1)] + repr(kept) + body[match.end(1):]
        if changed:
            new = replace(launch, extra_files={**launch.extra_files, **changed})
            return new, "shadowing-module", "start: %s/%s.py shadowed the installed %s; removed %s from sys.path" % (
                directory, module, module, directory)
    if re.search(r"requires NumPy 2\.0 or newer|compiled using NumPy 1\.x cannot be run in\s+NumPy 2|numpy\.dtype size "
                 r"changed", text):
        from pyspector.verify.adapters.depinfer import with_install

        wants_two = "requires NumPy 2.0 or newer" in text
        spec = "numpy>=2" if wants_two else "numpy<2"
        new = with_install(launch, [spec])
        if new is not launch:
            return new, "numpy-abi", "deps: a binary package needs %s; installed it" % spec
    if _LIBPQ.search(text) and "libpq5" not in launch.system_packages:
        new = replace(launch, system_packages=list(launch.system_packages) + ["libpq5"])
        return new, "shared-libraries", "start: psycopg needs the libpq runtime library; installed libpq5"
    if _MISSING_SHARED.search(text):
        wanted = [p for p in _GRAPHICS_LIBS if p not in launch.system_packages]
        if wanted:
            new = replace(launch, system_packages=list(launch.system_packages) + wanted)
            return new, "shared-libraries", "start: a native module needs graphics libraries; installed %s" % (
                ", ".join(wanted))
    for pattern, packages, what in _CLIENT_HEADERS:
        wanted = [p for p in packages + BUILD_TOOLS if p not in launch.system_packages]
        if pattern.search(text) and wanted:
            new = replace(launch, system_packages=list(launch.system_packages) + wanted)
            return new, "client-headers", "deps: %s builds from source; installed %s" % (what, ", ".join(wanted))
    if _BUILD_TOOLS.search(text) and not set(BUILD_TOOLS) <= set(launch.system_packages):
        new = replace(launch, system_packages=list(launch.system_packages) + [
            p for p in BUILD_TOOLS if p not in launch.system_packages])
        return new, "build-tools", "deps: a dependency compiles from source; installed %s" % ", ".join(BUILD_TOOLS)
    if _NOT_INSTALLED.search(text):
        project = _project_dir(launch, root)
        command = ["env", "SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0", "pip", "install", "--no-deps",
                   "/app" if project in (None, ".") else "/app/" + str(project)]
        if project is not None and command not in launch.install_commands:
            new = replace(launch, install_commands=[list(c) for c in launch.install_commands] + [command])
            return new, "install-project", "deps: the app needs its own package metadata; installed the project"
    if _SECRET_REFUSAL.search(text):
        names = [n for n in dict.fromkeys(_SECRET_NAME.findall(text))
                 if not _NOT_OURS.search(n) and n not in launch.env]
        if names:
            env = dict(launch.env)
            for name in names[:4]:
                env[name] = secrets.token_hex(32)
            return (replace(launch, env=env, setup_env={**launch.setup_env, **{n: env[n] for n in names[:4]}}),
                    "strong-secret",
                    "start: the app refused %s; set strong random values" % ", ".join(sorted(names[:4])))
    driver = async_driver_remedy(launch, text)
    if driver is not None:
        return driver
    dotenv = dotenv_remedy(launch, text, root)
    if dotenv is not None:
        return dotenv
    settings = settings_remedy(launch, text, root)
    if settings is not None:
        return settings
    if not index_retried and _INDEX_HICCUP.search(text):
        return replace(launch), "index-retry", "deps: the package index did not answer; retried the build once"
    return None


__all__ = ["BUILD_TOOLS", "RUNTIME_DIR_NAMES", "with_runtime_dirs", "dotenv_remedy", "missing_settings", "project_module_missing", "remedy", "settings_remedy", "test_value"]
