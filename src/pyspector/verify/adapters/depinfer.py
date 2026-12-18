"""Deterministic inference of undeclared runtime dependencies.

Many repositories import packages they never declare (``requirements.txt`` lists ``Flask`` but the
code also imports ``sqlalchemy`` and ``telegram``).  The verification sandbox can only start such an
application if those packages are installed at build time.  This module infers them without any
model or network lookup:

* :func:`imported_top_level_modules` - top-level absolute imports of the application's non-test
  Python files, skipping optional imports (inside ``try/except ImportError``) and ``TYPE_CHECKING``
  blocks.
* :func:`infer_missing_dependencies` - imports that are neither stdlib, nor project-local, nor
  provided by a declared distribution, mapped to PyPI distributions through the curated
  :data:`IMPORT_TO_DIST` table.  An import that the table does not know is reported as ``unknown``
  and **never installed**: guessing a distribution name from an import name is how typosquatted
  packages get installed.
* :func:`dist_for_missing_module` - the same mapping for a ``No module named 'x'`` start failure.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional, Sequence, Set

from pyspector.verify.adapters import common as C

if TYPE_CHECKING:  # pragma: no cover
    from pyspector.verify.adapters.base import AppModel
    from pyspector.verify.sandbox.base import LaunchSpec

#: Curated import name -> PyPI distribution.  Only names listed here are ever installed by inference.
IMPORT_TO_DIST: Dict[str, str] = {
    # web frameworks and extensions
    "flask": "Flask", "werkzeug": "Werkzeug", "jinja2": "Jinja2", "markupsafe": "MarkupSafe",
    "itsdangerous": "itsdangerous", "flask_sqlalchemy": "Flask-SQLAlchemy", "flask_login": "Flask-Login",
    "flask_wtf": "Flask-WTF", "flask_cors": "Flask-Cors", "flask_migrate": "Flask-Migrate",
    "flask_session": "Flask-Session", "flask_bcrypt": "Flask-Bcrypt", "flask_restful": "Flask-RESTful",
    "flask_jwt_extended": "Flask-JWT-Extended", "flask_mail": "Flask-Mail", "flask_limiter": "Flask-Limiter",
    "flask_caching": "Flask-Caching", "flask_socketio": "Flask-SocketIO", "flask_marshmallow": "flask-marshmallow",
    "flask_admin": "Flask-Admin", "flask_babel": "Flask-Babel", "flask_restx": "flask-restx",
    "flask_httpauth": "Flask-HTTPAuth", "flask_talisman": "flask-talisman", "flask_compress": "Flask-Compress",
    "wtforms": "WTForms", "django": "Django", "rest_framework": "djangorestframework",
    "corsheaders": "django-cors-headers", "django_filters": "django-filter", "environ": "django-environ",
    "crispy_forms": "django-crispy-forms", "debug_toolbar": "django-debug-toolbar",
    "rest_framework_simplejwt": "djangorestframework-simplejwt", "whitenoise": "whitenoise",
    "fastapi": "fastapi", "starlette": "starlette", "uvicorn": "uvicorn", "gunicorn": "gunicorn",
    "pydantic": "pydantic", "pydantic_settings": "pydantic-settings", "aiohttp": "aiohttp",
    "aiohttp_jinja2": "aiohttp-jinja2", "aiohttp_session": "aiohttp-session", "multipart": "python-multipart",
    "tornado": "tornado", "bottle": "bottle", "falcon": "falcon", "sanic": "sanic", "quart": "quart",
    "waitress": "waitress", "hypercorn": "hypercorn", "slowapi": "slowapi", "sse_starlette": "sse-starlette",
    # data, databases, caches, queues
    "sqlalchemy": "SQLAlchemy", "alembic": "alembic", "psycopg2": "psycopg2-binary", "psycopg": "psycopg",
    "asyncpg": "asyncpg", "aiosqlite": "aiosqlite", "pymysql": "PyMySQL", "MySQLdb": "mysqlclient",
    "mysql": "mysql-connector-python", "pymongo": "pymongo", "motor": "motor", "bson": "pymongo",
    "redis": "redis", "peewee": "peewee", "pony": "pony", "tortoise": "tortoise-orm", "sqlmodel": "sqlmodel",
    "databases": "databases", "celery": "celery", "kombu": "kombu", "rq": "rq", "pika": "pika",
    "elasticsearch": "elasticsearch", "marshmallow": "marshmallow", "mongoengine": "mongoengine",
    "aioredis": "aioredis", "cachetools": "cachetools", "diskcache": "diskcache",
    "pgvector": "pgvector", "dj_database_url": "dj-database-url", "pyodbc": "pyodbc", "oracledb": "oracledb",
    "pyarrow": "pyarrow",
    # http, parsing, serialization
    "requests": "requests", "httpx": "httpx", "urllib3": "urllib3", "certifi": "certifi", "idna": "idna",
    "charset_normalizer": "charset-normalizer", "chardet": "chardet", "aiofiles": "aiofiles",
    "websockets": "websockets", "websocket": "websocket-client", "socketio": "python-socketio",
    "engineio": "python-engineio", "bs4": "beautifulsoup4", "lxml": "lxml", "html5lib": "html5lib",
    "yaml": "PyYAML", "toml": "toml", "tomli": "tomli", "ujson": "ujson", "orjson": "orjson",
    "simplejson": "simplejson", "msgpack": "msgpack", "xmltodict": "xmltodict", "defusedxml": "defusedxml",
    "markdown": "Markdown", "mistune": "mistune", "bleach": "bleach", "dateutil": "python-dateutil",
    "pytz": "pytz", "tzlocal": "tzlocal", "arrow": "arrow", "pendulum": "pendulum", "babel": "Babel",
    "dotenv": "python-dotenv", "decouple": "python-decouple", "attr": "attrs", "attrs": "attrs",
    "click": "click", "typer": "typer", "rich": "rich", "colorama": "colorama", "tqdm": "tqdm",
    "tabulate": "tabulate", "loguru": "loguru", "structlog": "structlog", "six": "six",
    "typing_extensions": "typing_extensions", "packaging": "packaging", "jsonschema": "jsonschema",
    "email_validator": "email-validator", "validators": "validators", "slugify": "python-slugify",
    "unidecode": "Unidecode", "emoji": "emoji", "qrcode": "qrcode", "schedule": "schedule",
    "apscheduler": "APScheduler", "watchdog": "watchdog", "psutil": "psutil", "filelock": "filelock",
    "magic": "python-magic", "multidict": "multidict", "yarl": "yarl", "mako": "Mako",
    "pexpect": "pexpect", "sh": "sh", "plumbum": "plumbum",
    "feedparser": "feedparser", "tomlkit": "tomlkit", "rdflib": "rdflib", "curl_cffi": "curl_cffi",
    "dns": "dnspython", "netaddr": "netaddr", "ipwhois": "ipwhois", "asgi_correlation_id": "asgi-correlation-id",
    "snowballstemmer": "snowballstemmer", "serial": "pyserial", "posthog": "posthog",
    "recombee_api_client": "recombee-api-client", "kiteconnect": "kiteconnect", "rank_bm25": "rank-bm25",
    "capstone": "capstone",
    # setuptools' runtime API, which Python 3.12's virtual environments no longer carry
    "pkg_resources": "setuptools",
    "paramiko": "paramiko", "fabric": "fabric", "docker": "docker", "boto3": "boto3", "botocore": "botocore",
    "s3fs": "s3fs", "google": "", "azure": "",  # namespace packages: ambiguous, never inferred
    # security
    "jwt": "PyJWT", "jose": "python-jose", "jwcrypto": "jwcrypto", "cryptography": "cryptography",
    "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "nacl": "PyNaCl", "bcrypt": "bcrypt",
    "passlib": "passlib", "argon2": "argon2-cffi", "oauthlib": "oauthlib",
    "pwdlib": "pwdlib", "timeago": "timeago", "pytesseract": "pytesseract", "pdfplumber": "pdfplumber",
    "json_repair": "json-repair", "django_extensions": "django-extensions", "spotipy": "spotipy", "groq": "groq",
    "webauthn": "webauthn", "prometheus_fastapi_instrumentator": "prometheus-fastapi-instrumentator",
    "soundfile": "soundfile", "firebase_admin": "firebase-admin", "rapidfuzz": "rapidfuzz", "uvloop": "uvloop",
    "daphne": "daphne", "barcode": "python-barcode", "presidio_analyzer": "presidio-analyzer",
    "langchain_core": "langchain-core", "git": "GitPython",
    "requests_oauthlib": "requests-oauthlib", "authlib": "Authlib", "pyotp": "pyotp", "OpenSSL": "pyOpenSSL",
    "djoser": "djoser",
    # bots and messaging
    "telegram": "python-telegram-bot", "telebot": "pyTelegramBotAPI", "aiogram": "aiogram",
    "pyrogram": "pyrogram", "telethon": "Telethon", "discord": "discord.py", "slack_sdk": "slack_sdk",
    "slack_bolt": "slack_bolt", "twilio": "twilio", "tweepy": "tweepy", "vk_api": "vk-api",
    # science / ML / imaging (common in demo apps)
    "numpy": "numpy", "pandas": "pandas", "scipy": "scipy", "sklearn": "scikit-learn",
    "matplotlib": "matplotlib", "seaborn": "seaborn", "PIL": "Pillow", "cv2": "opencv-python-headless",
    "openpyxl": "openpyxl", "xlrd": "xlrd", "docx": "python-docx", "reportlab": "reportlab",
    "fpdf": "fpdf2", "PyPDF2": "PyPDF2", "pypdf": "pypdf", "nltk": "nltk", "joblib": "joblib",
    "openai": "openai", "anthropic": "anthropic", "tiktoken": "tiktoken", "stripe": "stripe",
    "sentry_sdk": "sentry-sdk", "prometheus_client": "prometheus-client", "gevent": "gevent",
    "eventlet": "eventlet", "greenlet": "greenlet", "trio": "trio", "anyio": "anyio",
    "yt_dlp": "yt-dlp", "pptx": "python-pptx", "cairosvg": "CairoSVG", "pypdfium2": "pypdfium2",
    "langgraph": "langgraph",
}
#: Import names that a declared distribution provides even though the names differ (beyond the
#: inverse of :data:`IMPORT_TO_DIST`).
_EXTRA_PROVIDES: Dict[str, Sequence[str]] = {
    "pyyaml": ("yaml",), "pillow": ("PIL",), "beautifulsoup4": ("bs4",), "python-dateutil": ("dateutil",),
    "psycopg2": ("psycopg2",), "psycopg2-binary": ("psycopg2",), "opencv-python": ("cv2",),
    "opencv-contrib-python": ("cv2",), "opencv-contrib-python-headless": ("cv2",), "pycryptodome": ("Crypto",),
    "pycrypto": ("Crypto",), "python-jose": ("jose",), "django-environ": ("environ",),
    "python-socketio": ("socketio",), "flask-socketio": ("flask_socketio", "socketio"),
    "uvicorn": ("uvicorn",), "starlette": ("starlette",), "fastapi": ("fastapi", "starlette", "pydantic"),
    "flask": ("flask", "werkzeug", "jinja2", "markupsafe", "itsdangerous", "click"),
    "django": ("django",), "celery": ("celery", "kombu"), "requests": ("requests", "urllib3", "idna", "certifi",
                                                                       "charset_normalizer"),
    "aiohttp": ("aiohttp", "multidict", "yarl"), "httpx": ("httpx", "anyio", "idna", "certifi"),
    "boto3": ("boto3", "botocore"), "pymongo": ("pymongo", "bson"), "motor": ("motor", "pymongo", "bson"),
    "python-telegram-bot": ("telegram",), "pytelegrambotapi": ("telebot",), "mysqlclient": ("MySQLdb",),
    "mysql-connector-python": ("mysql",), "scikit-learn": ("sklearn",), "python-docx": ("docx",),
    "fpdf2": ("fpdf",), "discord-py": ("discord",), "pyopenssl": ("OpenSSL",), "pynacl": ("nacl",),
    "argon2-cffi": ("argon2",), "attrs": ("attr", "attrs"), "python-multipart": ("multipart",),
    "websocket-client": ("websocket",), "python-magic": ("magic",), "python-slugify": ("slugify",),
    "sqlmodel": ("sqlmodel", "sqlalchemy", "pydantic"), "flask-sqlalchemy": ("flask_sqlalchemy", "sqlalchemy"),
    "flask-migrate": ("flask_migrate", "alembic"), "djangorestframework-simplejwt": ("rest_framework_simplejwt", "jwt"),
    "pyjwt": ("jwt",), "django-cors-headers": ("corsheaders",), "django-filter": ("django_filters",),
    "flask-wtf": ("flask_wtf", "wtforms"), "tortoise-orm": ("tortoise",), "sentry-sdk": ("sentry_sdk",),
}

_STDLIB_FALLBACK = frozenset(
    """__future__ _thread abc aifc argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb
    binascii bisect builtins bz2 calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys
    compileall concurrent configparser contextlib contextvars copy copyreg cProfile crypt csv ctypes curses
    dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum errno
    faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc getopt getpass gettext glob
    graphlib grp gzip hashlib heapq hmac html http imaplib imghdr imp importlib inspect io ipaddress
    itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap
    modulefinder msvcrt multiprocessing netrc nntplib ntpath numbers operator optparse os ossaudiodev pathlib
    pdb pickle pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty
    pwd py_compile pyclbr pydoc queue quopri random re readline reprlib resource rlcompleter runpy sched
    secrets select selectors shelve shlex shutil signal site smtpd smtplib sndhdr socket socketserver spwd
    sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess
    sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap threading time
    timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle types typing unicodedata
    unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc
    zipapp zipfile zipimport zlib zoneinfo""".split()
)
STDLIB_MODULES = frozenset(getattr(sys, "stdlib_module_names", ())) | _STDLIB_FALLBACK

_MISSING_RE = re.compile(r"No module named ['\"]([A-Za-z_][A-Za-z0-9_\.]*)['\"]")
_OPTIONAL_EXC = {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}


@dataclass
class InferredDependencies:
    """Undeclared third-party imports of an application directory."""

    install: List[str] = field(default_factory=list)     # PyPI distributions to install (sorted)
    unknown: List[str] = field(default_factory=list)     # imports with no curated distribution (never installed)
    modules: Dict[str, str] = field(default_factory=dict)  # import name -> distribution, for ``install``

    def install_command(self) -> Optional[List[str]]:
        return ["pip", "install"] + list(self.install) if self.install else None

    def note(self) -> Optional[str]:
        parts = []
        if self.install:
            parts.append("installing undeclared dependencies: " + ", ".join(
                "%s (import %s)" % (dist, mod) for mod, dist in sorted(self.modules.items())))
        if self.unknown:
            parts.append("undeclared imports with no known distribution (not installed): " + ", ".join(self.unknown))
        return "deps: " + "; ".join(parts) if parts else None


def _handler_catches_import(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    names: List[ast.expr] = list(handler.type.elts) if isinstance(handler.type, ast.Tuple) else [handler.type]
    for n in names:
        ident = n.attr if isinstance(n, ast.Attribute) else getattr(n, "id", None)
        if ident in _OPTIONAL_EXC:
            return True
    return False


def _is_type_checking(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _required_imports(tree: ast.AST) -> Set[str]:
    """Top-level names of absolute imports that are not optional."""
    found: Set[str] = set()

    def visit(node: ast.AST, optional: bool) -> None:
        if isinstance(node, ast.Import):
            if not optional:
                for alias in node.names:
                    found.add(alias.name.split(".")[0])
            return
        if isinstance(node, ast.ImportFrom):
            if not optional and not node.level and node.module:
                found.add(node.module.split(".")[0])
            return
        if isinstance(node, ast.Try):
            body_optional = optional or any(_handler_catches_import(h) for h in node.handlers)
            for child in node.body:
                visit(child, body_optional)
            for child in list(node.orelse) + list(node.finalbody):
                visit(child, optional)
            for h in node.handlers:
                for child in h.body:
                    visit(child, True)   # fallback imports are alternatives, not requirements
            return
        if isinstance(node, ast.If) and _is_type_checking(node.test):
            for child in node.orelse:
                visit(child, optional)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, optional)

    visit(tree, False)
    return found


def imported_top_level_modules(files: Iterable[Path]) -> Set[str]:
    out: Set[str] = set()
    for path in files:
        tree = C.parse_python(path)
        if tree is not None:
            out |= _required_imports(tree)
    return out


def local_module_names(root: Path, files: Iterable[Path]) -> Set[str]:
    """Names importable from the project itself: every module file stem and every directory holding
    Python files (packages and namespace packages, at any depth - source roots vary)."""
    names: Set[str] = set()
    for path in files:
        names.add(path.stem)
        parent = path.parent
        while True:
            try:
                parent.relative_to(root)
            except ValueError:
                break
            if parent == root:
                break
            names.add(parent.name)
            parent = parent.parent
    return names


def provided_imports(declared: Iterable[str]) -> Set[str]:
    """Import names covered by the declared (PEP 503-normalised) distributions."""
    declared = {C.normalize_dist_name(d) for d in declared}
    out: Set[str] = set()
    for mod, dist in IMPORT_TO_DIST.items():
        if dist and C.normalize_dist_name(dist) in declared:
            out.add(mod)
    for dist in declared:
        out.update(_EXTRA_PROVIDES.get(dist, ()))
        out.add(dist.replace("-", "_"))
        if dist.startswith("python-"):
            out.add(dist[len("python-"):].replace("-", "_"))
    return out


def dist_for_module(module: str) -> Optional[str]:
    """The curated distribution for a top-level import name (``None`` when unknown or ambiguous)."""
    return IMPORT_TO_DIST.get(module.split(".")[0]) or None


def dist_for_missing_module(log: str) -> Optional[str]:
    """The curated distribution for the last ``No module named 'x'`` in ``log`` (``None`` if unknown)."""
    matches = _MISSING_RE.findall(log or "")
    for module in reversed(matches):
        dist = dist_for_module(module)
        if dist:
            return dist
    return None


def missing_module_name(log: str) -> Optional[str]:
    matches = _MISSING_RE.findall(log or "")
    return matches[-1].split(".")[0] if matches else None


def infer_missing_dependencies(project_root: Path, app_dir: str = ".", deps: Optional[C.DependencyInfo] = None,
                               *, extra_declared: Sequence[str] = ()) -> InferredDependencies:
    """Undeclared third-party imports of the application under ``app_dir`` (see module docstring)."""
    root = Path(project_root)
    base = C.safe_join(root, app_dir) if app_dir not in ("", ".") else root
    if base is None or not base.is_dir():
        return InferredDependencies()
    if deps is None:
        deps = C.collect_dependencies(root, app_dir)
    files = C.iter_python_files(base)
    imports = imported_top_level_modules(files)
    local = local_module_names(root, C.iter_python_files(root, include_tests=True))
    covered = provided_imports(list(deps.names) + list(extra_declared))
    result = InferredDependencies()
    unknown: Set[str] = set()
    for mod in sorted(imports):
        if mod in STDLIB_MODULES or mod in local or mod in covered or mod.startswith("_"):
            continue
        dist = dist_for_module(mod)
        if dist is None:
            unknown.add(mod)
            continue
        if C.normalize_dist_name(dist) in deps.names:
            continue
        result.modules[mod] = dist
    result.install = sorted(set(result.modules.values()), key=str.lower)
    result.unknown = sorted(unknown)
    return result


# --------------------------------------------------------------------------------------------
# Applying the inference to an application model
# --------------------------------------------------------------------------------------------

#: Attribute of an :class:`AppModel` holding its primary launch as discovered (before inference).
UNINFERRED_LAUNCH_ATTR = "_pyspector_uninferred_launch"

_SPEC_SPLIT = re.compile(r"[\[<>=!~;@ ]")


def _pip_installed_names(launch: "LaunchSpec") -> List[str]:
    """Distribution names a launch already installs through ``pip install NAME`` commands."""
    names: List[str] = []
    for argv in launch.install_commands:
        if len(argv) >= 3 and argv[0] in ("pip", "pip3") and argv[1] == "install":
            for token in argv[2:]:
                if token and not token.startswith("-"):
                    names.append(_SPEC_SPLIT.split(token, 1)[0])
    return names


def with_install(launch: "LaunchSpec", dists: Sequence[str]) -> "LaunchSpec":
    """A copy of ``launch`` that also installs ``dists`` (after its own install steps)."""
    from dataclasses import replace

    new = [d for d in dists if C.normalize_dist_name(d) not in
           {C.normalize_dist_name(n) for n in _pip_installed_names(launch)}]
    if not new:
        return launch
    return replace(launch, install_commands=[list(c) for c in launch.install_commands] + [["pip", "install"] + list(new)])


def augment_app_dependencies(app: "AppModel", project_root: Path) -> InferredDependencies:
    """Add the inferred undeclared dependencies to ``app.launch`` and every ``app.alt_launches`` entry
    (in place) and record a note; returns the inference.  Never raises: a failed inference leaves the
    model unchanged.  An app whose declared runtime ships its dependencies (``AppModel.runtime_dependencies``) gets
    none."""
    if getattr(app, "runtime_dependencies", False):
        return InferredDependencies()
    try:
        inferred = infer_missing_dependencies(Path(project_root), app.app_dir or ".",
                                              extra_declared=_pip_installed_names(app.launch))
    except Exception:  # noqa: BLE001 - inference is best effort
        return InferredDependencies()
    if inferred.install:
        setattr(app, UNINFERRED_LAUNCH_ATTR, app.launch)
        app.launch = with_install(app.launch, inferred.install)
        app.alt_launches = [with_install(alt, inferred.install) for alt in app.alt_launches]
    note = inferred.note()
    if note and note not in app.notes:
        app.notes.append(note)
    return inferred
