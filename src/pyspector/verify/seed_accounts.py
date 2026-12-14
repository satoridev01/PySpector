"""The account an application seeds from its own settings, given the sandbox's throw-away credentials.

Many applications have no open registration: they create their first (administrator) user at startup from
settings such as ``ADMIN_USERNAME``/``ADMIN_PASSWORD``, ``FIRST_SUPERUSER``/``FIRST_SUPERUSER_PASSWORD`` or
``<APP>_ADMIN_EMAIL``/``<APP>_ADMIN_PASSWORD``.  The sandbox sets the settings of such a pair to its own
sandbox-only identity and password, so the login step it already performs (``verify.session.login_steps``) signs
in as the account the application itself created.  Only settings the project reads are set (names found in its
Python code and its environment templates), and only in pairs: a password without its identity changes nothing.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast

from pyspector._ast_encode import parse_source
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

#: A seeded account: an optional application prefix, the account's role, an optional account number (``ADMIN_1``).
_STEM = (r"(?:[A-Z][A-Z0-9]*_)*?(?:ADMIN|SUPERUSER|SUPER_USER|ROOT_USER|OWNER|DEFAULT_USER|INITIAL_USER|SEED_USER|"
         r"DEMO_USER)(?:_?\d{1,2})?")
_ACCOUNT = re.compile(r"^%s$" % _STEM)
#: A seeded account's password setting: the account, then the password.
_PASSWORD = re.compile(r"^(?P<stem>%s)_?(?:USER_)?PASS(?:WORD|WD)?$" % _STEM)
#: Credentials of another service the app connects to (its database, broker, identity provider...), never an
#: account of the app itself: those keep their values.
_SERVICE = re.compile(r"(?:^|_)(?:DB|DATABASE|POSTGRES|PG|PGADMIN|MYSQL|MARIADB|MONGO|MONGODB|REDIS|RABBIT|RABBITMQ|AMQP|"
                      r"SMTP|MAIL|LDAP|S3|MINIO|AWS|GCP|AZURE|KEYCLOAK|ELASTIC|ES|OPENSEARCH|KAFKA|NEO4J|INFLUX|"
                      r"GRAFANA|FTP|SSH|SFTP|VAULT|CELERY|BROKER|SUPABASE|FIREBASE)(?:_|$)")
SERVICE_CREDENTIAL = _SERVICE
#: The identity setting of the same account: the bare stem (``FIRST_SUPERUSER``) or the stem with a suffix.
_IDENTITY_SUFFIXES = ("", "_EMAIL", "_MAIL", "_USERNAME", "_USER", "_NAME", "_LOGIN", "_USER_EMAIL", "_USER_NAME")
_ENV_READ = re.compile(r"""(?:getenv|environ\.get|environ\[|env\.(?:str|bool|int)|config)\(?\s*['"]([A-Za-z_][A-Za-z0-9_]{1,80})['"]""")
_TEMPLATES = (".env.example", ".env.sample", ".env.template", "env.example", ".env.dist", "example.env")


def _settings_fields(tree: ast.AST) -> Dict[str, Optional[str]]:
    """Field names of ``BaseSettings`` classes (upper-cased, as environment names) with their literal default."""
    out: Dict[str, Optional[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {getattr(b, "attr", None) or getattr(b, "id", None) for b in node.bases}
        if not bases & {"BaseSettings", "Settings"}:
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                value = stmt.value.value if isinstance(stmt.value, ast.Constant) else None
                out[stmt.target.id.upper()] = value if isinstance(value, str) else None
    return out


def read_settings(project_root: Path, limit: int = 400) -> Dict[str, Optional[str]]:
    """Environment names the project reads, with a literal default or template value when it has one."""
    from pyspector.verify.adapters.common import iter_python_files
    from pyspector.verify.services import _read_env_file

    root = Path(project_root)
    names: Dict[str, Optional[str]] = {}
    for path in iter_python_files(root, limit=limit):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not re.search(r"PASS|ADMIN|SUPERUSER|OWNER|ROOT", text, re.I):
            continue
        for name in _ENV_READ.findall(text):
            names.setdefault(name.upper(), None)
        try:
            tree = parse_source(text)
        except (SyntaxError, ValueError):
            continue
        # ``env_prefix = "X_"``, ``SettingsConfigDict(env_prefix="X_")``, ``{"env_prefix": "X_"}``
        prefix = (re.findall(r"env_prefix['\"]?\s*[=:]\s*['\"]([A-Za-z0-9_]{1,40})['\"]", text) or [""])[0].upper()
        for name, default in _settings_fields(tree).items():
            key = prefix + name
            if names.get(key) is None:
                names[key] = default
    for template in _TEMPLATES:
        for directory in [root] + [p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")][:40]:
            for key, value in _read_env_file(directory / template).items():
                value = value.split("#", 1)[0].strip().strip("'\"")
                if names.get(key.upper()) is None:
                    names[key.upper()] = value or None
    return names


def seeded_accounts(settings: Dict[str, Optional[str]]) -> List[Tuple[str, str, bool]]:
    """``(identity setting, password setting, identity is an email)`` for every seeded account the settings name."""
    found: List[Tuple[str, str, bool]] = []
    taken: Set[str] = set()
    for name in sorted(settings):
        match = _PASSWORD.match(name)
        if not match:
            continue
        stem = match.group("stem")
        if _SERVICE.search(stem):
            continue
        for suffix in _IDENTITY_SUFFIXES:
            identity = stem + suffix
            if identity in settings and identity != name and identity not in taken:
                default = settings.get(identity) or ""
                email = "MAIL" in suffix or "@" in default
                found.append((identity, name, email))
                taken.add(identity)
                break
    return found


def account_value(name: str) -> Optional[str]:
    """The sandbox credential for a setting shaped like a seeded account's (``ADMIN_PASSWORD``,
    ``ADMIN_1_USERNAME``, ``FIRST_SUPERUSER``...), else ``None``: an account the app creates from settings the
    start remedy fills signs in with the sandbox's throw-away login."""
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, SANDBOX_USERNAME

    upper = name.upper()
    match = _PASSWORD.match(upper)
    if match:
        return None if _SERVICE.search(match.group("stem")) else SANDBOX_PASSWORD
    for suffix in sorted((s for s in _IDENTITY_SUFFIXES if s), key=len, reverse=True):
        stem = upper[: -len(suffix)]
        if upper.endswith(suffix) and _ACCOUNT.match(stem) and not _SERVICE.search(stem):
            return SANDBOX_EMAIL if "MAIL" in suffix else SANDBOX_USERNAME
    return None                                   # a bare stem (``FIRST_SUPERUSER``) may be an email or a name


def apply_seeded_accounts(app: Any, project_root: Path) -> List[str]:
    """Set every seeded account pair of the project to the sandbox's credentials on all of ``app``'s launches;
    returns the settings it set.  Best effort: reading the project never blocks verification."""
    from pyspector.verify.recipes_runtime import SANDBOX_EMAIL, SANDBOX_PASSWORD, SANDBOX_USERNAME

    try:
        pairs = seeded_accounts(read_settings(Path(project_root)))
    except Exception:  # noqa: BLE001
        return []
    if not pairs:
        return []
    launches = [getattr(app, "launch", None)] + list(getattr(app, "alt_launches", []) or [])
    changed: List[str] = []
    for identity, password, email in pairs:
        for launch in launches:
            env = getattr(launch, "env", None)
            if env is None:
                continue
            env[identity] = SANDBOX_EMAIL if email else SANDBOX_USERNAME
            env[password] = SANDBOX_PASSWORD
        changed.extend([identity, password])
    notes = getattr(app, "notes", None)
    if isinstance(notes, list) and changed:
        notes.append("session: the app seeds its own account from %s; the sandbox sets them to its throw-away "
                     "credentials" % ", ".join(changed))
    if changed and isinstance(getattr(app, "seeded_settings", None), list):
        app.seeded_settings.extend(n for n in changed if n not in app.seeded_settings)
    return changed


__all__ = ["SERVICE_CREDENTIAL", "account_value", "apply_seeded_accounts", "read_settings", "seeded_accounts"]
