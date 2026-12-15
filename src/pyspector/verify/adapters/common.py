"""Static discovery utilities shared by every framework adapter.

Everything here reads files and parses them with the standard library (:mod:`ast`, :mod:`shlex`,
:mod:`configparser`, ``toml``, ``yaml``).  **Nothing in this module imports or executes repository
code**; that is the adapters' central safety invariant (ARCHITECTURE section 1.5).

Contents
--------
1. File access and the parse cache (:func:`read_text`, :func:`parse_python`, :func:`iter_python_files`)
2. Project layout and multi-app handling (:func:`find_app_root`, :func:`project_markers`)
3. Dependency parsing (:func:`parse_requirements_text`, :func:`collect_dependencies`) and Python
   version detection (:func:`detect_python_version`)
4. Project-native launch hints (:func:`collect_launch_hints`, :func:`substitute_port`, ...)
5. Health-path and database detection (:func:`pick_health_path`, :func:`detect_databases`)
6. Safe constant evaluation (:class:`SafeEval`)
7. Module and import resolution (:class:`ModuleIndex`)
8. ``ast`` helpers for decorators and calls
9. Generic request-building helpers (:func:`benign_value`, :func:`substitute_path_params`,
   :func:`assemble_request`)

Invariants: every function is total on malformed input (returns an empty/None result instead of
raising for unreadable or unparsable files); results are deterministic (sorted traversal); parsed
trees are cached per ``(path, mtime_ns, size)``; positions are the ones :mod:`ast` reports (1-based
lines, UTF-8 byte column offsets), the same the Rust core emits.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import configparser
import hashlib
import json
import os
import posixpath
import re
import shlex
import glob
import warnings
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from pyspector._ast_encode import parse_source
from pyspector.findings.model import InputSpec
from pyspector.verify.adapters.base import DbInfo
from pyspector.verify.sandbox.image import DEFAULT_PYTHON
from pyspector.verify.models import RequestSpec

# --------------------------------------------------------------------------------------------
# 1. File access and parse cache
# --------------------------------------------------------------------------------------------

#: Directory names never walked (virtualenvs, vcs data, build output, vendored code).
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", ".env", "virtualenv", "node_modules", "__pycache__",
    "site-packages", "dist-packages", ".tox", ".nox", ".eggs", "build", "dist", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".idea", ".vscode", ".cache", "htmlcov", "migrations_backup",
})
#: Directory names that hold tests (their files are not part of the served application).
TEST_DIRS = frozenset({"tests", "test", "testing"})
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 4000

_TEXT_CACHE: Dict[Tuple[str, int, int], Optional[str]] = {}
_AST_CACHE: Dict[Tuple[str, int, int], Optional[ast.Module]] = {}
_TEXT_BUDGET = 48 * 1024 * 1024            # bytes of cached text; the cache is dropped when exceeded
_text_bytes = [0]


def _stat_key(path: Path) -> Optional[Tuple[str, int, int]]:
    try:
        st = path.stat()
    except OSError:
        return None
    return (str(path), st.st_mtime_ns, st.st_size)


def read_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> Optional[str]:
    """Read a text file leniently (utf-8, undecodable bytes replaced); ``None`` if unreadable/too big."""
    key = _stat_key(Path(path))
    if key is None or key[2] > max_bytes:
        return None
    if key in _TEXT_CACHE:
        return _TEXT_CACHE[key]
    try:
        text: Optional[str] = Path(path).read_bytes().decode("utf-8", "replace")
    except OSError:
        text = None
    if text is not None and text.startswith("﻿"):
        text = text[1:]
    if len(_TEXT_CACHE) > 4000 or _text_bytes[0] > _TEXT_BUDGET:
        _TEXT_CACHE.clear()
        _text_bytes[0] = 0
    _TEXT_CACHE[key] = text
    _text_bytes[0] += len(text) if text else 0
    return text


def parse_python(path: Path) -> Optional[ast.Module]:
    """Parse a Python file with :func:`ast.parse` (cached); ``None`` on any read/syntax problem.

    Parsing is pure: it compiles to an AST only and never evaluates anything."""
    key = _stat_key(Path(path))
    if key is None:
        return None
    if key in _AST_CACHE:
        return _AST_CACHE[key]
    text = read_text(path)
    tree: Optional[ast.Module] = None
    if text is not None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")           # invalid escape sequences etc. in repository code
                tree = parse_source(text, filename=str(path))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
    if len(_AST_CACHE) > 1500:
        _AST_CACHE.clear()
    _AST_CACHE[key] = tree
    return tree


def is_test_file(rel: str) -> bool:
    """True for files that belong to a test suite (by name or by a ``tests`` directory)."""
    parts = PurePosixPath(rel.replace("\\", "/")).parts
    name = parts[-1] if parts else ""
    if name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py") or name.endswith("_tests.py"):
        return True
    return any(p in TEST_DIRS for p in parts[:-1])


def looks_flask_relevant(text: str) -> bool:
    """Cheap pre-filter: can this source text register Flask routes/blueprints?  (Used to avoid parsing
    every file of a large repository.)"""
    if "flask" in text.lower():
        return True
    return bool(re.search(r"^\s*@[\w.]+\.(?:route|get|post|put|delete|patch)\(|register_blueprint|add_url_rule|"
                          r"\.as_view\(|before_request|\b(?:create|make|build|get|new)_?(?:app|application)\s*\(|app_factory", text, re.M | re.I))


def iter_python_files(root: Path, *, include_tests: bool = False, limit: int = MAX_FILES) -> List[Path]:
    """Sorted ``*.py`` files under ``root`` (skipping :data:`SKIP_DIRS`, symlinked dirs, and - unless
    ``include_tests`` - test files).  Never follows symlinks out of ``root``."""
    root = Path(root)
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.endswith(".egg-info")
                             and not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            if not include_tests and is_test_file(rel_posix(full, root)):
                continue
            out.append(full)
            if len(out) >= limit:
                return out
    return out


def rel_posix(path: Path, root: Path) -> str:
    """``path`` relative to ``root`` as a POSIX string (``"."`` for the root itself)."""
    try:
        rel = Path(path).resolve().relative_to(Path(root).resolve())
    except (ValueError, OSError):
        try:
            rel = Path(os.path.relpath(str(path), str(root)))
        except ValueError:
            return str(path).replace("\\", "/")
    text = rel.as_posix()
    return text or "."


def _norm_rel(path: str) -> str:
    norm = posixpath.normpath(path.replace("\\", "/"))
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/") if norm != "." else "."


def paths_match(a: Optional[str], b: Optional[str]) -> bool:
    """Do two project-relative POSIX paths denote the same file?  Tolerates a differing scan-root
    prefix: one may be a path-suffix of the other (``pkg/app.py`` vs ``repo/pkg/app.py``)."""
    if not a or not b:
        return False
    pa, pb = _norm_rel(a), _norm_rel(b)
    if pa == pb:
        return True
    return pa.endswith("/" + pb) or pb.endswith("/" + pa)


# --------------------------------------------------------------------------------------------
# 2. Project layout and multi-app handling
# --------------------------------------------------------------------------------------------

#: Files whose presence marks a directory as the root of a deployable (sub-)project.
PROJECT_MARKERS = (
    "requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Procfile", "Dockerfile",
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "manage.py", ".flaskenv",
    ".python-version", "runtime.txt", "poetry.lock", "tox.ini", "wsgi.py",
)


def packaging_setup(path: Path) -> bool:
    """Whether ``path`` (a ``setup.py``) is a packaging script - it imports setuptools or distutils, imports a
    ``setup`` function or calls ``setup(...)`` at module level - rather than an application module that happens to
    be named so: the first-run setup routes of two apps (``obs/api/setup.py``, ``backend/app/routers/setup.py``)
    made their route directories look like projects of their own.  A file that does not parse stays a marker."""
    tree = parse_python(Path(path))
    if tree is None:
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in ("setuptools", "distutils")
                                                for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and ((node.module or "").split(".")[0] in ("setuptools", "distutils")
                                                 or any(a.name == "setup" for a in node.names)):
            return True
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            if (isinstance(func, ast.Name) and func.id == "setup") or (isinstance(func, ast.Attribute)
                                                                      and func.attr == "setup"):
                return True
    return False


def project_markers(directory: Path) -> List[str]:
    """Marker file names present in ``directory`` (sorted by :data:`PROJECT_MARKERS` order); a ``setup.py`` counts
    only as a packaging script (:func:`packaging_setup`)."""
    found = [m for m in PROJECT_MARKERS if (Path(directory) / m).is_file()
             and (m != "setup.py" or packaging_setup(Path(directory) / m))]
    for p in sorted(Path(directory).glob("requirements*.txt")) if Path(directory).is_dir() else []:
        if p.name not in found:
            found.append(p.name)
    return found


def find_app_root(project_root: Path, file_rel: str) -> str:
    """Directory (relative to ``project_root``) of the *nearest ancestor* of ``file_rel`` that holds a
    project marker (requirements, pyproject, Procfile, Dockerfile, manage.py ...); ``"."`` when no
    ancestor below the root has one.  This is how multi-app repositories pick the right app."""
    root = Path(project_root).resolve()
    parts = list(PurePosixPath(file_rel.replace("\\", "/")).parts)[:-1]
    while parts:
        candidate = root.joinpath(*parts)
        if project_markers(candidate):
            return "/".join(parts)
        parts.pop()
    return "."


def under_dir(file_rel: str, directory: str) -> bool:
    """Is ``file_rel`` inside ``directory`` (both project-relative POSIX; ``"."`` is everything)?"""
    if directory in ("", "."):
        return True
    d = directory.rstrip("/") + "/"
    return file_rel.replace("\\", "/").startswith(d)


def safe_join(root: Path, rel: str) -> Optional[Path]:
    """``root / rel`` if ``rel`` is project-relative and stays inside ``root``, else ``None``."""
    normalized = str(rel).replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return None
    try:
        target = (Path(root) / normalized).resolve()
        target.relative_to(Path(root).resolve())
    except (ValueError, OSError):
        return None
    return target


#: A directory the sandbox may mount (tmpfs or seeded volume): plain relative path segments only.
_SAFE_DIR = re.compile(r"^[A-Za-z0-9_.@+-]+(?:/[A-Za-z0-9_.@+-]+){0,15}$")


def runtime_dirs(root: Path, app_dir: str, found: Iterable[str],
                 databases: Sequence[Any]) -> Tuple[List[str], List[str]]:
    """``(writable_dirs, seeded_dirs)`` for directories the app writes at runtime.

    ``found`` are candidate directories relative to ``app_dir`` (upload folders, data dirs).  Each sqlite
    database adds the directory of its file; one whose file is unknown or sits directly in ``app_dir``
    (``sqlite3.connect('app.db')``, a path built from ``__file__``) adds ``app_dir`` itself.  A directory
    that is missing or empty is *writable* (Docker mounts an empty tmpfs there); one that holds project
    files is *seeded* (Docker mounts a volume that starts as a copy of it), so nothing is shadowed."""
    candidates: List[str] = list(found)
    for db in databases:
        if getattr(db, "kind", "") != "sqlite" or getattr(db, "external", False):
            continue
        detail = getattr(db, "detail", None)
        if detail == "memory":
            continue
        candidates.append((posixpath.dirname(str(detail)) or ".") if detail else ".")
    writable: List[str] = []
    seeded: List[str] = []
    base = safe_join(root, app_dir) or root
    for rel in candidates:
        rel = rel.replace("\\", "/").strip()
        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            continue
        rel = posixpath.normpath(rel)
        if not _SAFE_DIR.match(rel):       # constants may evaluate to anything: only plain directory names mount
            continue
        target = safe_join(base, rel)
        if target is None or (target.exists() and not target.is_dir()):
            continue
        full = posixpath.normpath(posixpath.join(app_dir, rel)) if app_dir not in ("", ".") else rel
        populated = target.exists() and any(target.iterdir())
        if not populated and full == ".":
            continue
        bucket = seeded if populated else writable
        if full not in bucket:
            bucket.append(full)
    if "." in seeded:
        seeded = ["."]
    else:
        seeded = [d for d in seeded if not any(d != o and d.startswith(o + "/") for o in seeded)]
    return writable, seeded


# --------------------------------------------------------------------------------------------
# 3. Dependencies and Python version
# --------------------------------------------------------------------------------------------

#: Environment used to evaluate PEP 508 markers during the static analysis (the sandbox is a Linux CPython
#: container on the default runtime).  pip evaluates the markers again at install time against the interpreter
#: the project declares, so a requirement file is always installed for the runtime actually used.
DEFAULT_MARKER_ENV: Dict[str, str] = {
    "os_name": "posix", "sys_platform": "linux", "platform_system": "Linux", "platform_machine": "x86_64",
    "platform_python_implementation": "CPython", "implementation_name": "cpython",
    "python_version": DEFAULT_PYTHON, "python_full_version": DEFAULT_PYTHON + ".0", "platform_release": "",
    "platform_version": "",
}
_VERSION_VARS = {"python_version", "python_full_version", "implementation_version"}


def normalize_dist_name(name: str) -> str:
    """PEP 503 normalisation (``Flask_SQLAlchemy`` -> ``flask-sqlalchemy``)."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _vtuple(text: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text))


def _vcompare(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


_MARKER_TOKEN = re.compile(r"""\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<op>===|==|!=|~=|<=|>=|<|>)|"""
                           r"""(?P<str>"[^"]*"|'[^']*')|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))""")


def _marker_tokens(text: str) -> List[Tuple[str, str]]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _MARKER_TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ValueError("bad marker %r" % text)
        pos = m.end()
        kind = m.lastgroup or ""
        out.append((kind, m.group(kind)))
    return out


def evaluate_marker(marker: Optional[str], env: Optional[Dict[str, str]] = None) -> bool:
    """Evaluate a PEP 508 environment marker against ``env`` (defaults: Linux/CPython 3.11).

    ``extra == "x"`` is false (extras are never selected); an unknown variable or an unparsable
    marker makes the clause true, i.e. the requirement is kept (fail-open: better to install too much).
    """
    if not marker or not marker.strip():
        return True
    values = dict(DEFAULT_MARKER_ENV)
    values.update(env or {})
    try:
        tokens = _marker_tokens(marker)
    except ValueError:
        return True
    pos = [0]

    def peek() -> Optional[Tuple[str, str]]:
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take() -> Tuple[str, str]:
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def operand() -> Tuple[str, bool]:
        kind, val = take()
        if kind == "str":
            return val[1:-1], False
        if kind == "word":
            if val == "extra":
                return "", True
            return values.get(val, ""), val not in values
        raise ValueError("operand")

    def clause() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError("eof")
        if tok[0] == "lp":
            take()
            v = expr()
            if peek() is None or take()[0] != "rp":
                raise ValueError("paren")
            return v
        left_tok = tok
        left, lunknown = operand()
        nxt = peek()
        if nxt is None:
            raise ValueError("op")
        if nxt[0] == "word" and nxt[1] == "not":
            take()
            if take() != ("word", "in"):
                raise ValueError("not in")
            right, runknown = operand()
            return (left not in right) if not (lunknown or runknown) else True
        if nxt[0] == "word" and nxt[1] == "in":
            take()
            right, runknown = operand()
            return (left in right) if not (lunknown or runknown) else True
        op = take()[1]
        right_tok = peek()
        right, runknown = operand()
        if left_tok == ("word", "extra") or right_tok == ("word", "extra"):
            return False
        if lunknown or runknown:
            return True
        is_version = (left_tok[0] == "word" and left_tok[1] in _VERSION_VARS) or \
                     (right_tok is not None and right_tok[0] == "word" and right_tok[1] in _VERSION_VARS)
        if is_version and op in ("==", "!=", "<", "<=", ">", ">=", "~=", "==="):
            return _compare_versions(left, op, right)
        if op in ("==", "==="):
            return left == right
        if op == "!=":
            return left != right
        return True

    def term() -> bool:
        v = clause()
        while peek() == ("word", "and"):
            take()
            v = clause() and v
        return v

    def expr() -> bool:
        v = term()
        while peek() == ("word", "or"):
            take()
            v = term() or v
        return v

    try:
        result = expr()
        if pos[0] != len(tokens):
            return True
        return result
    except (ValueError, IndexError):
        return True


def _compare_versions(left: str, op: str, right: str) -> bool:
    if right.endswith(".*") and op in ("==", "!="):
        prefix = _vtuple(right)
        eq = _vtuple(left)[:len(prefix)] == prefix
        return eq if op == "==" else not eq
    cmp = _vcompare(_vtuple(left), _vtuple(right))
    if op in ("==", "==="):
        return cmp == 0
    if op == "!=":
        return cmp != 0
    if op == "<":
        return cmp < 0
    if op == "<=":
        return cmp <= 0
    if op == ">":
        return cmp > 0
    if op == ">=":
        return cmp >= 0
    if op == "~=":
        want = _vtuple(right)
        return cmp >= 0 and _vtuple(left)[:max(1, len(want) - 1)] == want[:max(1, len(want) - 1)]
    return True


def series_satisfies(series: str, spec: str) -> bool:
    """Can some patch release of the ``major.minor`` ``series`` satisfy the specifier set ``spec``
    (``>=3.8,<3.12``, ``~=3.9``, ``==3.11.*``, ``!=3.8.*``, poetry ``^3.9`` / ``~3.10``)?"""
    spec = (spec or "").strip()
    if not spec or spec == "*":
        return True
    cand = _vtuple(series)[:2]
    lo = cand + (0,)
    hi = cand + (10 ** 6,)
    for clause in [c.strip() for c in re.split(r"[,\s]\s*(?=[<>=!~^]|\d)", spec) if c.strip()]:
        m = re.match(r"^(===|==|!=|~=|<=|>=|<|>|\^|~)?\s*v?([0-9][0-9A-Za-z.*]*)$", clause)
        if not m:
            continue
        op, ver = m.group(1) or "==", m.group(2)
        want = _vtuple(ver)
        if not want:
            continue
        if op == "^":
            upper = (want[0] + 1,) if want[0] > 0 or len(want) == 1 else (0, want[1] + 1)
            if not (_vcompare(hi, want) >= 0 and _vcompare(lo, upper) < 0):
                return False
        elif op == "~":
            upper = (want[0], want[1] + 1) if len(want) > 1 else (want[0] + 1,)
            if not (_vcompare(hi, want) >= 0 and _vcompare(lo, upper) < 0):
                return False
        elif op == "~=":
            prefix = want[:max(1, len(want) - 1)]
            if not (_vcompare(hi, want) >= 0 and cand[:len(prefix)] == prefix):
                return False
        elif op in ("==", "==="):
            if cand[:min(2, len(want))] != want[:2]:
                return False
        elif op == "!=":
            if len(want) <= 2 and cand[:len(want)] == want:
                return False
        elif op == ">=":
            if _vcompare(hi, want) < 0:
                return False
        elif op == ">":
            if _vcompare(hi, want) <= 0:
                return False
        elif op == "<=":
            if _vcompare(lo, want) > 0:
                return False
        elif op == "<":
            if _vcompare(lo, want) >= 0:
                return False
    return True


@dataclass
class Requirement:
    """One parsed dependency line."""

    name: str                                # PEP 503 normalised
    spec: str = ""                           # version specifier text (">=1.0,<2")
    extras: List[str] = field(default_factory=list)
    marker: Optional[str] = None
    source: str = ""                         # project-relative file the line came from
    active: bool = True                      # marker holds for the sandbox environment
    installable: bool = True                 # False for VCS/path requirements we cannot restate
    raw: str = ""                            # the original line
    direct: str = ""                         # where the project installs it from instead: a path relative to the
                                             # app directory (``../core``), see :func:`with_declared_sources`

    def to_line(self) -> str:
        extras = "[%s]" % ",".join(self.extras) if self.extras else ""
        if self.direct:
            text = self.direct + extras
        else:
            text = "%s%s%s" % (self.name, extras, self.spec.replace(" ", "") if self.spec else "")
        if self.marker:
            text += " ; " + self.marker
        return text


_REQ_OPTION_PREFIXES = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host",
                        "--pre", "--no-binary", "--only-binary", "--prefer-binary", "--use-feature",
                        "--no-index", "--require-hashes", "-c", "--constraint", "--no-deps", "--prefer-binary")
_REQ_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")


def _join_continuations(text: str) -> List[str]:
    lines: List[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        lines.append(buf + line)
        buf = ""
    if buf:
        lines.append(buf)
    return lines


def _strip_req_comment(line: str) -> str:
    if line.lstrip().startswith("#"):
        return ""
    return re.split(r"\s#", line, maxsplit=1)[0].strip()


def parse_requirement_line(line: str, source: str = "", env: Optional[Dict[str, str]] = None) -> Optional[Requirement]:
    """Parse one requirement specifier (``Flask[async]>=2.0,<3 ; python_version >= "3.8"``)."""
    text = _strip_req_comment(line)
    if not text or text.startswith("-"):
        return None
    text = re.sub(r"\s--hash[= ]\S+", "", text).strip()
    marker: Optional[str] = None
    installable = True
    if "@" in text and re.search(r"^[A-Za-z0-9._\[\], -]+\s*@\s*\S", text):
        name_part, _, url_part = text.partition("@")
        marker = url_part.split(";", 1)[1].strip() if ";" in url_part else None
        text = name_part.strip()
        installable = False
    elif re.match(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)", text):
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", text)
        if not egg:
            return None
        name = normalize_dist_name(egg.group(1))
        return Requirement(name=name, installable=False, source=source, raw=line.strip())
    elif ";" in text:
        text, _, marker = text.partition(";")
        text, marker = text.strip(), marker.strip()
    m = _REQ_NAME.match(text.strip())
    if not m:
        return None
    extras = [e.strip() for e in (m.group(2) or "").strip("[]").split(",") if e.strip()]
    spec = re.sub(r"[()\s]", "", m.group(3) or "")
    if spec and not re.match(r"^(?:[<>=!~]=?=?[^,]+)(?:,[<>=!~]=?=?[^,]+)*$", spec):
        spec = ""
    return Requirement(name=normalize_dist_name(m.group(1)), spec=spec, extras=extras, marker=marker,
                       source=source, active=evaluate_marker(marker, env), installable=installable,
                       raw=line.strip())


def parse_requirements_text(text: str, base_dir: Optional[Path] = None, root: Optional[Path] = None, *,
                            source: str = "", env: Optional[Dict[str, str]] = None,
                            _seen: Optional[Set[str]] = None, _depth: int = 0,
                            local_installs: Optional[List[str]] = None) -> List[Requirement]:
    """Parse the text of a ``requirements.txt``: comments, continuations, ``-r`` includes (resolved
    against ``base_dir`` and confined to ``root``), markers, extras, VCS/URL requirements, editable
    installs.  Pip options (index URLs, constraints, hashes) are ignored.  Never raises."""
    seen = _seen if _seen is not None else set()
    out: List[Requirement] = []
    for raw in _join_continuations(text):
        line = _strip_req_comment(raw)
        if not line:
            continue
        low = line.lower()
        inc = re.match(r"^(?:-r|--requirement)\s*=?\s*(\S+)", line)
        if inc and base_dir is not None and _depth < 6:
            target = (Path(base_dir) / inc.group(1))
            confined = safe_join(root, os.path.relpath(str(target), str(root))) if root is not None else target.resolve()
            if confined is not None and str(confined) not in seen and confined.is_file():
                seen.add(str(confined))
                sub = read_text(confined)
                if sub is not None:
                    rel = rel_posix(confined, root) if root is not None else confined.name
                    out.extend(parse_requirements_text(sub, confined.parent, root, source=rel, env=env, _seen=seen,
                                                       _depth=_depth + 1, local_installs=local_installs))
            continue
        edit = re.match(r"^(?:-e|--editable)\s*=?\s*(.+)$", line)
        if edit:
            target_text = edit.group(1).strip()
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target_text)
            if egg:
                out.append(Requirement(name=normalize_dist_name(egg.group(1)), installable=False, source=source, raw=line))
            elif local_installs is not None and not re.match(r"^[a-z+]+://|^git\+", target_text):
                local_installs.append(target_text.split("#", 1)[0].strip())
            continue
        if low.startswith("-") or any(low.startswith(p) for p in _REQ_OPTION_PREFIXES):
            continue
        req = parse_requirement_line(line, source=source, env=env)
        if req is not None:
            out.append(req)
    return out


def _caret_tilde_to_pep440(spec: str) -> str:
    """Convert a poetry version constraint to a PEP 440 specifier set."""
    spec = spec.strip()
    if spec in ("", "*"):
        return ""
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    out: List[str] = []
    for part in parts:
        m = re.match(r"^(\^|~(?!=))\s*(\d+(?:\.\d+)*)", part)
        if m:
            nums = [int(x) for x in m.group(2).split(".")]
            base = ".".join(str(n) for n in nums)
            if m.group(1) == "^":
                idx = next((i for i, n in enumerate(nums) if n != 0), len(nums) - 1)
                upper = nums[:idx] + [nums[idx] + 1]
            else:
                upper = nums[:1] + [nums[1] + 1] if len(nums) > 1 else [nums[0] + 1]
            out.append(">=%s" % base)
            out.append("<%s" % ".".join(str(n) for n in upper))
        elif re.match(r"^\d", part):
            out.append(("==" + part) if "*" in part or part.count(".") >= 1 or part.isdigit() else "==" + part)
        else:
            out.append(part.replace(" ", ""))
    return ",".join(out)


def _poetry_requirement(name: str, value: Any, source: str, env: Optional[Dict[str, str]]) -> Optional[Requirement]:
    if name.lower() == "python":
        return None
    nname = normalize_dist_name(name)
    if isinstance(value, str):
        return Requirement(name=nname, spec=_caret_tilde_to_pep440(value), source=source, raw="%s = %s" % (name, value))
    if isinstance(value, list):                        # multiple constraints: use the first that applies
        for item in value:
            req = _poetry_requirement(name, item, source, env)
            if req is not None and req.active:
                return req
        return None
    if isinstance(value, dict):
        if value.get("optional") is True:
            return None
        marker = value.get("markers")
        if value.get("python"):
            py = "python_version" in (marker or "")
            marker = marker if py else None
        spec = _caret_tilde_to_pep440(str(value.get("version", ""))) if value.get("version") else ""
        extras = [str(e) for e in value.get("extras", []) or []]
        local = any(k in value for k in ("git", "path", "url"))
        return Requirement(name=nname, spec=spec, extras=extras, marker=marker if isinstance(marker, str) else None,
                           source=source, installable=not local, raw=name,
                           active=evaluate_marker(marker if isinstance(marker, str) else None, env))
    return None


def _toml_load(path: Path) -> Dict[str, Any]:
    text = read_text(path)
    if text is None:
        return {}
    try:
        import toml  # a declared dependency of pyspector
        data = toml.loads(text)
    except Exception:  # noqa: BLE001 - malformed toml is simply "no data"
        return {}
    return data if isinstance(data, dict) else {}


def parse_pyproject(path: Path, source: str = "pyproject.toml", env: Optional[Dict[str, str]] = None
                    ) -> Tuple[List[Requirement], Optional[str]]:
    """``(requirements, python constraint)`` from PEP 621 ``[project]`` and ``[tool.poetry]``."""
    data = _toml_load(path)
    reqs: List[Requirement] = []
    python: Optional[str] = None
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for line in project.get("dependencies", []) or []:
        if isinstance(line, str):
            req = parse_requirement_line(line, source=source, env=env)
            if req:
                reqs.append(req)
    if isinstance(project.get("requires-python"), str):
        python = project["requires-python"]
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    deps = poetry.get("dependencies") if isinstance(poetry.get("dependencies"), dict) else {}
    for name, value in deps.items():
        if name.lower() == "python" and isinstance(value, str):
            python = python or _caret_tilde_to_pep440(value)
            continue
        req = _poetry_requirement(str(name), value, source, env)
        if req:
            reqs.append(req)
    group = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
    main_group = group.get("main") if isinstance(group.get("main"), dict) else {}
    for name, value in (main_group.get("dependencies") or {}).items():
        req = _poetry_requirement(str(name), value, source, env)
        if req:
            reqs.append(req)
    return reqs, python


def _table(data: Any, *keys: str) -> Any:
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _project_name(pyproject: Path) -> Optional[str]:
    data = _toml_load(pyproject)
    name = _table(data, "project", "name") or _table(data, "tool", "poetry", "name")
    return normalize_dist_name(name) if isinstance(name, str) and name.strip() else None


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _uv_workspace(start: Path, root: Path) -> Optional[Tuple[Path, Dict[str, Any]]]:
    """The nearest directory from ``start`` up to ``root`` whose ``pyproject.toml`` declares ``[tool.uv.workspace]``,
    with that file's data."""
    d = start
    while _inside(d, root):
        pyproject = d / "pyproject.toml"
        if pyproject.is_file():
            data = _toml_load(pyproject)
            if isinstance(_table(data, "tool", "uv", "workspace"), dict):
                return d, data
        if d == root:
            break
        d = d.parent
    return None


def _workspace_members(ws_root: Path, workspace: Dict[str, Any], root: Path) -> Dict[str, Path]:
    """Distribution name -> member directory of a uv workspace: its root and the ``members`` globs, without the
    ``exclude`` ones, inside ``root``."""
    def expand(patterns: Any) -> List[Path]:
        found: List[Path] = []
        for pattern in patterns if isinstance(patterns, list) else []:
            if not isinstance(pattern, str) or not pattern.strip():
                continue
            for hit in sorted(glob.glob(os.path.join(str(ws_root), pattern))):
                path = Path(hit).resolve()
                if path.is_dir() and _inside(path, root):
                    found.append(path)
        return found

    excluded = set(expand(workspace.get("exclude")))
    members: Dict[str, Path] = {}
    for d in [ws_root] + expand(workspace.get("members")):
        if d in excluded or not (d / "pyproject.toml").is_file():
            continue
        name = _project_name(d / "pyproject.toml")
        if name and name not in members:
            members[name] = d
    return members


def declared_sources(pyproject: Path, root: Path) -> Dict[str, Optional[Path]]:
    """Distribution name -> the directory (or file) inside ``root`` the project at ``pyproject`` installs it from,
    as it declares: ``[tool.uv.sources]`` entries ``{ workspace = true }`` (a member of its uv workspace) and
    ``{ path = "..." }``, the workspace root's sources overridden by the project's own, and Poetry dependencies
    ``{ path = "..." }``.  ``None``: a path outside the checkout, which the sandbox does not have, or nothing pip can
    install there."""
    root = Path(root).resolve()
    pyproject = Path(pyproject).resolve()
    here = pyproject.parent
    data = _toml_load(pyproject)
    workspace = _uv_workspace(here, root)
    tables: List[Tuple[Path, Any]] = []
    if workspace is not None and workspace[0] != here:
        tables.append((workspace[0], _table(workspace[1], "tool", "uv", "sources")))
    tables.append((here, _table(data, "tool", "uv", "sources")))
    for keys in (("tool", "poetry", "dependencies"), ("tool", "poetry", "group", "main", "dependencies")):
        deps = _table(data, *keys)
        if isinstance(deps, dict):
            tables.append((here, {k: v for k, v in deps.items() if isinstance(v, dict) and "path" in v}))
    members: Optional[Dict[str, Path]] = None
    sources: Dict[str, Optional[Path]] = {}
    for declaring, table in tables:
        if not isinstance(table, dict):
            continue
        for name, value in table.items():
            if not isinstance(value, dict):
                continue
            key = normalize_dist_name(str(name))
            if value.get("workspace") is True and workspace is not None:
                if members is None:
                    members = _workspace_members(workspace[0], _table(workspace[1], "tool", "uv", "workspace"), root)
                if key in members:
                    sources[key] = members[key]
            elif isinstance(value.get("path"), str) and value["path"].strip():
                target = (declaring / value["path"].strip()).resolve()
                sources[key] = target if _inside(target, root) and _installable(target) else None
    return sources


def _installable(target: Path) -> bool:
    """Whether pip can install ``target``: a file (a wheel or an sdist) or a directory with a ``pyproject.toml`` or a
    ``setup.py`` - not a submodule the checkout left empty (a path source under ``vendor/``)."""
    return target.is_file() or (target / "pyproject.toml").is_file() or (target / "setup.py").is_file()


def _relative_reference(target: Path, base: Path) -> str:
    """``target`` as pip reads a local path from a requirements file installed from ``base``: ``./x``, ``../x``."""
    rel = os.path.relpath(str(target), str(base)).replace(os.sep, "/")
    return rel if rel.startswith(".") else "./" + rel


def with_declared_sources(reqs: Sequence[Requirement], pyproject: Path, root: Path, base: Path,
                          env: Optional[Dict[str, str]] = None) -> List[Requirement]:
    """``reqs`` (``pyproject``'s) installed from where the project declares them (:func:`declared_sources`) instead
    of the package index, which does not have a monorepo's own packages: a requirement on ``fact-core``, a member of
    the uv workspace at ``core/``, becomes ``../core`` for an app in ``api/`` (the synthesized requirements file is
    installed from the app directory, ``base``).  The local projects' own requirements declared the same way follow,
    so pip never looks them up either; one from a path outside the checkout is left out."""
    root = Path(root).resolve()
    base = Path(base).resolve()
    out: List[Requirement] = []
    queue: List[Path] = []
    sources = declared_sources(pyproject, root)
    for req in reqs:
        if req.name in sources:
            target = sources[req.name]
            if target is None:
                req = replace(req, installable=False)
            else:
                req = replace(req, direct=_relative_reference(target, base), spec="", installable=True)
                queue.append(target)
        out.append(req)
    have = {r.name for r in out}
    visited: Set[Path] = set()
    while queue:
        target = queue.pop(0)
        member = target / "pyproject.toml"
        if target in visited or not member.is_file():
            continue
        visited.add(target)
        member_reqs, _python = parse_pyproject(member, rel_posix(member, root), env)
        member_sources = declared_sources(member, root)
        for req in member_reqs:
            dest = member_sources.get(req.name)
            if req.name in have or dest is None:
                continue
            have.add(req.name)
            out.append(replace(req, direct=_relative_reference(dest, base), spec="", installable=True))
            queue.append(dest)
    return out


def parse_pipfile(path: Path, source: str = "Pipfile", env: Optional[Dict[str, str]] = None
                  ) -> Tuple[List[Requirement], Optional[str]]:
    data = _toml_load(path)
    reqs: List[Requirement] = []
    for name, value in (data.get("packages") or {}).items():
        if isinstance(value, str):
            spec = "" if value.strip() in ("", "*") else value.strip()
            if spec and re.match(r"^\d", spec):
                spec = "==" + spec
            reqs.append(Requirement(name=normalize_dist_name(str(name)), spec=spec.replace(" ", ""), source=source,
                                    raw="%s = %s" % (name, value)))
        elif isinstance(value, dict):
            local = any(k in value for k in ("git", "path", "file", "ref"))
            spec = str(value.get("version", "")).strip()
            spec = "" if spec in ("", "*") else spec.replace(" ", "")
            marker = value.get("markers") if isinstance(value.get("markers"), str) else None
            reqs.append(Requirement(name=normalize_dist_name(str(name)), spec=spec,
                                    extras=[str(e) for e in value.get("extras", []) or []], marker=marker,
                                    source=source, installable=not local, raw=str(name),
                                    active=evaluate_marker(marker, env)))
    requires = data.get("requires") if isinstance(data.get("requires"), dict) else {}
    python = None
    if requires.get("python_version"):
        python = "==%s.*" % requires["python_version"] if str(requires["python_version"]).count(".") == 1 \
            else "==%s" % requires["python_version"]
    elif requires.get("python_full_version"):
        python = "==%s" % requires["python_full_version"]
    return reqs, python


def parse_setup_cfg(path: Path, source: str = "setup.cfg", env: Optional[Dict[str, str]] = None
                    ) -> Tuple[List[Requirement], Optional[str]]:
    text = read_text(path)
    if text is None:
        return [], None
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return [], None
    reqs: List[Requirement] = []
    if parser.has_option("options", "install_requires"):
        for line in parser.get("options", "install_requires").splitlines():
            req = parse_requirement_line(line, source=source, env=env)
            if req:
                reqs.append(req)
    python = parser.get("options", "python_requires", fallback=None) if parser.has_section("options") else None
    return reqs, (python.strip() if python else None)


def parse_setup_py(path: Path, source: str = "setup.py", env: Optional[Dict[str, str]] = None
                   ) -> Tuple[List[Requirement], Optional[str]]:
    """``install_requires`` / ``python_requires`` of ``setup(...)`` when they are *literals* (a list
    of strings, possibly via a module-level name); nothing is executed."""
    tree = parse_python(path)
    if tree is None:
        return [], None
    evaluator = SafeEval(names=module_level_assignments(tree))
    reqs: List[Requirement] = []
    python: Optional[str] = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fname = dotted_name(node.func) or ""
        if fname.split(".")[-1] != "setup":
            continue
        for kw in node.keywords:
            if kw.arg == "install_requires":
                value = evaluator.eval(kw.value)
                if isinstance(value, (list, tuple)):
                    for item in value:
                        if isinstance(item, str):
                            req = parse_requirement_line(item, source=source, env=env)
                            if req:
                                reqs.append(req)
            elif kw.arg == "python_requires":
                value = evaluator.eval(kw.value)
                if isinstance(value, str):
                    python = value
    return reqs, python


@dataclass
class DependencyInfo:
    """Static dependency picture of one application directory."""

    requirements: List[Requirement] = field(default_factory=list)
    requirement_files: List[str] = field(default_factory=list)   # install set, project-relative
    sources: List[str] = field(default_factory=list)             # every file that contributed
    python_requires: Optional[str] = None
    python_requires_source: Optional[str] = None                 # the file that declared it
    local_installs: List[str] = field(default_factory=list)      # "-e ." style lines

    @property
    def names(self) -> Set[str]:
        return {r.name for r in self.requirements if r.active}

    def has(self, *names: str) -> bool:
        wanted = {normalize_dist_name(n) for n in names}
        return bool(wanted & self.names)

    def get(self, name: str) -> Optional[Requirement]:
        wanted = normalize_dist_name(name)
        for req in self.requirements:
            if req.name == wanted and req.active:
                return req
        return None


_DEV_REQ_NAME = re.compile(r"(dev|test|lint|doc|ci|ci_|local|debug|format|typing|mypy|style)", re.I)
_PRIMARY_REQ_NAMES = ("base", "prod", "production", "main", "common", "app", "requirements", "default", "runtime")


def requirement_files_in(directory: Path) -> Tuple[List[Path], List[Path]]:
    """``(install_set, all_files)`` of requirement files in ``directory``.

    The install set is ``requirements.txt`` if present, else the first of
    ``requirements/{base,prod,production,main,...}.txt``, else every non-dev ``requirements*.txt``;
    ``all_files`` additionally contains the dev/test variants (parsed for evidence only)."""
    d = Path(directory)
    if not d.is_dir():
        return [], []
    everything: List[Path] = []
    install: List[Path] = []
    if (d / "requirements.txt").is_file():
        install = [d / "requirements.txt"]
        everything.append(d / "requirements.txt")
    sub = d / "requirements"
    if sub.is_dir():
        for stem in _PRIMARY_REQ_NAMES:
            if (sub / (stem + ".txt")).is_file():
                if not install:
                    install = [sub / (stem + ".txt")]
                break
        everything.extend(sorted(sub.glob("*.txt")))
    others = [p for p in sorted(d.glob("requirements*.txt")) if p.name != "requirements.txt"]
    everything.extend(others)
    if not install:
        install = [p for p in others if not _DEV_REQ_NAME.search(p.stem[len("requirements"):] or "x")]
    seen: Set[Path] = set()
    unique = [p for p in everything if not (p in seen or seen.add(p))]  # type: ignore[func-returns-value]
    return install, unique


def collect_dependencies(project_root: Path, app_dir: str = ".", *, env: Optional[Dict[str, str]] = None
                         ) -> DependencyInfo:
    """Parse every static dependency source for ``app_dir`` (falling back to the project root):
    requirements files (with ``-r`` includes and markers), ``pyproject.toml`` (PEP 621 and poetry),
    ``Pipfile``, ``setup.cfg`` and a literal ``setup.py``.  The *install set* (the files ``pip install
    -r`` should use) is the first directory (app dir, then root) that has requirement files."""
    root = Path(project_root).resolve()
    dirs: List[Path] = []
    base = safe_join(root, app_dir) or root
    for d in (base, root):
        if d not in dirs:
            dirs.append(d)
    info = DependencyInfo()
    seen_files: Set[str] = set()
    for d in dirs:
        install, files = requirement_files_in(d)
        if install and not info.requirement_files:
            info.requirement_files = [rel_posix(f, root) for f in install]
        for f in files:
            rel = rel_posix(f, root)
            if rel in seen_files:
                continue
            seen_files.add(rel)
            text = read_text(f)
            if text is None:
                continue
            seen_includes: Set[str] = {str(f.resolve())}
            info.sources.append(rel)
            info.requirements.extend(parse_requirements_text(text, f.parent, root, source=rel, env=env,
                                                             _seen=seen_includes, local_installs=info.local_installs))
        for fname, parser in (("pyproject.toml", parse_pyproject), ("Pipfile", parse_pipfile),
                              ("setup.cfg", parse_setup_cfg), ("setup.py", parse_setup_py)):
            p = d / fname
            if p.is_file():
                rel = rel_posix(p, root)
                if rel in seen_files:
                    continue
                seen_files.add(rel)
                reqs, python = parser(p, rel, env)
                if parser is parse_pyproject:
                    reqs = with_declared_sources(reqs, p, root, base, env)
                if reqs or python:
                    info.sources.append(rel)
                info.requirements.extend(reqs)
                if python and not info.python_requires:
                    info.python_requires = python
                    info.python_requires_source = rel
    return info


def synthesize_requirements(info: DependencyInfo, extra: Sequence[str] = ()) -> str:
    """A pip requirements file text restating the installable dependencies of ``info`` (for projects
    that only declare them in pyproject/Pipfile/setup.py).  Deterministic order, de-duplicated."""
    lines: List[str] = []
    seen: Set[str] = set()
    for req in info.requirements:
        if not req.installable or req.name in seen:
            continue
        seen.add(req.name)
        lines.append(req.to_line())
    for name in extra:
        if normalize_dist_name(name) not in seen:
            seen.add(normalize_dist_name(name))
            lines.append(name)
    return "\n".join(lines) + "\n"


def detect_python_version(project_root: Path, app_dir: str = ".", deps: Optional[DependencyInfo] = None) -> Optional[str]:
    """The interpreter series the project declares for ``app_dir`` (``None``: it declares none and the default
    image is used).  See :mod:`pyspector.verify.adapters.environment` for what counts as a declaration."""
    from pyspector.verify.adapters.environment import DEFAULT, declared_environment

    runtime = declared_environment(project_root, app_dir, deps).runtime
    return None if runtime.declared.kind == DEFAULT else (runtime.python or None)


# --------------------------------------------------------------------------------------------
# 4. Project-native launch hints
# --------------------------------------------------------------------------------------------

#: Port token the sandbox replaces in ``LaunchSpec.command`` / ``env``.
PORT_TOKEN = "{port}"

_SHELL_VAR = re.compile(r"\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?::?[-=](?P<default>[^}]*))?\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))")
_PORT_VARS = ("PORT", "APP_PORT", "SERVER_PORT", "HTTP_PORT", "WEB_PORT", "FLASK_RUN_PORT", "LISTEN_PORT")
_SECRETISH = re.compile(r"(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY|AUTH)", re.I)


@dataclass
class ShellCommand:
    argv: List[str]
    env: Dict[str, str] = field(default_factory=dict)
    workdir: Optional[str] = None             # from a leading ``cd dir &&``
    port: Optional[int] = None                # a literal port found in the command (informational)


@dataclass
class LaunchHint:
    """A project-native way to start the app, extracted without executing anything."""

    source: str                               # "Procfile" | "Dockerfile" | "docker-compose.yml" | "Makefile" | ...
    kind: str                                 # web|docker|compose|make|manage|gunicorn-config
    argv: List[str] = field(default_factory=list)   # ``{port}`` already substituted for $PORT
    env: Dict[str, str] = field(default_factory=dict)
    port: Optional[int] = None
    workdir: Optional[str] = None
    raw: str = ""
    directory: str = "."                      # project-relative directory the hint's file lives in


def _expand_shell_vars(token: str, env: Dict[str, str]) -> Optional[str]:
    """Expand ``$VAR`` / ``${VAR:-default}``: port variables become ``{port}``; others use ``env`` or the
    default; ``None`` when a variable cannot be resolved."""
    failed = [False]

    def repl(m: "re.Match[str]") -> str:
        name = m.group("braced") or m.group("plain")
        default = m.group("default")
        if name in _PORT_VARS:
            return PORT_TOKEN
        if name in env:
            return env[name]
        if default is not None:
            return default
        failed[0] = True
        return ""

    out = _SHELL_VAR.sub(repl, token)
    return None if failed[0] else out


def parse_shell_command(text: str, env_defaults: Optional[Dict[str, str]] = None) -> Optional[ShellCommand]:
    """Turn a Procfile/Dockerfile/Makefile shell line into an argv, or ``None`` when it is not a
    plain command: pipes, redirections other than ``2>&1``, command substitution, backticks, ``||``,
    background ``&`` and unresolved variables are all refused (we never invent a launch command).

    Supported: ``cd X && cmd``, ``export K=V && cmd``, ``K=V cmd``, leading ``exec``/``nohup``,
    ``$PORT`` / ``${PORT:-5000}`` (-> ``{port}``), other variables from ``env_defaults`` or their
    ``${V:-default}``.  A flag whose value is an unresolved variable is dropped."""
    if not text or "`" in text or "$(" in text:
        return None
    env: Dict[str, str] = dict(env_defaults or {})
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars="&;|<>")
        lex.whitespace_split = True
        lex.commenters = "#"
        tokens = list(lex)
    except ValueError:
        return None
    # merge "2>&1" like sequences
    cleaned: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (">", ">>") and i + 2 < len(tokens) + 1:
            return None
        if tok == "2" and i + 1 < len(tokens) and tokens[i + 1] == ">&":
            i += 3
            continue
        cleaned.append(tok)
        i += 1
    tokens = cleaned
    if any(set(t) <= set("&;|<>") and t not in ("&&", ";") for t in tokens):
        return None
    segments: List[List[str]] = [[]]
    for tok in tokens:
        if tok in ("&&", ";"):
            segments.append([])
        else:
            segments[-1].append(tok)
    segments = [s for s in segments if s]
    if not segments:
        return None
    workdir: Optional[str] = None
    for seg in segments[:-1]:
        if seg[0] == "cd" and len(seg) == 2 and not seg[1].startswith("$"):
            workdir = seg[1]
        elif seg[0] == "export" and all("=" in t for t in seg[1:]):
            for t in seg[1:]:
                k, _, v = t.partition("=")
                env[k] = _expand_shell_vars(v, env) or ""
        elif all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) for t in seg):
            for t in seg:
                k, _, v = t.partition("=")
                env[k] = _expand_shell_vars(v, env) or ""
        else:
            return None
    last = list(segments[-1])
    cmd_env: Dict[str, str] = {}
    while last and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", last[0]):
        k, _, v = last.pop(0).partition("=")
        expanded = _expand_shell_vars(v, env)
        if expanded is None:
            return None
        cmd_env[k] = expanded
    while last and last[0] in ("exec", "nohup", "env"):
        last.pop(0)
    if not last:
        return None
    argv: List[str] = []
    for tok in last:
        expanded = _expand_shell_vars(tok, env)
        if expanded is None:
            if tok.startswith("-") and "=" in tok:
                continue                                  # --workers=$UNKNOWN
            if re.match(r"^\$\{?[A-Za-z_]", tok) and argv and argv[-1].startswith("-") and "=" not in argv[-1]:
                argv.pop()                                # --workers $UNKNOWN
                continue
            return None
        argv.append(expanded)
    env.update(cmd_env)
    inner = _shell_inner(argv)
    if inner is not None:
        nested = parse_shell_command(inner, env)
        if nested is not None:
            nested.env = {**cmd_env, **nested.env}
            nested.workdir = nested.workdir or workdir
            return nested
    port = port_from_argv(argv)
    return ShellCommand(argv=argv, env={k: v for k, v in cmd_env.items()}, workdir=workdir, port=port)


def _shell_inner(argv: Sequence[str]) -> Optional[str]:
    """The command of ``sh -c "<command>"`` / ``bash -c ...`` (a project's Procfile and Dockerfile:
    ``sh -c "gunicorn src.api.main:app --worker-class uvicorn.workers.UvicornWorker ..."``), else ``None``."""
    if len(argv) == 3 and posixpath.basename(argv[0]) in ("sh", "bash") and argv[1] == "-c":
        return argv[2]
    return None


def port_from_argv(argv: Sequence[str]) -> Optional[int]:
    """A literal port in a server command (``--port 8080``, ``-b 0.0.0.0:8000``, ``runserver :9000``,
    ``--listen=*:80``); ``None`` when the port is a ``{port}`` placeholder or absent."""
    found: Optional[int] = None
    for i, tok in enumerate(argv):
        if tok == PORT_TOKEN or PORT_TOKEN in tok:
            continue
        m = re.match(r"^(?:--?[A-Za-z-]+=)?(?:[\w.*\[\]:-]*:)?(\d{2,5})$", tok)
        prev = argv[i - 1] if i else ""
        if m and (tok.startswith("-") or ":" in tok or prev in ("--port", "-p", "--listen", "-b", "--bind", "runserver")):
            if 1 <= int(m.group(1)) <= 65535:
                found = int(m.group(1))
        elif prev in ("--port", "-p") and tok.isdigit() and 1 <= int(tok) <= 65535:
            found = int(tok)
    return found


def parse_command_value(value: Any, env_defaults: Optional[Dict[str, str]] = None) -> Optional[ShellCommand]:
    """A Dockerfile/compose command that is either a JSON list (exec form) or a shell string."""
    if isinstance(value, list):
        argv = [str(v) for v in value]
        if not argv:
            return None
        out: List[str] = []
        for tok in argv:
            expanded = _expand_shell_vars(tok, env_defaults or {})
            if expanded is None:
                return None
            out.append(expanded)
        inner = _shell_inner(argv)
        if inner is not None:
            nested = parse_shell_command(inner, env_defaults)
            if nested is not None:
                return nested
        return ShellCommand(argv=out, port=port_from_argv(out))
    if isinstance(value, str):
        return parse_shell_command(value, env_defaults)
    return None


def command_kind(argv: Sequence[str]) -> str:
    """Classify a launch argv: gunicorn|uvicorn|hypercorn|waitress|daphne|granian|flask|manage|
    python-module|python-script|other."""
    if not argv:
        return "other"
    head = posixpath.basename(argv[0]).lower()
    if re.match(r"^python[0-9.]*$", head) or head in ("py", "pypy", "pypy3"):
        rest = list(argv[1:])
        while rest and rest[0].startswith("-") and rest[0] != "-m":
            rest.pop(0)
        if len(rest) >= 2 and rest[0] == "-m":
            mod = rest[1].split(".")[0]
            if mod in ("gunicorn", "uvicorn", "hypercorn", "waitress", "daphne", "granian", "flask"):
                return mod
            return "python-module"
        if rest and rest[0].endswith("manage.py"):
            return "manage"
        if rest and rest[0].endswith(".py"):
            return "python-script"
        return "other"
    if head in ("gunicorn", "uvicorn", "hypercorn", "waitress-serve", "daphne", "granian", "flask"):
        return "waitress" if head == "waitress-serve" else head
    if head == "manage.py":
        return "manage"
    return "other"


def strip_init(argv: Sequence[str]) -> List[str]:
    """``argv`` without the init process a Dockerfile's ENTRYPOINT runs the program under (``/sbin/tini --``)."""
    out = list(argv)
    if out and posixpath.basename(out[0]) == "tini":
        out = out[1:]
        if out and out[0] == "--":
            out = out[1:]
    return out


_SCRIPT_TARGET = re.compile(r"^[A-Za-z_][\w.]*:[A-Za-z_][\w.]*$")


def console_scripts(*directories: Path) -> Dict[str, str]:
    """The console scripts the project declares (``[project.scripts]`` of the ``pyproject.toml`` files of
    ``directories``, the first one first): script name -> ``module:function``."""
    out: Dict[str, str] = {}
    for directory in directories:
        project = _toml_load(Path(directory) / "pyproject.toml").get("project")
        scripts = project.get("scripts") if isinstance(project, dict) else None
        if not isinstance(scripts, dict):
            continue
        for name, target in scripts.items():
            if isinstance(name, str) and isinstance(target, str) and _SCRIPT_TARGET.match(target.strip()):
                out.setdefault(name, target.strip())
    return out


_BIND_HOSTS_LOCAL = ("127.0.0.1", "localhost", "::1", "[::1]")


def rewrite_bind_host(argv: Sequence[str]) -> List[str]:
    """Make a server command listen on all interfaces: loopback hosts in ``-b/--bind/--host/-h/-H/
    --listen`` values become ``0.0.0.0`` (needed so the Docker driver can reach the app)."""
    out = list(argv)
    flags = ("-b", "--bind", "--host", "-H", "--listen")
    for i, tok in enumerate(out):
        for flag in flags:
            if tok == flag and i + 1 < len(out):
                out[i + 1] = _local_to_any(out[i + 1])
            elif tok.startswith(flag + "=") and flag.startswith("--"):
                out[i] = flag + "=" + _local_to_any(tok.split("=", 1)[1])
    return out


def _local_to_any(value: str) -> str:
    for host in _BIND_HOSTS_LOCAL:
        if value == host:
            return "0.0.0.0"
        if value.startswith(host + ":"):
            return "0.0.0.0" + value[len(host):]
    return value


def has_port_flag(argv: Sequence[str]) -> bool:
    """Does the command already receive the port from ``{port}`` (so the sandbox's port is honoured)?"""
    return any(PORT_TOKEN in tok for tok in argv)


@dataclass
class DockerfileInfo:
    base_images: List[str] = field(default_factory=list)
    python_version: Optional[str] = None
    env: Dict[str, str] = field(default_factory=dict)
    expose: List[int] = field(default_factory=list)
    workdir: Optional[str] = None
    cmd: Optional[ShellCommand] = None
    entrypoint: Optional[ShellCommand] = None
    raw_cmd: Optional[str] = None
    volumes: List[str] = field(default_factory=list)       # VOLUME directories of the last stage

    def command(self) -> Optional[ShellCommand]:
        """Effective start command: ENTRYPOINT + CMD (exec forms combine, shell ENTRYPOINT wins)."""
        if self.entrypoint is not None and self.cmd is not None and self.entrypoint.argv and self.cmd.argv:
            if self.raw_cmd == "exec":
                argv = self.entrypoint.argv + self.cmd.argv
                return ShellCommand(argv=argv, env=self.cmd.env, workdir=self.cmd.workdir or self.entrypoint.workdir,
                                    port=port_from_argv(argv))
            return self.entrypoint
        return self.entrypoint or self.cmd


def _dockerfile_instructions(text: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf and stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        full = (buf + stripped).strip()
        buf = ""
        m = re.match(r"^([A-Za-z]+)\s+(.*)$", full)
        if m:
            out.append((m.group(1).upper(), m.group(2).strip()))
    if buf.strip():
        m = re.match(r"^([A-Za-z]+)\s+(.*)$", buf.strip())
        if m:
            out.append((m.group(1).upper(), m.group(2).strip()))
    return out


def _json_list(value: str) -> Optional[List[str]]:
    value = value.strip()
    if value.startswith("["):
        try:
            data = json.loads(value)
        except ValueError:
            return None
        if isinstance(data, list) and all(isinstance(x, str) for x in data):
            return data
    return None


_IMAGE_ONLY_ENV = frozenset({"PATH", "VIRTUAL_ENV", "HOME", "PYTHONHOME", "PYTHONUSERBASE", "UV_PROJECT_ENVIRONMENT",
                             "PIP_TARGET", "SHELL", "USER", "HOSTNAME"})


def parse_dockerfile(path: Path) -> Optional[DockerfileInfo]:
    """Parse a Dockerfile: the *last* stage's ``CMD``/``ENTRYPOINT``/``EXPOSE``/``ENV``/``WORKDIR`` and
    the Python version of any ``FROM python:X.Y``.  ``None`` when there is no readable Dockerfile."""
    text = read_text(Path(path))
    if text is None:
        return None
    info = DockerfileInfo()
    args: Dict[str, str] = {}
    for instr, rest in _dockerfile_instructions(text):
        if instr == "ARG":
            k, _, v = rest.partition("=")
            args[k.strip()] = v.strip().strip("\"'")
        elif instr == "FROM":
            parts = rest.split()
            parts = [p for p in parts if not p.startswith("--")]
            image = parts[0] if parts else ""
            image = re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m.group(1), m.group(0)), image)
            info.base_images.append(image)
            # new stage: instructions of earlier stages no longer apply
            info.cmd = info.entrypoint = None
            info.expose = []
            info.workdir = None
            info.raw_cmd = None
            info.volumes = []
            m = re.match(r"^(?:[\w./-]*/)?python:(\d+)\.(\d+)", image.lower())
            if m:
                info.python_version = "%s.%s" % (m.group(1), m.group(2))
        elif instr == "ENV":
            pairs = []
            if "=" in rest.split()[0]:
                try:
                    pairs = [tok.partition("=")[::2] for tok in shlex.split(rest) if "=" in tok]
                except ValueError:
                    pairs = []
            else:
                k, _, v = rest.partition(" ")
                pairs = [(k, v.strip().strip("\"'"))]
            for k, v in pairs:
                # the project's image layout (``PATH=/app/.venv/bin:$PATH``, ``VIRTUAL_ENV``) is not the sandbox's:
                # copied literally it hides the interpreter, so system variables and unresolved references stay out
                if k in _IMAGE_ONLY_ENV or k.startswith("LD_") or "$" in v:
                    continue
                info.env[k] = v
        elif instr == "EXPOSE":
            for tok in rest.split():
                m = re.match(r"^(\d+)(?:/\w+)?$", tok)
                if m:
                    info.expose.append(int(m.group(1)))
        elif instr == "WORKDIR":
            info.workdir = rest.strip()
        elif instr == "VOLUME":
            listed = _json_list(rest)
            for volume in (listed if listed is not None else rest.split()):
                volume = str(volume).strip().strip("\"'")
                if volume.startswith("/") and "$" not in volume and volume not in info.volumes:
                    info.volumes.append(volume)
        elif instr in ("CMD", "ENTRYPOINT"):
            as_list = _json_list(rest)
            env = dict(info.env)
            env.update({k: v for k, v in args.items()})
            cmd = parse_command_value(as_list if as_list is not None else rest, env)
            if instr == "CMD":
                info.cmd = cmd
                info.raw_cmd = "exec" if as_list is not None else "shell"
            else:
                info.entrypoint = cmd
    return info


def parse_procfile(path: Path) -> List[LaunchHint]:
    """``Procfile`` process types (``web:`` first); each line becomes a :class:`LaunchHint`."""
    text = read_text(Path(path))
    if text is None:
        return []
    hints: List[LaunchHint] = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.+?)\s*$", line)
        if not m or line.lstrip().startswith("#"):
            continue
        if m.group(1) != "web":
            continue
        cmd = parse_shell_command(m.group(2))
        if cmd is not None:
            hints.append(LaunchHint(source="Procfile", kind="web", argv=cmd.argv, env=cmd.env, port=cmd.port,
                                    workdir=cmd.workdir, raw=m.group(2)))
    return hints


def parse_dotenv(text: str) -> Dict[str, str]:
    """``KEY=value`` lines of a ``.flaskenv`` / ``.env`` style file (quotes stripped; no expansion)."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line)
        k, sep, v = line.partition("=")
        if not sep or not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", k.strip()):
            continue
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
        out[k.strip()] = v
    return out


COMPOSE_ENV_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist")


def compose_variables(compose_dir: Path) -> Dict[str, str]:
    """The variables Compose interpolates from: the project's ``.env`` beside the Compose file, else the template
    the project commits for it (``.env.example``...).  The host environment is never consulted."""
    for name in (".env",) + COMPOSE_ENV_TEMPLATES:
        text = read_text(Path(compose_dir) / name)
        if text is not None:
            return parse_dotenv(text)
    return {}


def required_stand_in(name: str) -> str:
    """The sandbox value of a variable the project marks required (``${NAME:?...}``) but leaves to the operator:
    deterministic per name, so every service of one Compose project gets the same value.  A secret of the app's own
    (a name the strong-secret remedy knows, never a third party's credential) gets 64 hex digits, the strength an
    app checks before it starts (a signing secret that ``must be set (>= 32 characters)``); a ``_FILE`` variable
    holds the path of a secret file, never the secret itself."""
    upper = name.upper()
    if upper.endswith("PORT"):
        return "8080"
    if re.search(r"_(?:TIMEOUT|SIZE|COUNT|LIMIT|WORKERS|RETRIES|TTL|SECONDS|MAX|MIN|NUM|INTERVAL)$", upper):
        return "1"
    from pyspector.verify.start_remedies import _NOT_OURS, _SECRET_NAME

    if _SECRET_NAME.fullmatch(upper) and not _NOT_OURS.search(upper) and not upper.endswith("_FILE"):
        return hashlib.sha256(("pyspector-stand-in:" + upper).encode("utf-8")).hexdigest()
    return "pyspector"


def compose_interpolate(value: str, variables: Dict[str, str], depth: int = 0) -> str:
    """Compose variable interpolation: ``$$`` -> ``$``; ``${V}`` / ``$V`` -> the value (empty when unset);
    ``${V:-d}`` / ``${V-d}`` -> ``d`` when unset (or empty, with ``:``); ``${V:?err}`` / ``${V?err}`` -> a required
    variable: :func:`required_stand_in` when the project leaves it unset; ``${V:+a}`` / ``${V+a}`` -> ``a`` when set.
    Nested braces in defaults are resolved; a value that is itself a template (``V=${V:-x}`` in a template file)
    is resolved without referring to itself."""
    if "$" not in value or depth > 4:
        return value
    out: List[str] = []
    i, n = 0, len(value)
    while i < n:
        ch = value[i]
        if ch != "$" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = value[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
            continue
        if nxt == "{":
            level, j = 1, i + 2
            while j < n and level:
                level += 1 if value[j] == "{" else -1 if value[j] == "}" else 0
                j += 1
            if level:                                        # unbalanced: keep the text as written
                out.append(value[i:])
                break
            body = value[i + 2:j - 1]
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])(.*))?$", body, re.S)
            if not m:
                out.append(value[i:j])
                i = j
                continue
            name, op, arg = m.group(1), m.group(2) or "", m.group(3) or ""
            out.append(_compose_resolve(name, op, arg, variables, depth))
            i = j
            continue
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", value[i + 1:])
        if m:
            out.append(_compose_resolve(m.group(0), "", "", variables, depth))
            i += 1 + len(m.group(0))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _compose_resolve(name: str, op: str, arg: str, variables: Dict[str, str], depth: int) -> str:
    present = name in variables
    found = variables.get(name)
    if found is not None and "$" in found:
        found = compose_interpolate(found, {k: v for k, v in variables.items() if k != name}, depth + 1)
    empty = found in (None, "")
    unset = not present
    if op in (":-", "-"):
        if (op == ":-" and empty) or (op == "-" and unset):
            return compose_interpolate(arg, variables, depth + 1)
        return found or ""
    if op in (":?", "?"):
        if (op == ":?" and empty) or (op == "?" and unset):
            return required_stand_in(name)
        return found or ""
    if op in (":+", "+"):
        if (op == ":+" and not empty) or (op == "+" and not unset):
            return compose_interpolate(arg, variables, depth + 1)
        return ""
    return found or ""


def is_secret_name(name: str) -> bool:
    """Heuristic: does an environment variable name look like it carries a secret?"""
    return bool(_SECRETISH.search(name))


def parse_compose(path: Path) -> List[LaunchHint]:
    """Services of a docker-compose file that define a ``command`` (and/or published ports)."""
    text = read_text(Path(path))
    if text is None:
        return []
    try:
        import yaml
        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001 - malformed yaml -> no hints
        return []
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return []
    variables = compose_variables(Path(path).parent)
    hints: List[LaunchHint] = []
    for name in sorted(services):
        svc = services[name]
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image", "")).lower()
        if re.search(r"(postgres|mysql|mariadb|mongo|redis|rabbitmq|memcached|elasticsearch)", image) and "build" not in svc:
            continue
        env: Dict[str, str] = {}
        raw_env = svc.get("environment")
        if isinstance(raw_env, dict):
            env = {str(k): "" if v is None else str(v) for k, v in raw_env.items()}
        elif isinstance(raw_env, list):
            for item in raw_env:
                k, _, v = str(item).partition("=")
                env[k] = v
        # the values as Compose itself would run them (``${VAR:-default}``, required variables...)
        env = {k: compose_interpolate(v, variables) for k, v in env.items()}
        port: Optional[int] = None
        for p in svc.get("ports") or []:
            m = re.search(r"(\d+)(?:/\w+)?\s*$", str(p))
            if m:
                port = int(m.group(1))
                break
        command = svc.get("command")
        if isinstance(command, str):
            command = compose_interpolate(command, variables)
        elif isinstance(command, list):
            command = [compose_interpolate(str(part), variables) for part in command]
        cmd = parse_command_value(command, env) if command else None
        build = svc.get("build")
        workdir = svc.get("working_dir") if isinstance(svc.get("working_dir"), str) else None
        hints.append(LaunchHint(source=Path(path).name, kind="compose", argv=cmd.argv if cmd else [],
                                env={k: v for k, v in env.items() if not is_secret_name(k)}, port=port,
                                workdir=workdir, raw="%s%s" % (name, " (build)" if build else "")))
    return hints


_MAKE_RUN_TARGETS = ("run", "serve", "server", "start", "dev", "runserver", "web", "up", "app", "run-server",
                     "run_server", "develop", "local")


def parse_makefile(path: Path) -> List[LaunchHint]:
    """Run-like targets (``run``, ``serve``, ``dev``, ``start`` ...) of a Makefile whose recipe is a
    plain server command.  Simple ``VAR = value`` definitions are substituted."""
    text = read_text(Path(path))
    if text is None:
        return []
    variables: Dict[str, str] = {}
    for m in re.finditer(r"^([A-Za-z_][A-Za-z0-9_]*)\s*[:?]?=\s*(.*?)\s*$", text, re.M):
        variables.setdefault(m.group(1), m.group(2))

    def subst(line: str) -> str:
        for _ in range(3):
            line = re.sub(r"\$[({]([A-Za-z_][A-Za-z0-9_]*)[)}]", lambda mm: variables.get(mm.group(1), mm.group(0)), line)
        return line

    hints: List[LaunchHint] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?!=)(?:\s|$)", line)
        if not m or m.group(1) not in _MAKE_RUN_TARGETS:
            continue
        for recipe in lines[idx + 1:]:
            if not recipe.startswith("\t"):
                if recipe.strip() == "" or recipe.lstrip().startswith("#"):
                    continue
                break
            cmd_text = subst(recipe.strip().lstrip("@-+ "))
            if not cmd_text or cmd_text.startswith("#") or re.match(r"^(echo|docker|npm|yarn|pip|\$\(MAKE\))\b", cmd_text):
                continue
            if "$(" in cmd_text:
                continue
            cmd = parse_shell_command(cmd_text)
            if cmd is not None and command_kind(cmd.argv) != "other":
                hints.append(LaunchHint(source="Makefile", kind="make", argv=cmd.argv, env=cmd.env, port=cmd.port,
                                        workdir=cmd.workdir, raw=cmd_text))
                break
    return hints


def parse_server_toml(path: Path) -> Dict[str, Any]:
    """``bind`` / ``host`` / ``port`` / ``workers`` of a hypercorn/uvicorn style ``*.toml`` server config."""
    data = _toml_load(Path(path))
    for key in ("tool", "uvicorn", "hypercorn"):
        if isinstance(data.get(key), dict):
            nested = data[key]
            if key == "tool" and isinstance(nested.get("uvicorn"), dict):
                data = nested["uvicorn"]
                break
            if key != "tool":
                data = nested
                break
    return {k: data[k] for k in ("bind", "host", "port", "workers") if k in data}


def parse_gunicorn_config(path: Path) -> Dict[str, Any]:
    """Literal settings (``bind``, ``workers``, ``worker_class``, ``wsgi_app``, ``chdir``, ``threads``)
    of a ``gunicorn.conf.py`` read via :mod:`ast`; the file is never executed."""
    tree = parse_python(Path(path))
    if tree is None:
        return {}
    evaluator = SafeEval(names=module_level_assignments(tree))
    out: Dict[str, Any] = {}
    wanted = ("bind", "workers", "worker_class", "wsgi_app", "chdir", "threads", "timeout")
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in wanted:
            value = evaluator.eval(node.value)
            if value is not UNKNOWN:
                out[node.targets[0].id] = value
    return out


def collect_launch_hints(project_root: Path, app_dir: str = ".") -> List[LaunchHint]:
    """All project-native launch hints for ``app_dir`` (then the root), most specific first:
    Procfile, Dockerfile (ENTRYPOINT/CMD), docker-compose, Makefile.  ``manage.py`` and gunicorn
    config files are reported as hints with ``kind`` ``manage`` / ``gunicorn-config``.  Every
    ``$PORT``-style reference is already turned into ``{port}``."""
    root = Path(project_root).resolve()
    dirs: List[Path] = []
    for d in ((safe_join(root, app_dir) or root), root):
        if d not in dirs:
            dirs.append(d)
    hints: List[LaunchHint] = []
    for d in dirs:
        before = len(hints)
        hints.extend(parse_procfile(d / "Procfile"))
        df = parse_dockerfile(d / "Dockerfile")
        if df is not None:
            cmd = df.command()
            program = strip_init(cmd.argv) if cmd is not None else []
            # a command that runs the project's own program (``python -m pkg``, one of its console scripts, under
            # ``tini`` too) is kept: an adapter may start the app that way when its entry point needs the program's
            # own wiring; the adapters' native launches only take the server commands they recognise
            if cmd is not None and (command_kind(program) != "other" or (
                    program and posixpath.basename(program[0]) in console_scripts(d, root))):
                port = cmd.port or (df.expose[0] if df.expose else None)
                env = {k: v for k, v in df.env.items() if not is_secret_name(k)}
                env.update(cmd.env)
                hints.append(LaunchHint(source="Dockerfile", kind="docker", argv=cmd.argv, env=env, port=port,
                                        workdir=cmd.workdir, raw=" ".join(cmd.argv)))
            elif df.expose:
                hints.append(LaunchHint(source="Dockerfile", kind="docker", argv=[], port=df.expose[0], raw="EXPOSE"))
        for cname in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            hints.extend(parse_compose(d / cname))
        hints.extend(parse_makefile(d / "Makefile"))
        if (d / "manage.py").is_file():
            hints.append(LaunchHint(source="manage.py", kind="manage",
                                    argv=["python", "manage.py", "runserver", "0.0.0.0:" + PORT_TOKEN],
                                    workdir=rel_posix(d, root) if d != root else None, raw="manage.py"))
        for denv in (".flaskenv",):
            text = read_text(d / denv)
            if text:
                env = {k: v for k, v in parse_dotenv(text).items() if not is_secret_name(k)}
                hints.append(LaunchHint(source=denv, kind="dotenv", env=env, raw=denv))
        for scfg in ("hypercorn.toml", "uvicorn.toml"):
            if (d / scfg).is_file():
                cfg = parse_server_toml(d / scfg)
                tool = scfg.split(".")[0]
                hints.append(LaunchHint(source=scfg, kind="server-config", argv=[tool], raw=json.dumps(cfg, default=str, sort_keys=True),
                                        port=port_from_argv(["--bind", str(cfg["bind"])]) if "bind" in cfg else (
                                            int(cfg["port"]) if isinstance(cfg.get("port"), int) else None)))
        for cfg in ("gunicorn.conf.py", "gunicorn_config.py", "gunicorn.py", "gunicorn.cfg.py"):
            if (d / cfg).is_file():
                hints.append(LaunchHint(source=cfg, kind="gunicorn-config",
                                        argv=["gunicorn", "-c", cfg], raw=json.dumps(
                                            parse_gunicorn_config(d / cfg), default=str, sort_keys=True)))
        for hint in hints[before:]:
            hint.directory = rel_posix(d, root)
    return hints


# --------------------------------------------------------------------------------------------
# 5. Health path and database detection
# --------------------------------------------------------------------------------------------

_HEALTH_SEGMENTS = ("health", "healthz", "healthcheck", "health-check", "health_check", "ping", "status",
                    "ready", "readyz", "readiness", "live", "livez", "liveness", "alive", "up", "heartbeat")


def pick_health_path(routes: Iterable[Sequence[Any]]) -> str:
    """Best health-check path among ``(path, methods[, handler name])`` entries: a parameter-free GET
    route whose last path segment (or, failing that, handler function name) is health/healthz/ping/
    status/ready/..., preferring that order and then the shortest path; ``"/"`` when no such route
    exists (any HTTP answer below 500 counts as healthy)."""
    best: Optional[Tuple[int, int, int, str]] = None
    for entry in routes:
        path, methods = entry[0], entry[1]
        handler = str(entry[2]) if len(entry) > 2 and entry[2] else ""
        if not path or any(ch in path for ch in "<>{}*()") or not path.startswith("/"):
            continue
        if methods and "GET" not in [m.upper() for m in methods]:
            continue
        last = path.rstrip("/").rsplit("/", 1)[-1].lower()
        by_name = 0
        if last not in _HEALTH_SEGMENTS:
            hname = handler.split(".")[-1].lower().replace("_", "")
            matches = [i for i, seg in enumerate(_HEALTH_SEGMENTS) if seg.replace("_", "").replace("-", "") == hname]
            if not matches or path == "/":
                continue
            last, by_name = _HEALTH_SEGMENTS[matches[0]], 1
        key = (by_name, _HEALTH_SEGMENTS.index(last), len(path), path)
        if best is None or key < best:
            best = key
    return best[3] if best else "/"


_DB_URL = re.compile(r"^(?P<scheme>sqlite|postgres(?:ql)?|postgis|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|oracle|mssql|cockroachdb|"
                     r"firebird|sybase|db2)(?:\+[A-Za-z0-9_]+)?://(?P<rest>.*)$", re.I)
_DB_ENV_NAME = re.compile(r"(^|_)(DATABASE|DB|MONGO(DB)?|POSTGRES(QL)?|MYSQL|SQLALCHEMY_DATABASE)(_?(URL|URI|DSN|HOST))$", re.I)
_DB_DRIVERS = {
    "psycopg2": "postgres", "psycopg2-binary": "postgres", "psycopg": "postgres", "psycopg-binary": "postgres",
    "asyncpg": "postgres", "pg8000": "postgres", "mysqlclient": "mysql", "pymysql": "mysql",
    "mysql-connector-python": "mysql", "aiomysql": "mysql", "pymongo": "mongo", "motor": "mongo",
    "mongoengine": "mongo", "flask-pymongo": "mongo", "cx-oracle": "other", "oracledb": "other",
    "pymssql": "other", "pyodbc": "other", "redis": "other", "cassandra-driver": "other",
}
_KIND_BY_SCHEME = {
    "sqlite": "sqlite", "postgres": "postgres", "postgresql": "postgres", "postgis": "postgres",
    "cockroachdb": "postgres", "mysql": "mysql", "mariadb": "mysql", "mongodb": "mongo", "mongodb+srv": "mongo",
}
_DJANGO_ENGINE = re.compile(r"^django\.(?:contrib\.gis\.)?db\.backends\.(\w+)$")
_DJANGO_KIND = {"sqlite3": "sqlite", "spatialite": "sqlite", "postgresql": "postgres", "postgis": "postgres",
                "postgresql_psycopg2": "postgres",          # Django's old name of its PostgreSQL backend
                "mysql": "mysql"}


def db_from_url(url: str) -> Optional[DbInfo]:
    """:class:`DbInfo` for a database URL (``sqlite:///x.db`` is the only non-external kind)."""
    m = _DB_URL.match(url.strip())
    if not m:
        return None
    scheme = m.group("scheme").lower()
    kind = _KIND_BY_SCHEME.get(scheme, "other")
    if kind == "sqlite":
        rest = m.group("rest")
        target = rest[1:] if rest.startswith("/") else rest
        target = target.split("?", 1)[0]
        if target in ("", ":memory:"):
            return DbInfo(kind="sqlite", detail="memory", external=False)
        return DbInfo(kind="sqlite", detail=target, external=False)
    return DbInfo(kind=kind, detail=scheme, external=True)


#: An engine a database variable's own name gives (``DATAGEMS_POSTGRES_HOST``, ``MYSQL_URL``, ``MONGO_URI``).
_ENV_NAME_KIND = ((re.compile(r"(^|_)(POSTGRES(QL)?|PG|PSQL)(_|$)", re.I), "postgres"),
                  (re.compile(r"(^|_)(MYSQL|MARIADB)(_|$)", re.I), "mysql"),
                  (re.compile(r"(^|_)MONGO(DB)?(_|$)", re.I), "mongo"))


def _declared_env_kind(name: str, root: Path, base: Path, url_kinds: Set[str]) -> str:
    """The kind of the database the app reads from variable ``name`` when it declares no driver: the URL its ``.env``
    example (or committed ``.env``) gives the variable, else the one kind every database URL of the project has, else
    the kind the variable's name says; ``other`` when nothing tells."""
    for directory in dict.fromkeys((base, root)):
        for template in COMPOSE_ENV_TEMPLATES + (".env",):
            value = parse_dotenv(read_text(directory / template) or "").get(name)
            info = db_from_url(value) if value else None
            if info is not None and info.kind not in ("sqlite", "other"):
                return info.kind
    if len(url_kinds) == 1:
        return next(iter(url_kinds))
    for pattern, kind in _ENV_NAME_KIND:
        if pattern.search(name):
            return kind
    return "other"


def detect_databases(project_root: Path, app_dir: str = ".", deps: Optional[DependencyInfo] = None,
                     files: Optional[Sequence[Path]] = None) -> List[DbInfo]:
    """Databases the app uses, from static evidence only.

    Evidence (strongest first): database URL string constants (``sqlite:///x.db`` -> sqlite,
    ``postgresql://...`` -> external), ``sqlite3.connect('file')``, Django ``ENGINE`` strings,
    ``DATABASE_URL``-style environment variables read *without* a default, then (only when nothing else
    was found) compose database services (external) and driver packages (informational, never
    external).  Non-sqlite results have ``external=True`` (the offline sandbox cannot provide them).

    The project's tests are not the app: a database only a test file reads or names does not make the app need
    one.  When the app reads its database from a variable and declares no driver, the variable's kind is what the
    project itself says: the value its ``.env`` example gives it, else the URLs it writes anywhere (its tests'
    defaults included) when they agree on one kind, else the variable's own name (``..._POSTGRES_HOST``)."""
    root = Path(project_root).resolve()
    base = safe_join(root, app_dir) or root
    found: Dict[Tuple[str, Optional[str]], DbInfo] = {}

    def add(info: DbInfo) -> None:
        found.setdefault((info.kind, info.detail), info)

    pyfiles = list(files) if files is not None else iter_python_files(base)
    required_env: List[str] = []
    url_kinds: Set[str] = set()             # the kinds of every database URL the project writes (tests included)
    for path in pyfiles:
        text = read_text(path)
        if text is None or not _DB_RELEVANT.search(text):
            continue
        tree = parse_python(path)
        if tree is None:
            continue
        in_tests = is_test_file(rel_posix(Path(path), root))
        docstrings = _docstring_nodes(tree)
        names = module_level_assignments(tree)
        evaluator = SafeEval(names=names)
        parents = parent_map(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                if len(node.value) < 400:
                    info = db_from_url(node.value)
                    if info is not None and info.kind not in ("sqlite", "other"):
                        url_kinds.add(info.kind)
                    if info is not None and not in_tests and not (info.kind == "other" and info.detail in ("redis", "rediss")) \
                            and (info.kind == "sqlite" or _db_context(node, parents, evaluator)):
                        add(info)
                em = _DJANGO_ENGINE.match(node.value)
                if em and em.group(1) != "dummy" and not in_tests:   # Django's dummy backend: no database configured
                    kind = _DJANGO_KIND.get(em.group(1), "other")
                    add(DbInfo(kind=kind, detail="django:" + em.group(1), external=kind != "sqlite"))
            elif in_tests:
                continue
            elif isinstance(node, ast.Call):
                fname = dotted_name(node.func) or ""
                if fname.endswith("sqlite3.connect") or fname in ("aiosqlite.connect",):
                    arg = evaluator.eval(node.args[0]) if node.args else UNKNOWN
                    detail = "memory" if arg == ":memory:" else (arg if isinstance(arg, str) else None)
                    add(DbInfo(kind="sqlite", detail=detail, external=False))
                if fname in ("os.environ.get", "os.getenv", "environ.get", "getenv") and node.args:
                    key = evaluator.eval(node.args[0])
                    if isinstance(key, str) and _DB_ENV_NAME.search(key) and len(node.args) == 1 and not node.keywords:
                        required_env.append(key)
            elif isinstance(node, ast.Subscript):
                if (dotted_name(node.value) or "") in ("os.environ", "environ"):
                    key = evaluator.eval(subscript_slice(node))
                    if isinstance(key, str) and _DB_ENV_NAME.search(key):
                        required_env.append(key)
    driver_kinds = []
    if deps is not None:
        for name, kind in _DB_DRIVERS.items():
            if deps.has(name):
                driver_kinds.append((name, kind))
    if required_env and not any(i.kind == "sqlite" for i in found.values()):
        if driver_kinds:
            for name, kind in driver_kinds:
                if kind != "other" or not deps or not deps.has("redis"):
                    add(DbInfo(kind=kind, detail="env:%s" % sorted(set(required_env))[0], external=True))
        else:
            name = sorted(set(required_env))[0]
            kind = _declared_env_kind(name, root, base, url_kinds)
            add(DbInfo(kind=kind, detail="env:%s" % name, external=True))
    if not found:
        for d in {base, root}:
            for cname in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                for kind, service in _compose_db_services(d / cname):
                    add(DbInfo(kind=kind, detail="compose:%s" % service, external=True))
    if not found:
        for name, kind in driver_kinds:
            if name == "redis":
                continue
            add(DbInfo(kind=kind, detail="dependency-only:%s" % name, external=False))
    return sorted(found.values(), key=lambda d: (d.kind, d.detail or ""))


_DB_RELEVANT = re.compile(r"sqlite|postgres|mysql|mariadb|mongo|oracle|mssql|redis|cockroach|django\.db|DATABASE|\bDB_|_DB\b",
                          re.I)
_DB_CONFIG_NAME = re.compile(r"(DATABASE|(^|_)DB(_|$)|SQLALCHEMY|MONGO|POSTGRES|MYSQL|(^|_)(URI|URL|DSN|ENGINE|CONNECTION|CONN)(_|$)|"
                             r"BROKER|BACKEND)", re.I)
_DB_CALLS = ("create_engine", "create_async_engine", "connect", "MongoClient", "AsyncIOMotorClient", "make_url",
             "from_url", "Database", "URL", "create", "init_app", "SQLAlchemy", "asyncpg", "dj_database_url.parse",
             "parse", "config", "Engine")


def _db_context(node: ast.AST, parents: Dict[int, ast.AST], evaluator: "SafeEval") -> bool:
    """Is a non-sqlite database URL constant used as configuration (assigned to a DB-looking name or key,
    passed to an engine/connect call, or the default of a DB environment variable) rather than merely
    mentioned in text?"""
    cur: ast.AST = node
    for _ in range(6):
        parent = parents.get(id(cur))
        if parent is None:
            return False
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            for t in targets:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Name) and _DB_CONFIG_NAME.search(sub.id):
                        return True
                    if isinstance(sub, ast.Attribute) and _DB_CONFIG_NAME.search(sub.attr):
                        return True
                    if isinstance(sub, ast.Subscript):
                        key = evaluator.eval(subscript_slice(sub))
                        if isinstance(key, str) and _DB_CONFIG_NAME.search(key):
                            return True
            return False
        if isinstance(parent, ast.keyword):
            return bool(parent.arg and _DB_CONFIG_NAME.search(parent.arg))
        if isinstance(parent, ast.Dict):
            for k, v in zip(parent.keys, parent.values):
                if v is cur and k is not None:
                    key = evaluator.eval(k)
                    return isinstance(key, str) and bool(_DB_CONFIG_NAME.search(key))
            return False
        if isinstance(parent, ast.Call):
            fname = (dotted_name(parent.func) or "").split(".")[-1]
            if fname in ("get", "getenv") and parent.args:
                key = evaluator.eval(parent.args[0])
                return isinstance(key, str) and bool(_DB_CONFIG_NAME.search(key))
            return fname in _DB_CALLS
        if isinstance(parent, (ast.BinOp, ast.BoolOp, ast.JoinedStr, ast.FormattedValue, ast.IfExp, ast.Tuple, ast.List)):
            cur = parent
            continue
        return False
    return False


def _compose_db_services(path: Path) -> List[Tuple[str, str]]:
    text = read_text(Path(path))
    if text is None:
        return []
    try:
        import yaml
        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return []
    out: List[Tuple[str, str]] = []
    services = data.get("services") if isinstance(data, dict) else None
    if isinstance(services, dict):
        for name in sorted(services):
            image = str((services[name] or {}).get("image", "")).lower() if isinstance(services[name], dict) else ""
            for needle, kind in (("postgres", "postgres"), ("mysql", "mysql"), ("mariadb", "mysql"), ("mongo", "mongo")):
                if needle in image:
                    out.append((kind, str(name)))
                    break
    return out


def _docstring_nodes(tree: ast.AST) -> Set[int]:
    out: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                out.add(id(body[0].value))
    return out


def required_secret_env(files: Iterable[Path]) -> Dict[str, str]:
    """``{NAME: dummy}`` for ``os.environ['NAME']`` (read without a default) whose name looks like a
    secret key (``SECRET_KEY``, ``JWT_SECRET``...).  The launch plan supplies these dummies so a missing
    ``.env`` (scrubbed from the sandbox copy) does not stop start-up; values are fixed and benign."""
    out: Dict[str, str] = {}
    for path in files:
        text = read_text(path)
        if text is None or "environ" not in text or not re.search(r"SECRET|SALT|SIGNING|ENCRYPTION", text, re.I):
            continue
        tree = parse_python(path)
        if tree is None:
            continue
        evaluator = SafeEval(names=module_level_assignments(tree))
        for node in ast.walk(tree):
            key: Any = UNKNOWN
            if isinstance(node, ast.Subscript) and (dotted_name(node.value) or "") in ("os.environ", "environ"):
                key = evaluator.eval(subscript_slice(node))
            if isinstance(key, str) and re.search(r"(SECRET|SALT|SIGNING|ENCRYPTION)", key, re.I) \
                    and not re.search(r"(AWS|GITHUB|STRIPE|SLACK|TWILIO|SENDGRID|OPENAI|ANTHROPIC)", key, re.I):
                out[key] = "pyspector-verification-dummy-secret"
    return out


# --------------------------------------------------------------------------------------------
# 6. Safe constant evaluation
# --------------------------------------------------------------------------------------------

class _Unknown:
    """Sentinel for "cannot be determined statically"."""

    _instance: Optional["_Unknown"] = None

    def __new__(cls) -> "_Unknown":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "UNKNOWN"

    def __bool__(self) -> bool:
        return False


UNKNOWN: Any = _Unknown()


@dataclass
class Known:
    """An already evaluated value returned from a name lookup callback."""

    value: Any


def module_level_assignments(tree: ast.Module) -> Dict[str, ast.AST]:
    """``{name: value node}`` of names assigned **exactly once** at module top level (``X = expr`` or
    ``X: T = expr``); re-assigned, augmented or loop/with targets are excluded so the value is certain."""
    counts: Dict[str, int] = {}
    values: Dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    counts[target.id] = counts.get(target.id, 0) + 1
                    values[target.id] = node.value
                else:
                    for sub in ast.walk(target):
                        if isinstance(sub, ast.Name):
                            counts[sub.id] = counts.get(sub.id, 0) + 2
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            counts[node.target.id] = counts.get(node.target.id, 0) + 1
            values[node.target.id] = node.value
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            counts[node.target.id] = counts.get(node.target.id, 0) + 2
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] = counts.get(node.name, 0) + 2
    return {k: v for k, v in values.items() if counts.get(k) == 1}


def _main_guard(test: ast.expr) -> bool:
    """``__name__ == "__main__"``: the block a module runs as a script, never when it is imported."""
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq) and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "__main__")


def _bound_names(node: ast.stmt) -> Iterator[str]:
    """The names ``node`` itself binds in its scope (not those of the blocks it contains)."""
    targets: List[ast.AST] = []
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor)):
        targets = [node.target]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        targets = [item.optional_vars for item in node.items if item.optional_vars is not None]
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        yield node.name
    elif isinstance(node, (ast.Import, ast.ImportFrom)):
        for alias in node.names:
            yield alias.asname or alias.name.split(".")[0]
    for target in targets:
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name):
                yield sub.id


def script_only_names(tree: ast.Module) -> Set[str]:
    """The module-level names ``tree`` binds only inside its ``if __name__ == "__main__":`` block (``app =
    create_app()`` before ``app.run()``). A launcher imports the module, which never runs that block, so they are
    not attributes of the imported module: naming one fails with ``has no attribute``."""
    inside: Set[str] = set()
    outside: Set[str] = set()

    def walk(body: Sequence[ast.stmt], guarded: bool) -> None:
        for node in body:
            (inside if guarded else outside).update(_bound_names(node))
            if isinstance(node, ast.If):
                walk(node.body, guarded or _main_guard(node.test))
                walk(node.orelse, guarded)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                walk(node.body, guarded)
                walk(getattr(node, "orelse", []) or [], guarded)
            elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
                for block in (node.body, node.orelse, node.finalbody):
                    walk(block, guarded)
                for handler in node.handlers:
                    walk(handler.body, guarded)

    walk(tree.body, False)
    return inside - outside


class SafeEval:
    """Evaluate *simple constant expressions* without executing anything.

    Supported: string/number/bool/None literals, ``+`` on strings/lists, ``%`` formatting, ``*`` of a
    string by a small int, f-strings whose parts are constants, list/tuple/set/dict displays, names
    that resolve to a single module-level constant, ``a or b`` / ``a and b`` / ``not a`` / ``x if
    CONST else y``, subscripts of known containers, ``os.environ.get('K', default)`` /
    ``os.getenv`` (the *default*; the real environment is never read) and ``os.environ['K']``
    (only when given in ``env``), ``os.path.join``, ``str``/``int``/``float``/``bool``/``len``, and the
    string methods ``format``, ``join``, ``lower``, ``upper``, ``strip``, ``lstrip``, ``rstrip``,
    ``replace``, ``removeprefix``, ``removesuffix``, ``split``.  Everything else is :data:`UNKNOWN`.
    """

    MAX_DEPTH = 12
    MAX_LEN = 20000

    def __init__(self, names: Optional[Dict[str, ast.AST]] = None, *,
                 name_lookup: Optional[Callable[[str], Any]] = None,
                 attr_lookup: Optional[Callable[[str], Any]] = None,
                 env: Optional[Dict[str, str]] = None) -> None:
        self.names = names or {}
        self.name_lookup = name_lookup
        self.attr_lookup = attr_lookup
        self.env = env or {}
        self._active: Set[str] = set()

    def eval(self, node: Optional[ast.AST], _depth: int = 0) -> Any:
        if node is None or _depth > self.MAX_DEPTH:
            return UNKNOWN
        try:
            value = self._eval(node, _depth + 1)
        except (TypeError, ValueError, KeyError, IndexError, AttributeError, ZeroDivisionError, OverflowError,
                RecursionError, MemoryError):
            return UNKNOWN
        if isinstance(value, (str, bytes)) and len(value) > self.MAX_LEN:
            return UNKNOWN
        return value

    def eval_str(self, node: Optional[ast.AST]) -> Optional[str]:
        """The string value of ``node`` or ``None`` (non-strings are not coerced)."""
        value = self.eval(node)
        return value if isinstance(value, str) else None

    # -- dispatch ----------------------------------------------------------------------------
    def _eval(self, node: ast.AST, depth: int) -> Any:
        ev = lambda n: self.eval(n, depth)  # noqa: E731
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.JoinedStr):
            parts: List[str] = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.append(str(part.value))
                elif isinstance(part, ast.FormattedValue):
                    value = ev(part.value)
                    if value is UNKNOWN:
                        return UNKNOWN
                    if part.conversion == ord("r"):
                        value = repr(value)
                    elif part.conversion == ord("s"):
                        value = str(value)
                    elif part.conversion == ord("a"):
                        value = ascii(value)
                    spec = ""
                    if part.format_spec is not None:
                        spec_value = ev(part.format_spec)
                        if not isinstance(spec_value, str):
                            return UNKNOWN
                        spec = spec_value
                    parts.append(format(value, spec))
                else:
                    return UNKNOWN
            return "".join(parts)
        if isinstance(node, ast.BinOp):
            left, right = ev(node.left), ev(node.right)
            if left is UNKNOWN or right is UNKNOWN:
                return UNKNOWN
            if isinstance(node.op, ast.Add):
                if isinstance(left, (str, list, tuple)) and type(left) is type(right):
                    return left + right
                if isinstance(left, (int, float)) and isinstance(right, (int, float)) and not isinstance(left, bool):
                    return left + right
                return UNKNOWN
            if isinstance(node.op, ast.Mod) and isinstance(left, str):
                return left % (tuple(right) if isinstance(right, tuple) else right)
            if isinstance(node.op, ast.Mult):
                if isinstance(left, str) and isinstance(right, int) and 0 <= right <= 64:
                    return left * right
                if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                    return left * right
            return UNKNOWN
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items = []
            for elt in node.elts:
                if isinstance(elt, ast.Starred):
                    inner = ev(elt.value)
                    if not isinstance(inner, (list, tuple, set)):
                        return UNKNOWN
                    items.extend(inner)
                    continue
                value = ev(elt)
                if value is UNKNOWN:
                    return UNKNOWN
                items.append(value)
            if isinstance(node, ast.Tuple):
                return tuple(items)
            if isinstance(node, ast.Set):
                return set(items) if all(isinstance(i, (str, int, float, bool, tuple)) for i in items) else UNKNOWN
            return items
        if isinstance(node, ast.Dict):
            out: Dict[Any, Any] = {}
            for k, v in zip(node.keys, node.values):
                if k is None:
                    inner = ev(v)
                    if not isinstance(inner, dict):
                        return UNKNOWN
                    out.update(inner)
                    continue
                key, value = ev(k), ev(v)
                if key is UNKNOWN or value is UNKNOWN or not isinstance(key, (str, int, float, bool, tuple)):
                    return UNKNOWN
                out[key] = value
            return out
        if isinstance(node, ast.Name):
            return self._eval_name(node.id, depth)
        if isinstance(node, ast.Attribute):
            dotted = dotted_name(node)
            if dotted == "os.sep" or dotted == "os.path.sep":
                return "/"
            if dotted and self.attr_lookup is not None:
                res = self.attr_lookup(dotted)
                if isinstance(res, Known):
                    return res.value
                if isinstance(res, ast.AST):
                    return self._guarded("attr:" + dotted, res, depth)
            return UNKNOWN
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                result: Any = UNKNOWN
                for value_node in node.values:
                    result = ev(value_node)
                    if result is UNKNOWN or result:
                        return result
                return result
            result = UNKNOWN
            for value_node in node.values:
                result = ev(value_node)
                if result is UNKNOWN or not result:
                    return result
            return result
        if isinstance(node, ast.UnaryOp):
            value = ev(node.operand)
            if value is UNKNOWN:
                return UNKNOWN
            if isinstance(node.op, ast.Not):
                return not value
            if isinstance(node.op, ast.USub) and isinstance(value, (int, float)):
                return -value
            return UNKNOWN
        if isinstance(node, ast.IfExp):
            test = ev(node.test)
            if test is UNKNOWN:
                return UNKNOWN
            return ev(node.body if test else node.orelse)
        if isinstance(node, ast.Subscript):
            base = ev(node.value)
            if base is UNKNOWN:
                if (dotted_name(node.value) or "") in ("os.environ", "environ"):
                    key = ev(subscript_slice(node))
                    return self.env[key] if isinstance(key, str) and key in self.env else UNKNOWN
                return UNKNOWN
            index = subscript_slice(node)
            if isinstance(index, ast.Slice):
                lo = ev(index.lower) if index.lower is not None else None
                hi = ev(index.upper) if index.upper is not None else None
                if lo is UNKNOWN or hi is UNKNOWN or index.step is not None:
                    return UNKNOWN
                return base[lo:hi]
            key = ev(index)
            if key is UNKNOWN:
                return UNKNOWN
            return base[key]
        if isinstance(node, ast.Call):
            return self._eval_call(node, depth)
        return UNKNOWN

    def _guarded(self, key: str, node: ast.AST, depth: int) -> Any:
        if key in self._active:
            return UNKNOWN
        self._active.add(key)
        try:
            return self.eval(node, depth)
        finally:
            self._active.discard(key)

    def _eval_name(self, name: str, depth: int) -> Any:
        if name in self.names:
            return self._guarded("name:" + name, self.names[name], depth)
        if self.name_lookup is not None:
            res = self.name_lookup(name)
            if isinstance(res, Known):
                return res.value
            if isinstance(res, ast.AST):
                return self._guarded("name:" + name, res, depth)
        return UNKNOWN

    def _eval_call(self, node: ast.Call, depth: int) -> Any:
        ev = lambda n: self.eval(n, depth)  # noqa: E731
        fname = dotted_name(node.func)
        args = node.args
        if fname in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
            key = ev(args[0]) if args else UNKNOWN
            if key is UNKNOWN:
                return UNKNOWN
            if isinstance(key, str) and key in self.env:
                return self.env[key]
            default_node = args[1] if len(args) > 1 else next((k.value for k in node.keywords if k.arg == "default"), None)
            return ev(default_node) if default_node is not None else None
        if fname in ("os.path.join", "posixpath.join"):
            parts = [ev(a) for a in args]
            if parts and all(isinstance(p, str) for p in parts):
                return posixpath.join(*parts)
            return UNKNOWN
        if fname in ("str", "int", "float", "bool", "len", "repr") and len(args) == 1 and not node.keywords:
            value = ev(args[0])
            if value is UNKNOWN:
                return UNKNOWN
            return {"str": str, "int": int, "float": float, "bool": bool, "len": len, "repr": repr}[fname](value)
        if isinstance(node.func, ast.Attribute):
            owner = ev(node.func.value)
            method = node.func.attr
            if isinstance(owner, str):
                vals = [ev(a) for a in args]
                if any(v is UNKNOWN for v in vals):
                    return UNKNOWN
                kw = {k.arg: ev(k.value) for k in node.keywords if k.arg}
                if any(v is UNKNOWN for v in kw.values()) or len(kw) != len(node.keywords):
                    return UNKNOWN
                if method == "format":
                    return owner.format(*vals, **kw)
                if method in ("lower", "upper", "strip", "lstrip", "rstrip", "replace", "split", "title",
                              "capitalize", "removeprefix", "removesuffix", "startswith", "endswith"):
                    if method in ("removeprefix", "removesuffix"):
                        arg = vals[0]
                        if method == "removeprefix":
                            return owner[len(arg):] if arg and owner.startswith(arg) else owner
                        return owner[:-len(arg)] if arg and owner.endswith(arg) else owner
                    return getattr(owner, method)(*vals)
                if method == "join" and len(vals) == 1 and isinstance(vals[0], (list, tuple)) \
                        and all(isinstance(v, str) for v in vals[0]):
                    return owner.join(vals[0])
            if isinstance(owner, dict) and node.func.attr == "get" and args:
                key = ev(args[0])
                if key is UNKNOWN:
                    return UNKNOWN
                default = ev(args[1]) if len(args) > 1 else None
                return owner.get(key, default)
        return UNKNOWN


class ProjectConsts:
    """:class:`SafeEval` instances per file that also follow ``from m import NAME`` and
    ``import m`` / ``m.NAME`` into other modules of the project (depth- and cycle-limited)."""

    def __init__(self, index: "ModuleIndex", env: Optional[Dict[str, str]] = None) -> None:
        self.index = index
        self.env = env or {}
        self._cache: Dict[str, SafeEval] = {}
        self._building: Set[str] = set()

    def evaluator(self, path: Path) -> SafeEval:
        key = str(path)
        if key in self._cache:
            return self._cache[key]
        tree = parse_python(Path(path))
        names = module_level_assignments(tree) if tree is not None else {}
        imports = self.index.module_imports(Path(path)) if tree is not None else {}

        def name_lookup(name: str) -> Any:
            ref = imports.get(name)
            if ref is None or ref.file is None or ref.name is None or ref.is_module or str(ref.file) == key:
                return None
            if str(ref.file) in self._building:
                return None
            self._building.add(key)
            try:
                value = self.evaluator(ref.file).eval(ast.Name(id=ref.name, ctx=ast.Load()))
            finally:
                self._building.discard(key)
            return Known(value) if value is not UNKNOWN else None

        def attr_lookup(dotted: str) -> Any:
            head, _, rest = dotted.partition(".")
            ref = imports.get(head)
            if ref is None or "." in rest or not rest:
                return None
            target: Optional[Path] = None
            if ref.is_module and ref.file is not None:
                target = ref.file
            if target is None or str(target) in self._building or str(target) == key:
                return None
            self._building.add(key)
            try:
                value = self.evaluator(target).eval(ast.Name(id=rest, ctx=ast.Load()))
            finally:
                self._building.discard(key)
            return Known(value) if value is not UNKNOWN else None

        ev = SafeEval(names=names, name_lookup=name_lookup, attr_lookup=attr_lookup, env=self.env)
        self._cache[key] = ev
        return ev


# --------------------------------------------------------------------------------------------
# 7. Module and import resolution
# --------------------------------------------------------------------------------------------

@dataclass
class ImportRef:
    """What a local name bound by an import statement refers to."""

    module: str                               # absolute dotted module ("pkg.views")
    name: Optional[str] = None                # imported attribute ("bp"), None for ``import pkg.views``
    file: Optional[Path] = None               # the module file inside the project (None for external modules)
    is_module: bool = False                   # the local name *is* the module (``from pkg import views``)
    node_line: int = 0


class ModuleIndex:
    """Resolve dotted module names and import statements to files **inside the project**.

    Search roots (like a ``sys.path`` the sandbox will have): the app directory, the project root and
    ``<root>/src``.  Nothing is imported; only the directory layout is consulted."""

    def __init__(self, project_root: Path, app_dir: str = ".", extra_roots: Sequence[Path] = ()) -> None:
        self.root = Path(project_root).resolve()
        base = safe_join(self.root, app_dir) or self.root
        roots: List[Path] = []
        for r in [base, self.root, self.root / "src", base / "src"] + [Path(p).resolve() for p in extra_roots]:
            if r.is_dir() and r not in roots:
                roots.append(r)
        self.roots = roots
        self._imports: Dict[str, Dict[str, ImportRef]] = {}

    # -- names <-> files -----------------------------------------------------------------------
    def module_name(self, path: Path) -> Optional[str]:
        """Dotted module of ``path`` relative to the most specific root containing it."""
        resolved = Path(path).resolve()
        best: Optional[Tuple[int, str]] = None
        for r in self.roots:
            try:
                rel = resolved.relative_to(r)
            except ValueError:
                continue
            parts = list(rel.with_suffix("").parts)
            if parts and parts[-1] == "__init__":
                parts.pop()
            if not parts:
                continue
            key = (len(r.parts), ".".join(parts))
            if best is None or key[0] > best[0]:
                best = key
        return best[1] if best else None

    def package_of(self, path: Path) -> str:
        """The package a module's relative imports are relative to (``""`` for a top-level script)."""
        name = self.module_name(path)
        if name is None:
            return ""
        if Path(path).name == "__init__.py":
            return name
        return name.rsplit(".", 1)[0] if "." in name else ""

    def file_for_module(self, dotted: str) -> Optional[Path]:
        if not dotted or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$", dotted):
            return None
        rel = dotted.replace(".", "/")
        for r in self.roots:
            for candidate in (r / (rel + ".py"), r / rel / "__init__.py"):
                if candidate.is_file():
                    return candidate
        return None

    def absolute_module(self, importer: Path, module: Optional[str], level: int) -> Optional[str]:
        """Resolve ``from <.>*module import ...`` to an absolute dotted name (``None`` if it escapes)."""
        if level == 0:
            return module
        pkg = self.package_of(importer)
        parts = pkg.split(".") if pkg else []
        up = level - 1
        if up > len(parts):
            return None
        base = parts[:len(parts) - up] if up else parts
        if module:
            base = base + module.split(".")
        return ".".join(base) if base else None

    # -- import statements ---------------------------------------------------------------------
    def resolve_import_from(self, importer: Path, node: ast.ImportFrom) -> List[Tuple[str, ImportRef]]:
        base = self.absolute_module(importer, node.module, node.level)
        out: List[Tuple[str, ImportRef]] = []
        if base is None:
            return out
        base_file = self.file_for_module(base)
        for alias in node.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            sub_file = self.file_for_module(base + "." + alias.name)
            # Prefer a submodule only if the attribute is not defined by the package __init__ itself.
            if sub_file is not None and (base_file is None or not _defines_name(base_file, alias.name)):
                out.append((local, ImportRef(module=base + "." + alias.name, name=None, file=sub_file,
                                             is_module=True, node_line=getattr(node, "lineno", 0))))
            else:
                out.append((local, ImportRef(module=base, name=alias.name, file=base_file, is_module=False,
                                             node_line=getattr(node, "lineno", 0))))
        return out

    def resolve_import(self, importer: Path, node: ast.Import) -> List[Tuple[str, ImportRef]]:
        out: List[Tuple[str, ImportRef]] = []
        for alias in node.names:
            if alias.asname:
                out.append((alias.asname, ImportRef(module=alias.name, file=self.file_for_module(alias.name),
                                                    is_module=True, node_line=getattr(node, "lineno", 0))))
            else:
                top = alias.name.split(".")[0]
                out.append((top, ImportRef(module=top, file=self.file_for_module(top), is_module=True,
                                           node_line=getattr(node, "lineno", 0))))
        return out

    def imports_in(self, importer: Path, statements: Iterable[ast.stmt]) -> Dict[str, ImportRef]:
        """Imports bound by ``statements`` (descending into if/try/with, not into defs/classes)."""
        out: Dict[str, ImportRef] = {}
        stack = list(statements)
        while stack:
            node = stack.pop(0)
            if isinstance(node, ast.Import):
                for local, ref in self.resolve_import(importer, node):
                    out[local] = ref
            elif isinstance(node, ast.ImportFrom):
                for local, ref in self.resolve_import_from(importer, node):
                    out[local] = ref
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                for attr in ("body", "orelse", "finalbody"):
                    stack.extend(getattr(node, attr, []) or [])
                for handler in getattr(node, "handlers", []) or []:
                    stack.extend(handler.body)
        return out

    def module_imports(self, path: Path) -> Dict[str, ImportRef]:
        """Module-level imports of a file (cached)."""
        key = str(path)
        if key not in self._imports:
            tree = parse_python(Path(path))
            self._imports[key] = self.imports_in(Path(path), tree.body) if tree is not None else {}
        return self._imports[key]

    def resolve_dotted(self, imports: Dict[str, ImportRef], dotted: str) -> Optional[Tuple[Optional[Path], Optional[str]]]:
        """Resolve ``mod.sub.name`` through ``imports`` to ``(file, attribute)``: the module file that
        defines ``attribute`` (``None`` file when external).  ``None`` if the head is not imported."""
        parts = dotted.split(".")
        ref = imports.get(parts[0])
        if ref is None:
            return None
        rest = parts[1:]
        if not ref.is_module:
            # ``from m import X`` : ``X.attr...`` stays an attribute path of X
            return (ref.file, ".".join([ref.name or ""] + rest)) if ref.name else None
        module = ref.module
        file = ref.file
        while len(rest) > 1:
            nxt = self.file_for_module(module + "." + rest[0])
            if nxt is None:
                break
            module, file = module + "." + rest[0], nxt
            rest = rest[1:]
        return (file, ".".join(rest)) if rest else (file, None)


def entry_id(candidate: Any) -> str:
    """An entry candidate's id: its module file and attribute (``api/main.py:app``)."""
    return "%s:%s" % (candidate.module.rel, candidate.attr)


def root_id(key: Any) -> str:
    """An application object's id as routes record their root (``root_file|root_scope|root_app``)."""
    return "|".join(str(part) for part in key)


_IDENTIFIER = re.compile(r"^[A-Za-z_]\w*$")


def launcher_import(index: ModuleIndex, module_path: Path, base: Path) -> Tuple[Optional[str], List[str]]:
    """The dotted name a generated launcher in ``base`` imports ``module_path`` by (``None``: by its file) and the
    ``sys.path`` entries it needs, relative to ``base``: the index's roots.  A module that imports relatively is
    imported as part of its package - from the directory as many levels up as its deepest relative import reaches,
    further up while that directory is itself a package - so ``from .. import x`` in ``src/pkg/api/main.py``
    resolves (``pkg.api.main`` from ``src``, not ``main`` from ``src/pkg/api``).  A module of a directory
    that is no package and that imports its sibling files by their bare names (``app/app.py``: ``from sicherheit
    import ...``) is imported by its own name with that directory first on the path (``app`` from ``app``)."""
    paths: List[str] = []
    for r in index.roots:
        try:
            paths.append(posixpath.normpath(Path(os.path.relpath(str(r), str(base))).as_posix()))
        except ValueError:
            continue
    name = index.module_name(module_path)
    tree = parse_python(Path(module_path))
    depth = max([node.level for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level]
                or [0]) if tree is not None else 0
    if depth:
        module = Path(module_path).resolve()
        package_root = module.parent
        for _ in range(depth):
            package_root = package_root.parent
        while (package_root / "__init__.py").is_file() and package_root != index.root:
            package_root = package_root.parent
        if package_root == index.root or index.root in package_root.parents:
            parts = list(module.relative_to(package_root).with_suffix("").parts)
            if parts and parts[-1] == "__init__":
                parts.pop()
            if parts and all(_IDENTIFIER.match(p) for p in parts):
                name = ".".join(parts)
                rel = posixpath.normpath(Path(os.path.relpath(str(package_root), str(base))).as_posix())
                if rel not in paths:
                    paths.insert(0, rel)
    elif tree is not None:
        module = Path(module_path).resolve()
        folder = module.parent
        if (folder != Path(base).resolve() and not (folder / "__init__.py").is_file()
                and _imports_a_sibling(tree, folder, module.stem)):
            # a module whose directory is no package and that imports the other files of that directory by their bare
            # names runs from that directory, as the projects declare (``gunicorn --chdir app app:app``): with the
            # directory on sys.path, ``app.app`` cannot be imported, ``app`` being the module itself there (or the
            # standard library's ``code`` for ``code.api``)
            name = module.stem
            rel = posixpath.normpath(Path(os.path.relpath(str(folder), str(base))).as_posix())
            paths = [rel] + [p for p in paths if p != rel]
    valid = bool(name and all(_IDENTIFIER.match(p) for p in name.split(".")))
    return (name if valid else None), paths


def _imports_a_sibling(tree: ast.AST, folder: Path, own: str) -> bool:
    """Whether ``tree`` imports a module of ``folder`` (a file next to it) by its bare name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            names = [node.module.split(".")[0]]
        else:
            continue
        if any(n != own and (folder / (n + ".py")).is_file() for n in names):
            return True
    return False


def _defines_name(path: Path, name: str) -> bool:
    tree = parse_python(Path(path))
    if tree is None:
        return False
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            return True
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == name:
                    return True
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return True
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) == name:
                    return True
    return False


# --------------------------------------------------------------------------------------------
# 8. ast helpers for decorators, calls, functions
# --------------------------------------------------------------------------------------------

def dotted_name(node: Optional[ast.AST]) -> Optional[str]:
    """``a.b.c`` for a Name/Attribute chain, else ``None`` (calls and subscripts are not names)."""
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def subscript_slice(node: ast.Subscript) -> ast.AST:
    """The index expression of a subscript on every supported Python (3.8 wraps it in ``ast.Index``)."""
    sl = node.slice
    index_cls = getattr(ast, "Index", None)
    if index_cls is not None and isinstance(sl, index_cls):
        return sl.value  # type: ignore[attr-defined]
    return sl


def call_arg(call: ast.Call, index: Optional[int] = None, keyword: Optional[str] = None) -> Optional[ast.expr]:
    """Argument of ``call`` by keyword, else by position (``None`` if absent)."""
    if keyword is not None:
        for kw in call.keywords:
            if kw.arg == keyword:
                return kw.value
    if index is not None and index < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args[:index + 1]):
        return call.args[index]
    return None


def decorator_parts(dec: ast.expr) -> Tuple[Optional[str], Optional[ast.Call]]:
    """``(dotted callee name, Call or None)`` of a decorator: ``@app.route('/x')`` -> ``("app.route", Call)``,
    ``@login_required`` -> ``("login_required", None)``."""
    if isinstance(dec, ast.Call):
        return dotted_name(dec.func), dec
    return dotted_name(dec), None


def node_source(source: str, node: ast.AST) -> str:
    """Original source text of ``node`` (falls back to :func:`ast.unparse`)."""
    segment = ast.get_source_segment(source, node)
    if segment is not None:
        return segment
    try:
        return ast.unparse(node)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return ""


def decorator_texts(source: str, func: Any) -> List[str]:
    """Source text of each decorator of a function/class (single-line, whitespace collapsed)."""
    return [re.sub(r"\s+", " ", node_source(source, d)).strip() for d in getattr(func, "decorator_list", [])]


@dataclass
class FuncInfo:
    """A function or method definition with its qualified name."""

    node: Any                                 # ast.FunctionDef | ast.AsyncFunctionDef
    qualname: str                             # "Class.method", "outer.inner"
    class_name: Optional[str] = None
    parent: Optional[str] = None              # qualname of the enclosing function (closures)

    @property
    def name(self) -> str:
        return self.node.name

    @property
    def line(self) -> int:
        return self.node.lineno

    @property
    def end_line(self) -> int:
        return getattr(self.node, "end_lineno", None) or self.node.lineno


def iter_functions(tree: ast.AST) -> List[FuncInfo]:
    """Every function/method (nested ones too) in source order with its dotted qualname (no ``<locals>``)."""
    out: List[FuncInfo] = []

    def visit(body: Sequence[ast.stmt], prefix: str, cls: Optional[str], parent: Optional[str]) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = prefix + node.name
                out.append(FuncInfo(node=node, qualname=qual, class_name=cls, parent=parent))
                visit(node.body, qual + ".", None, qual)
            elif isinstance(node, ast.ClassDef):
                visit(node.body, prefix + node.name + ".", node.name, parent)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(node, attr, None)
                    if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                        visit(sub, prefix, cls, parent)
                for handler in getattr(node, "handlers", []) or []:
                    visit(handler.body, prefix, cls, parent)

    if isinstance(tree, ast.Module):
        visit(tree.body, "", None, None)
    return out


def literal_str_list(value: Any) -> List[str]:
    """Keep the string items of an evaluated list/tuple/set (``[]`` for anything else)."""
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if isinstance(v, str)]
    return []


def parent_map(tree: ast.AST) -> Dict[int, ast.AST]:
    """``id(child) -> parent`` for every node (used to look at how an expression is consumed)."""
    out: Dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            out[id(child)] = parent
    return out


# --------------------------------------------------------------------------------------------
# 9. Generic request construction
# --------------------------------------------------------------------------------------------

_INT_NAMES = re.compile(r"(^|_)(id|ids|pk|page|limit|offset|count|num|number|size|age|year|index|idx|qty|quantity|"
                        r"port|per_?page|amount|length|width|height|n|skip|take|top|max|min|step)$|^(id|n)\d*$", re.I)
_BOOL_TRUE = re.compile(r"^(is|has|can|enable|enabled|active|confirm|agree|accept|remember|public|force|follow)(_|$)", re.I)
_BOOL_FALSE = re.compile(r"^(debug|verbose|dry_?run|test|testing|admin|delete|drop|reset|overwrite|recursive)$", re.I)
_UUID_BENIGN = "00000000-0000-4000-8000-000000000001"


def benign_json_value(name: str, type_hint: Optional[str] = None, default: Optional[str] = None) -> Any:
    """A harmless, type-appropriate value for a *sibling* input (typed, for JSON bodies)."""
    hint = (type_hint or "").lower()
    low = name.lower().split("/")[-1].split(".")[-1]
    if hint in ("int", "integer"):
        return 1
    if hint in ("float", "number", "double", "decimal"):
        return 1.5
    if hint in ("bool", "boolean"):
        return True
    if hint in ("uuid",):
        return _UUID_BENIGN
    if hint in ("object", "dict", "mapping"):
        return {}
    if hint in ("list", "array", "tuple", "set"):
        return ["sample"]
    if hint in ("str", "string", "text", "path", "slug"):
        return benign_value(name, hint)
    if hint == "file":
        return "sample"
    if _INT_NAMES.search(low):
        return 1
    if _BOOL_FALSE.match(low):
        return False
    if _BOOL_TRUE.match(low):
        return True
    return benign_value(name, hint)


def benign_value(name: str, type_hint: Optional[str] = None, converter: Optional[str] = None) -> str:
    """A harmless text value for a sibling input, from its converter / type hint / name.

    Never contains characters that are special to shells, SQL, HTML or paths."""
    conv = (converter or "").strip().lower()
    hint = (type_hint or "").strip().lower()
    for kind in (conv, hint):
        if kind in ("int", "integer"):
            return "1"
        if kind in ("float", "number", "double", "decimal"):
            return "1.5"
        if kind == "uuid":
            return _UUID_BENIGN
        if kind in ("bool", "boolean"):
            return "true"
        if kind == "slug":
            return "sample-slug"
    if conv.startswith("any(") or conv.startswith("any:"):
        first = re.split(r"[(,:)]", conv)[1:]
        for item in first:
            item = item.strip().strip("\"'")
            if item:
                return item
    if conv.startswith("regex:"):
        pattern = conv[6:]
        if re.fullmatch(r"(\\d|\[0-9\])[+*]?(\{[\d,]+\})?", pattern):
            return "1"
        return "sample"
    low = name.lower().split("/")[-1].split(".")[-1]
    if _INT_NAMES.search(low):
        return "1"
    if "email" in low or low == "mail":
        return "user@example.com"
    if low in ("next", "redirect", "return", "return_to", "return_url", "redirect_to", "redirect_url", "continue"):
        return "/"
    if low in ("url", "uri", "link", "callback", "website", "webhook", "endpoint", "href", "src", "image_url",
               "avatar", "avatar_url", "feed", "feed_url", "target_url"):
        return "https://example.com/"
    if low in ("date", "day", "birthday", "dob", "start_date", "end_date"):
        return "2024-01-01"
    if low in ("time",):
        return "12:00:00"
    if low in ("datetime", "timestamp", "ts"):
        return "2024-01-01T00:00:00"
    if low in ("password", "passwd", "pwd", "pass", "password2", "confirm_password", "new_password"):
        return "Sample-pass-1"
    if low in ("phone", "tel", "mobile"):
        return "5551234567"
    if low in ("lang", "language", "locale"):
        return "en"
    if low in ("sort", "order", "direction", "sort_order"):
        return "asc"
    if low in ("format", "fmt", "output", "type", "kind", "mode"):
        return "json"
    if low in ("zip", "zipcode", "postcode", "postal_code"):
        return "12345"
    if _BOOL_FALSE.match(low):
        return "false"
    if _BOOL_TRUE.match(low):
        return "true"
    return "sample"


@dataclass
class PathParam:
    name: str
    converter: str = "str"                    # str|int|float|path|uuid|slug|any(...)|regex:<pattern>
    token: str = ""                           # the exact text in the template to replace


_ANGLE_PARAM = re.compile(r"(?<!\?P)<(?:(?P<conv>[A-Za-z_][A-Za-z0-9_]*)(?:\((?P<args>[^)]*)\))?:)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)>")
_BRACE_PARAM = re.compile(r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::(?P<conv>(?:[^{}]|\{[^{}]*\})*))?\}")
_REGEX_GROUP = re.compile(r"\(\?P<(?P<name>[A-Za-z_][A-Za-z0-9_]*)>(?P<pat>(?:[^()]|\([^()]*\))*)\)")


def parse_path_params(template: str, syntax: str = "flask") -> List[PathParam]:
    """Path parameters of a route template.

    ``syntax``: ``flask``/``django`` (``<int:id>``, ``<string(length=2):x>``, ``<any(a,b):x>``;
    Django ``re_path`` named groups ``(?P<x>\\d+)`` too), ``starlette`` (``{id}``, ``{id:int}``,
    ``{p:path}``) and ``aiohttp`` (``{id}``, ``{id:\\d+}``)."""
    out: List[PathParam] = []
    if syntax in ("flask", "django"):
        for m in _ANGLE_PARAM.finditer(template):
            conv = m.group("conv") or "str"
            if conv == "any" and m.group("args"):
                conv = "any(%s)" % m.group("args")
            out.append(PathParam(name=m.group("name"), converter=conv, token=m.group(0)))
        if syntax == "django":
            for m in _REGEX_GROUP.finditer(template):
                out.append(PathParam(name=m.group("name"), converter="regex:" + m.group("pat"), token=m.group(0)))
            out.sort(key=lambda p: template.find(p.token))
    else:
        for m in _BRACE_PARAM.finditer(template):
            conv = m.group("conv")
            if syntax == "aiohttp":
                converter = "regex:" + conv if conv else "str"
            else:
                converter = conv or "str"
            out.append(PathParam(name=m.group("name"), converter=converter, token=m.group(0)))
    return out


def path_param_accepts_text(param: PathParam) -> bool:
    """Can an arbitrary string travel in this path parameter (``str``/``path``/``slug``/``any``/free regex)?"""
    conv = param.converter.lower()
    if conv in ("int", "integer", "float", "uuid"):
        return False
    if conv.startswith("regex:"):
        pat = conv[6:]
        return not re.fullmatch(r"(\\d|\[0-9\])[+*]?(\{[\d,]+\})?", pat) and "[0-9]" not in pat and "\\d" not in pat
    return True


def substitute_path_params(template: str, values: Dict[str, str], syntax: str = "flask") -> str:
    """Replace every path parameter of ``template`` with its URL-encoded value from ``values``
    (``/`` is kept literal only for ``path`` converters; missing values get benign ones)."""
    params = parse_path_params(template, syntax)
    out = template
    for param in params:
        raw = values.get(param.name)
        if raw is None:
            raw = benign_value(param.name, None, param.converter)
        safe = "/" if param.converter.lower() == "path" else ""
        out = out.replace(param.token, quote(str(raw), safe=safe), 1)
    return out


def route_pattern(template: str, syntax: str = "flask") -> str:
    """``template`` with every path parameter written ``{name}``: the route as a report names it."""
    out = template
    for param in parse_path_params(template, syntax):
        out = out.replace(param.token, "{%s}" % param.name, 1)
    return out


def choose_method(methods: Sequence[str], variant: str) -> str:
    """The HTTP method to use for ``variant`` among a route's ``methods``: body variants prefer
    POST > PUT > PATCH > DELETE; others prefer GET > POST > ...; falls back to the first method."""
    ms = [m.upper() for m in methods if m.upper() not in ("HEAD", "OPTIONS")] or [m.upper() for m in methods]
    if not ms:
        return "POST" if variant in ("form", "json", "multipart", "body") else "GET"
    order = ("POST", "PUT", "PATCH", "DELETE", "GET") if variant in ("form", "json", "multipart", "body") \
        else ("GET", "POST", "PUT", "PATCH", "DELETE")
    for m in order:
        if m in ms:
            return m
    return ms[0]


BODY_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _set_nested(target: Dict[str, Any], dotted: str, value: Any) -> None:
    parts = [p for p in dotted.split("/") if p]
    cur = target
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1] if parts else dotted] = value


def assemble_request(route: Any, *, tainted_name: str, variant: str, value: str, path_syntax: str,
                     inputs: Optional[Sequence[InputSpec]] = None, tainted_is_filename: bool = False) -> RequestSpec:
    """Build the :class:`RequestSpec` that carries ``value`` in input ``tainted_name`` via ``variant``.

    * method: :func:`choose_method` over ``route.methods``;
    * path: parameters substituted URL-encoded (the tainted one carries ``value`` when
      ``variant == "path"``, every other one a benign converter-appropriate value);
    * siblings (``route.params`` / ``inputs`` other than the tainted one) are filled when required or
      lacking a default, each in its own location; body siblings join the body kind of the request
      (``variant`` if it is a body variant, else the route's ``body_kind``);
    * ``Content-Type`` is set for json/form/raw bodies; multipart boundaries are left to the driver;
    * JSON sibling names containing ``/`` denote nested objects (``user/name`` -> ``{"user": {"name": ..}}``).
    """
    params: List[InputSpec] = list(inputs if inputs is not None else getattr(route, "params", []))
    methods = list(getattr(route, "methods", []) or [])
    method = choose_method(methods, variant)
    path_values: Dict[str, str] = {}
    for p in params:
        if p.location == "path" and p.name != tainted_name:
            path_values[p.name] = benign_value(p.name, p.type_hint, _path_converter(route, p.name, p.type_hint))
    if variant == "path":
        path_values[tainted_name] = value
    path = substitute_path_params(route.path, path_values, path_syntax)

    body_kind = variant if variant in ("json", "form", "multipart") else (getattr(route, "body_kind", None) or "none")
    if body_kind not in ("json", "form", "multipart", "raw"):
        body_kind = "none"
    has_file_sibling = any(p.location == "file" and p.name != tainted_name for p in params)
    if body_kind in ("none", "form") and has_file_sibling and variant not in ("json",):
        body_kind = "multipart"

    query: Dict[str, List[str]] = {}
    headers: Dict[str, str] = {}
    cookies: Dict[str, str] = {}
    form: Dict[str, List[str]] = {}
    json_body: Dict[str, Any] = {}
    files: Dict[str, Dict[str, str]] = {}

    def needs_value(p: InputSpec) -> bool:
        return p.required is True or p.default is None

    choices: Dict[str, str] = dict((getattr(route, "extras", None) or {}).get("choices") or {})

    for p in params:
        if p.name == tainted_name and p.location == _location_of_variant(variant):
            continue
        if p.role == "tainted":
            continue
        if p.location in ("path",):
            continue
        if not needs_value(p):
            continue
        if p.name == tainted_name and variant != "path":
            # the same name read from another location: the tainted location (variant) already has it
            continue
        chosen = choices.get(p.name)
        text = chosen if chosen is not None else benign_value(p.name, p.type_hint)
        if p.location == "query":
            query.setdefault(p.name, [text])
        elif p.location == "header":
            headers.setdefault(p.name, text)
        elif p.location == "cookie":
            cookies.setdefault(p.name, text)
        elif p.location == "file":
            files.setdefault(p.name, {"filename": "sample.txt", "content": "sample", "content_type": "text/plain"})
        elif p.location in ("form", "json", "body"):
            kind = body_kind
            if kind == "json" or (kind == "none" and p.location == "json") or (kind == "raw" and p.location == "json"):
                _set_nested(json_body, p.name, chosen if chosen is not None else benign_json_value(p.name, p.type_hint))
            elif kind in ("form", "multipart"):
                form.setdefault(p.name, [text])
            elif p.location == "form":
                form.setdefault(p.name, [text])

    if variant == "query":
        query[tainted_name] = [value]
    elif variant == "header":
        headers[tainted_name] = value
    elif variant == "cookie":
        cookies[tainted_name] = value
    elif variant == "form":
        form[tainted_name] = [value]
    elif variant == "json":
        _set_nested(json_body, tainted_name, value)
    elif variant == "multipart":
        if tainted_is_filename:
            files[tainted_name] = {"filename": value, "content": "sample", "content_type": "text/plain"}
        elif _is_file_input(params, tainted_name):
            files[tainted_name] = {"filename": "sample.txt", "content": value, "content_type": "text/plain"}
        else:
            form[tainted_name] = [value]

    spec = RequestSpec(method=method, path=path, query=query, headers=headers, cookies=cookies,
                       encoding=variant if variant in ("query", "form", "json", "multipart", "path", "header",
                                                       "cookie", "body") else "query",
                       route=route_pattern(route.path, path_syntax))
    if variant == "body":
        spec.body = value
        headers.setdefault("Content-Type", "text/plain")
    elif variant == "json" or (body_kind == "json" and method in BODY_METHODS):
        spec.json = json_body
        headers.setdefault("Content-Type", "application/json")
    elif variant == "multipart" or files or (body_kind == "multipart" and method in BODY_METHODS):
        spec.files = files
        spec.form = form or None
    elif form or variant == "form":
        spec.form = form
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    return spec


def _is_file_input(params: Sequence[InputSpec], name: str) -> bool:
    return any(p.name == name and p.location == "file" for p in params)


def _location_of_variant(variant: str) -> str:
    return {"multipart": "form", "body": "body"}.get(variant, variant)


def _path_converter(route: Any, name: str, type_hint: Optional[str]) -> Optional[str]:
    extras = getattr(route, "extras", {}) or {}
    return (extras.get("path_converters") or {}).get(name) or type_hint
