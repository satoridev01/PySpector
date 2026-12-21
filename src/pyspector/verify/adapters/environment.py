"""The runtime a project declares for one application, read from its own files (nothing is executed).

Projects write down the environment they run in, and keep changing it as they evolve: the image their
container definition starts ``FROM``, the interpreter their version files select, the versions their CI sets
up, the range their packaging metadata accepts.  The sandbox builds on what the project declares instead of
choosing an interpreter itself.

Declarations, in the order they are used (the first usable one is *the* runtime; the following ones are the
*alternatives* tried when the project's dependencies do not install on it):

1. ``container`` - the application's own container definition: the ``Dockerfile`` of its directory, or the
   Dockerfile of a Compose service whose build context is that directory.  The final stage's base image is
   the runtime (stage aliases and ``ARG`` defaults resolved).
2. ``version-file`` - ``.python-version``, ``runtime.txt``, ``.tool-versions``, Pipfile ``[requires]`` and
   ``Pipfile.lock``, from the application directory up to the repository root, nearest first.
3. ``ci`` - the versions the GitHub Actions workflows set up (``actions/setup-python``, matrices expanded),
   newest first.
4. ``enclosing-container`` - the Dockerfile of an enclosing directory (possibly another application's).

An Odoo source tree (``odoo/release.py`` and ``odoo-bin``) declares its series in its release file
(``version_info``): its runtime is Odoo's official image of that series (``odoo:20.0``), which ships the series'
dependencies, after the application's own container definition and instead of any Python image (``odoo-release``).
A repository of Odoo addons declares it in its manifests' ``version`` (``19.0.1.2.2``): the official image of that
series serves them (``odoo-manifest``).

A *range* (``requires-python`` / ``python_requires`` / poetry's ``python``) never chooses: with no pin the single
:data:`~pyspector.verify.sandbox.image.DEFAULT_PYTHON` image is used, unless the range excludes it - then the
series is the one the range allows nearest the default, read from the range's own bounds.  A pin outside the range is still used as written (noted), with the
range's series as a further alternative.

A declared image is used verbatim, whatever it is (digest included), with the system packages its own definition
installs (``apk add`` / ``apt-get install``, installed with that same tool); when it is not an official Debian
``python`` image, the official image of the Python it names follows it as an alternative.  A declared interpreter
older than the sandbox probe runs on (:data:`PROBE_MIN_PYTHON`) is skipped with the reason.  Every value carries
its provenance (``path:line``) for the evidence.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pyspector.verify.adapters import common as C
from pyspector.verify.adapters.depinfer import UNINFERRED_LAUNCH_ATTR
from pyspector.verify.sandbox.base import SYSTEM_PACKAGE_NAME
from pyspector.verify.sandbox.image import DEFAULT_PYTHON

#: Oldest interpreter the injected probe runtime supports (``verify/instrument/_probe_runtime.py``).
PROBE_MIN_PYTHON = (3, 8)

CONTAINER, VERSION_FILE, CI, ENCLOSING, RANGE, DEFAULT, ODOO_RELEASE, ODOO_MANIFEST = (
    "container", "version-file", "ci", "enclosing-container", "range", "default", "odoo-release", "odoo-manifest")
#: The repository of Odoo's official images (one tag per series).
ODOO_IMAGE = "odoo"


@dataclass(frozen=True)
class Declaration:
    kind: str           # one of the kinds above
    value: str          # as written: an image reference, a version, a specifier
    source: str         # "path:line" relative to the repository root ("" for the default)


@dataclass(frozen=True)
class Runtime:
    """One buildable runtime: the base image the sandbox builds on and the interpreter series it provides."""

    image: str
    python: str         # "3.8"; "" when the image does not say (``python:slim``, ``debian:bookworm-slim``)
    declared: Declaration
    note: str = ""
    packages: Tuple[str, ...] = ()      # the system packages the image's own definition installs
    package_tool: str = ""              # with which tool ("apk" / "apt-get")

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"image": self.image, "python": self.python, "kind": self.declared.kind,
                               "declared": self.declared.value, "source": self.declared.source}
        if self.note:
            out["note"] = self.note
        if self.packages:
            out["packages"] = list(self.packages)
            out["package_tool"] = self.package_tool
        return out


@dataclass
class DeclaredEnvironment:
    app_dir: str
    runtimes: List[Runtime]
    ranges: List[Declaration] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)       # declarations the sandbox cannot use, with the reason
    notes: List[str] = field(default_factory=list)         # how the declarations were reconciled
    env: Dict[str, str] = field(default_factory=dict)      # ENV of the runtime's own container definition
    volumes: List[str] = field(default_factory=list)       # its VOLUME directories (where the image writes)
    env_source: str = ""                                    # that container definition (``path:line``)

    @property
    def runtime(self) -> Runtime:
        return self.runtimes[0]

    @property
    def alternatives(self) -> List[Runtime]:
        return self.runtimes[1:]

    def describe(self) -> str:
        rt = self.runtime
        where = (" declared by %s" % rt.declared.source) if rt.declared.source else ""
        return "runtime: %s (%s%s)%s" % (rt.image, rt.declared.kind, where, ("; " + rt.note) if rt.note else "")

    def to_dict(self) -> Dict[str, Any]:
        return {"app_dir": self.app_dir, "runtime": self.runtime.to_dict(),
                "alternatives": [r.to_dict() for r in self.alternatives],
                "ranges": [{"value": d.value, "source": d.source} for d in self.ranges],
                "skipped": list(self.skipped), "notes": list(self.notes)}


# --------------------------------------------------------------------------------------------
# series and images
# --------------------------------------------------------------------------------------------

def _series_tuple(series: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", series)[:2])


def _series_of(text: str) -> Optional[str]:
    """The ``major.minor`` series a version text names (``3.8.18``, ``python-3.8``, ``cpython-3.8.1`` -> ``3.8``);
    ``None`` when it names none."""
    m = re.search(r"(?<![\d.])(\d+)\.(\d+)(?:\.\d+)?(?![\d])", text)
    return "%s.%s" % (m.group(1), m.group(2)) if m else None


def _probe_supports(series: str) -> bool:
    numbers = _series_tuple(series)
    if not numbers:
        return True                      # the image does not say (``python:slim``): nothing to refuse
    if len(numbers) == 1:
        return numbers[0] >= PROBE_MIN_PYTHON[0]
    return numbers >= PROBE_MIN_PYTHON


def _too_old(what: str, series: str, source: str) -> str:
    return "%s (%s): Python %s is older than the sandbox probe supports (%d.%d)" % (
        what, source, series, PROBE_MIN_PYTHON[0], PROBE_MIN_PYTHON[1])


_OFFICIAL_PYTHON = re.compile(r"^(?:docker\.io/)?(?:library/)?python(?::(?P<tag>[A-Za-z0-9_.-]+))?"
                              r"(?:@sha256:[0-9a-f]{64})?$", re.I)


def official_image(series: str) -> str:
    return "python:%s-slim" % series


def image_series(image: str) -> str:
    """The Python series an image reference names (``python:3.12-alpine`` -> ``3.12``, ``ghcr.io/astral-sh/uv:
    python3.12-bookworm-slim`` -> ``3.12``, ``python:3`` -> ``3``); ``""`` when it names none."""
    m = _OFFICIAL_PYTHON.match(image)
    if m:
        tag = m.group("tag") or ""
        major_only = re.match(r"^(\d+)(?:$|-)", tag)
        return _series_of(tag) or (major_only.group(1) if major_only else "")
    series = None
    if re.search(r"python", image, re.I):
        series = _series_of(re.sub(r"^.*?python[-_:]?", "", image, flags=re.I))
    if series is None:
        compact = re.search(r"(?:python|py)(\d)(\d{1,2})(?!\d)", image, re.I)
        series = "%s.%s" % (compact.group(1), compact.group(2)) if compact else None
    return series or ""


def runtime_for_image(image: str, declared: Declaration, packages: Tuple[str, Sequence[str]] = ("", ())
                      ) -> Tuple[Optional[Runtime], Optional[str]]:
    """The runtime a declared base image gives the sandbox - that image, whatever it is, with the system packages
    its definition installs (``packages``: tool and names) - or ``(None, reason)``."""
    image = image.strip()
    if image.lower() == "scratch":
        return None, "%s (%s): the empty image has no interpreter to build on" % (image, declared.source)
    series = image_series(image)
    if not _probe_supports(series):
        return None, _too_old(image, series, declared.source)
    tool, names = packages
    return Runtime(image=image, python=series, declared=declared, packages=tuple(names),
                   package_tool=tool if names else ""), None


def _official_follows(runtime: Runtime) -> bool:
    """Whether the official image of the declared series follows a declared image as its alternative: the image is not
    an official Debian ``python`` one (another distribution, another vendor's image)."""
    m = _OFFICIAL_PYTHON.match(runtime.image)
    return bool(runtime.python) and not (m and "alpine" not in (m.group("tag") or "").lower())


def runtime_for_series(series: Optional[str], declared: Declaration) -> Tuple[Optional[Runtime], Optional[str]]:
    if not series:
        return None, "%r (%s): not a Python version" % (declared.value, declared.source)
    if not _probe_supports(series):
        return None, _too_old("Python %s" % declared.value, series, declared.source)
    return Runtime(image=official_image(series), python=series, declared=declared), None


def series_from_range(spec: str, near: str = DEFAULT_PYTHON) -> Optional[str]:
    """The series ``spec`` allows that is nearest ``near`` (the default), among the series the range's own bounds
    name and their neighbours: ``<3.10`` -> ``3.9``, ``>=3.13`` -> ``3.13``, ``==3.9.*`` -> ``3.9``.  It is
    derived from the declaration itself; no list of versions is consulted.  ``None`` when nothing fits."""
    found: List[Tuple[int, int]] = []
    for major, minor in re.findall(r"(\d+)\.(\d+)", spec or ""):
        M, m = int(major), int(minor)
        for candidate in ((M, m), (M, m + 1), (M, m - 1)):
            if candidate[1] >= 0 and candidate not in found:
                found.append(candidate)
    allowed = [c for c in found if C.series_satisfies("%d.%d" % c, spec)]
    if not allowed:
        return None
    target = (_series_tuple(near) + (0, 0))[:2]
    best = min(allowed, key=lambda c: (abs(c[0] - target[0]), abs(c[1] - target[1]), -c[1]))
    return "%d.%d" % best


# --------------------------------------------------------------------------------------------
# readers (each returns declarations in its own precedence order)
# --------------------------------------------------------------------------------------------

def _chain(root: Path, app_dir: str) -> List[Path]:
    """The application directory, then each enclosing directory up to the repository root."""
    start = C.safe_join(root, app_dir) or root
    dirs: List[Path] = []
    current = start
    while True:
        dirs.append(current)
        if current == root or root not in current.parents:
            break
        current = current.parent
    if root not in dirs:
        dirs.append(root)
    return dirs


def _rel(path: Path, root: Path) -> str:
    return C.rel_posix(path, root)


def _first_line(text: str, needle: str) -> int:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return 1


#: The package installs a container definition's ``RUN`` lines make, as they call them, and the tool the sandbox runs
#: for each (``apt install`` is apt-get's interactive front end).
_PACKAGE_INSTALLS = {("apk", "add"): "apk", ("apt-get", "install"): "apt-get", ("apt", "install"): "apt-get"}
#: Their options that take a value (``apk add --no-cache --virtual .git git``).
_VALUED_OPTIONS = ("--virtual",)
_SHELL_SEPARATORS = {"&&", "||", ";", "|", "(", ")", "{", "}"}
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def installed_packages(command: str) -> Tuple[str, List[str]]:
    """``(tool, names)`` of the system packages a shell-form ``RUN`` command installs: every ``apk add`` /
    ``apt-get install`` / ``apt install`` in it, past ``DEBIAN_FRONTEND=noninteractive``-style prefixes and
    options.  A version constraint is dropped (``openssl=3.5.10-1~deb13u1``, ``zlib>=1.4-r0``: an archive keeps
    only its current versions), an ``--only-upgrade`` install adds nothing, and a word that is not a package name
    (``$PACKAGES``) is skipped.  ``("", [])`` when it installs none."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return "", []
    segments: List[List[str]] = [[]]
    for token in tokens:
        if token in _SHELL_SEPARATORS:
            segments.append([])
        else:
            segments[-1].append(token)
    tool, names = "", []
    for words in segments:
        while words and _ASSIGNMENT.match(words[0]):
            words = words[1:]
        found = _PACKAGE_INSTALLS.get(tuple(words[:2])) if len(words) >= 2 else None
        if found is None or "--only-upgrade" in words or tool not in ("", found):
            continue
        index = 2
        while index < len(words):
            word = words[index]
            index += 2 if word in _VALUED_OPTIONS else 1
            if word.startswith("-"):
                continue
            name = re.split(r"[=<>~]", word, 1)[0]
            if SYSTEM_PACKAGE_NAME.match(name) and name not in names:
                tool = found
                names.append(name)
    return tool, names


def dockerfile_runtime(path: Path) -> Optional[Tuple[str, int, Dict[str, str], List[str], Tuple[str, List[str]]]]:
    """``(image, line, env, volumes, packages)`` of the stage a Dockerfile runs: the last ``FROM`` with stage aliases
    and ``ARG`` defaults resolved (``None`` when unreadable or unresolved); ``env`` is that stage chain's ``ENV``,
    ``volumes`` the stage's ``VOLUME`` directories and ``packages`` the ``(tool, names)`` of the system packages its
    ``RUN`` lines install, the stages it builds on included."""
    text = C.read_text(path)
    if text is None:
        return None
    args: Dict[str, str] = {}
    stages: Dict[str, Tuple[str, int]] = {}
    stage_packages: Dict[str, Tuple[List[str], List[str]]] = {}     # alias -> ([tool], names) of that stage
    current: Tuple[List[str], List[str]] = ([""], [])
    last: Optional[Tuple[str, int]] = None
    logical: List[Tuple[int, str]] = []
    buf, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("#") or (not buf and not stripped):
            continue                     # a comment line, also inside a continued instruction (Docker drops it)
        if not buf:
            start = number
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        logical.append((start, buf + stripped))
        buf = ""
    for number, line in logical:
        instr, _, rest = line.partition(" ")
        instr = instr.upper()
        if instr == "ARG":
            name, sep, value = rest.strip().partition("=")
            if sep:
                args.setdefault(name.strip(), value.strip().strip("\"'"))
        elif instr == "FROM":
            words = [w for w in rest.split() if not w.startswith("--")]
            if not words:
                continue
            image = re.sub(r"\$\{?(\w+)\}?", lambda mm: args.get(mm.group(1), mm.group(0)), words[0])
            alias = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else None
            resolved = stages.get(image.lower(), (image, number))
            parent = stage_packages.get(image.lower())       # FROM <stage>: what that stage installed is there too
            current = (list(parent[0]), list(parent[1])) if parent else ([""], [])
            if alias:
                stages[alias] = resolved
                stage_packages[alias] = current
            last = resolved
        elif instr == "RUN" and last is not None:
            command = re.sub(r"^(?:--\S+\s+)*", "", rest.strip())       # RUN --mount=... flags
            tool, names = installed_packages(command)
            if names and current[0][0] in ("", tool):
                current[0][0] = tool
                current[1].extend(n for n in names if n not in current[1])
    if last is None or "$" in last[0]:
        return None
    packages = (current[0][0], list(current[1])) if current[1] else ("", [])
    info = C.parse_dockerfile(path)
    if info is None:
        return last[0], last[1], {}, [], packages
    return last[0], last[1], dict(info.env), list(info.volumes), packages


def _container_declarations(root: Path, app_dir: str, enclosing: bool
                            ) -> List[Tuple[Declaration, Dict[str, str], List[str], Tuple[str, List[str]]]]:
    """The application's own container definitions (``enclosing=False``) or those of enclosing directories, with
    their ``ENV``, ``VOLUME`` directories and the system packages they install."""
    chain = _chain(root, app_dir)
    out: List[Tuple[Declaration, Dict[str, str], List[str], Tuple[str, List[str]]]] = []
    seen: List[Path] = []
    own = chain[0]

    def add(dockerfile: Path, kind: str) -> None:
        if dockerfile in seen:
            return
        seen.append(dockerfile)
        found = dockerfile_runtime(dockerfile)
        if found is not None:
            image, line, env, volumes, packages = found
            out.append((Declaration(kind, image, "%s:%d" % (_rel(dockerfile, root), line)), env, volumes, packages))

    if not enclosing:
        add(own / "Dockerfile", CONTAINER)
        for directory in chain:
            for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                for dockerfile in _compose_dockerfiles_for(directory / name, own, root):
                    add(dockerfile, CONTAINER)
        return out
    for directory in chain[1:]:
        add(directory / "Dockerfile", ENCLOSING)
    return out


def _compose_dockerfiles_for(compose: Path, app: Path, root: Path) -> List[Path]:
    """Dockerfiles of the Compose services whose build context is ``app``."""
    text = C.read_text(compose)
    if text is None:
        return []
    try:
        import yaml

        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001 - malformed yaml declares nothing
        return []
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return []
    found: List[Path] = []
    for name in sorted(services, key=str):
        service = services[name]
        build = service.get("build") if isinstance(service, dict) else None
        if isinstance(build, str):
            context, dockerfile = build, "Dockerfile"
        elif isinstance(build, dict):
            context, dockerfile = str(build.get("context") or "."), str(build.get("dockerfile") or "Dockerfile")
        else:
            continue
        if "://" in context:
            continue
        try:
            directory = (compose.parent / context).resolve()
        except OSError:
            continue
        if directory != app.resolve() or (root != directory and root not in directory.parents):
            continue
        path = (directory / dockerfile).resolve()
        if root in path.parents and path.is_file():
            found.append(path)
    return found


def _service_context(service: Any, compose: Path) -> Optional[Path]:
    build = service.get("build") if isinstance(service, dict) else None
    context = build if isinstance(build, str) else (str(build.get("context") or ".") if isinstance(build, dict) else None)
    if context is None or "://" in context:
        return None
    try:
        return (compose.parent / context).resolve()
    except OSError:
        return None


def _shell_text(command: Any) -> Optional[str]:
    """A Compose ``command`` as shell text (``[sh, -c, "a && b"]`` -> ``a && b``)."""
    import shlex

    if isinstance(command, str):
        return command.strip() or None
    if isinstance(command, list) and command and all(isinstance(c, (str, int, float)) for c in command):
        words = [str(c) for c in command]
        if len(words) == 3 and words[0] in ("sh", "bash", "/bin/sh", "/bin/bash") and words[1] == "-c":
            return words[2].strip() or None
        return " ".join(shlex.quote(w) for w in words)
    return None


def declared_init_commands(project_root: Path, app_dir: str = ".") -> List[Tuple[str, str]]:
    """``(shell command, source)`` of the one-shot services the app's Compose service waits for
    (``depends_on: {migrate: {condition: service_completed_successfully}}``) when they run from the app's own build:
    the migrations and seeding the project runs before its server, in that order."""
    root = Path(project_root).resolve()
    app = (root / app_dir).resolve() if app_dir not in ("", ".") else root
    found: List[Tuple[str, str]] = []
    for directory in _chain(root, app_dir):
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            compose = directory / name
            text = C.read_text(compose)
            if text is None:
                continue
            try:
                import yaml

                data = yaml.safe_load(text)
            except Exception:  # noqa: BLE001 - malformed yaml declares nothing
                continue
            services = data.get("services") if isinstance(data, dict) else None
            if not isinstance(services, dict):
                continue
            for service_name in sorted(services, key=str):
                service = services[service_name]
                if not isinstance(service, dict) or _service_context(service, compose) != app:
                    continue
                depends = service.get("depends_on")
                if not isinstance(depends, dict):
                    continue
                for init_name, rule in depends.items():
                    init = services.get(init_name)
                    if not (isinstance(rule, dict) and rule.get("condition") == "service_completed_successfully"
                            and isinstance(init, dict) and _service_context(init, compose) == app):
                        continue
                    text_command = _shell_text(init.get("command"))
                    source = "%s:%s" % (_rel(compose, root), init_name)
                    if text_command and all(src != source for _cmd, src in found):
                        found.append((text_command, source))
            if found:
                return found
    return found


def declared_migrations(project_root: Path, app_dir: str = ".") -> List[Tuple[str, str]]:
    """``(shell command, source)`` of the database migrations the project declares with Alembic: the nearest
    ``alembic.ini`` from the app directory up to the repository root, upgraded to ``head`` from its own directory as
    the projects do in their entrypoints, Compose commands and Makefiles (an entrypoint.sh, a docker-compose.yml) -
    so the tables the app's models need exist when it answers (sign-ups of run43-30d's apps answered 500 for
    ``relation "users" does not exist``)."""
    import os

    root = Path(project_root).resolve()
    app = (root / app_dir).resolve() if app_dir not in ("", ".") else root
    for directory in _chain(root, app_dir):
        ini = directory / "alembic.ini"
        if ini.is_file():
            rel = os.path.relpath(str(directory), str(app)).replace(os.sep, "/")
            prefix = "" if rel == "." else "cd %s && " % shlex.quote(rel)
            return [("%salembic upgrade head" % prefix, _rel(ini, root))]
    return []


#: a ``__main__`` block that starts a server: the module is the app, not a script to run before it
_SERVES = re.compile(r"\buvicorn\b|\bapp\.run\(|run_app\(")


def declared_seed_scripts(project_root: Path, app_dir: str, settings: Sequence[str]) -> List[Tuple[str, str]]:
    """``(shell command, source)`` of the scripts of the app's directory that create the account the sandbox seeds:
    a module with a ``__main__`` block that reads one of ``settings`` (the seeded account's identity and password,
    ``verify.seed_accounts``) - an ``init_db.py`` (``init_db()`` reads ``ADMIN_USERNAME`` and ``ADMIN_PASSWORD``),
    an ``auth/seed_admin.py`` (its ``__main__`` block reads ``ADMIN_EMAIL`` and ``ADMIN_PASSWORD``).  The
    application has no such account until the project runs them, so every login the sandbox attempted answered
    401.  Run as modules from the app's directory, bounded in time; a module whose ``__main__`` starts a server is
    the app itself and is left out."""
    import os

    from pyspector._ast_encode import parse_source

    wanted = [s for s in settings if s]
    if not wanted:
        return []
    root = Path(project_root).resolve()
    base = (root / app_dir).resolve() if app_dir not in ("", ".") else root
    if not base.is_dir():
        return []
    reads = re.compile(r"""['"](%s)['"]""" % "|".join(re.escape(s) for s in wanted))
    found: List[Tuple[str, str]] = []
    # the app's directory, then the top-level scripts of each enclosing directory up to the root (an init_db.py at
    # the repository root imports backend.app.db)
    candidates: List[Tuple[Path, Path]] = [(path, base) for path in C.iter_python_files(base, limit=400)]
    for directory in _chain(root, app_dir)[1:]:
        candidates.extend((path, directory) for path in sorted(directory.glob("*.py")))
    for path, home in candidates:
        rel = path.relative_to(home).with_suffix("")
        if re.search(r"(?:^|/)(?:tests?|migrations|alembic)(?:/|$)", rel.as_posix()):
            continue
        text = C.read_text(path) or ""
        if "__main__" not in text or not reads.search(text):
            continue
        try:
            tree = parse_source(text)
        except (SyntaxError, ValueError):
            continue
        mains = [n for n in tree.body if isinstance(n, ast.If) and "__main__" in (ast.get_source_segment(text, n.test)
                                                                                 or "")]
        if not mains or any(_SERVES.search(ast.get_source_segment(text, n) or "") for n in mains):
            continue
        parts = list(rel.parts)
        if not parts or not all(p.isidentifier() for p in parts):
            continue
        module = ".".join(parts)
        # from the app's own working directory, the enclosing directory on the path: a relative database path
        # (./notes.db) names the file the app opens, not one beside the script
        up = os.path.relpath(str(home), str(base)).replace(os.sep, "/")
        prefix = "" if up == "." else "PYTHONPATH=%s:$PYTHONPATH " % shlex.quote(up)
        found.append(("%stimeout 120 python -m %s" % (prefix, shlex.quote(module)), _rel(path, root)))
    return found[:2]


def apply_declared_init(app: Any, project_root: Path) -> List[str]:
    """Run the project's declared one-shot init services (``declared_init_commands``), else the Alembic migrations it
    declares (``declared_migrations``), in the app's container right before its server: ``sh -c "<init>; exec
    <server>"``.  A failing init does not keep the server from starting."""
    import shlex

    try:
        app_dir = getattr(app, "app_dir", ".") or "."
        commands = (declared_init_commands(Path(project_root), app_dir)
                    or declared_migrations(Path(project_root), app_dir))
        # the account the sandbox seeds exists once the project's own seeding script ran (after the migrations)
        commands = list(commands) + declared_seed_scripts(Path(project_root), app_dir,
                                                          list(getattr(app, "seeded_settings", None) or []))
    except Exception:  # noqa: BLE001 - reading declarations must never block verification
        return []
    if not commands:
        return []
    launches = [getattr(app, "launch", None)] + list(getattr(app, "alt_launches", []) or [])
    for launch in launches:
        command = list(getattr(launch, "command", None) or [])
        if not command or command[:2] == ["sh", "-c"]:
            continue
        chained = "; ".join("(%s)" % text for text, _source in commands)
        launch.command = ["sh", "-c", "%s; exec %s" % (chained, " ".join(shlex.quote(c) for c in command))]
        launch.health_timeout_s = int(getattr(launch, "health_timeout_s", 60) or 60) + 120
    sources = [source for _text, source in commands]
    notes = getattr(app, "notes", None)
    if isinstance(notes, list):
        notes.append("launch: runs the project's init step%s %s before the server" % (
            "s" if len(sources) > 1 else "", ", ".join(sources)))
    return sources


def odoo_series(root: Path) -> Optional[Tuple[str, int]]:
    """``(series, line)`` an Odoo source tree at ``root`` declares in ``odoo/release.py`` (``version_info = (20, 0,
    ...)`` -> ``20.0``; ``('saas~18', 3, ...)`` -> ``saas~18.3``), or ``None`` when ``root`` is no Odoo tree (it needs
    ``odoo-bin`` beside the release file) or the file names no series."""
    release = root / "odoo" / "release.py"
    if not (release.is_file() and (root / "odoo-bin").is_file()):
        return None
    text = C.read_text(release)
    if not text:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "version_info"
                                                     for t in node.targets)):
            continue
        if not isinstance(node.value, ast.Tuple) or len(node.value.elts) < 2:
            return None
        parts = []
        for element in node.value.elts[:2]:
            if isinstance(element, ast.Constant) and isinstance(element.value, (int, str)) \
                    and not isinstance(element.value, bool):
                parts.append(str(element.value))
            else:
                return None
        series = ".".join(parts)
        return (series, node.lineno) if re.match(r"^[A-Za-z0-9~_-]+\.[0-9]+$", series) else None
    return None


def _odoo_declaration(root: Path, app_dir: str, entry: Optional[str] = None) -> Optional[Declaration]:
    """The official Odoo image of the series the tree at ``app_dir`` declares (``odoo-release``), or the one the
    manifests of a repository of addons declare (``odoo-manifest``): the entry addon's own (the addons of one branch
    may declare different series), else the one all its installable addons declare."""
    base = C.safe_join(root, app_dir) or root
    found = odoo_series(base)
    if found is None:
        from pyspector.verify.adapters.odoo import MANIFEST, default_entry, scan_tree

        tree = scan_tree(base)
        if tree is None or tree.kind != "addons":
            return None
        own = tree.addons.get(entry or default_entry(tree))
        if own is not None and own.series:
            addon = own
        elif tree.series:
            addon = next(a for _n, a in sorted(tree.addons.items()) if a.installable and a.series == tree.series)
        else:
            return None
        declared_by = (base / addon.series_source if addon.series_source else base / addon.path / MANIFEST)
        return Declaration(ODOO_MANIFEST, "%s:%s" % (ODOO_IMAGE, addon.series),
                           "%s:%d" % (_rel(declared_by, root), addon.version_line or 1))
    series, line = found
    return Declaration(ODOO_RELEASE, "%s:%s" % (ODOO_IMAGE, series), "%s:%d" % (_rel(base / "odoo" / "release.py", root),
                                                                           line))


def _version_file_declarations(root: Path, app_dir: str) -> List[Declaration]:
    out: List[Declaration] = []
    for directory in _chain(root, app_dir):
        text = C.read_text(directory / ".python-version")
        if text:
            for number, line in enumerate(text.splitlines(), 1):
                series = _series_of(line.strip()) if not line.strip().startswith("#") else None
                if series:
                    out.append(Declaration(VERSION_FILE, line.strip(),
                                           "%s:%d" % (_rel(directory / ".python-version", root), number)))
                    break
        text = C.read_text(directory / "runtime.txt")
        if text:
            m = re.search(r"python-(\d+\.\d+(?:\.\d+)?)", text.lower())
            if m:
                out.append(Declaration(VERSION_FILE, m.group(0),
                                       "%s:%d" % (_rel(directory / "runtime.txt", root), _first_line(text.lower(), m.group(0)))))
        text = C.read_text(directory / ".tool-versions")
        if text:
            for number, line in enumerate(text.splitlines(), 1):
                words = line.split("#", 1)[0].split()
                if len(words) >= 2 and words[0] == "python" and _series_of(words[1]):
                    out.append(Declaration(VERSION_FILE, words[1],
                                           "%s:%d" % (_rel(directory / ".tool-versions", root), number)))
                    break
        pipfile = directory / "Pipfile"
        if pipfile.is_file():
            requires = C._toml_load(pipfile).get("requires")
            if isinstance(requires, dict):
                value = requires.get("python_full_version") or requires.get("python_version")
                if value and _series_of(str(value) + (".0" if str(value).count(".") == 0 else "")):
                    text = C.read_text(pipfile) or ""
                    out.append(Declaration(VERSION_FILE, str(value),
                                           "%s:%d" % (_rel(pipfile, root), _first_line(text, "python_"))))
        lock = directory / "Pipfile.lock"
        text = C.read_text(lock)
        if text:
            m = re.search(r'"python_(?:full_)?version"\s*:\s*"(\d+\.\d+(?:\.\d+)?)"', text)
            if m:
                out.append(Declaration(VERSION_FILE, m.group(1), "%s:%d" % (_rel(lock, root), _first_line(text, m.group(0)))))
    return out


def _ci_declarations(root: Path) -> List[Declaration]:
    """Interpreter versions the GitHub Actions workflows set up, newest first."""
    workflows = root / ".github" / "workflows"
    if not workflows.is_dir():
        return []
    try:
        import yaml
    except ImportError:  # pragma: no cover - pyyaml is a dependency
        return []
    found: Dict[str, Declaration] = {}
    for path in sorted(list(workflows.glob("*.yml")) + list(workflows.glob("*.yaml"))):
        text = C.read_text(path)
        if not text:
            continue
        try:
            data = yaml.safe_load(text)
        except Exception:  # noqa: BLE001
            continue
        jobs = data.get("jobs") if isinstance(data, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            matrix = (job.get("strategy") or {}).get("matrix") if isinstance(job.get("strategy"), dict) else None
            for step in job.get("steps") or []:
                if not isinstance(step, dict) or "setup-python" not in str(step.get("uses", "")):
                    continue
                spec = (step.get("with") or {}).get("python-version") if isinstance(step.get("with"), dict) else None
                for value in _expand_matrix(spec, matrix):
                    series = _series_of(value)
                    if series and series not in found:
                        found[series] = Declaration(CI, value, "%s:%d" % (_rel(path, root), _first_line(text, value)))
    return [found[s] for s in sorted(found, key=_series_tuple, reverse=True)]


def _expand_matrix(spec: Any, matrix: Any) -> List[str]:
    if spec is None:
        return []
    if isinstance(spec, (list, tuple)):
        return [str(v) for v in spec]
    text = str(spec)
    ref = re.match(r"^\$\{\{\s*matrix\.([\w-]+)\s*\}\}$", text.strip())
    if ref:
        values: List[str] = []
        if isinstance(matrix, dict):
            listed = matrix.get(ref.group(1))
            if isinstance(listed, (list, tuple)):
                values.extend(str(v) for v in listed)
            for extra in matrix.get("include") or []:
                if isinstance(extra, dict) and ref.group(1) in extra:
                    values.append(str(extra[ref.group(1)]))
        return values
    return [line.strip() for line in text.splitlines() if line.strip()]


# --------------------------------------------------------------------------------------------
# resolution
# --------------------------------------------------------------------------------------------

def declared_environment(project_root: Path, app_dir: str = ".", deps: Optional[C.DependencyInfo] = None,
                         entry: Optional[str] = None) -> DeclaredEnvironment:
    """Every runtime ``app_dir`` declares, in the order described in the module docstring."""
    root = Path(project_root).resolve()
    app_dir = app_dir or "."
    if deps is None:
        deps = C.collect_dependencies(root, app_dir)
    environment = DeclaredEnvironment(app_dir=app_dir, runtimes=[])
    runtimes = environment.runtimes

    def add(found: Tuple[Optional[Runtime], Optional[str]]) -> Optional[Runtime]:
        runtime, reason = found
        if runtime is None:
            if reason and reason not in environment.skipped:
                environment.skipped.append(reason)
            return None
        if any(r.image == runtime.image for r in runtimes):
            return None
        runtimes.append(runtime)
        return runtime

    def add_image(declaration: Declaration, packages: Tuple[str, List[str]]) -> Optional[Runtime]:
        added = add(runtime_for_image(declaration.value, declaration, packages))
        if added is not None and _official_follows(added):
            # used as declared, whatever it is; when the dependencies do not install on it, the official image of the
            # Python it declares is tried next
            if add(runtime_for_series(added.python, declaration)) is not None:
                environment.notes.append("%s (%s) is used as declared; the official image of its Python %s follows it"
                                         % (added.image, declaration.source, added.python))
        return added

    for declaration, container_env, volumes, packages in _container_declarations(root, app_dir, enclosing=False):
        added = add_image(declaration, packages)
        if added is not None and added is runtimes[0]:
            environment.env = dict(container_env)
            environment.volumes = list(volumes)
            environment.env_source = declaration.source
    odoo = _odoo_declaration(root, app_dir, entry)
    if odoo is not None:
        # an Odoo tree runs on the official image of the series it declares, which ships that series' dependencies:
        # no Python image can host its server, so none follows it
        runtimes.append(Runtime(image=odoo.value, python="", declared=odoo))
        environment.notes.append("%s is the official image of the Odoo series %s declares" % (odoo.value, odoo.source))
        return environment
    for declaration in _version_file_declarations(root, app_dir):
        add(runtime_for_series(_series_of(declaration.value), declaration))
    for declaration in _ci_declarations(root):
        add(runtime_for_series(_series_of(declaration.value), declaration))
    for declaration, _env, _volumes, packages in _container_declarations(root, app_dir, enclosing=True):
        add_image(declaration, packages)

    spec = deps.python_requires
    if spec:
        environment.ranges.append(Declaration(RANGE, spec, getattr(deps, "python_requires_source", "") or ""))
    if runtimes:
        first = runtimes[0]
        if spec and first.python and not C.series_satisfies(first.python, spec):
            environment.notes.append("%s (%s) is outside the declared range %s (%s): used as declared" % (
                first.image, first.declared.source, spec, environment.ranges[0].source or "packaging metadata"))
            # the range's alternative is what an unpinned project gets: the default when the range admits it
            add(runtime_for_series(DEFAULT_PYTHON if C.series_satisfies(DEFAULT_PYTHON, spec)
                                   else series_from_range(spec), environment.ranges[0]))
        if not any(r.python for r in runtimes):
            # images that name no Python (one the project builds locally, a private registry's): when none of them can
            # be used, the runtime of a project that declares none is next
            series = (series_from_range(spec) if spec and not C.series_satisfies(DEFAULT_PYTHON, spec) else None) \
                or DEFAULT_PYTHON
            add(runtime_for_series(series, Declaration(DEFAULT, series, "")))
        return environment
    if spec and not C.series_satisfies(DEFAULT_PYTHON, spec):
        if add(runtime_for_series(series_from_range(spec), environment.ranges[0])) is not None:
            environment.notes.append("no runtime is pinned and the default Python %s is outside the declared range "
                                     "%s: the series comes from the range" % (DEFAULT_PYTHON, spec))
    if not runtimes:
        runtimes.append(Runtime(image=official_image(DEFAULT_PYTHON), python=DEFAULT_PYTHON,
                                declared=Declaration(DEFAULT, DEFAULT_PYTHON, "")))
    return environment


def apply_declared_environment(app: Any, project_root: Path) -> Optional[DeclaredEnvironment]:
    """Put the declared runtime on ``app`` (its launch and fallback launches) and record it in its notes.

    The ``ENV`` of the runtime's own container definition fills variables the launch does not set (the
    environment the project's image runs with); a secret-looking name is never copied."""
    try:
        entry = getattr(app, "entry", None) if getattr(app, "framework", None) == "odoo" else None
        environment = declared_environment(Path(project_root), getattr(app, "app_dir", ".") or ".", entry=entry)
    except Exception as exc:  # noqa: BLE001 - reading declarations must never block verification
        notes = getattr(app, "notes", None)
        if isinstance(notes, list):
            notes.append("runtime: the declared environment could not be read (%s: %s)" % (type(exc).__name__, exc))
        return None
    runtime = environment.runtime
    alternatives = [r.to_dict() for r in environment.alternatives]
    # the launch kept without the inferred dependencies is the last one tried: it builds on the same runtime
    uninferred = getattr(app, UNINFERRED_LAUNCH_ATTR, None)
    launches = [app.launch] + list(getattr(app, "alt_launches", []) or []) + (
        [uninferred] if uninferred is not None else [])
    storage_notes: List[str] = []
    for launch in launches:
        launch.python_version = runtime.python or None
        launch.base_image = runtime.image
        launch.runtime_source = runtime.declared.source or runtime.declared.kind
        launch.runtime_alternatives = [dict(a) for a in alternatives]
        launch.base_packages = list(runtime.packages)
        launch.base_package_tool = runtime.package_tool
        provide_declared_storage(environment, launch, Path(project_root), storage_notes)
    if hasattr(app, "python_version"):
        app.python_version = runtime.python or None
    if hasattr(app, "environment"):
        app.environment = environment.to_dict()
    notes = getattr(app, "notes", None)
    if isinstance(notes, list):
        notes[:] = [n for n in notes if not n.startswith("runtime:")]
        notes.append(environment.describe())
        notes.extend("runtime: %s" % note for note in environment.notes)
        notes.extend("runtime: skipped %s" % reason for reason in environment.skipped)
        notes.extend("runtime: %s" % note for note in dict.fromkeys(storage_notes))
    return environment


def provide_declared_storage(environment: DeclaredEnvironment, launch: Any, project_root: Path,
                             notes: List[str]) -> None:
    """Copy the declared container's ``ENV`` into ``launch`` and give the sandbox the storage it relies on.

    The image a project declares writes in its ``VOLUME`` directories, and a SQLite URL in its environment names a
    file the app creates at startup (SQLite creates the file, never its directory).  The sandbox mounts those
    directories: an empty scratch directory outside the project, a writable or seeded directory inside it.  A
    database in a directory the sandbox never mounts (a system location such as ``/var``) keeps its file name and
    driver but moves into the app's working directory, so the app still opens its own database."""
    import posixpath

    from pyspector.verify.sandbox.base import safe_scratch_dir

    source = environment.env_source or "the container definition"
    scratch = getattr(launch, "scratch_dirs", None)
    env = getattr(launch, "env", None)
    workdir = str(getattr(launch, "workdir", ".") or ".")

    def mount(directory: str, why: str) -> bool:
        if scratch is None:
            return False
        try:
            directory = safe_scratch_dir(directory)
        except ValueError:
            return False
        if not any(directory == d or directory.startswith(d.rstrip("/") + "/") for d in scratch):
            scratch.append(directory)
            notes.append("mounted %s as an empty scratch directory (%s)" % (directory, why))
        return True

    def writable(relative_dir: str) -> None:
        dirs_writable, dirs_seeded = C.runtime_dirs(project_root, workdir, [relative_dir or "."], [])
        for attr, dirs in (("writable_dirs", dirs_writable), ("seeded_dirs", dirs_seeded)):
            current = getattr(launch, attr, None)
            if current is not None:
                current.extend(d for d in dirs if d not in current)

    for volume in environment.volumes:
        if not mount(volume, "VOLUME of %s" % source):
            notes.append("VOLUME %s of %s is not mounted (a system location)" % (volume, source))
    if env is None:
        return
    for key, value in environment.env.items():
        if not C.is_secret_name(key):
            env.setdefault(key, value)
    for key, value in list(env.items()):
        info = C.db_from_url(value) if isinstance(value, str) else None
        if info is None or info.kind != "sqlite" or info.detail in (None, "memory"):
            continue
        path = str(info.detail)
        if not path.startswith("/"):
            writable(posixpath.dirname(path))
            continue
        directory = posixpath.dirname(path) or "/"
        if directory == "/tmp" or mount(directory, "the SQLite database of %s" % key):
            continue
        base, _, query = value.partition("?")
        moved = base[:base.index("://") + 3] + "/./" + posixpath.basename(path) + ("?" + query if query else "")
        env[key] = moved
        writable(".")
        notes.append("%s puts SQLite in %s, which the sandbox does not mount: the database file moved to the "
                     "app's working directory (%s)" % (key, directory, moved))

def runtime_choice(alternative: Dict[str, Any]) -> Dict[str, Any]:
    """``LaunchSpec`` fields for an alternative recorded by :func:`apply_declared_environment`."""
    return {"python_version": alternative.get("python") or None, "base_image": alternative.get("image"),
            "runtime_source": alternative.get("source") or alternative.get("kind") or "",
            "base_packages": list(alternative.get("packages") or []),
            "base_package_tool": str(alternative.get("package_tool") or "")}


def describe_alternative(alternative: Dict[str, str]) -> str:
    source = alternative.get("source") or alternative.get("kind") or "declared"
    return "%s (declared by %s)" % (alternative.get("image"), source)


