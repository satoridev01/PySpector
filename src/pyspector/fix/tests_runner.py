"""Detect and run a project's own tests (step 3 of the proof sandwich).

Detection order (first match wins; the plan and its reason are recorded):
    1. Django ``manage.py test`` - ``manage.py`` mentioning django, test files present and no pytest
       configuration.
    2. ``pytest`` - pytest configuration (``pytest.ini``, ``[pytest]`` in ``tox.ini``,
       ``[tool:pytest]`` in ``setup.cfg``, ``[tool.pytest...]`` in ``pyproject.toml``, ``conftest.py``)
       or a ``tests/`` directory / ``test_*.py`` files, *and* pytest importable by the interpreter.
    3. ``unittest`` discovery - ``test*.py`` files present.
    4. Otherwise ``compileall`` of the modified files as the build/syntax step.

Invariants
    * A syntax/compile check of **every modified file** always runs first (in process, no code is
      executed); a file that does not compile fails the outcome (``passed=False``) before any test runs.
    * A project **without tests never blocks** a fix: ``no_tests=True`` and ``passed=None`` (unless a
      modified file does not compile).  A **failing existing test-suite blocks**: ``passed=False``.
    * A timeout is not a verdict: it is reported as ``timed_out=True`` (with ``passed=False`` so
      ``blocks`` is true) and callers classify it as inconclusive rather than as a regression.
    * Commands run through a :class:`CommandExecutor`.  The default :class:`HostExecutor` executes the
      project's code on the host and therefore refuses unless the environment is disposable
      (``PYSPECTOR_DISPOSABLE=1`` or ``/.dockerenv``); production callers pass an executor that runs
      inside the sandbox.  The environment is scrubbed (no host secrets or tokens).
    * Bounded output; process groups are killed on timeout.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Sequence, Tuple, runtime_checkable

from pyspector.fix.treecopy import IGNORE_DIRS, remove_tree

_MAX_OUTPUT = 64 * 1024


#: pytest's short summary: ``FAILED tests/test_x.py::test_y - AssertionError`` (and ``ERROR`` for errors).
_FAILED_RE = re.compile(r"^(?:FAILED|ERROR) (\S+::\S+)", re.M)


@dataclass
class TestOutcome:
    """Result of building/testing a (patched) tree."""

    __test__ = False   # not a pytest class

    ran: bool                            # some command/check executed
    passed: Optional[bool]               # True: tests passed; False: failed/does not compile; None: no tests
    command: str = ""
    summary: str = ""
    no_tests: bool = False
    timed_out: bool = False
    compile_ok: bool = True
    compile_errors: List[str] = field(default_factory=list)
    duration_s: float = 0.0
    returncode: Optional[int] = None
    framework: str = ""                  # pytest | unittest | django | compileall | compile
    #: tests exist but could not be run (runner missing / nothing collected): the proof is inconclusive, the
    #: project's own tests were NOT exercised - never report this as "no tests found"
    inconclusive: bool = False
    tests_detected: bool = False
    failed: List[str] = field(default_factory=list)      # node ids of the failing tests (pytest's FAILED/ERROR lines)

    @property
    def blocks(self) -> bool:
        """True when this outcome must stop the fix (failing tests / broken build / timeout)."""
        return self.passed is False or self.timed_out or not self.compile_ok


@runtime_checkable
class TestRunnerProtocol(Protocol):
    __test__ = False

    def run(self, tree: Path, modified_files: Sequence[str]) -> TestOutcome: ...


@dataclass
class ExecResult:
    returncode: Optional[int]
    output: str = ""
    timed_out: bool = False


class CommandExecutor(Protocol):
    def run(self, argv: Sequence[str], cwd: Path, env: Dict[str, str], timeout_s: float) -> ExecResult: ...


def disposable_environment() -> bool:
    return os.environ.get("PYSPECTOR_DISPOSABLE") == "1" or os.path.exists("/.dockerenv")


class HostExecutor:
    """Run commands as host processes (only inside an already-disposable environment)."""

    def __init__(self, allow_host: bool = False) -> None:
        self.allow_host = allow_host

    def run(self, argv: Sequence[str], cwd: Path, env: Dict[str, str], timeout_s: float) -> ExecResult:
        if not (self.allow_host or disposable_environment()):
            raise PermissionError(
                "refusing to run project tests on the host: set PYSPECTOR_DISPOSABLE=1 inside a disposable "
                "VM/container, or pass an executor that runs inside the sandbox")
        kwargs: Dict[str, object] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True
        else:  # pragma: no cover - windows
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        with tempfile.TemporaryFile() as sink:
            try:
                proc = subprocess.Popen(list(argv), cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                                        stdout=sink, stderr=subprocess.STDOUT, **kwargs)  # type: ignore[arg-type]
            except OSError as exc:
                return ExecResult(None, "cannot start %s: %s" % (argv[0], exc))
            timed_out = False
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill(proc)
            sink.seek(0)
            data = sink.read()
        text = data[-_MAX_OUTPUT:].decode("utf-8", "replace")
        return ExecResult(proc.returncode, text, timed_out)

    @staticmethod
    def _kill(proc: "subprocess.Popen[bytes]") -> None:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:  # pragma: no cover - windows
                proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass


@dataclass(frozen=True)
class TestPlan:
    __test__ = False

    framework: str                       # pytest | unittest | django | compileall | unavailable
    argv: Tuple[str, ...]
    reason: str
    tests_detected: bool = False         # test files / a test configuration exist in the tree


_TEST_FILE = re.compile(r"^(test_.*|.*_test|tests?)\.py$")
_UNITTEST_FILE = re.compile(r"^test.*\.py$")


def _walk_files(tree: Path, limit: int = 20000) -> List[str]:
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(str(tree)):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith("."))
        if os.path.isfile(os.path.join(dirpath, "pyvenv.cfg")):
            dirnames[:] = []
            continue
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), str(tree)).replace(os.sep, "/")
            found.append(rel)
            if len(found) >= limit:
                return found
    return found


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


_TEST_DEF = re.compile(r"^\s*(?:async\s+)?def test|^class Test", re.MULTILINE)


def has_test_functions(tree: Path, files: Sequence[str], limit: int = 400) -> bool:
    """Does any test-looking file really define tests (``def test*`` / ``class Test*``)?  An empty file named
    ``test_x.py`` is not a test suite; a real suite that nothing ran must never be recorded as "no tests"."""
    seen = 0
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        if not rel.endswith(".py") or not (_TEST_FILE.match(name) or _UNITTEST_FILE.match(name)
                                           or rel.startswith("tests/")):
            continue
        seen += 1
        if seen > limit:
            break
        if _TEST_DEF.search(_read(tree / rel)):
            return True
    return False


def has_pytest_config(tree: Path) -> bool:
    if (tree / "pytest.ini").is_file() or (tree / "conftest.py").is_file() or (tree / "tests" / "conftest.py").is_file():
        return True
    if "[pytest]" in _read(tree / "tox.ini"):
        return True
    if "[tool:pytest]" in _read(tree / "setup.cfg"):
        return True
    return "[tool.pytest" in _read(tree / "pyproject.toml")


def scrubbed_env(home: str) -> Dict[str, str]:
    """A minimal environment: PATH/locale/temp only - no tokens, no host configuration."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONUNBUFFERED": "1",
        "PYTHONNOUSERSITE": "1",
    }
    for key in ("TMPDIR", "SYSTEMROOT", "TEMP", "TMP"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def compile_check(tree: Path, files: Sequence[str]) -> List[str]:
    """Syntax-check each modified ``.py`` file in process (nothing is executed)."""
    errors: List[str] = []
    for rel in files:
        if not rel.endswith(".py"):
            continue
        path = tree / rel
        try:
            data = path.read_bytes()
        except OSError as exc:
            errors.append("%s: cannot read (%s)" % (rel, exc.__class__.__name__))
            continue
        try:
            compile(data, rel, "exec", dont_inherit=True)
        except SyntaxError as exc:
            errors.append("%s:%s: %s" % (rel, exc.lineno or 0, exc.msg))
        except (ValueError, UnicodeDecodeError) as exc:
            errors.append("%s: %s" % (rel, exc))
    return errors


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines[-1][:300] if lines else ""


_RAN_RE = re.compile(r"^Ran (\d+) tests?", re.MULTILINE)


class TestsRunner:
    """Detects and runs the project's tests; satisfies :class:`TestRunnerProtocol`."""

    __test__ = False

    def __init__(self, executor: Optional[CommandExecutor] = None, *, python: Optional[str] = None,
                 timeout_s: float = 300.0, build_timeout_s: float = 120.0) -> None:
        self.executor: CommandExecutor = executor or HostExecutor()
        self.python = python or sys.executable
        self.timeout_s = timeout_s
        self.build_timeout_s = build_timeout_s

    # -- detection ---------------------------------------------------------------------------
    def detect(self, tree: Path, home: Optional[str] = None) -> TestPlan:
        tree = Path(tree)
        files = _walk_files(tree)
        names = [f.rsplit("/", 1)[-1] for f in files if f.endswith(".py")]
        has_unittest_files = any(_UNITTEST_FILE.match(n) for n in names)
        has_pytest_files = any(_TEST_FILE.match(n) for n in names)
        tests_dir = (tree / "tests").is_dir() and any(f.startswith("tests/") and f.endswith(".py") for f in files)
        pytest_cfg = has_pytest_config(tree)
        manage = tree / "manage.py"
        detected = has_test_functions(tree, files)
        if manage.is_file() and "django" in _read(manage).lower() and has_unittest_files and not pytest_cfg:
            return TestPlan("django", (self.python, "manage.py", "test", "--noinput"),
                            "manage.py test (Django project)", detected)
        pytest_style = bool(pytest_cfg or tests_dir or has_pytest_files)
        if pytest_style:
            if self._pytest_available(tree, home):
                return TestPlan("pytest", (self.python, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"),
                                "pytest configuration or test files found", detected)
        if has_unittest_files:
            start = "tests" if tests_dir and any(
                f.startswith("tests/") and _UNITTEST_FILE.match(f.rsplit("/", 1)[-1]) for f in files) else "."
            return TestPlan("unittest", (self.python, "-m", "unittest", "discover", "-s", start),
                            "test*.py files found (unittest discovery)", detected)
        if pytest_style and detected:
            return TestPlan("unavailable", (), "tests exist but pytest is not importable in the test environment",
                            detected)
        return TestPlan("compileall", (), "no tests found: compile the modified files as the build step")

    def _pytest_available(self, tree: Path, home: Optional[str]) -> bool:
        holder = home or tempfile.mkdtemp(prefix="pyspector-home-")
        try:
            res = self.executor.run([self.python, "-c", "import pytest"], tree, scrubbed_env(holder), 60.0)
        finally:
            if home is None:
                remove_tree(holder)
        return res.returncode == 0

    # -- run ---------------------------------------------------------------------------------
    def run(self, tree: Path, modified_files: Sequence[str]) -> TestOutcome:
        tree = Path(tree)
        started = time.monotonic()
        errors = compile_check(tree, modified_files)
        if errors:
            return TestOutcome(ran=True, passed=False, command="compile(%s)" % ", ".join(modified_files),
                               summary="syntax error: " + "; ".join(errors[:3]), compile_ok=False,
                               compile_errors=errors, duration_s=time.monotonic() - started, framework="compile")
        home = tempfile.mkdtemp(prefix="pyspector-home-")
        try:
            env = scrubbed_env(home)
            plan = self.detect(tree, home)
            if plan.framework == "compileall":
                return self._build_only(tree, modified_files, env, started)
            if plan.framework == "unavailable":
                return TestOutcome(ran=False, passed=None, inconclusive=True, tests_detected=True,
                                   command="pytest", framework="unavailable", summary=plan.reason,
                                   duration_s=time.monotonic() - started)
            res = self.executor.run(plan.argv, tree, env, self.timeout_s)
            return self._interpret(plan, res, started)
        finally:
            remove_tree(home)

    def _build_only(self, tree: Path, modified: Sequence[str], env: Dict[str, str], started: float) -> TestOutcome:
        py_files = [f for f in modified if f.endswith(".py")]
        if not py_files:
            return TestOutcome(ran=True, passed=None, no_tests=True, framework="compile",
                               command="compile(<none>)", summary="no tests; nothing to compile",
                               duration_s=time.monotonic() - started)
        argv = [self.python, "-m", "compileall", "-q", "-f"] + py_files
        res = self.executor.run(argv, tree, env, self.build_timeout_s)
        command = " ".join(argv[1:])
        if res.timed_out:
            return TestOutcome(ran=True, passed=False, no_tests=True, timed_out=True, command=command,
                               summary="build step timed out", framework="compileall",
                               duration_s=time.monotonic() - started, returncode=res.returncode)
        if res.returncode != 0:
            return TestOutcome(ran=True, passed=False, no_tests=True, command=command, compile_ok=False,
                               compile_errors=[_last_line(res.output)], framework="compileall",
                               summary="compileall failed: " + _last_line(res.output),
                               duration_s=time.monotonic() - started, returncode=res.returncode)
        return TestOutcome(ran=True, passed=None, no_tests=True, command=command, framework="compileall",
                           summary="no tests found; modified files compile", duration_s=time.monotonic() - started,
                           returncode=0)

    def _interpret(self, plan: TestPlan, res: ExecResult, started: float) -> TestOutcome:
        command = " ".join(plan.argv[1:]) if plan.argv else plan.framework
        duration = time.monotonic() - started
        if res.timed_out:
            return TestOutcome(ran=True, passed=False, timed_out=True, command=command, framework=plan.framework,
                               summary="test run timed out after %.0fs" % self.timeout_s, duration_s=duration,
                               returncode=res.returncode)
        rc = res.returncode
        summary = _last_line(res.output)
        if plan.framework == "pytest":
            if rc == 5:
                return TestOutcome(ran=True, passed=None, no_tests=True, command=command, framework="pytest",
                                   summary="pytest collected no tests", duration_s=duration, returncode=rc)
        else:
            m = _RAN_RE.search(res.output)
            zero = (m is not None and int(m.group(1)) == 0) or "NO TESTS RAN" in res.output
            if zero and rc in (0, 5):
                if plan.tests_detected and plan.framework == "unittest":
                    # test files exist (pytest-style) but unittest collected nothing: they were NOT run
                    return TestOutcome(ran=True, passed=None, inconclusive=True, tests_detected=True,
                                       command=command, framework=plan.framework, duration_s=duration,
                                       summary="test files exist but the available runner collected no tests",
                                       returncode=rc)
                return TestOutcome(ran=True, passed=None, no_tests=True, command=command, framework=plan.framework,
                                   summary="no tests ran", duration_s=duration, returncode=rc)
        failed = list(dict.fromkeys(_FAILED_RE.findall(res.output or ""))) if rc != 0 else []
        return TestOutcome(ran=True, passed=(rc == 0), command=command, framework=plan.framework,
                           summary=summary or ("exit status %s" % rc), duration_s=duration, returncode=rc,
                           failed=failed[:50])
