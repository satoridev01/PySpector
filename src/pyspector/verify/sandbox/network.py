"""Docker CLI wrapper, resource naming/labelling and the per-run internal network.

Everything the Docker sandbox does goes through :class:`DockerCLI` (argv lists, never a shell).  The
per-run network is created with ``--internal``: containers on it can reach each other (app <-> oracle)
but have no route to the internet or the host - this is what makes the *runtime* offline (image
builds are the only phase with network access).

Invariants
----------
* Every resource this package creates is named ``pyspector-<kind>-<run id>`` and carries the labels
  ``pyspector.kind=<kind>`` and ``pyspector.run=<run id>``; the janitor only ever touches resources
  that have both a ``pyspector-`` name and the run label.
* ``DockerCLI.run`` never uses ``shell=True``; arguments must be strings.
* Nothing here prunes or touches resources it did not create.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from pyspector.verify.sandbox.base import VerificationCancelled

RUN_LABEL = "pyspector.run"
KIND_LABEL = "pyspector.kind"
NAME_PREFIX = "pyspector-"
NETWORK_PREFIX = "pyspector-net-"
_RUN_ID_RE = re.compile(r"^[a-z0-9]{4,32}$")


class DockerError(Exception):
    def __init__(self, message: str, *, argv: Optional[Sequence[str]] = None, returncode: Optional[int] = None,
                 stderr: str = "", timed_out: bool = False, missing_binary: bool = False) -> None:
        super().__init__(message)
        self.argv = list(argv or [])
        self.returncode = returncode
        self.stderr = stderr
        self.timed_out = timed_out
        self.missing_binary = missing_binary


@dataclass
class CliResult:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""

    @property
    def out(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def err(self) -> str:
        return self.stderr.decode("utf-8", "replace")


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def check_run_id(run_id: str) -> str:
    if not _RUN_ID_RE.match(run_id):
        raise ValueError("invalid run id %r" % (run_id,))
    return run_id


def resource_name(kind: str, run_id: str) -> str:
    check_run_id(run_id)
    if not re.match(r"^[a-z]+$", kind):
        raise ValueError("invalid resource kind %r" % (kind,))
    return "%s%s-%s" % (NAME_PREFIX, kind, run_id)


def label_args(kind: str, run_id: str, extra: Optional[Dict[str, str]] = None) -> List[str]:
    args = ["--label", "%s=%s" % (KIND_LABEL, kind), "--label", "%s=%s" % (RUN_LABEL, run_id)]
    for key, value in (extra or {}).items():
        args += ["--label", "%s=%s" % (key, value)]
    return args


Runner = Callable[..., "subprocess.CompletedProcess"]


class DockerCLI:
    """Thin ``docker`` CLI driver.  ``runner`` (default ``subprocess.run``) is injectable for tests."""

    def __init__(self, binary: str = "docker", runner: Optional[Runner] = None,
                 env: Optional[Dict[str, str]] = None) -> None:
        self.binary = binary
        self._runner: Runner = runner or subprocess.run
        # The docker CLI itself needs the host environment (DOCKER_HOST, HOME for its config,
        # PATH for credential helpers).  It is never forwarded into containers: containers only get
        # explicit ``-e`` values built by the sandbox.
        self.env = dict(env) if env is not None else dict(os.environ)

    def run(self, args: Sequence[str], *, timeout: float = 60.0, input: Optional[bytes] = None,
            check: bool = True, cancelled: Optional[Callable[[], bool]] = None) -> CliResult:
        argv = [self.binary] + [str(a) for a in args]
        if not all(isinstance(a, str) for a in args):
            raise TypeError("docker arguments must be strings")
        try:
            if cancelled is not None and self._runner is subprocess.run:
                proc = self._run_cancellable(argv, input, timeout, cancelled)
            else:
                proc = self._runner(argv, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout, env=self.env, check=False, shell=False)
        except subprocess.TimeoutExpired as exc:
            raise DockerError("docker %s timed out after %.0fs" % (args[0] if args else "", timeout),
                              argv=argv, timed_out=True,
                              stderr=(exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else "")
        except FileNotFoundError as exc:
            raise DockerError("docker binary not found: %s" % exc, argv=argv, missing_binary=True)
        except OSError as exc:
            raise DockerError("cannot run docker: %s" % exc, argv=argv, missing_binary=True)
        out = proc.stdout if isinstance(proc.stdout, bytes) else (proc.stdout or "").encode("utf-8")
        err = proc.stderr if isinstance(proc.stderr, bytes) else (proc.stderr or "").encode("utf-8")
        result = CliResult(proc.returncode, out, err)
        if check and result.returncode != 0:
            raise DockerError("docker %s failed (exit %d): %s" % (args[0] if args else "", result.returncode,
                                                                 result.err.strip()[-500:]),
                              argv=argv, returncode=result.returncode, stderr=result.err)
        return result

    def _run_cancellable(self, argv: List[str], input_data: Optional[bytes], timeout: float,
                         cancelled: Callable[[], bool]) -> "subprocess.CompletedProcess[bytes]":
        """Run a Docker client in its own process group so cancelling also terminates buildx children."""
        if cancelled():
            raise VerificationCancelled("verification cancelled before Docker started")
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, env=self.env, shell=False,
                                    start_new_session=True)
            if input_data is not None and proc.stdin is not None:
                try:
                    proc.stdin.write(input_data)
                finally:
                    proc.stdin.close()
            deadline = time.monotonic() + timeout
            while proc.poll() is None:
                if cancelled():
                    self._terminate_group(proc)
                    raise VerificationCancelled("verification cancelled during Docker %s" % (
                        argv[1] if len(argv) > 1 else "command"))
                if time.monotonic() >= deadline:
                    self._terminate_group(proc)
                    stderr.seek(0)
                    raise subprocess.TimeoutExpired(argv, timeout, stderr=stderr.read())
                time.sleep(0.1)
            stdout.seek(0)
            stderr.seek(0)
            return subprocess.CompletedProcess(argv, int(proc.returncode or 0), stdout.read(), stderr.read())

    @staticmethod
    def _terminate_group(proc: "subprocess.Popen[bytes]") -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def inspect(self, name: str, kind: str = "",
                cancelled: Optional[Callable[[], bool]] = None) -> Optional[Dict[str, Any]]:
        """``docker [kind] inspect`` of one object as a dict, or None when it does not exist."""
        args = ([kind] if kind else []) + ["inspect", name]
        res = self.run(args, timeout=30, check=False, cancelled=cancelled)
        if res.returncode != 0:
            return None
        try:
            data = json.loads(res.out)
        except ValueError:
            return None
        return data[0] if isinstance(data, list) and data else None


def docker_available(cli: Optional[DockerCLI] = None, timeout: float = 8.0,
                     cancelled: Optional[Callable[[], bool]] = None) -> bool:
    """True when a Docker daemon answers (``docker version`` with a server section)."""
    cli = cli or DockerCLI()
    try:
        res = cli.run(["version", "--format", "{{.Server.Version}}"], timeout=timeout, check=False,
                      cancelled=cancelled)
    except DockerError:
        return False
    return res.returncode == 0 and bool(res.out.strip())


def create_internal_network(cli: DockerCLI, run_id: str,
                            cancelled: Optional[Callable[[], bool]] = None) -> str:
    """Create ``pyspector-net-<run>`` with ``--internal`` (no route out of the host-only bridge)."""
    name = NETWORK_PREFIX + check_run_id(run_id)
    cli.run(["network", "create", "--driver", "bridge", "--internal"] + label_args("net", run_id) + [name],
            timeout=60, cancelled=cancelled)
    return name


def remove_network(cli: DockerCLI, name: str, *, attempts: int = 5) -> bool:
    """Remove a network we created; retries briefly while endpoints are still detaching."""
    if not name.startswith(NETWORK_PREFIX):
        raise ValueError("refusing to remove a network that is not a pyspector network: %r" % (name,))
    for i in range(attempts):
        res = cli.run(["network", "rm", name], timeout=30, check=False)
        if res.returncode == 0 or "No such network" in res.err or "not found" in res.err.lower():
            return True
        time.sleep(0.3 * (i + 1))
    return False
