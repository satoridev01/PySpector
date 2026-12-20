"""Environment preflight for ``pyspector online --preflight`` (also run before every real pass).

Every check goes through an injectable ``Probes`` object, so tests (and ``--preflight`` dry runs)
are deterministic and never touch Docker, the network or the real disk unless the default probes
are used.  Invariants:
* ``run_preflight`` never raises for an environmental problem; each check yields ``ok`` / ``warn``
  / ``fail``.  ``report.ok`` is true iff there is no ``fail``.
* Missing optional capabilities (GitHub token, network, playwright, docker when ``--local-only``
  with no verification) are ``warn``; things the run cannot work without are ``fail``.
* Secrets are never included: the token check reports only presence.
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from pyspector.online.github import get_token
from pyspector.online.resources import GIB, detect_host, parse_memory
from pyspector.verify.sandbox.image import python_base_image
from pyspector.online.state import LOCK_NAME, lock_is_held

OK, WARN, FAIL = "ok", "warn", "fail"
DEFAULT_IMAGES = (python_base_image(None),)
MIN_FREE_GB = 5.0
NETWORK_HOSTS = ("api.github.com", "github.com")


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    fix_hint: str = ""

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class PreflightReport:
    checks: List[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(c.status == FAIL for c in self.checks)

    @property
    def failures(self) -> List[Check]:
        return [c for c in self.checks if c.status == FAIL]

    @property
    def warnings(self) -> List[Check]:
        return [c for c in self.checks if c.status == WARN]

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checks": [c.to_dict() for c in self.checks]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    def render(self) -> str:
        marks = {OK: "[ ok ]", WARN: "[warn]", FAIL: "[FAIL]"}
        lines = []
        for c in self.checks:
            lines.append("%s %s: %s" % (marks.get(c.status, "[????]"), c.name, c.detail))
            if c.status != OK and c.fix_hint:
                lines.append("        fix: %s" % c.fix_hint)
        lines.append("preflight: %s (%d failed, %d warnings)" % ("READY" if self.ok else "NOT READY",
                                                                 len(self.failures), len(self.warnings)))
        return "\n".join(lines)


def _run(argv: Sequence[str], timeout: float = 15.0) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None


class Probes:
    """Default (real) probes.  Subclass or replace attributes in tests."""

    def which(self, name: str) -> Optional[str]:
        return shutil.which(name)

    def docker_version(self) -> Optional[str]:
        """Server version string, or ``None`` when the daemon is unreachable."""
        if not shutil.which("docker"):
            return None
        res = _run(["docker", "version", "--format", "{{.Server.Version}}"])
        if res is None or res.returncode != 0 or not res.stdout.strip():
            return None
        return res.stdout.strip()

    def docker_image_present(self, image: str) -> bool:
        res = _run(["docker", "image", "inspect", image])
        return bool(res and res.returncode == 0)

    def docker_can_pull(self, image: str) -> bool:
        """Cheap registry reachability test (manifest inspect; nothing is pulled)."""
        res = _run(["docker", "manifest", "inspect", image], timeout=20)
        return bool(res and res.returncode == 0)

    def git_version(self) -> Optional[str]:
        res = _run(["git", "--version"])
        return res.stdout.strip() if res and res.returncode == 0 else None

    def disk_free_gib(self, path: str) -> Optional[float]:
        try:
            return shutil.disk_usage(path).free / GIB
        except OSError:
            return None

    def cpu_mem(self) -> Dict[str, float]:
        h = detect_host()
        return {"cpus": float(h.cpus), "memory_gib": h.memory_gib}

    def can_import(self, module: str) -> Optional[str]:
        """``None`` if importable, else an error text."""
        try:
            importlib.import_module(module)
            return None
        except Exception as err:  # ImportError and broken native modules alike
            return "%s: %s" % (type(err).__name__, err)

    def network_reachable(self, host: str) -> bool:
        try:
            with socket.create_connection((host, 443), timeout=5):
                return True
        except OSError:
            return False

    def lock_held(self, path: str) -> bool:
        return lock_is_held(path)

    def env(self) -> Mapping[str, str]:
        return os.environ


def _check_docker(p: Probes, images: Sequence[str], required: bool, offline_ok: bool) -> List[Check]:
    bad = FAIL if required else WARN
    ver = p.docker_version()
    if ver is None:
        return [Check("docker", bad, "Docker daemon is not reachable",
                      "install/start Docker (verification and fix proof run in containers); or use --local-only "
                      "--no-verify" if not required else "install/start Docker and make sure the current user "
                      "can run `docker version`")]
    out = [Check("docker", OK, "daemon reachable (server %s)" % ver)]
    missing = [i for i in images if not p.docker_image_present(i)]
    if not missing:
        out.append(Check("docker-images", OK, "base images present: %s" % ", ".join(images)))
    elif offline_ok:
        out.append(Check("docker-images", bad, "missing base images and no network to pull: %s" % ", ".join(missing),
                         "docker pull %s" % " ".join(missing)))
    else:
        unpullable = [i for i in missing if not p.docker_can_pull(i)]
        if unpullable:
            out.append(Check("docker-images", WARN, "could not confirm the registry has: %s" % ", ".join(unpullable),
                             "`docker pull %s` manually if the first verification fails" % " ".join(unpullable)))
        else:
            out.append(Check("docker-images", OK, "base images will be pulled on first use: %s" % ", ".join(missing)))
    return out


def run_preflight(options: Any = None, probes: Optional[Probes] = None) -> PreflightReport:
    """Run every check.  ``options`` may be an object or mapping with: ``state_dir``, ``local_only``,
    ``verify`` (default True), ``images``, ``min_free_gb``, ``docker_cpus``, ``docker_memory``,
    ``concurrency``, ``check_network`` (default True), ``check_lock`` (default True)."""
    def opt(name: str, default: Any = None) -> Any:
        if options is None:
            return default
        v = options.get(name, default) if isinstance(options, Mapping) else getattr(options, name, default)
        return default if v is None else v

    p = probes or Probes()
    report = PreflightReport()
    add = report.checks.append
    state_dir = Path(str(opt("state_dir", "."))).expanduser()
    local_only = bool(opt("local_only", False))
    verify = bool(opt("verify", True))
    images = tuple(opt("images", DEFAULT_IMAGES))

    # git
    gv = p.git_version()
    add(Check("git", OK, gv) if gv else Check("git", FAIL, "git executable not found", "install git"))

    # docker
    network_ok: Optional[bool] = None
    if opt("check_network", True):
        reach = [h for h in NETWORK_HOSTS if p.network_reachable(h)]
        network_ok = bool(reach)
    report.checks.extend(_check_docker(p, images, required=verify, offline_ok=network_ok is False))

    # state dir
    existing = state_dir
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    writable = os.access(str(existing), os.W_OK) and existing.is_dir()
    add(Check("state-dir", OK, "%s is writable" % state_dir) if writable else
        Check("state-dir", FAIL, "%s is not writable" % state_dir, "choose another --state-dir or fix permissions"))

    # disk
    free = p.disk_free_gib(str(existing))
    min_free = float(opt("min_free_gb", MIN_FREE_GB))
    if free is None:
        add(Check("disk", WARN, "could not determine free disk space"))
    elif free < min_free:
        add(Check("disk", FAIL, "%.1f GiB free, need at least %.1f GiB" % (free, min_free),
                  "free disk space or use another --state-dir"))
    else:
        add(Check("disk", OK, "%.1f GiB free" % free))

    # cpu / memory
    try:
        cm = p.cpu_mem()
        cpus, mem = float(cm.get("cpus", 0)), float(cm.get("memory_gib", 0))
        need_mem = parse_memory(opt("docker_memory", "2g")) / GIB
        conc = int(opt("concurrency", 1))
        if mem and mem < need_mem + 1.0:
            add(Check("resources", FAIL, "%.1f GiB RAM cannot host one %.1f GiB job" % (mem, need_mem),
                      "lower --docker-memory"))
        elif mem and conc * need_mem > mem:
            add(Check("resources", WARN, "%d jobs x %.1f GiB exceeds %.1f GiB RAM" % (conc, need_mem, mem),
                      "lower --concurrency or --docker-memory"))
        else:
            add(Check("resources", OK, "%d CPUs, %.1f GiB RAM" % (int(cpus), mem)))
    except (ValueError, TypeError) as err:
        add(Check("resources", FAIL, "invalid resource options: %s" % err, "fix --docker-memory/--concurrency"))

    # python deps + rust extension
    for mod, why in (("libcst", "call-site instrumentation"), ("jsonschema", "report validation")):
        err = p.can_import(mod)
        add(Check("python:" + mod, OK, "importable") if err is None else
            Check("python:" + mod, FAIL, "%s needed for %s unavailable (%s)" % (mod, why, err),
                  "pip install %s" % mod))
    err = p.can_import("pyspector._rust_core")
    add(Check("rust-extension", OK, "pyspector._rust_core importable") if err is None else
        Check("rust-extension", FAIL, "Rust core unavailable (%s)" % err, "reinstall pyspector (maturin/setuptools-rust build)"))

    # github token (presence only, never the value)
    if get_token(p.env()):
        add(Check("github-token", OK, "token present in GITHUB_TOKEN/GH_TOKEN"))
    else:
        add(Check("github-token", WARN, "no GITHUB_TOKEN/GH_TOKEN; API rate limit is 60 requests/hour",
                  "export GITHUB_TOKEN with a read-only token" if not local_only else ""))

    # network
    if opt("check_network", True):
        if network_ok:
            add(Check("network", OK, "GitHub reachable"))
        else:
            add(Check("network", WARN if local_only else FAIL, "GitHub is unreachable",
                      "check connectivity/proxy, or run with --local-only and --repos FILE"))

    # playwright (browser oracle for xss/redirect verification)
    if verify:
        # the Docker runtime runs Chromium in a container on each run's sandbox network (built on first use)
        add(Check("playwright", OK, "the XSS browser oracle runs in a container on the sandbox network"))
    else:
        perr = p.can_import("playwright.sync_api")
        add(Check("playwright", OK, "importable") if perr is None else
            Check("playwright", WARN, "playwright unavailable; browser-oracle (XSS) verification is skipped",
                  "pip install playwright && playwright install chromium"))

    # lock
    if opt("check_lock", True):
        lock_path = state_dir / LOCK_NAME
        if p.lock_held(str(lock_path)):
            add(Check("lock", FAIL, "another online run holds %s" % lock_path,
                      "wait for it to finish or stop it (`touch %s`)" % (state_dir / "stop.flag")))
        else:
            add(Check("lock", OK, "no other run holds the state directory"))
    return report
