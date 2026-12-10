"""The XSS browser oracle inside the Docker sandbox (as JSSpector's reflected-XSS browser container).

In the Docker runtime the app is only reachable on the run's internal network (``http://app:<port>``), so a
browser on the host can never load it - every XSS finding was ``inconclusive`` there.  ``DockerBrowser`` runs the
very same :class:`~pyspector.verify.oracle.browser.PlaywrightBrowser` (same isolation: only the app and oracle
origins reachable, a fresh context per visit, bounded time, script execution proven only through the exposed
binding) in a container started from the official Playwright image and attached to that network:

* image ``pyspector-browser:<hash>`` = ``mcr.microsoft.com/playwright/python`` (its browsers) + the matching
  ``playwright`` package + PySpector's ``browser.py`` and a tiny driver (stdin: the visit as JSON, stdout: the :class:`BrowserResult` as JSON); built once and kept;
* one container per running app (``pyspector-browser-<run>``), started on the first visit, as the image's non-root
  ``pwuser``, all capabilities dropped, no new privileges, capped memory and pids, removed with the app.

Python 3.9 compatible.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from pyspector.telemetry import EventLog, NullEventLog
from pyspector.verify.oracle.browser import BrowserOracle, BrowserResult
from pyspector.verify.sandbox.base import VerificationCancelled
from pyspector.verify.sandbox.image import build_image, image_lock, note_work_image

PLAYWRIGHT_VERSION = "1.49.1"
BROWSER_BASE_IMAGE = "mcr.microsoft.com/playwright/python:v%s-noble" % PLAYWRIGHT_VERSION
BROWSER_REPO = "pyspector-browser"

_DRIVER = '''\
"""Runs one PySpector browser-oracle visit: the visit as JSON on stdin, the BrowserResult as JSON on stdout."""
import dataclasses, json, sys, types
sys.path.insert(0, "/opt/pyspector-browser")
from pyspector.verify.oracle.browser import PlaywrightBrowser

job = json.load(sys.stdin)
spec = types.SimpleNamespace(**job["spec"])
browser = PlaywrightBrowser(chromium_args=["--no-sandbox", "--disable-dev-shm-usage"])
if not browser.available():
    json.dump({"available": False, "error": browser.unavailable_reason()}, sys.stdout)
    sys.exit(0)
result = browser.visit(spec, base_url=job["base_url"], tokens=job["tokens"], oracle_url=job.get("oracle_url"),
                       timeout_s=float(job.get("timeout_s", 10.0)), settle_ms=int(job.get("settle_ms", 500)))
json.dump(dataclasses.asdict(result), sys.stdout)
'''

#: The browser module only needs ``RequestSpec`` as an annotation: inside the image a stand-in is enough.
_MODELS_SHIM = "class RequestSpec:  # stand-in: the driver passes a namespace with the same attributes\n    pass\n"

_SPEC_FIELDS = ("method", "path", "query", "headers", "cookies", "body", "json", "form", "files", "encoding",
                "follow_redirects", "timeout_s")


def _browser_source() -> str:
    return (Path(__file__).resolve().parent / "browser.py").read_text(encoding="utf-8")


def browser_dockerfile() -> str:
    return "\n".join([
        "FROM %s" % BROWSER_BASE_IMAGE,
        # the image ships the browsers (PLAYWRIGHT_BROWSERS_PATH) but not the Python package: the matching version
        "RUN pip install --no-cache-dir --break-system-packages playwright==%s" % PLAYWRIGHT_VERSION,
        "COPY pkg/ /opt/pyspector-browser/",
        "RUN chmod -R a+rX /opt/pyspector-browser",
        "USER pwuser",
        "",
    ])


def ensure_browser_image(cli: Any, labels: Sequence[str] = (), events: Optional[EventLog] = None,
                         cancelled: Optional[Callable[[], bool]] = None) -> str:
    """Build (or reuse) the browser image; returns its tag (raises ``RuntimeError`` when it cannot be built)."""
    files = {
        "pyspector/__init__.py": "",
        "pyspector/verify/__init__.py": "",
        "pyspector/verify/models.py": _MODELS_SHIM,
        "pyspector/verify/oracle/__init__.py": "",
        "pyspector/verify/oracle/browser.py": _browser_source(),
        "driver.py": _DRIVER,
    }
    digest = hashlib.sha256(browser_dockerfile().encode("utf-8"))
    for name in sorted(files):
        digest.update(name.encode("utf-8") + b"\0" + files[name].encode("utf-8"))
    tag = "%s:%s" % (BROWSER_REPO, digest.hexdigest()[:20])
    events = events or NullEventLog()
    with image_lock(tag, cancelled=cancelled):
        cancel_kw = {"cancelled": cancelled} if cancelled is not None else {}
        if cli.run(["image", "inspect", "--format", "{{.Id}}", tag], timeout=30, check=False,
                   **cancel_kw).returncode == 0:
            return note_work_image(tag)
        with tempfile.TemporaryDirectory(prefix="pyspector-browser-") as tmp:
            root = Path(tmp)
            for name, text in files.items():
                path = root / "pkg" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            (root / "Dockerfile").write_text(browser_dockerfile(), encoding="utf-8")
            with events.phase("sandbox.browser_image.build", tag=tag):
                build_image(cli, tag, root, list(labels), 1800, events=events, kind="browser",
                            cancelled=cancelled)
    return note_work_image(tag)


def browser_run_args(name: str, network: str, image: str, labels: Sequence[str]) -> list:
    return (["run", "-d", "--name", name] + list(labels)
            + ["--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--pids-limit", "512", "--memory", "1g", "--memory-swap", "1g", "--shm-size", "256m",
               "--cpus", "1", "--init", "--user", "pwuser", image, "sleep", "infinity"])


class DockerBrowser(BrowserOracle):
    """:class:`BrowserOracle` whose Chromium runs in a container on the sandbox network."""

    name = "playwright-docker"
    reaches_sandbox_network = True

    def __init__(self, cli: Any, *, name: str, network: str, labels: Sequence[str],
                 events: Optional[EventLog] = None,
                 cancelled: Optional[Callable[[], bool]] = None) -> None:
        self.cli = cli
        self.container = name
        self.network = network
        self.labels = list(labels)
        self.events = events or NullEventLog()
        self.cancelled = cancelled
        self._lock = threading.Lock()
        self._started = False
        self._reason = ""
        self._failed = False

    def available(self) -> bool:
        with self._lock:
            if self._started:
                return True
            if self._failed:
                return False
            try:
                image = ensure_browser_image(self.cli, self.labels, self.events, self.cancelled)
                cancel_kw = {"cancelled": self.cancelled} if self.cancelled is not None else {}
                res = self.cli.run(browser_run_args(self.container, self.network, image, self.labels), timeout=180,
                                   check=False, **cancel_kw)
                if res.returncode != 0:
                    raise RuntimeError("cannot start the browser container: %s" % (res.err or res.out).strip()[-300:])
                self._started = True
                return True
            except VerificationCancelled:
                raise
            except Exception as exc:  # noqa: BLE001 - unavailable means inconclusive, never a guess
                self._failed, self._reason = True, str(exc)
                return False

    def unavailable_reason(self) -> str:
        return "" if self.available() else (self._reason or "docker browser unavailable")

    def visit(self, spec: Any, *, base_url: str, tokens: Sequence[str], oracle_url: Optional[str] = None,
              timeout_s: float = 10.0, settle_ms: int = 500) -> BrowserResult:
        if not self.available():
            return BrowserResult(available=False, error=self.unavailable_reason())
        job: Dict[str, Any] = {"spec": {k: getattr(spec, k, None) for k in _SPEC_FIELDS}, "base_url": base_url,
                               "tokens": list(tokens), "oracle_url": oracle_url, "timeout_s": timeout_s,
                               "settle_ms": settle_ms}
        cancel_kw = {"cancelled": self.cancelled} if self.cancelled is not None else {}
        res = self.cli.run(["exec", "-i", self.container, "python", "/opt/pyspector-browser/driver.py"],
                           timeout=float(timeout_s) + 60.0, check=False,
                           input=json.dumps(job, default=str).encode("utf-8"), **cancel_kw)
        try:
            data = json.loads(res.out.strip().splitlines()[-1]) if res.out.strip() else {}
        except ValueError:
            data = {}
        if res.returncode != 0 or not isinstance(data, dict) or not data:
            return BrowserResult(error="browser driver failed: %s" % (res.err or res.out).strip()[-300:])
        known = {f.name for f in dataclasses.fields(BrowserResult)}
        return BrowserResult(**{k: v for k, v in data.items() if k in known})

    def close(self) -> None:
        with self._lock:
            if self._started:
                self.cli.run(["rm", "-f", self.container], timeout=60, check=False)
                self._started = False


__all__ = ["BROWSER_BASE_IMAGE", "DockerBrowser", "browser_dockerfile", "ensure_browser_image"]
