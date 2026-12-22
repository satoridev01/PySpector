"""Read-only view of a batch of individual Odoo Apps playbook invocations.

The temporary batch driver owns ``urls.txt`` and ``apps/<series>/<module>``.
PySpector owns a separate private state directory per app and build.  This
reader joins those two stores for a dashboard; it never changes either one.
Only a batch ``status`` marker means the Satori invocation has completed.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple

from pyspector.online.odoo_apps import AppsSourceError, parse_download_url
from pyspector.online.odoo_single_state import default_root
from pyspector.online.state import read_json


_TOKEN = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")


@dataclass(frozen=True)
class CatalogApp:
    series: str
    module: str
    status: str = "interrupted"  # running, complete, interrupted
    phase: str = ""
    lane: str = ""
    outcome: str = ""             # done, skipped, failed, timeout, stopped, unknown
    reason: str = ""
    findings: int = 0
    causal: int = 0
    verified: int = 0
    fixed: int = 0
    ai_calls: int = 0
    satori_exit: Optional[int] = None
    command_exit: Optional[int] = None
    inconclusive: int = 0
    startup_failures: int = 0
    ai_exploit_calls: int = 0
    ai_dependency_calls: int = 0
    ai_fix_calls: int = 0


@dataclass(frozen=True)
class CatalogSnapshot:
    total: int = 0
    attempted: int = 0
    completed: int = 0
    scanned: int = 0
    skipped: int = 0
    failed: int = 0
    interrupted: int = 0
    findings: int = 0
    causal: int = 0
    verified: int = 0
    fixed: int = 0
    ai_assigned: int = 0
    ai_calls: int = 0
    active: Optional[CatalogApp] = None
    recent: Tuple[CatalogApp, ...] = ()
    running: bool = False
    inconclusive: int = 0
    startup_failures: int = 0
    ai_exploit_calls: int = 0
    ai_dependency_calls: int = 0
    ai_fix_calls: int = 0


def _number(value: Any) -> int:
    try:
        return max(0, int(value)) if not isinstance(value, bool) else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _stat(path: Path) -> Optional[Tuple[int, int]]:
    try:
        stat = path.stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


def _json_lines(path: Path) -> Iterator[Mapping[str, Any]]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as source:
            for line in source:
                try:
                    value = json.loads(line)
                except ValueError:
                    continue  # An active writer may have an unfinished last line.
                if isinstance(value, dict):
                    yield value
    except OSError:
        return


def _batch_running(lock_path: Path) -> bool:
    """Use the driver's OS lock, not a stale pid or a recent log timestamp."""
    if not lock_path.is_file():
        return False
    try:
        import fcntl

        with lock_path.open("rb") as lock:
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (BlockingIOError, OSError):
                return True
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    except (ImportError, OSError):
        return False
    return False


def _exit_codes(path: Path) -> Tuple[Optional[int], Optional[int]]:
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    stripped = content.strip()
    if re.fullmatch(r"-?\d+", stripped):
        return int(stripped), None  # Legacy status contained only the Satori exit.
    values = dict(re.findall(r"^(satori_exit|command_exit)=([^\n]*)$", content, re.M))

    def integer(key: str) -> Optional[int]:
        value = values.get(key, "")
        return int(value) if re.fullmatch(r"-?\d+", value) else None

    return integer("satori_exit"), integer("command_exit")


def _execution_error(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        line = line.strip()
        if line.startswith(("Error: ", "ERROR: ", "curl: ")):
            return line[:300]
    return ""


def _identity(url: str) -> Optional[Tuple[str, str]]:
    try:
        listing = parse_download_url(url)
    except AppsSourceError:
        return None
    return listing.series, listing.technical_name


class CatalogReader:
    """Poll a pinned batch; cache completed app summaries across refreshes."""

    def __init__(self, batch_dir: Path, *, online_state_root: Optional[Path] = None,
                 recent_limit: int = 20) -> None:
        self.batch_dir = Path(batch_dir).expanduser()
        self.online_state_root = (Path(online_state_root).expanduser() if online_state_root is not None
                                  else default_root() / "state")
        self.recent_limit = max(0, int(recent_limit))
        self._list_signature: Optional[Tuple[int, int]] = None
        self._urls: Dict[Tuple[str, str], str] = {}
        self._completed_cache: Dict[Tuple[str, str], Tuple[Tuple[int, int], CatalogApp]] = {}

    def _catalog(self) -> Dict[Tuple[str, str], str]:
        path = self.batch_dir / "urls.txt"
        signature = _stat(path)
        if signature == self._list_signature:
            return self._urls
        self._list_signature = signature
        self._urls = {}
        if signature is None:
            return self._urls
        try:
            source = path.open("r", encoding="utf-8")
        except OSError:
            return self._urls
        with source:
            for raw in source:
                url = raw.strip()
                if not url or url.startswith("#"):
                    continue
                key = _identity(url)
                if key is not None:
                    self._urls.setdefault(key, url)
        return self._urls

    def _attempt(self, key: Tuple[str, str], url: str, started_ns: int,
                 completed_ns: Optional[int]) -> Optional[Path]:
        base = self.online_state_root.joinpath(*key)
        if not base.is_dir():
            return None
        candidates = []
        try:
            builds = list(base.iterdir())
        except OSError:
            return None
        for build in builds:
            if not build.is_dir():
                continue
            pointer = read_json(build / "current.json", {})
            pointed = pointer.get("token") if isinstance(pointer, dict) else None
            for attempt in (build / "attempts").glob("*"):
                if not attempt.is_dir() or not _TOKEN.fullmatch(attempt.name):
                    continue
                state = read_json(attempt / "state.json", {})
                summary = read_json(attempt / "summary.json", {})
                configs = [item.get("config", {}) for item in (state, summary) if isinstance(item, dict)]
                if not any(isinstance(config, dict) and config.get("odoo_app_url") == url for config in configs):
                    continue
                times = [_stat(attempt / name) for name in ("state.json", "summary.json")]
                latest_ns = max((item[0] for item in times if item is not None), default=0)
                # State from a previous pilot (or a later independent run) cannot
                # be attributed to this batch invocation.
                if latest_ns + 2_000_000_000 < started_ns:
                    continue
                if completed_ns is not None and latest_ns > completed_ns + 2_000_000_000:
                    continue
                candidates.append((latest_ns, int(attempt.name == pointed), attempt))
        return max(candidates, default=(0, 0, None))[2]

    @staticmethod
    def _events(attempt: Path) -> Tuple[str, str, Mapping[str, Any]]:
        lane = ""
        phase = ""
        last_end: Mapping[str, Any] = {}
        for event in _json_lines(attempt / "events.jsonl"):
            name = event.get("event")
            if name == "repo.start":
                lane = str(event.get("lane") or lane)
                phase = "starting"
            elif name == "online.status":
                active = event.get("active")
                if isinstance(active, list) and active:
                    item = active[0]
                    if isinstance(item, dict):
                        lane = str(item.get("lane") or lane)
                        phase = str(item.get("phase") or phase)
            elif name == "repo.end":
                last_end = event
                lane = str(event.get("lane") or lane)
                phase = "analysis complete"
        return lane, phase, last_end

    @staticmethod
    def _ai_call_counts(attempt: Path) -> Tuple[int, int, int]:
        """Count only structured evidence of calls, not assignment to an AI worker.

        Peer review is intentionally excluded: its phase can contain cached
        verdicts and multiple findings, without a per-model-call event.
        """
        exploit = dependency = fix = 0
        runs = attempt / "runs"
        if not runs.is_dir():
            return 0, 0, 0
        for path in runs.glob("*/pipeline-events.jsonl"):
            for event in _json_lines(path):
                name = event.get("event")
                if name == "verify.ai.start":
                    exploit += 1
                elif name == "verify.start.ai_addon":
                    dependency += 1
                elif name == "pipeline.fix.ai.end":
                    fix += _number(event.get("attempts"))
        return exploit, dependency, fix

    @staticmethod
    def _result(attempt: Path, summary: Mapping[str, Any], end: Mapping[str, Any]
                ) -> Tuple[str, str, int, int, int, int, int, int]:
        rows = summary.get("repos") if isinstance(summary, dict) else None
        row = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
        metrics = summary.get("metrics") if isinstance(summary, dict) else None
        metrics = metrics if isinstance(metrics, dict) else {}
        result: Mapping[str, Any] = {}
        if not row and not end:
            runs = attempt / "runs"
            if runs.is_dir():
                for path in runs.glob("*/result.json"):
                    candidate = read_json(path, {})
                    if isinstance(candidate, dict) and _stat(path) is not None:
                        result = candidate
                        break
        source = row or end or result
        outcome = str(source.get("outcome") or "")
        reason = str(source.get("reason") or "")
        findings = _number(metrics.get("findings", source.get("findings")))
        causal = _number(metrics.get("causal", source.get("causal")))
        verified = _number(metrics.get("verified", source.get("verified")))
        fixed = _number(metrics.get("fixes_proven", source.get("fixed", source.get("fixes_proven"))))
        verification_outcomes = result.get("verification_outcomes") if isinstance(result, dict) else None
        verification_outcomes = verification_outcomes if isinstance(verification_outcomes, dict) else {}
        inconclusive = _number(metrics.get("inconclusive", source.get(
            "inconclusive", verification_outcomes.get("inconclusive"))))
        startup_failures = _number(metrics.get("startup_failures", source.get("startup_failures")))
        return outcome, reason, findings, causal, verified, fixed, inconclusive, startup_failures

    def _app(self, key: Tuple[str, str], url: str, *, active: bool,
             status_signature: Optional[Tuple[int, int]], started_ns: int) -> CatalogApp:
        if status_signature is not None:
            cached = self._completed_cache.get(key)
            if cached is not None and cached[0] == status_signature:
                return cached[1]
        satori_exit, command_exit = _exit_codes(self.batch_dir.joinpath("apps", *key, "status"))
        attempt = self._attempt(key, url, started_ns, status_signature[0] if status_signature else None)
        summary = read_json(attempt / "summary.json", {}) if attempt is not None else {}
        summary = summary if isinstance(summary, dict) else {}
        lane, phase, end = self._events(attempt) if attempt is not None else ("", "", {})
        if attempt is not None and not lane:
            for path in (attempt / "runs").glob("*/result.json"):
                result = read_json(path, {})
                if isinstance(result, dict) and result.get("lane") in ("ai", "deterministic"):
                    lane = result["lane"]
                    break
        outcome, reason, findings, causal, verified, fixed, inconclusive, startup_failures = (
            self._result(attempt, summary, end) if attempt is not None else ("", "", 0, 0, 0, 0, 0, 0))
        exploit_calls, dependency_calls, fix_calls = (
            self._ai_call_counts(attempt) if attempt is not None else (0, 0, 0))
        calls = exploit_calls + dependency_calls + fix_calls
        if status_signature is not None:
            status = "complete"
            if satori_exit not in (None, 0) or command_exit not in (None, 0):
                outcome = "failed"
                reason = reason or _execution_error(self.batch_dir.joinpath("apps", *key, "run.log")) \
                    or "Satori or playbook command failed"
            elif not outcome:
                outcome = "unknown"
            phase = "complete"
        elif active:
            status = "running"
            if summary and summary.get("status") in ("finished", "failed", "stopped"):
                phase = "Satori finalizing"
            else:
                phase = phase or "downloading/starting"
        else:
            status = "interrupted"
            phase = phase or "interrupted"
        app = CatalogApp(key[0], key[1], status, phase, lane, outcome, reason,
                         findings, causal, verified, fixed, calls, satori_exit, command_exit,
                         inconclusive, startup_failures, exploit_calls, dependency_calls, fix_calls)
        if status_signature is not None and attempt is not None and summary:
            self._completed_cache[key] = (status_signature, app)
        return app

    def read(self) -> CatalogSnapshot:
        urls = self._catalog()
        running = _batch_running(self.batch_dir / "lock")
        attempted = []
        apps_dir = self.batch_dir / "apps"
        # Poll only directories the driver has created.  The pinned catalog can
        # contain thousands of untouched URLs and is cached above.
        for url_path in apps_dir.glob("*/*/url"):
            key = (url_path.parent.parent.name, url_path.parent.name)
            url = urls.get(key)
            if url is None:
                continue
            app_dir = url_path.parent
            url_stat = _stat(url_path)
            if url_stat is None:
                continue
            try:
                if url_path.read_text(encoding="utf-8").strip() != url:
                    continue
            except OSError:
                continue
            status_signature = _stat(app_dir / "status")
            activity = max(url_stat[0], (_stat(app_dir / "run.log") or (0, 0))[0])
            attempted.append((activity, key, url, url_stat[0], status_signature))
        incomplete = [item for item in attempted if item[4] is None]
        active_key = max(incomplete)[1] if running and incomplete else None
        completed = scanned = skipped = failed = interrupted = 0
        findings = causal = verified = fixed = ai_assigned = ai_calls = 0
        inconclusive = startup_failures = 0
        ai_exploit_calls = ai_dependency_calls = ai_fix_calls = 0
        active_app: Optional[CatalogApp] = None
        recent = []
        for activity, key, url, started_ns, status_signature in attempted:
            app = self._app(key, url, active=key == active_key, status_signature=status_signature,
                            started_ns=started_ns)
            if status_signature is not None:
                completed += 1
                if app.outcome == "done":
                    scanned += 1
                elif app.outcome == "skipped":
                    skipped += 1
                elif app.outcome in ("failed", "timeout"):
                    failed += 1
                findings += app.findings
                causal += app.causal
                verified += app.verified
                fixed += app.fixed
                inconclusive += app.inconclusive
                startup_failures += app.startup_failures
                recent.append((status_signature[0], app))
            elif key == active_key:
                active_app = app
            else:
                interrupted += 1
                recent.append((activity, app))
            if app.lane == "ai":
                ai_assigned += 1
            ai_calls += app.ai_calls
            ai_exploit_calls += app.ai_exploit_calls
            ai_dependency_calls += app.ai_dependency_calls
            ai_fix_calls += app.ai_fix_calls
        recent.sort(key=lambda pair: pair[0], reverse=True)
        return CatalogSnapshot(len(urls), len(attempted), completed, scanned, skipped, failed,
                               interrupted, findings, causal, verified, fixed, ai_assigned, ai_calls,
                               active_app, tuple(app for _, app in recent[:self.recent_limit]), running,
                               inconclusive, startup_failures,
                               ai_exploit_calls, ai_dependency_calls, ai_fix_calls)


__all__ = ["CatalogApp", "CatalogReader", "CatalogSnapshot"]
