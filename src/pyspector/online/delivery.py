"""Durable, bounded retries of the work that files a verified finding (the peer review that gates it and the Satori
sync), and the run-wide state of the Satori account.

:class:`RetryLedger` keeps the work that did not complete in one JSON file - ``{"pending": {key: entry}, "failed":
{key: entry}, ...}`` - and one payload file per pending key in the directory named after the file's stem
(``satori-sync.json`` -> ``satori-sync/<key>.json``).  The payload is written before its entry, so a pending entry
always has the data to redo its work; every write is atomic (temporary file + ``os.replace``) under one lock per file,
shared by every instance of it.

Retries: a failure that says something about the work counts as an attempt; one that does not (Satori refused the
account, a model usage limit, a stop of the run) does not.  A pending entry is retried later in the pass once the
backoff of its last attempt has passed (or its ``retry_at``), and at the start of the next pass whatever its backoff.
After ``max_attempts`` counted failures (or a failure that cannot change, ``final``) it moves to ``failed`` and is not
retried again: the entry, its last error and its payload stay for the record.

:class:`AccountRefusal` is shared by every job and lane of a run: once Satori refuses the account (HTTP 401, 402 or
403), no later sync of the run reaches Satori; ``reason`` says why.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from pyspector.online.state import atomic_write_json

#: Wait before the first retry of a failed attempt later in the pass; it doubles with every counted failure.
RETRY_BACKOFF_S = 300.0
RETRY_BACKOFF_CAP_S = 3600.0
_KEY = re.compile(r"^[0-9a-f]{64}$")

_FILE_LOCKS: Dict[str, threading.Lock] = {}
_FILE_LOCKS_GUARD = threading.Lock()


def file_lock(path: Path) -> threading.Lock:
    """The one lock of a state file, shared by every instance that reads-modifies-writes it."""
    with _FILE_LOCKS_GUARD:
        return _FILE_LOCKS.setdefault(os.path.realpath(str(path)), threading.Lock())


def backoff(attempts: int, base: float = RETRY_BACKOFF_S, cap: float = RETRY_BACKOFF_CAP_S) -> float:
    """Seconds to wait after ``attempts`` counted failures (1 -> ``base``, 2 -> 2 x ``base`` ...)."""
    return float(min(cap, base * (2 ** max(0, int(attempts) - 1))))


def _iso(ts: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class RetryLedger:
    """See the module docstring.  Keys are SHA-256 hex digests (they name the payload files)."""

    SECTIONS: Tuple[str, ...] = ("pending", "failed")

    def __init__(self, path: Path, *, max_attempts: int = 3, backoff_s: Optional[float] = None,
                 backoff_cap_s: float = RETRY_BACKOFF_CAP_S, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path)
        self.lock = file_lock(self.path)
        self.payload_dir = self.path.parent / self.path.stem
        self.max_attempts = max(1, int(max_attempts))
        self.backoff_s = RETRY_BACKOFF_S if backoff_s is None else float(backoff_s)
        self.backoff_cap_s = max(float(backoff_cap_s), self.backoff_s)
        self.clock = clock

    # -- the file ---------------------------------------------------------------------------------------------
    def load(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        for section in self.SECTIONS:
            if not isinstance(data.get(section), dict):
                data[section] = {}
        return data

    def update(self, fn: Callable[[Dict[str, Any]], Any]) -> Any:
        """Read-modify-write the file under its lock; returns what ``fn`` returns."""
        with self.lock:
            data = self.load()
            out = fn(data)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(str(tmp), str(self.path))
            return out

    def counts(self) -> Dict[str, int]:
        with self.lock:
            data = self.load()
        return {section: len(data[section]) for section in self.SECTIONS}

    # -- payloads ---------------------------------------------------------------------------------------------
    def payload_path(self, key: str) -> Path:
        if not isinstance(key, str) or not _KEY.match(key):
            raise ValueError("not a ledger key: %r" % (key,))
        return self.payload_dir / ("%s.json" % key)

    def payload(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(self.payload_path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _drop_payload(self, key: str) -> None:
        try:
            self.payload_path(key).unlink()
        except (OSError, ValueError):
            pass

    # -- transitions ------------------------------------------------------------------------------------------
    def queue(self, key: str, fields: Mapping[str, Any], payload: Mapping[str, Any]) -> Dict[str, Any]:
        """Record ``key`` as pending with ``fields``; an entry already pending keeps its attempts and when it was
        first queued.  The payload (private evidence) is written first, into a directory only the owner reads."""
        path = self.payload_path(key)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write_json(path, dict(payload))

        def put(data: Dict[str, Any]) -> Dict[str, Any]:
            entry = data["pending"].get(key)
            if not isinstance(entry, dict):
                data["failed"].pop(key, None)
                entry = {"queued_at": _iso(self.clock()), "attempts": 0}
            entry.update(fields)
            data["pending"][key] = entry
            return dict(entry)
        return self.update(put)

    def failed_attempt(self, key: str, error: str, *, counted: bool = True, retry_at: Optional[float] = None,
                       final: bool = False) -> Dict[str, Any]:
        """Record a failed attempt of the pending ``key``.  The entry it returns says ``gave_up`` when it is not
        retried again (``final``, or ``max_attempts`` counted failures); ``missing`` when ``key`` is not pending."""
        now = self.clock()

        def put(data: Dict[str, Any]) -> Dict[str, Any]:
            entry = data["pending"].get(key)
            if not isinstance(entry, dict):
                return {"attempts": 0, "gave_up": False, "missing": True}
            attempts = int(entry.get("attempts") or 0) + (1 if counted else 0)
            entry.update(attempts=attempts, last_error=str(error or "")[:500], last_attempt_at=_iso(now),
                         next_attempt_at=round(max(now + backoff(max(1, attempts), self.backoff_s, self.backoff_cap_s),
                                                   float(retry_at or 0.0)), 3))
            gave_up = bool(final or attempts >= self.max_attempts)
            if gave_up:
                del data["pending"][key]
                entry["gave_up_at"] = _iso(now)
                data["failed"][key] = entry
            return dict(entry, gave_up=gave_up)
        return self.update(put)

    def finish(self, key: str, section: Optional[str] = None, record: Optional[Mapping[str, Any]] = None) -> None:
        """``key`` is done: its pending entry goes (into ``section`` as ``record`` when given), so does its payload."""
        def put(data: Dict[str, Any]) -> None:
            data["pending"].pop(key, None)
            if section is not None:
                data[section][key] = dict(record or {})
        self.update(put)
        self._drop_payload(key)

    def forget(self, keys: Iterable[str]) -> int:
        """Drop the pending entries of ``keys`` (their work was done another way); how many were pending."""
        wanted = [k for k in keys if isinstance(k, str)]
        with self.lock:
            present = [k for k in wanted if k in self.load()["pending"]]
        if not present:
            return 0

        def put(data: Dict[str, Any]) -> int:
            return sum(1 for k in present if data["pending"].pop(k, None) is not None)
        dropped = self.update(put)
        for key in present:
            self._drop_payload(key)
        return int(dropped or 0)

    def ready(self, entry: Mapping[str, Any], now: float) -> bool:
        """Whether a pending entry may be retried now at all (a subclass holds back work still in progress)."""
        return True

    def due(self, *, due_only: bool) -> List[Tuple[str, Dict[str, Any]]]:
        """The pending entries to retry now, oldest first: every one at the start of a pass, those whose backoff
        has passed later in it (``due_only``)."""
        now = self.clock()
        with self.lock:
            pending = self.load()["pending"]
        out: List[Tuple[str, Dict[str, Any]]] = []
        for key, entry in pending.items():
            if not isinstance(entry, dict) or not _KEY.match(str(key)):
                continue
            if due_only and float(entry.get("next_attempt_at") or 0.0) > now:
                continue
            if not self.ready(entry, now):
                continue
            out.append((key, dict(entry)))
        out.sort(key=lambda kv: (str(kv[1].get("queued_at") or ""), kv[0]))
        return out


class AccountRefusal(threading.Event):
    """Satori refused the account (HTTP 401, 402 or 403) in this run.  One instance is shared by every job and lane
    of a run, so no later sync of the run reaches Satori (the approved findings wait in ``satori-sync.json`` for the
    next pass).  ``reason`` is Satori's answer; ``on_refused(reason, status, repository)`` runs once, on the first
    refusal."""

    def __init__(self, on_refused: Optional[Callable[[str, Optional[int], str], None]] = None) -> None:
        super().__init__()
        self.reason = ""
        self.status: Optional[int] = None
        self.repository = ""
        self.on_refused = on_refused
        self._first = threading.Lock()

    def refuse(self, reason: str, status: Optional[int] = None, repository: str = "") -> bool:
        """Record the refusal; ``True`` for the first one of the run."""
        with self._first:
            if self.is_set():
                return False
            self.reason, self.status, self.repository = str(reason or "refused"), status, str(repository or "")
            self.set()
        if self.on_refused is not None:
            try:
                self.on_refused(self.reason, self.status, self.repository)
            except Exception:  # noqa: BLE001 - reporting the refusal never changes it
                pass
        return True


__all__ = ["AccountRefusal", "RETRY_BACKOFF_CAP_S", "RETRY_BACKOFF_S", "RetryLedger", "backoff", "file_lock"]
