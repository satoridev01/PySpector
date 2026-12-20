"""Structured, append-only JSONL event log with phase timing.

Used by the verification engine, the fix proof and the online controller so every build/start,
exploitation and fixing cost is observable (plan section 2: "structured timing logs").  Thread-safe;
safe to share across worker threads.  Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, TextIO, Union


class EventLog:
    """Writes one JSON object per line: ``{"ts", "event", "component", ...fields}``.

    ``path`` may be a file (appended, created with parents) and/or ``stream`` (e.g. ``sys.stderr``).
    With neither, events are only kept in :attr:`events` (useful in tests).
    """

    def __init__(
        self,
        path: Optional[Union[str, Path]] = None,
        *,
        stream: Optional[TextIO] = None,
        component: str = "pyspector",
        base_fields: Optional[Dict[str, Any]] = None,
        keep: bool = True,
    ) -> None:
        self.component = component
        self._base = dict(base_fields or {})
        self._stream = stream
        self._lock = threading.Lock()
        self._keep = keep
        self.events: list = []
        self._fh: Optional[TextIO] = None
        if path is not None:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._fh = p.open("a", encoding="utf-8")

    def child(self, **fields: Any) -> "EventLog":
        """A log sharing this log's sinks but adding ``fields`` to every event."""
        child = EventLog.__new__(EventLog)
        child.component = self.component
        child._base = {**self._base, **fields}
        child._stream = self._stream
        child._lock = self._lock
        child._keep = self._keep
        child.events = self.events
        child._fh = self._fh
        return child

    def emit(self, event: str, **fields: Any) -> Dict[str, Any]:
        record: Dict[str, Any] = {"ts": round(time.time(), 6), "event": event, "component": self.component}
        record.update(self._base)
        record.update(fields)
        line = json.dumps(record, default=str, sort_keys=False)
        with self._lock:
            if self._keep:
                self.events.append(record)
            if self._fh is not None:
                self._fh.write(line + "\n")
                self._fh.flush()
            if self._stream is not None:
                self._stream.write(line + "\n")
                self._stream.flush()
        return record

    @contextmanager
    def phase(self, name: str, **fields: Any) -> Iterator[Dict[str, Any]]:
        """Emit ``<name>.start``/``<name>.end`` with ``duration_s`` and ``ok``.  The yielded dict may
        be mutated to attach extra fields to the end event."""
        extra: Dict[str, Any] = {}
        self.emit(name + ".start", **fields)
        started = time.monotonic()
        ok = True
        try:
            yield extra
        except BaseException:
            ok = False
            raise
        finally:
            payload = {**fields, **extra, "duration_s": round(time.monotonic() - started, 6), "ok": ok}
            self.emit(name + ".end", **payload)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


class NullEventLog(EventLog):
    """Discards everything (``events`` stays empty)."""

    def __init__(self) -> None:
        super().__init__(keep=False)
