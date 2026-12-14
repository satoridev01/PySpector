"""Probe event files: tolerant reading and binding of observations to a planned sink and request.

Purpose
    The probe (``_probe_runtime.py``) appends JSONL records to ``PYSPECTOR_PROBE_OUT``.  This module reads
    them back and turns them into :class:`~pyspector.verify.models.ProbeObservation` objects whose
    ``matched_planned_sink`` / ``carries_canary`` flags are what ``VerificationResult.proof_errors``
    checks.

Invariants
    * Reading never raises on partial or garbled lines (the app may be killed mid-write, the reader may
      race the writer): such lines are skipped; a final line without newline is accepted only if it is
      complete JSON.
    * ``matched_planned_sink`` requires ALL of: normalised path match of the file (event path may extend the planned one as a suffix), event line
      within ``[sink.line, sink.end_line or sink.line]``, call text equal after whitespace
      normalisation.  The ``sink_id`` alone never matches.
    * ``carries_canary`` requires that the event recorded at least one token that is in the supplied
      run canaries (and, if given, equals ``token``).  An empty ``canaries`` means "nothing to carry".
    * An observation is bound to ONE request by passing ``after_ts`` (taken just before the request was
      sent) and/or the request-specific ``token``: events outside are ignored.
"""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pyspector.verify.models import ProbeObservation, SinkTarget

Event = Dict[str, Any]


# --------------------------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------------------------

def parse_event_line(line: str) -> Optional[Event]:
    """One JSON object per line, or None for blank/garbled/non-object lines."""
    line = line.strip()
    if not line or line[0] != "{":
        return None
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def parse_events(text: str) -> List[Event]:
    return [e for e in (parse_event_line(l) for l in text.split("\n")) if e is not None]


def read_events(path: "os.PathLike[str] | str") -> List[Event]:
    """All parseable events of ``path`` (``[]`` when it does not exist yet)."""
    events, _ = read_events_from(path, 0)
    return events


def read_events_from(path: "os.PathLike[str] | str", offset: int = 0) -> Tuple[List[Event], int]:
    """Events appended after byte ``offset``; returns ``(events, new_offset)``.

    Only complete (newline terminated) lines advance the offset so a half-written record is picked up
    by the next call.  A truncated/rotated file restarts from 0.
    """
    p = Path(path)
    try:
        size = p.stat().st_size
        if size < offset:
            offset = 0
        with open(p, "rb") as fh:
            fh.seek(offset)
            chunk = fh.read()
    except OSError:
        return [], offset
    end = chunk.rfind(b"\n")
    if end < 0:
        return [], offset
    complete = chunk[:end + 1]
    events = parse_events(complete.decode("utf-8", "replace"))
    # a final line without a newline is complete JSON if it parses: surface it, keep the offset
    tail = chunk[end + 1:]
    if tail.strip():
        extra = parse_event_line(tail.decode("utf-8", "replace"))
        if extra is not None:
            events.append(extra)
    return events, offset + len(complete)


# --------------------------------------------------------------------------------------------
# selection helpers
# --------------------------------------------------------------------------------------------

def sink_events(events: Iterable[Event]) -> List[Event]:
    """Events recorded by the call-site proxy (``kind`` absent counts as a sink event)."""
    return [e for e in events if e.get("kind", "sink") == "sink"]


def audit_events(events: Iterable[Event], names: Optional[Sequence[str]] = None) -> List[Event]:
    return [e for e in events if e.get("kind") == "audit" and (names is None or e.get("event") in names)]


def events_after(events: Iterable[Event], ts: float) -> List[Event]:
    """Events recorded at or after ``ts`` (seconds since the epoch)."""
    return [e for e in events if isinstance(e.get("ts"), (int, float)) and e["ts"] >= ts]


def events_between(events: Iterable[Event], start: float, end: float) -> List[Event]:
    return [e for e in events if isinstance(e.get("ts"), (int, float)) and start <= e["ts"] <= end]


def events_carrying(events: Iterable[Event], token: str) -> List[Event]:
    """Events whose dangerous argument carried ``token``."""
    return [e for e in events if token in (e.get("canaries") or ())]


def events_for_sink(events: Iterable[Event], sink_id: str) -> List[Event]:
    return [e for e in events if e.get("sink_id") == sink_id]


# --------------------------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------------------------

def normalise_path(path: str) -> str:
    text = (path or "").replace("\\", "/")
    parts = [p for p in text.split("/") if p not in ("", ".")]
    return "/".join(parts)


def paths_match(event_path: str, planned_path: str) -> bool:
    """Normalised equality, or the event path ends with the planned relative path at a ``/`` boundary
    (an absolute sandbox path matches its project-relative plan; never the other way round)."""
    a, b = normalise_path(event_path), normalise_path(planned_path)
    if not a or not b:
        return False
    return a == b or a.endswith("/" + b)


def normalise_call(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def matches_planned_sink(event: Event, sink: SinkTarget) -> bool:
    """File (path suffix) + line within the planned span + call text all agree."""
    try:
        line = int(event.get("line") or 0)
    except (TypeError, ValueError):
        return False
    last = sink.end_line if sink.end_line is not None else sink.line
    if not (sink.line <= line <= max(last, sink.line)):
        return False
    if not paths_match(str(event.get("file", "")), sink.file):
        return False
    call = normalise_call(str(event.get("call", "")))
    return bool(call) and call == normalise_call(sink.call)


def _carries(event: Event, canaries: Sequence[str], token: Optional[str]) -> bool:
    hits = set(event.get("canaries") or ())
    if token is not None:
        return token in hits and (not canaries or token in canaries)
    return bool(hits & set(canaries))


def _to_observation(event: Event, matched: bool, carries: bool) -> ProbeObservation:
    try:
        line = int(event.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    ts = event.get("ts")
    return ProbeObservation(
        sink_id=str(event.get("sink_id", "")), file=str(event.get("file", "")), line=line,
        call=str(event.get("call", "")), matched_planned_sink=matched, carries_canary=carries,
        argument_index=event.get("arg_index"), argument_digest=event.get("digest"),
        ts=float(ts) if isinstance(ts, (int, float)) else None,
    )


def observation_for(sink: SinkTarget, events: Iterable[Event], canaries: Sequence[str], *,
                    after_ts: Optional[float] = None, before_ts: Optional[float] = None,
                    token: Optional[str] = None) -> Optional[ProbeObservation]:
    """The best observation of ``sink`` among ``events``, bound to one request when ``after_ts`` /
    ``before_ts`` / ``token`` are given.

    Preference: matched and carrying the canary (earliest), then matched without it, then - only when
    an event claims this ``sink_id`` but at the wrong place - that event with ``matched_planned_sink``
    False.  ``None`` when the sink was not observed at all.
    """
    pool = sink_events(events)
    if after_ts is not None:
        pool = events_after(pool, after_ts)
    if before_ts is not None:
        pool = [e for e in pool if isinstance(e.get("ts"), (int, float)) and e["ts"] <= before_ts]
    if token is not None:
        pool = events_carrying(pool, token)
    pool.sort(key=lambda e: (e.get("ts") if isinstance(e.get("ts"), (int, float)) else 0.0,
                             e.get("seq") if isinstance(e.get("seq"), int) else 0))
    matched = [e for e in pool if matches_planned_sink(e, sink)]
    for e in matched:
        if _carries(e, canaries, token):
            return _to_observation(e, True, True)
    if matched:
        return _to_observation(matched[0], True, False)
    own = [e for e in pool if sink.sink_id and e.get("sink_id") == sink.sink_id]
    if own:
        return _to_observation(own[0], False, _carries(own[0], canaries, token))
    return None


def corroboration(events: Iterable[Event], sink: SinkTarget, names: Optional[Sequence[str]] = None, *,
                  after_ts: Optional[float] = None) -> List[Event]:
    """Audit-hook events attributed (caller frame or stack) to the planned file and line span.

    Not binding evidence: it supports a verdict (e.g. ``os.system`` really ran at the planned line).
    """
    pool = audit_events(events, names)
    if after_ts is not None:
        pool = events_after(pool, after_ts)
    last = sink.end_line if sink.end_line is not None else sink.line
    out: List[Event] = []
    for e in pool:
        frames = [(str(e.get("file", "")), e.get("line"))]
        for item in e.get("stack") or ():
            f, _, n = str(item).rpartition(":")
            frames.append((f, int(n) if n.isdigit() else None))
        if any(paths_match(f, sink.file) and isinstance(n, int) and sink.line <= n <= last
               for f, n in frames):
            out.append(e)
    return out


EXEC_EVENTS = ("os.system", "subprocess.Popen", "os.posix_spawn", "os.exec")

#: Characters that give a command line a meaning of its own in a POSIX shell (expansion, quoting, chaining,
#: redirection, assignment): a command without any of them runs exactly its whitespace-separated words.
_SHELL_SYNTAX = re.compile(r"""[$`*?\[\]~;&|<>(){}\\'"!#=\n]""")
_SHELLS = ("sh", "bash", "dash")
#: The probe's preview of a ``subprocess.Popen`` audit event: ``"%s %r cwd=%s" % (executable, args, cwd)``.
_POPEN_PREVIEW = re.compile(r"^\S+ (\[.*\]) cwd=")


def _shell_words(command: str) -> Optional[List[str]]:
    return command.split() if command.strip() and not _SHELL_SYNTAX.search(command) else None


def exec_call(events: Iterable[Event], sink: SinkTarget, *, after_ts: Optional[float] = None) -> Optional[List[str]]:
    """The program and arguments the code in the planned ``sink``'s file asked the system to run, the same whether
    through a shell (``/bin/sh -c "dig example.com"``) or without one (``["dig", "example.com"]``): from the first
    command-execution audit event raised from that file (any line: a fix moves the call when it adds a helper above
    it) after ``after_ts``.  ``None`` when none was seen, its preview was cut, or the shell gives the command line a
    meaning of its own (then no shell-free call is the same)."""
    pool = audit_events(events, ("subprocess.Popen", "os.system"))
    if after_ts is not None:
        pool = events_after(pool, after_ts)
    pool.sort(key=lambda e: (e.get("ts") if isinstance(e.get("ts"), (int, float)) else 0.0,
                             e.get("seq") if isinstance(e.get("seq"), int) else 0))
    for event in pool:
        frames = [str(event.get("file", ""))] + [str(item).rpartition(":")[0] for item in event.get("stack") or ()]
        if not any(paths_match(f, sink.file) for f in frames if f):
            continue
        preview = str(event.get("arg") or "")
        if event.get("event") == "os.system":
            return _shell_words(preview)
        found = _POPEN_PREVIEW.match(preview)
        if not found:
            return None
        try:
            argv = [a if isinstance(a, str) else None for a in ast.literal_eval(found.group(1))]
        except (ValueError, SyntaxError, TypeError):
            return None
        if not argv or None in argv:
            return None
        if len(argv) == 3 and os.path.basename(argv[0]) in _SHELLS and argv[1] == "-c":
            return _shell_words(argv[2])
        return argv
    return None


def exec_attribution(events: Iterable[Event], sink: SinkTarget, token: str, *,
                     after_ts: Optional[float] = None) -> Tuple[List[Event], List[Event]]:
    """Command-execution audit events that carry ``token``, split into ``(inside, outside)`` the dynamic
    extent of the planned ``sink`` (the probe tags audit events raised while the wrapped call runs with
    ``in_sink``).  An effect produced by a process that was spawned *outside* the planned call (another
    sink consuming the same request value) must not be credited to the planned sink."""
    pool = audit_events(events, EXEC_EVENTS)
    if after_ts is not None:
        pool = events_after(pool, after_ts)
    carrying = [e for e in pool if token in (e.get("canaries") or ())]
    # An event belongs to the planned call when it was raised inside the wrapped call's dynamic extent
    # (``in_sink``) or - for calls whose work happens after the wrapper returned (``await
    # asyncio.create_subprocess_shell(...)``) - when its user frame is the planned file/line span.
    by_frame = {id(e) for e in corroboration(carrying, sink, names=None)}
    inside = [e for e in carrying if e.get("in_sink") == sink.sink_id or id(e) in by_frame]
    outside = [e for e in carrying if not (e.get("in_sink") == sink.sink_id or id(e) in by_frame)]
    return inside, outside
