"""Durable SQLite work queue of repositories (``<state-dir>/queue.sqlite``).

Invariants:
* One row per ``(full_name, revision)``; ``enqueue`` is idempotent (``INSERT OR IGNORE``), so a
  resumed discovery pass never duplicates or resurrects finished work.  ``revision`` is ``''`` for
  "unpinned"; the commit actually analysed is stored in ``resolved_revision`` on completion.
* Status machine: ``pending -> leased -> running -> done | failed | skipped``; a retryable failure
  or an expired lease goes back to ``pending`` with exponential backoff (``next_attempt_at``) until
  ``max_attempts`` is spent, then ``failed``.  ``attempts`` counts leases handed out.
* All state changes run inside ``BEGIN IMMEDIATE`` transactions on a per-thread connection (WAL,
  ``busy_timeout``), so leasing is atomic across threads and processes: a row is never handed to two
  owners.  ``complete`` / ``fail`` / ``skip`` / ``heartbeat`` are owner-checked (they return ``False``
  when the lease was lost) unless ``owner=None`` is passed explicitly for maintenance.
* Time comes from an injectable ``clock`` (epoch seconds) so expiry/backoff are testable.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Union

PENDING, LEASED, RUNNING, DONE, FAILED, SKIPPED = "pending", "leased", "running", "done", "failed", "skipped"
STATUSES = (PENDING, LEASED, RUNNING, DONE, FAILED, SKIPPED)

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_BASE = 30.0
DEFAULT_BACKOFF_CAP = 1800.0
BUSY_TIMEOUT_MS = 30000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    revision TEXT NOT NULL DEFAULT '',
    resolved_revision TEXT,
    language TEXT,
    stars INTEGER,
    size_kb INTEGER,
    pushed_at TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_until REAL,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    last_error TEXT,
    result_path TEXT,
    shape_hint TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'git',
    UNIQUE (full_name, revision)
);
CREATE INDEX IF NOT EXISTS repos_status ON repos (status, next_attempt_at, id);
"""

_COLUMNS = ("id", "full_name", "url", "revision", "resolved_revision", "language", "stars", "size_kb", "pushed_at",
            "status", "attempts", "lease_owner", "lease_until", "next_attempt_at", "last_error", "result_path",
            "shape_hint", "created_at", "updated_at", "source_kind")


@dataclass
class RepoRow:
    id: int
    full_name: str
    url: str
    revision: str
    resolved_revision: Optional[str]
    language: Optional[str]
    stars: Optional[int]
    size_kb: Optional[int]
    pushed_at: Optional[str]
    status: str
    attempts: int
    lease_owner: Optional[str]
    lease_until: Optional[float]
    next_attempt_at: float
    last_error: Optional[str]
    result_path: Optional[str]
    shape_hint: Optional[str]
    created_at: float
    updated_at: float
    source_kind: str = "git"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _row(r: Sequence[Any]) -> RepoRow:
    return RepoRow(*r)


def backoff_seconds(attempts: int, base: float = DEFAULT_BACKOFF_BASE, cap: float = DEFAULT_BACKOFF_CAP) -> float:
    """Deterministic exponential backoff after ``attempts`` failed attempts (1 -> base, 2 -> 2*base, ...)."""
    if attempts <= 0:
        return 0.0
    return float(min(cap, base * (2 ** (attempts - 1))))


def _get(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


class RepoQueue:
    """Thread- and multi-process-safe queue; open one instance per process (threads may share it)."""

    def __init__(self, path: Union[str, os.PathLike], *, max_attempts: int = DEFAULT_MAX_ATTEMPTS,
                 backoff_base: float = DEFAULT_BACKOFF_BASE, backoff_cap: float = DEFAULT_BACKOFF_CAP,
                 clock: Callable[[], float] = time.time) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_attempts = max_attempts
        self.backoff_base = backoff_base
        self.backoff_cap = backoff_cap
        self.clock = clock
        self._local = threading.local()
        self._conns: List[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._closed = False
        conn = self._conn()
        for stmt in _SCHEMA.split(";"):
            if stmt.strip():
                conn.execute(stmt)
        # Existing run directories predate artifact sources.  Add the column without
        # changing their queue rows or their unique (name, revision) key.
        columns = {row[1] for row in conn.execute("PRAGMA table_info(repos)")}
        if "source_kind" not in columns:
            conn.execute("ALTER TABLE repos ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'git'")

    # ------------------------------------------------------------ connections
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            if self._closed:
                raise RuntimeError("queue is closed")
            conn = sqlite3.connect(str(self.path), timeout=BUSY_TIMEOUT_MS / 1000.0, isolation_level=None,
                                   check_same_thread=False)
            conn.execute("PRAGMA busy_timeout=%d" % BUSY_TIMEOUT_MS)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
            with self._conns_lock:
                self._conns.append(conn)
        return conn

    def _tx(self) -> "_Tx":
        return _Tx(self._conn())

    def close(self) -> None:
        self._closed = True
        with self._conns_lock:
            conns, self._conns = self._conns, []
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()

    def __enter__(self) -> "RepoQueue":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------ enqueue
    def enqueue(self, candidate: Any) -> bool:
        """Insert one repo (mapping or object with ``full_name``/``url``/...); ``False`` if it already exists."""
        return self.enqueue_many([candidate]) == 1

    def enqueue_many(self, candidates: Iterable[Any]) -> int:
        """Idempotently insert repos in one transaction; returns how many were new."""
        now = self.clock()
        inserted = 0
        with self._tx() as conn:
            for c in candidates:
                full_name = _get(c, "full_name")
                if not full_name:
                    raise ValueError("candidate without full_name")
                cur = conn.execute(
                    "INSERT OR IGNORE INTO repos (full_name, url, revision, language, stars, size_kb, pushed_at,"
                    " shape_hint, created_at, updated_at, source_kind) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (full_name, _get(c, "url") or "", _get(c, "revision") or "", _get(c, "language"),
                     _get(c, "stars"), _get(c, "size_kb"), _get(c, "pushed_at"), _get(c, "shape_hint"), now, now,
                     _get(c, "source_kind") or "git"))
                inserted += cur.rowcount
        return inserted

    # ------------------------------------------------------------ leasing
    def lease(self, n: int, owner: str, ttl: float, *, prefer_max_size_kb: Optional[int] = None) -> List[RepoRow]:
        """Atomically take up to ``n`` ready rows (oldest id first) for ``owner`` for ``ttl`` seconds.  With
        ``prefer_max_size_kb``, the ready rows of a known size of at most that many KiB come first (a size of 0 is
        unknown); the others are taken only when none of those is ready."""
        if n <= 0:
            return []
        now = self.clock()
        with self._tx() as conn:
            self._requeue_expired(conn, now)
            rows = []
            if prefer_max_size_kb is not None:
                rows = conn.execute(
                    "SELECT id FROM repos WHERE status='pending' AND next_attempt_at<=? AND size_kb BETWEEN 1 AND ?"
                    " ORDER BY id LIMIT ?", (now, int(prefer_max_size_kb), n)).fetchall()
            if not rows:
                rows = conn.execute(
                    "SELECT id FROM repos WHERE status='pending' AND next_attempt_at<=? ORDER BY id LIMIT ?",
                    (now, n)).fetchall()
            ids = [r[0] for r in rows]
            for i in ids:
                conn.execute("UPDATE repos SET status='leased', lease_owner=?, lease_until=?, attempts=attempts+1,"
                             " updated_at=? WHERE id=?", (owner, now + ttl, now, i))
            if not ids:
                return []
            marks = ",".join("?" * len(ids))
            out = conn.execute("SELECT %s FROM repos WHERE id IN (%s) ORDER BY id" % (",".join(_COLUMNS), marks),
                               ids).fetchall()
        return [_row(r) for r in out]

    def _requeue_expired(self, conn: sqlite3.Connection, now: float, *, force: bool = False) -> int:
        cond = "status IN ('leased','running')" + ("" if force else " AND lease_until IS NOT NULL AND lease_until<=?")
        args: tuple = () if force else (now,)
        rows = conn.execute("SELECT id, attempts FROM repos WHERE " + cond, args).fetchall()
        for rid, attempts in rows:
            reason = "lease expired" if not force else "interrupted by restart"
            if attempts >= self.max_attempts:
                conn.execute("UPDATE repos SET status='failed', lease_owner=NULL, lease_until=NULL, last_error=?,"
                             " updated_at=? WHERE id=?", ("%s (attempt limit reached)" % reason, now, rid))
            else:
                conn.execute("UPDATE repos SET status='pending', lease_owner=NULL, lease_until=NULL, last_error=?,"
                             " next_attempt_at=?, updated_at=? WHERE id=?",
                             (reason, now + backoff_seconds(attempts, self.backoff_base, self.backoff_cap), now, rid))
        return len(rows)

    def requeue_expired(self) -> int:
        """Return expired leases to ``pending`` (or ``failed`` when out of attempts); returns the count."""
        with self._tx() as conn:
            return self._requeue_expired(conn, self.clock())

    def recover_inflight(self) -> int:
        """Resume support: the caller holds the instance lock, so every leased/running row is orphaned
        from a crashed run.  Requeue them all at once (no backoff wait beyond the normal schedule)."""
        now = self.clock()
        with self._tx() as conn:
            rows = conn.execute("SELECT id, attempts FROM repos WHERE status IN ('leased','running')").fetchall()
            for rid, attempts in rows:
                if attempts >= self.max_attempts:
                    conn.execute("UPDATE repos SET status='failed', lease_owner=NULL, lease_until=NULL,"
                                 " last_error='interrupted by restart (attempt limit reached)', updated_at=?"
                                 " WHERE id=?", (now, rid))
                else:
                    conn.execute("UPDATE repos SET status='pending', lease_owner=NULL, lease_until=NULL,"
                                 " last_error='interrupted by restart', next_attempt_at=?, updated_at=? WHERE id=?",
                                 (now, now, rid))
            return len(rows)

    def _owned(self, conn: sqlite3.Connection, repo_id: int, owner: Optional[str], states: Sequence[str]):
        row = conn.execute("SELECT status, lease_owner, attempts FROM repos WHERE id=?", (repo_id,)).fetchone()
        if row is None or row[0] not in states:
            return None
        if owner is not None and row[1] != owner:
            return None
        return row

    def mark_running(self, repo_id: int, owner: Optional[str]) -> bool:
        now = self.clock()
        with self._tx() as conn:
            if self._owned(conn, repo_id, owner, (LEASED, RUNNING)) is None:
                return False
            conn.execute("UPDATE repos SET status='running', updated_at=? WHERE id=?", (now, repo_id))
            return True

    def heartbeat(self, repo_id: int, owner: Optional[str], ttl: float) -> bool:
        """Extend the lease; ``False`` means the lease was lost (expired and re-leased, or finished)."""
        now = self.clock()
        with self._tx() as conn:
            if self._owned(conn, repo_id, owner, (LEASED, RUNNING)) is None:
                return False
            conn.execute("UPDATE repos SET lease_until=?, updated_at=? WHERE id=?", (now + ttl, now, repo_id))
            return True

    def heartbeat_many(self, repo_ids: Iterable[int], owner: str, ttl: float) -> List[int]:
        """Extend several leases; returns the ids whose lease is no longer owned."""
        return [i for i in repo_ids if not self.heartbeat(i, owner, ttl)]

    def _finish(self, repo_id: int, owner: Optional[str], status: str, error: Optional[str],
                result_path: Optional[str], resolved_revision: Optional[str], shape_hint: Optional[str]) -> bool:
        now = self.clock()
        with self._tx() as conn:
            if self._owned(conn, repo_id, owner, (LEASED, RUNNING)) is None:
                return False
            conn.execute(
                "UPDATE repos SET status=?, lease_owner=NULL, lease_until=NULL, last_error=?,"
                " result_path=COALESCE(?, result_path), resolved_revision=COALESCE(?, resolved_revision),"
                " shape_hint=COALESCE(?, shape_hint), updated_at=? WHERE id=?",
                (status, error, result_path, resolved_revision, shape_hint, now, repo_id))
            return True

    def complete(self, repo_id: int, owner: Optional[str], *, result_path: Optional[str] = None,
                 resolved_revision: Optional[str] = None, shape_hint: Optional[str] = None) -> bool:
        return self._finish(repo_id, owner, DONE, None, result_path, resolved_revision, shape_hint)

    def skip(self, repo_id: int, owner: Optional[str], reason: str, *, resolved_revision: Optional[str] = None) -> bool:
        return self._finish(repo_id, owner, SKIPPED, reason, None, resolved_revision, None)

    def fail(self, repo_id: int, owner: Optional[str], error: str, *, retryable: bool = True) -> Optional[str]:
        """Record a failure.  Returns the new status (``pending`` for a retry, else ``failed``) or ``None``
        when the lease was lost."""
        now = self.clock()
        with self._tx() as conn:
            row = self._owned(conn, repo_id, owner, (LEASED, RUNNING))
            if row is None:
                return None
            attempts = row[2]
            if retryable and attempts < self.max_attempts:
                conn.execute("UPDATE repos SET status='pending', lease_owner=NULL, lease_until=NULL, last_error=?,"
                             " next_attempt_at=?, updated_at=? WHERE id=?",
                             (error, now + backoff_seconds(attempts, self.backoff_base, self.backoff_cap), now,
                              repo_id))
                return PENDING
            conn.execute("UPDATE repos SET status='failed', lease_owner=NULL, lease_until=NULL, last_error=?,"
                         " updated_at=? WHERE id=?", (error, now, repo_id))
            return FAILED

    def defer(self, repo_id: int, owner: Optional[str], error: str, *, until: float) -> bool:
        """Put a leased row back to ``pending`` until ``until`` without spending its attempt: what stopped it says
        nothing about the repository (GitHub's API budget is spent until its reset).  ``False`` when the lease was
        lost."""
        now = self.clock()
        with self._tx() as conn:
            if self._owned(conn, repo_id, owner, (LEASED, RUNNING)) is None:
                return False
            conn.execute("UPDATE repos SET status='pending', attempts=MAX(attempts - 1, 0), lease_owner=NULL,"
                         " lease_until=NULL, last_error=?, next_attempt_at=?, updated_at=? WHERE id=?",
                         (error, max(float(until), now), now, repo_id))
            return True

    def reopen_failed(self, error_prefix: Optional[str] = None) -> int:
        """Make failed rows pending again with a fresh attempt budget (operator-requested retry); with
        ``error_prefix``, only the rows whose last error starts with it (``"clone timeout:"``: the repositories whose
        clones a degraded network stopped)."""
        now = self.clock()
        with self._tx() as conn:
            if error_prefix:
                cur = conn.execute("UPDATE repos SET status='pending', attempts=0, next_attempt_at=0, updated_at=?"
                                   " WHERE status='failed' AND substr(COALESCE(last_error, ''), 1, ?)=?",
                                   (now, len(error_prefix), error_prefix))
            else:
                cur = conn.execute("UPDATE repos SET status='pending', attempts=0, next_attempt_at=0, updated_at=?"
                                   " WHERE status='failed'", (now,))
            return cur.rowcount

    # ------------------------------------------------------------ queries
    def get(self, repo_id: int) -> Optional[RepoRow]:
        r = self._conn().execute("SELECT %s FROM repos WHERE id=?" % ",".join(_COLUMNS), (repo_id,)).fetchone()
        return _row(r) if r else None

    def find(self, full_name: str, revision: str = "") -> Optional[RepoRow]:
        r = self._conn().execute("SELECT %s FROM repos WHERE full_name=? AND revision=?" % ",".join(_COLUMNS),
                                 (full_name, revision or "")).fetchone()
        return _row(r) if r else None

    def rows(self, status: Optional[str] = None) -> List[RepoRow]:
        sql = "SELECT %s FROM repos" % ",".join(_COLUMNS)
        args: tuple = ()
        if status:
            sql += " WHERE status=?"
            args = (status,)
        return [_row(r) for r in self._conn().execute(sql + " ORDER BY id", args).fetchall()]

    def stats(self) -> Dict[str, int]:
        """Counts per status plus ``total``, ``retrying`` (pending with a failed attempt) and ``remaining``."""
        counts = {s: 0 for s in STATUSES}
        for status, n in self._conn().execute("SELECT status, COUNT(*) FROM repos GROUP BY status"):
            counts[status] = n
        retrying = self._conn().execute("SELECT COUNT(*) FROM repos WHERE status='pending' AND attempts>0").fetchone()[0]
        out: Dict[str, int] = dict(counts)
        out["total"] = sum(counts.values())
        out["retrying"] = retrying
        out["remaining"] = counts[PENDING] + counts[LEASED] + counts[RUNNING]
        return out

    def next_ready_in(self) -> Optional[float]:
        """Seconds until a pending row becomes leasable (0 if one is ready now, ``None`` if none pending)."""
        r = self._conn().execute("SELECT MIN(next_attempt_at) FROM repos WHERE status='pending'").fetchone()[0]
        if r is None:
            return None
        return max(0.0, r - self.clock())

    def is_finished(self) -> bool:
        return self.stats()["remaining"] == 0


class _Tx:
    """``BEGIN IMMEDIATE`` ... ``COMMIT`` / ``ROLLBACK`` context manager."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def __enter__(self) -> sqlite3.Connection:
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self.conn.execute("COMMIT")
        else:
            try:
                self.conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
