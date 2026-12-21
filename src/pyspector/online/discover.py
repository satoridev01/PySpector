"""Repository discovery: GitHub search, ``--repos FILE`` import, filters, de-duplication, ordering.

Invariants:
* Network access happens only through an injected ``GitHubClient`` (tests pass a fake transport).
* Queries are built from validated parts only (language/stars/size/time bounds are never free text).
* Results are ordered deterministically: stars descending (unknown last), then ``full_name``
  case-folded, then revision; duplicates are keyed by ``(full_name.casefold(), revision)`` and the
  first occurrence wins.
* GitHub returns at most 1000 results per query: unlimited discovery bisects the ``pushed:`` window
  until each window fits, newest pushes first; a ``limit <= 1000`` instead uses one ``sort=stars`` query and
  stops early.
* A pass stops after ``max_raw`` results, and far more repositories are pushed than one pass reaches (about 150,000
  Python repositories a day): with a :class:`Coverage` the windows already walked are kept in the state directory,
  so the next pass walks what is left, the pushes since the last pass first, then older ones, instead of walking
  the same oldest windows again.
* ``--repos FILE`` entries: ``owner/repo[@rev]``, ``https://github.com/o/r[.git][@rev]`` and (with
  ``allow_local``) local directories; ``#`` comments and blank lines are ignored; bad lines are
  reported with their line number rather than silently dropped.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from pyspector.online.github import GitHubClient, InvalidRepoURL, parse_repo_spec, validate_revision
from pyspector.online.state import atomic_write_json, read_json
from pyspector.online.timeparse import format_github_time, parse_timestamp

DEFAULT_MAX_SIZE_KB = 100 * 1024
SEARCH_CAP = 1000
PER_PAGE = 100
MIN_WINDOW = timedelta(minutes=2)
FORK_MODES = ("exclude", "include", "only")
_LANG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 +#.\-]{0,40}$")


@dataclass
class RepoCandidate:
    full_name: str
    url: str = ""
    revision: str = ""
    language: Optional[str] = None
    stars: Optional[int] = None
    size_kb: Optional[int] = None
    pushed_at: Optional[str] = None
    forks: Optional[int] = None
    fork: bool = False
    archived: bool = False
    default_branch: Optional[str] = None
    local_path: Optional[str] = None
    shape_hint: Optional[str] = None
    web_hint: int = 0                     # how much name/description/topics suggest a web application (0-3)
    source_kind: str = "git"              # git, local, or a pinned non-Git artifact source

    @property
    def key(self) -> Tuple[str, str]:
        return (self.full_name.casefold(), self.revision)

    @property
    def is_local(self) -> bool:
        return self.local_path is not None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_api_item(cls, item: Dict[str, Any]) -> "RepoCandidate":
        """Parse one ``/search/repositories`` item; raises ``ValueError`` when ``full_name`` is unusable."""
        full_name = item.get("full_name")
        if not isinstance(full_name, str) or not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$",
                                                          full_name):
            raise ValueError("bad full_name in search item: %r" % (full_name,))

        def as_int(v: Any) -> Optional[int]:
            return v if isinstance(v, int) and not isinstance(v, bool) else None

        return cls(
            full_name=full_name,
            url="https://github.com/%s.git" % full_name,
            language=item.get("language"), stars=as_int(item.get("stargazers_count")),
            size_kb=as_int(item.get("size")), pushed_at=item.get("pushed_at"), forks=as_int(item.get("forks_count")),
            fork=bool(item.get("fork")), archived=bool(item.get("archived")),
            default_branch=item.get("default_branch"),
            web_hint=web_hint(full_name, item.get("description"), item.get("topics")))


_WEB_FRAMEWORK = re.compile(r"\b(?:flask|fastapi|django|starlette|aiohttp|sanic|quart|litestar|tornado|bottle|"
                            r"falcon|pyramid|streamlit-?api)\b", re.I)
_WEB_WORD = re.compile(r"\b(?:web ?app|webapp|web|api|rest|restful|backend|server|dashboard|portal|admin|crud|saas|"
                       r"platform|service|microservice|cms|blog|shop|store|e-?commerce|management system)\b", re.I)
_NOT_WEB = re.compile(r"\b(?:library|sdk|cli|toolkit|dataset|benchmark|paper|course|tutorial|notebook|homework|"
                      r"leetcode|awesome|dotfiles|skills?|prompts?|model weights|checkpoints?)\b", re.I)


def web_hint(name: Any, description: Any, topics: Any) -> int:
    """0-3: how strongly the repository presents itself as a web application (frameworks count double); a repository
    that presents itself as a library, dataset or course counts one less.  Only the order of the queue uses it."""
    text = " ".join([str(name or "").replace("-", " ").replace("_", " "), str(description or "")]
                    + [str(t).replace("-", " ") for t in (topics or []) if isinstance(t, str)])
    score = (2 if _WEB_FRAMEWORK.search(text) else 0) + (1 if _WEB_WORD.search(text) else 0)
    if _NOT_WEB.search(text):
        score -= 1
    return max(0, min(3, score))


# ---------------------------------------------------------------------------- query building

def build_query(*, language: str = "Python", since: Optional[datetime] = None, until: Optional[datetime] = None,
                min_stars: int = 0, max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB, forks: str = "exclude",
                archived: bool = False) -> str:
    """GitHub search ``q`` string.  ``since``/``until`` bound ``pushed:`` (inclusive)."""
    if not _LANG_RE.match(language or ""):
        raise ValueError("invalid language %r" % (language,))
    if forks not in FORK_MODES:
        raise ValueError("forks must be one of %s" % (FORK_MODES,))
    if min_stars < 0:
        raise ValueError("min_stars must be >= 0")
    lang = '"%s"' % language if " " in language else language
    parts = ["language:%s" % lang]
    if min_stars:
        parts.append("stars:>=%d" % min_stars)
    if max_size_kb is not None:
        if max_size_kb < 1:
            raise ValueError("max_size_kb must be >= 1")
        parts.append("size:<=%d" % max_size_kb)
    if not archived:
        parts.append("archived:false")
    parts.append({"exclude": "fork:false", "include": "fork:true", "only": "fork:only"}[forks])
    if since is not None and until is not None:
        parts.append("pushed:%s..%s" % (format_github_time(since), format_github_time(until)))
    elif since is not None:
        parts.append("pushed:>=%s" % format_github_time(since))
    elif until is not None:
        parts.append("pushed:<=%s" % format_github_time(until))
    return " ".join(parts)


# ---------------------------------------------------------------------------- filters

@dataclass
class CandidateFilter:
    min_stars: int = 0
    max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB
    language: Optional[str] = None
    forks: str = "exclude"
    allow_archived: bool = False
    exclude: frozenset = frozenset()

    def reject_reason(self, c: RepoCandidate) -> Optional[str]:
        """``None`` when the candidate passes.  Unknown metadata (``None``) never rejects."""
        if c.full_name.casefold() in self.exclude:
            return "excluded"
        if c.archived and not self.allow_archived:
            return "archived"
        if self.forks == "exclude" and c.fork:
            return "fork"
        if self.forks == "only" and not c.fork and not c.is_local:
            return "not-a-fork"
        if c.stars is not None and c.stars < self.min_stars:
            return "stars"
        if self.max_size_kb is not None and c.size_kb is not None and c.size_kb > self.max_size_kb:
            return "oversized"
        if self.language and c.language is not None and c.language.casefold() != self.language.casefold():
            return "language"
        return None


def order_candidates(items: Iterable[RepoCandidate]) -> List[RepoCandidate]:
    """De-duplicate by ``key`` (first wins) and sort deterministically: likely web applications first (only they
    can carry HTTP-reachable findings), then by stars."""
    seen: Dict[Tuple[str, str], RepoCandidate] = {}
    for c in items:
        seen.setdefault(c.key, c)
    return sorted(seen.values(), key=lambda c: (-int(getattr(c, "web_hint", 0) or 0),
                                                -(c.stars if c.stars is not None else -1), c.full_name.casefold(),
                                                c.full_name, c.revision))


def apply_filter(items: Iterable[RepoCandidate], flt: CandidateFilter) -> Tuple[List[RepoCandidate], Dict[str, int]]:
    kept: List[RepoCandidate] = []
    rejected: Dict[str, int] = {}
    for c in items:
        reason = flt.reject_reason(c)
        if reason is None:
            kept.append(c)
        else:
            rejected[reason] = rejected.get(reason, 0) + 1
    return kept, rejected


# ---------------------------------------------------------------------------- GitHub discovery

@dataclass
class DiscoveryOptions:
    language: str = "Python"
    since: Optional[datetime] = None
    until: Optional[datetime] = None
    min_stars: int = 0
    max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB
    forks: str = "exclude"
    limit: int = 0
    max_raw: int = 20000
    min_window: timedelta = MIN_WINDOW


@dataclass
class DiscoveryResult:
    candidates: List[RepoCandidate] = field(default_factory=list)
    queries: int = 0
    raw: int = 0
    duplicates: int = 0
    rejected: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    parse_errors: int = 0
    notes: List[str] = field(default_factory=list)


def discovery_query(opts: DiscoveryOptions) -> str:
    """The search query of ``opts`` without its ``pushed:`` bounds: what a :class:`Coverage` belongs to."""
    return build_query(language=opts.language, min_stars=opts.min_stars, max_size_kb=opts.max_size_kb,
                       forks=opts.forks)


@dataclass
class Coverage:
    """The ``pushed:`` windows a GitHub discovery has walked for one query (``discovery.json`` in the state
    directory): inclusive to the second, disjoint, oldest first."""

    query: str
    spans: List[Tuple[datetime, datetime]] = field(default_factory=list)

    def gaps(self, since: datetime, until: datetime) -> List[Tuple[datetime, datetime]]:
        """The parts of ``[since, until]`` no pass has walked, newest first."""
        out: List[Tuple[datetime, datetime]] = []
        top = until
        for a, b in sorted(self.spans, reverse=True):
            if top < since:
                break
            if a > top:
                continue
            if b < top:
                out.append((max(b + timedelta(seconds=1), since), top))
            top = min(top, a - timedelta(seconds=1))
        if top >= since:
            out.append((since, top))
        return [(a, b) for a, b in out if a <= b]

    def add(self, a: datetime, b: datetime) -> None:
        merged: List[Tuple[datetime, datetime]] = []
        for lo, hi in sorted(self.spans + [(a, b)]):
            if merged and lo <= merged[-1][1] + timedelta(seconds=1):
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        self.spans = merged

    def walked_within(self, since: datetime, until: datetime) -> timedelta:
        total = timedelta(0)
        for a, b in self.spans:
            lo, hi = max(a, since), min(b, until)
            if lo <= hi:
                total += hi - lo + timedelta(seconds=1)
        return total

    @classmethod
    def load(cls, path: Path, query: str, since: datetime) -> "Coverage":
        """The coverage kept at ``path`` for ``query`` (windows older than ``since`` left out); an empty one when
        there is none, it is unreadable or it belongs to another query."""
        data = read_json(path)
        found = cls(query=query)
        if not isinstance(data, dict) or data.get("query") != query or not isinstance(data.get("spans"), list):
            return found
        for span in data["spans"]:
            try:
                a, b = parse_timestamp(span[0]), parse_timestamp(span[1])
            except (TypeError, ValueError, IndexError, KeyError):
                return cls(query=query)
            if b >= since and a <= b:
                found.add(max(a, since), b)
        return found

    def save(self, path: Path) -> None:
        atomic_write_json(path, {"query": self.query,
                                 "spans": [[format_github_time(a), format_github_time(b)] for a, b in self.spans]})


def discover_github(client: GitHubClient, opts: DiscoveryOptions, *, now: Optional[datetime] = None,
                    should_stop: Callable[[], bool] = lambda: False,
                    on_batch: Optional[Callable[[List[RepoCandidate]], None]] = None,
                    coverage: Optional["Coverage"] = None,
                    on_covered: Optional[Callable[["Coverage"], None]] = None) -> DiscoveryResult:
    """Search GitHub for candidates matching ``opts``; returns ordered, filtered, de-duplicated results.

    ``on_batch`` (optional) receives each window's new candidates as soon as they are fetched (filtered,
    de-duplicated against earlier batches, within ``limit``), so work can start before discovery ends.
    ``coverage`` (with ``on_batch`` and no ``limit``, since a window counts as walked once its candidates were
    handed over) skips the windows walked before and records each one walked now, then calls ``on_covered``; the
    window that reaches the present is walked again next time, as pushes of its last moments may not be searchable
    yet."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    until = opts.until or now
    since = opts.since or (until - timedelta(days=1))
    if since > until:
        raise ValueError("since is after until")
    result = DiscoveryResult()
    raw: List[RepoCandidate] = []
    flt = CandidateFilter(min_stars=opts.min_stars, max_size_kb=opts.max_size_kb, language=opts.language,
                          forks=opts.forks)

    def query_for(a: datetime, b: datetime) -> str:
        return build_query(language=opts.language, since=a, until=b, min_stars=opts.min_stars,
                           max_size_kb=opts.max_size_kb, forks=opts.forks)

    def take(items: Sequence[Any]) -> None:
        for item in items:
            if not isinstance(item, dict):
                result.parse_errors += 1
                continue
            try:
                raw.append(RepoCandidate.from_api_item(item))
            except ValueError:
                result.parse_errors += 1

    def search(q: str, page: int, sort: Optional[str]) -> Dict[str, Any]:
        result.queries += 1
        return client.search_repositories(q, page=page, per_page=PER_PAGE, sort=sort)

    streamed: Dict[Tuple[str, str], bool] = {}
    flushed = [0]

    def flush() -> None:
        if on_batch is None:
            return
        fresh = [c for c in order_candidates(raw[flushed[0]:]) if c.key not in streamed]
        flushed[0] = len(raw)
        kept, _rejected = apply_filter(fresh, flt)
        if opts.limit:
            kept = kept[:max(0, opts.limit - len(streamed))]
        for c in kept:
            streamed[c.key] = True
        if kept:
            on_batch(kept)

    def paginate(q: str, want: int, sort: Optional[str], first: Dict[str, Any]) -> None:
        page, data, fetched = 1, first, 0
        while True:
            items = data.get("items") or []
            take(items)
            fetched += len(items)
            total = int(data.get("total_count") or 0)
            if len(items) < PER_PAGE or fetched >= min(want, total, SEARCH_CAP) or should_stop():
                return
            page += 1
            data = search(q, page, sort)

    if coverage is not None and (on_batch is None or opts.limit):
        raise ValueError("a discovery coverage needs streamed batches and no limit")
    if 0 < opts.limit <= SEARCH_CAP:
        q = query_for(since, until)
        paginate(q, opts.limit, "stars", search(q, 1, "stars"))
        flush()
    else:
        live = opts.until is None
        gaps = coverage.gaps(since, until) if coverage is not None else [(since, until)]
        stack: List[Tuple[datetime, datetime]] = list(reversed(gaps))       # the newest gap is popped first

        def walked(a: datetime, b: datetime) -> None:
            if coverage is None or (live and b >= until):
                return
            coverage.add(a, b)
            if on_covered is not None:
                on_covered(coverage)

        while stack and len(raw) < opts.max_raw and not should_stop():
            a, b = stack.pop()
            q = query_for(a, b)
            first = search(q, 1, None)
            total = int(first.get("total_count") or 0)
            if total == 0:
                walked(a, b)
                continue
            if total > SEARCH_CAP and (b - a) > opts.min_window:
                mid = (a + (b - a) / 2).replace(microsecond=0)
                # Windows are inclusive to the second: split into [a, mid] and [mid+1s, b]; the later half is
                # popped first, so the newest pushes are found first.
                stack.append((a, mid))
                stack.append((mid + timedelta(seconds=1), b))
                continue
            if total > SEARCH_CAP:
                result.truncated = True
                result.notes.append("window %s..%s has %d results; only the first %d are reachable"
                                    % (format_github_time(a), format_github_time(b), total, SEARCH_CAP))
            paginate(q, SEARCH_CAP, None, first)
            flush()
            if not should_stop():                       # a stop may have cut the window's pages short
                walked(a, b)
        if stack:
            result.truncated = True
            result.notes.append("stopped before exhausting every window")
    result.raw = len(raw)
    ordered_all = order_candidates(raw)
    result.duplicates = len(raw) - len(ordered_all)
    kept, rejected = apply_filter(ordered_all, flt)
    result.rejected = rejected
    if opts.limit and len(kept) > opts.limit:
        kept = kept[:opts.limit]
    result.candidates = kept
    return result


# ---------------------------------------------------------------------------- --repos FILE

@dataclass
class ReposFileResult:
    candidates: List[RepoCandidate] = field(default_factory=list)
    errors: List[Tuple[int, str, str]] = field(default_factory=list)  # (line number, text, reason)
    duplicates: int = 0


def _local_candidate(path_text: str, revision: str, base: Optional[Path]) -> RepoCandidate:
    p = Path(path_text).expanduser()
    if not p.is_absolute() and base is not None:
        p = base / p
    p = p.resolve()
    if not p.is_dir():
        raise ValueError("local path is not a directory: %s" % path_text)
    digest = hashlib.sha256(str(p).encode("utf-8", "surrogatepass")).hexdigest()[:8]
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", p.name or "root").lstrip(".") or "root"
    return RepoCandidate(full_name="local/%s-%s" % (name, digest), url=str(p), revision=revision, local_path=str(p))


def _split_rev(token: str) -> Tuple[str, str]:
    """Split ``spec@rev``.  Credentials in a URL authority (``https://u:p@host/..``) are not a revision."""
    if "://" in token:
        scheme_end = token.index("://") + 3
        slash = token.find("/", scheme_end)
        if slash == -1 or "@" not in token[slash:]:
            return token, ""
        head, _, tail = token.rpartition("@")
        return head, tail
    if "@" in token:
        head, _, tail = token.rpartition("@")
        return head, tail
    return token, ""


def parse_repos_lines(lines: Iterable[str], *, allow_local: bool = False,
                      base_dir: Optional[Path] = None) -> ReposFileResult:
    result = ReposFileResult()
    seen = set()
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        text = text.split(" #", 1)[0].strip()
        try:
            head, rev = _split_rev(text)
            if rev:
                validate_revision(rev)
            is_pathlike = head.startswith(("/", "./", "../", "~")) or bool(re.match(r"^[A-Za-z]:[\\/]", head))
            if is_pathlike:
                if not allow_local:
                    raise ValueError("local paths require --local-only")
                cand = _local_candidate(head, rev, base_dir)
            else:
                parsed = parse_repo_spec(head)
                cand = RepoCandidate(full_name=parsed.full_name, url=parsed.https_url, revision=rev)
        except (InvalidRepoURL, ValueError) as err:
            result.errors.append((number, text[:200], str(err)))
            continue
        if cand.key in seen:
            result.duplicates += 1
            continue
        seen.add(cand.key)
        result.candidates.append(cand)
    return result


def import_repos_file(path: Any, *, allow_local: bool = False) -> ReposFileResult:
    """Read ``--repos FILE``.  Input order is preserved (the file defines the deterministic order)."""
    p = Path(path)
    with open(p, "r", encoding="utf-8") as fh:
        return parse_repos_lines(fh.read().splitlines(), allow_local=allow_local, base_dir=p.parent.resolve())
