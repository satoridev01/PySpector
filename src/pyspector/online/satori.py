"""Satori synchronization of peer-reviewed findings (as JSSpector's ``synchronize``).

Explicit opt-in only (``pyspector online --satori-sync``).  For one repository it:

1. keeps only the findings the Opus peer review approved (``publish_fixed`` / ``publish_unfixed``) and refuses
   any other; checkout paths are made repository-relative;
2. derives an idempotency key from the repository, the revision and the exact reviewed evidence, and looks for a
   Satori report already tagged with it (a resumed run never creates a second execution);
3. otherwise creates ONE private execution with ``satori-v2 local --sync``: the already-proven report is replayed
   by a tiny command named ``pyspector`` (``scan --json``).  Satori recognizes the report by its content, the
   ``tool`` it names and its ``findings`` (see ``pyspector.satori_format``), and reads each finding with the exploit
   verdict, the reproduction and the proven fix, so the issues are marked exploitable.  Nothing is re-run or
   weakened.  ``satori-v2`` clones the default branch; the playbook first
   checks out the reviewed revision (or a given branch) so the issues refer to the verified code;
4. waits until Satori has materialized every finding for the repository and marked each one ``EXPLOITABLE`` (as
   JSSpector's sync), only then promotes them to ``TP`` (the dashboard inbox defaults to true positives) and confirms
   the status with a fresh read before recording the sync.

The sync is recorded in ``satori-sync.json`` (:class:`SyncState`): pending, with the payload to redo it, from before
the first Satori call until the TP confirmation, then synced.  A sync that did not complete (a stop, a crash, a
transient error, a timeout) is resumed later in the pass and at the next pass start (:func:`resume_pending`), a
bounded number of times; the idempotency key makes a resumed sync find the execution it already created.  A refused
account (HTTP 401/402/403) stops every later sync of the run (:class:`~pyspector.online.delivery.AccountRefusal`,
shared by the whole run); the syncs stay pending for the next pass.  Besides the sync, an online run lists the
repositories Satori already holds an issue or advisory for (:class:`ReportedRepositories`) and does not analyze them
again.

Python 3.9 compatible.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from pyspector.online.delivery import AccountRefusal, RetryLedger
from pyspector.online.peer_review import POLICY as PEER_REVIEW_POLICY, PUBLISHABLE, _relativize
from pyspector.satori_format import satori_findings, tool_identity

ACCOUNT_STATUSES = frozenset({401, 402, 403})
#: The exploitability Satori gives an issue its verification-aware parser found proven (``satori-v2 issues``).
EXPLOITABLE = "EXPLOITABLE"
#: Counted failures of one sync before it is given up (it then stays in ``failed``, with its payload).
MAX_SYNC_ATTEMPTS = 5
#: How long ``satori-v2 local --sync`` may run.  A sync whose execution was being created less than this ago (by a
#: process a crash or a hard stop ended) is not resumed yet: that ``satori-v2`` may still be creating it.
LOCAL_SYNC_TIMEOUT_S = 600.0
BUSY = "busy: the same evidence is being synchronized"
_EMPTY_LISTING = re.compile(r"^No [A-Za-z ]+ found\.?$")
_BOX_ERROR = re.compile(r"╭─ Error ─+╮\n(.*?)╰", re.S)
CAMPAIGN = "verified_research"


#: A page of a listing (issues, advisories) can take more than a minute on a slow link: on a degraded network a page
#: of 100 issues took about 75 seconds, close to the 90 an ordinary query gets, and the listing failed.
LISTING_PAGE_TIMEOUT_S = 300.0
#: A page that fails other than by the account being refused is asked again, up to this many tries in all.
LISTING_PAGE_TRIES = 3


class SatoriError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status

    @property
    def account_refused(self) -> bool:
        return self.status in ACCOUNT_STATUSES


def satori_error(stdout: str, stderr: str = "") -> Tuple[Optional[int], str]:
    """The HTTP status and message satori-v2 reported (it prints its JSON error on either stream)."""
    for text in (stdout or "", stderr or ""):
        text = text.strip()
        start = text.find("{")
        if start < 0:
            continue
        try:
            payload, _end = json.JSONDecoder().raw_decode(text, start)
        except ValueError:
            continue
        if isinstance(payload, dict) and ("detail" in payload or "status_code" in payload):
            status = payload.get("status_code")
            detail = str(payload.get("detail") or "").strip()
            status = status if isinstance(status, int) else None
            return status, ("HTTP %s: %s" % (status, detail) if status and detail else detail or "HTTP %s" % status)
    for text in (stderr or "", stdout or ""):
        boxed = _BOX_ERROR.search(text)
        if boxed:                                    # click/rich usage errors: the text inside the Error box
            inner = " ".join(x.strip(" │|").strip() for x in boxed.group(1).splitlines() if x.strip(" │|").strip())
            if inner:
                return None, inner[:300]
        lines = [x.strip() for x in text.strip().splitlines() if x.strip() and not set(x.strip()) <= set("─╰╯╭╮│ ")]
        if lines:
            return None, lines[-1][:300]
    return None, ""


def _first_json(text: str) -> Any:
    start = text.find("{")
    if start < 0:
        raise ValueError("no JSON object")
    value, _end = json.JSONDecoder().raw_decode(text, start)
    return value


Runner = Callable[[List[str], Dict[str, str], float], "subprocess.CompletedProcess[str]"]

#: Where satori-ci keeps the settings of each profile, its token among them (``~/.satori_credentials.yml``).
CREDENTIALS_FILE = ".satori_credentials.yml"


def _credentials(path: Path) -> Dict[str, Any]:
    """The profiles of the CLI's credentials file (``{profile: {key: value}}``); ``{}`` when it cannot be read."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        try:
            data = yaml.safe_load(text)
        except Exception:  # noqa: BLE001 - an unreadable file holds no token
            return {}
        return data if isinstance(data, dict) else {}
    # without PyYAML: the layout the CLI writes (yaml.safe_dump of {profile: {key: value}})
    profiles: Dict[str, Any] = {}
    current: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            name = line.rstrip()
            current = profiles.setdefault(name[:-1].strip().strip("'\""), {}) if name.endswith(":") else None
            continue
        found = re.match(r"^\s+([A-Za-z_][\w-]*):\s*(.*?)\s*$", line)
        if current is not None and found:
            value = found.group(2)
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            current[found.group(1)] = value
    return profiles


def _run(argv: List[str], env: Dict[str, str], timeout_s: float) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout_s, check=False)


class SatoriClient:
    """The ``satori-v2`` commands the synchronization needs.  ``runner`` is injectable for tests."""

    def __init__(self, cli: str = "satori-v2", profile: Optional[str] = None, runner: Optional[Runner] = None,
                 env: Optional[Mapping[str, str]] = None) -> None:
        self.cli = cli
        self.profile = profile
        self._runner = runner or _run
        self._env = env

    def environment(self) -> Dict[str, str]:
        env = dict(os.environ if self._env is None else self._env)
        if self.profile:
            env["SATORI_PROFILE"] = self.profile
        return env

    def run(self, args: Sequence[str], timeout_s: float = 120.0) -> "subprocess.CompletedProcess[str]":
        try:
            return self._runner([self.cli] + list(args), self.environment(), timeout_s)
        except subprocess.TimeoutExpired:
            raise SatoriError("satori-v2 %s timed out" % (args[0] if args else ""))
        except OSError as exc:
            raise SatoriError("satori-v2 could not run: %s" % exc)

    def query(self, args: Sequence[str], timeout_s: float = 90.0) -> Dict[str, Any]:
        done = self.run(["--json"] + list(args), timeout_s=timeout_s)
        if done.returncode:
            status, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("satori query failed: %s" % (message or "exit %d" % done.returncode), status)
        if _EMPTY_LISTING.match((done.stdout or "").strip()):
            return {"total": 0, "items": []}
        try:
            payload = _first_json(done.stdout or "")
        except ValueError:
            raise SatoriError("satori query returned no JSON")
        if not isinstance(payload, dict):
            raise SatoriError("satori query returned a non-object JSON value")
        return payload

    def token(self) -> str:
        """The account token the CLI holds under the profile: Satori's REST API (its security callbacks) acts as the
        same account as the synchronization.  Read as the CLI reads it: ``SATORI_TOKEN`` wins, else the profile's
        token in the CLI's credentials file under the ``HOME`` it runs with, else the ``default`` profile's.  ``""``
        when there is none.  ``satori-v2 config token`` is never run: since satori-ci 2 it sets the token."""
        env = self.environment()
        if (env.get("SATORI_TOKEN") or "").strip():
            return env["SATORI_TOKEN"].strip()
        if not env.get("HOME"):
            return ""
        profiles = _credentials(Path(env["HOME"]) / CREDENTIALS_FILE)
        for name in dict.fromkeys(((env.get("SATORI_PROFILE") or "").strip() or "default", "default")):
            settings = profiles.get(name)
            value = settings.get("token") if isinstance(settings, Mapping) else None
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,}", value.strip()):
                return value.strip()
        return ""

    def whoami(self) -> str:
        done = self.run(["whoami"], timeout_s=45.0)
        name = re.search(r"^Name:\s*(.+)$", done.stdout or "", re.MULTILINE)
        if done.returncode or name is None:
            status, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("not authenticated: %s" % (message or "exit %d" % done.returncode), status)
        return name.group(1).strip()

    def reports_for_key(self, key: str) -> List[Dict[str, Any]]:
        items = self.query(["reports", "search", "--tag", "sync_key:%s" % key, "--quantity", "10"]).get("items")
        if not isinstance(items, list):
            raise SatoriError("satori report search returned no items array")
        return [i for i in items if isinstance(i, dict)]

    def issues(self, execution_id: str) -> List[Dict[str, Any]]:
        items = self.query(["issues", execution_id, "--quantity", "100"]).get("items")
        if not isinstance(items, list):
            raise SatoriError("satori issues query returned no items array")
        return [i for i in items if isinstance(i, dict)]

    def set_status(self, issue_id: str, status: str) -> None:
        done = self.run(["issue", issue_id, "status", status], timeout_s=60.0)
        if done.returncode:
            code, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("status update of %s failed: %s" % (issue_id, message or "exit %d" % done.returncode),
                              code)

    def local_sync(self, stage: Path, repository: Optional[str], tags: Sequence[Tuple[str, str]]) -> str:
        args = ["--json", "local", str(stage), "--visibility", "private"]
        if repository:
            args += ["--repo", repository]
        for key, value in tags:
            args += ["--tag", key, value]
        args.append("--sync")
        done = self.run(args, timeout_s=LOCAL_SYNC_TIMEOUT_S)
        if done.returncode:
            status, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("satori local --sync failed: %s" % (message or "exit %d" % done.returncode), status)
        return (done.stdout or "") + (done.stderr or "")

    def listed_repositories(self, listing: str, quantity: int = 100, max_pages: int = 200) -> Set[str]:
        """The repositories every item of a paged listing names (``issues`` or ``advisories``), as
        :func:`repository_key` spells them.  The paging options go after the subcommand (before it the CLI ignores
        them)."""
        found: Set[str] = set()
        seen = 0
        for page in range(1, max_pages + 1):
            payload = self._listing_page(listing, page, quantity)
            items = payload.get("items")
            if not isinstance(items, list):
                raise SatoriError("satori %s listing returned no items array" % listing)
            for item in items:
                repository = item.get("repository") if isinstance(item, dict) else None
                if isinstance(repository, str) and repository.strip():
                    found.add(repository_key(repository))
            seen += len(items)
            total = payload.get("total")
            if len(items) < quantity or (isinstance(total, int) and seen >= total):
                break
        return found

    def _listing_page(self, listing: str, page: int, quantity: int) -> Dict[str, Any]:
        """One page of a listing, with :data:`LISTING_PAGE_TIMEOUT_S` and up to :data:`LISTING_PAGE_TRIES` tries: a
        page that failed other than by the account being refused is asked again."""
        for attempt in range(1, LISTING_PAGE_TRIES + 1):
            try:
                return self.query([listing, "--page", str(page), "--quantity", str(quantity)],
                                  timeout_s=LISTING_PAGE_TIMEOUT_S)
            except SatoriError as exc:
                if exc.account_refused or attempt == LISTING_PAGE_TRIES:
                    raise
        raise SatoriError("satori %s listing: no page %d" % (listing, page))     # unreachable


def repository_key(name: str) -> str:
    """``owner/repo`` as the queue and Satori spell it, compared case-insensitively (as GitHub compares names)."""
    value = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", (name or "").strip(), flags=re.I).rstrip("/")
    return re.sub(r"\.git$", "", value).lower()


class ReportedRepositories:
    """The repositories Satori already holds an issue or advisory for: an online run does not analyze them again
    (as JSSpector's discovery).  :meth:`load` lists them (the controller does it before the first job);
    :meth:`contains` lists them again once ``refresh_s`` has passed, in the asking thread while the others keep the
    previous set.  A listing that fails keeps the last set and is retried after ``retry_s`` (while the first one
    fails, the controller starts no repository and lists again).  :meth:`add` records a repository this run
    synchronized."""

    LISTINGS = ("issues", "advisories")

    def __init__(self, client: "SatoriClient", refresh_s: float = 1800.0, retry_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.client = client
        self.refresh_s = refresh_s
        self.retry_s = retry_s
        self.clock = clock
        self.error: Optional[str] = None
        self._names: Optional[Set[str]] = None
        self._added: Set[str] = set()
        self._next = 0.0
        self._lock = threading.Lock()

    def load(self) -> Optional[int]:
        """List the repositories now: how many Satori names, or ``None`` when the listing failed."""
        try:
            names: Set[str] = set()
            for listing in self.LISTINGS:
                names |= self.client.listed_repositories(listing)
        except SatoriError as exc:
            self.error = str(exc)
            self._next = self.clock() + self.retry_s
            return None
        self.error = None
        self._names = names
        self._next = self.clock() + self.refresh_s
        return len(names)

    def contains(self, name: str) -> bool:
        if self.clock() >= self._next and self._lock.acquire(blocking=False):
            try:
                if self.clock() >= self._next:
                    self.load()
            finally:
                self._lock.release()
        key = repository_key(name)
        names = self._names
        return key in self._added or (names is not None and key in names)

    def add(self, name: str) -> None:
        self._added.add(repository_key(name))

    def count(self) -> int:
        return len((self._names or set()) | self._added)


# --------------------------------------------------------------------------------------------
# what is synchronized
# --------------------------------------------------------------------------------------------

def approved_findings(findings: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The findings an approved peer review allows to publish (raises on anything else)."""
    out: List[Dict[str, Any]] = []
    for finding in findings:
        review = finding.get("peer_review")
        if not isinstance(review, Mapping) or review.get("decision") not in PUBLISHABLE:
            raise SatoriError("Satori synchronization refused a finding without an approved peer review")
        if review.get("finding_fingerprint") != finding.get("fingerprint"):
            raise SatoriError("Satori synchronization peer-review identity mismatch")
        out.append(dict(finding))
    return out


def sync_key(repository: str, revision: str, findings: Sequence[Mapping[str, Any]], *,
             source_kind: str = "git", source_url: Optional[str] = None) -> str:
    """Stable idempotency key for exactly this reviewed evidence."""
    evidence = []
    for finding in sorted(findings, key=lambda f: str(f.get("fingerprint"))):
        review = finding.get("peer_review") if isinstance(finding.get("peer_review"), Mapping) else {}
        fix = finding.get("fix") if isinstance(finding.get("fix"), Mapping) else {}
        diff = fix.get("diff")
        evidence.append({
            "fingerprint": finding.get("fingerprint"),
            "artifact_sha256": review.get("artifact_sha256"),
            "decision": review.get("decision"),
            "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest() if isinstance(diff, str) else None,
        })
    identity: Dict[str, Any] = {"repository": repository.casefold(), "revision": revision,
                                "policy": PEER_REVIEW_POLICY, "findings": evidence}
    if source_kind != "git":
        identity.update({"source_kind": source_kind, "source_url": source_url})
    value = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sync_report(document: Mapping[str, Any], findings: Sequence[Mapping[str, Any]], checkout: Optional[Path]
                ) -> Dict[str, Any]:
    """The report Satori ingests: the JSON v2 document with only the approved findings (paths made relative)."""
    report = {k: v for k, v in document.items() if k not in ("issues", "findings", "scan_root", "root")}
    issues = [dict(f) for f in findings]
    if checkout is not None:
        real = os.path.realpath(str(checkout))
        prefixes = tuple(sorted({real.rstrip("/") + "/", str(checkout).rstrip("/") + "/"}, key=len, reverse=True))
        issues = _relativize(issues, prefixes)
    report["issues"] = issues
    report["findings"] = satori_findings(report)
    if not isinstance(report.get("tool"), Mapping):
        # a pending sync queued before reports named their tool
        scanner = report.get("scanner") if isinstance(report.get("scanner"), Mapping) else {}
        report["tool"] = tool_identity(scanner.get("version"))
    return report


# --------------------------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------------------------

class SyncState(RetryLedger):
    """``satori-sync.json``: ``{"pending": {key: entry}, "synced": {key: entry}, "failed": {key: entry}}`` (thread
    safe; one lock per file, shared by every instance of it), with the payload of each pending sync in
    ``satori-sync/<key>.json`` (:class:`~pyspector.online.delivery.RetryLedger`).  A sync is pending from before its
    first Satori call until Satori confirmed its issues as TP; ``failed`` keeps the syncs given up after
    :data:`MAX_SYNC_ATTEMPTS` failures."""

    SECTIONS = ("pending", "synced", "failed")

    def __init__(self, path: Path, *, max_attempts: int = MAX_SYNC_ATTEMPTS, backoff_s: Optional[float] = None,
                 clock: Callable[[], float] = time.time) -> None:
        super().__init__(path, max_attempts=max_attempts, backoff_s=backoff_s, clock=clock)

    def synced(self, key: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            entry = self.load()["synced"].get(key)
        return entry if isinstance(entry, dict) and entry.get("confirmed_status") == "TP" else None

    def creating(self, key: str, started: bool) -> None:
        """Mark that ``satori-v2 local --sync`` of the pending ``key`` runs (``started``) or returned."""
        now = self.clock()

        def put(data: Dict[str, Any]) -> None:
            entry = data["pending"].get(key)
            if isinstance(entry, dict):
                if started:
                    entry["creating_since"] = round(now, 3)
                else:
                    entry.pop("creating_since", None)
        self.update(put)

    def ready(self, entry: Mapping[str, Any], now: float) -> bool:
        since = entry.get("creating_since")
        return not isinstance(since, (int, float)) or now - float(since) >= LOCAL_SYNC_TIMEOUT_S + 60.0


@dataclass
class SyncResult:
    success: bool
    key: str = ""
    execution_id: Optional[str] = None
    issues: int = 0
    duplicate: bool = False
    resumed: bool = False
    error: Optional[str] = None
    account_refused: bool = False
    exploitability: Dict[str, int] = field(default_factory=dict)
    skipped: bool = False                 # not attempted: Satori refused the account earlier in the run
    pending: bool = False                 # left pending in satori-sync.json: retried later
    attempts: int = 0                     # counted failed attempts of this sync so far
    gave_up: bool = False                 # attempts exhausted: moved to satori-sync.json's ``failed``

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in (None, {}, [], False, "") or k == "success"}


# --------------------------------------------------------------------------------------------
# the synchronization
# --------------------------------------------------------------------------------------------

def _materialized(issues: Sequence[Mapping[str, Any]], repository: Optional[str], expected: int) -> bool:
    return len(issues) == expected and all(
        i.get("source") == "TOOL" and (i.get("repository") == repository if repository else
                                          not i.get("repository")) for i in issues)


def _exploitable(issue: Mapping[str, Any]) -> bool:
    return issue.get("exploitability") == EXPLOITABLE


def _exploitability(issues: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for issue in issues:
        value = str(issue.get("exploitability") or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return counts


#: The replay's name: PySpector's own, run with its JSON flag as a scan is (Satori reads the report it prints by
#: its content).
REPLAY_NAME = "pyspector"
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


def playbook_commands(replay: Path, ref: Optional[str] = None) -> List[str]:
    """The playbook's commands.  ``satori-v2 local --repo`` clones the default branch (``--depth 1``); with
    ``ref`` (a branch or the reviewed commit) the clone first checks that ref out, so the issues and the fix diff
    refer to the code that was actually verified."""
    commands: List[str] = []
    if ref:
        if not _REF.match(ref) or ".." in ref:
            raise SatoriError("unsafe git ref %r" % ref)
        commands += ["git fetch --quiet --depth 1 origin %s" % shlex.quote(ref),
                     "git checkout --quiet --detach FETCH_HEAD"]
    commands.append("%s scan --json ." % shlex.quote(str(replay)))
    return commands


def build_label(package_dir: Optional[Path] = None) -> str:
    """Which PySpector produced the evidence: the commit of the snapshot the online pass runs (``pyspector/BUILD``,
    written when the snapshot is made), else the installed package version."""
    try:
        package = Path(package_dir) if package_dir is not None else Path(__file__).resolve().parent.parent
        text = (package / "BUILD").read_text(encoding="utf-8").strip()
    except OSError:
        text = ""
    if re.fullmatch(r"[0-9a-f]{7,40}", text):
        return "build %s" % text
    try:
        from importlib.metadata import version

        return "version %s" % version("pyspector")
    except Exception:  # noqa: BLE001 - a label only
        return ""


def _stage(report: Mapping[str, Any], stage: Path, ref: Optional[str] = None) -> None:
    replay = stage / REPLAY_NAME
    replay.write_text("#!/bin/sh\nexec cat -- %s\n" % shlex.quote(str(stage / "report.json")), encoding="utf-8")
    replay.chmod(0o700)
    lines = "".join("    - %s\n" % json.dumps(c) for c in playbook_commands(replay, ref))
    label = build_label()
    description = "Exploit verified in a sandbox, fix proven and peer-reviewed by PySpector%s" % (
        " (%s)" % label if label else "")
    (stage / ".satori.yml").write_text(
        "settings:\n"
        "  name: PySpector\n"
        "  description: %s\n"
        "  video: https://youtu.be/lF5hEvF4w_I\n"
        "test:\n  run:\n%s" % (json.dumps(description), lines),
        encoding="utf-8",
    )
    (stage / "report.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")


#: what a sync keeps of its report besides the approved findings (``sync_report`` drops the rest)
_REPORT_ONLY = ("issues", "findings", "scan_root", "root")
#: one lock per sync key: a job and the resume of a pending sync never synchronize the same evidence at once
_KEY_LOCKS: Dict[str, threading.RLock] = {}
_KEY_LOCKS_GUARD = threading.Lock()


def _key_lock(key: str) -> threading.RLock:
    with _KEY_LOCKS_GUARD:
        return _KEY_LOCKS.setdefault(key, threading.RLock())


def _acquire(lock: threading.RLock, wait: bool, cancelled: Callable[[], bool]) -> bool:
    if not wait:
        return lock.acquire(blocking=False)
    while not cancelled():
        if lock.acquire(timeout=1.0):
            return True
    return False


def synchronize(document: Mapping[str, Any], findings: Sequence[Mapping[str, Any]], *, repository: str,
                revision: str, client: SatoriClient, state: SyncState, checkout: Optional[Path] = None,
                ref: Optional[str] = None,
                source_kind: str = "git", source_url: Optional[str] = None,
                extra_tags: Sequence[Tuple[str, str]] = (), materialize_timeout_s: float = 180.0,
                confirm_timeout_s: float = 60.0, poll_s: float = 3.0,
                sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                cancelled: Callable[[], bool] = lambda: False, refusal: Optional[AccountRefusal] = None,
                wait: bool = True) -> SyncResult:
    """Create (or resume) one private Satori execution for the approved findings and confirm them as TP once Satori
    marked every one EXPLOITABLE.

    The sync is pending in ``state``, with the payload to redo it, from before the first Satori call until that
    confirmation; a failure leaves it pending for a later retry (:func:`resume_pending`).  ``refusal`` is the run's
    account state: once set nothing reaches Satori (the sync stays pending for the next pass, ``skipped``), and an
    HTTP 401/402/403 answered here sets it.  ``wait=False`` returns at once (:data:`BUSY`) when another thread is
    synchronizing the same evidence."""
    try:
        approved = approved_findings(findings)
    except SatoriError as exc:
        return SyncResult(success=False, error=str(exc))
    if not approved:
        return SyncResult(success=True)
    if source_kind == "git":
        if not repository or not revision:
            return SyncResult(success=False, error="a repository and a pinned revision are required")
    elif source_kind == "odoo_apps":
        if (repository or not isinstance(source_url, str)
                or not re.fullmatch(r"https://apps\.odoo\.com/apps/modules/(?:19|20)\.0/"
                                    r"[A-Za-z][A-Za-z0-9_]*", source_url)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", revision) or ref):
            return SyncResult(success=False, error="an Odoo Apps listing and pinned ZIP SHA-256 are required")
    else:
        return SyncResult(success=False, error="unsupported source kind %r" % source_kind)
    key = sync_key(repository, revision, approved, source_kind=source_kind, source_url=source_url)
    lock = _key_lock(key)
    if not _acquire(lock, wait, cancelled):
        return SyncResult(success=False, key=key, pending=True, error="cancelled" if cancelled() else BUSY)
    try:
        if state.synced(key) is not None:
            state.forget([key])
            return SyncResult(success=True, key=key, duplicate=True, issues=len(approved))
        fingerprints = sorted(str(f.get("fingerprint")) for f in approved)
        entry = state.queue(key, {"repository": repository, "revision": revision,
                                  "source_kind": source_kind, "source_url": source_url,
                                  "fingerprints": fingerprints},
                            {"document": {k: v for k, v in document.items() if k not in _REPORT_ONLY},
                             "findings": approved, "checkout": str(checkout) if checkout is not None else None,
                             "ref": ref, "extra_tags": [[str(k), str(v)] for k, v in extra_tags]})
        if refusal is not None and refusal.is_set():
            return SyncResult(success=False, key=key, skipped=True, pending=True,
                              attempts=int(entry.get("attempts") or 0),
                              error="skipped: Satori refused the account earlier in this run (%s)"
                                    % (getattr(refusal, "reason", "") or "refused"))
        report = sync_report(document, approved, checkout)
        if source_kind == "odoo_apps":
            report["source"] = {"kind": source_kind, "url": source_url, "sha256": revision[7:]}
        result = SyncResult(success=False, key=key)
        status: Optional[int] = None
        try:
            _deliver(report, approved, key=key, repository=repository or None, revision=revision,
                     source_kind=source_kind, source_url=source_url, client=client, state=state,
                     ref=ref, extra_tags=extra_tags, materialize_timeout_s=materialize_timeout_s,
                     confirm_timeout_s=confirm_timeout_s, poll_s=poll_s, sleep=sleep, clock=clock,
                     cancelled=cancelled, result=result)
        except SatoriError as exc:
            result.error, result.account_refused, status = str(exc), exc.account_refused, exc.status
        if result.error is None:
            state.finish(key, "synced", {"repository": repository, "revision": revision,
                                         "source_kind": source_kind, "source_url": source_url,
                                         "execution_id": result.execution_id, "fingerprints": fingerprints,
                                         "confirmed_status": "TP",
                                         "synced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            result.success = True
            return result
        counted = not result.account_refused and result.error != "cancelled"
        if result.account_refused and refusal is not None:
            # the account, not this sync: it waits for the next pass without spending an attempt, and no other
            # sync of the run reaches Satori any more
            refuse = getattr(refusal, "refuse", None)
            if callable(refuse):
                refuse(result.error, status, repository or source_url or "")
            else:
                refusal.set()
        left = state.failed_attempt(key, result.error, counted=counted)
        result.attempts = int(left.get("attempts") or 0)
        result.gave_up = bool(left.get("gave_up"))
        result.pending = not result.gave_up
        return result
    finally:
        lock.release()


def _deliver(report: Mapping[str, Any], approved: Sequence[Mapping[str, Any]], *, key: str,
             repository: Optional[str], revision: str, source_kind: str, source_url: Optional[str],
             client: SatoriClient, state: SyncState, ref: Optional[str],
             extra_tags: Sequence[Tuple[str, str]], materialize_timeout_s: float, confirm_timeout_s: float,
             poll_s: float, sleep: Callable[[float], None], clock: Callable[[], float], cancelled: Callable[[], bool],
             result: SyncResult) -> None:
    """The Satori side of a sync (``result.error`` stays ``None`` only when every issue is confirmed TP)."""
    existing = client.reports_for_key(key)
    if existing:
        result.resumed = True
    else:
        tags = [("campaign", CAMPAIGN), ("tool", "pyspector"), ("sync_key", key),
                ("peer_review_policy", PEER_REVIEW_POLICY)] + list(extra_tags)
        if repository:
            tags += [("repo", repository), ("revision", revision)]
        else:
            tags += [("source_kind", source_kind), ("source_sha256", revision[7:])]
            if source_url:
                tags.append(("source_url_sha256", hashlib.sha256(source_url.encode("utf-8")).hexdigest()))
        if ref:
            tags.append(("ref", ref))
        state.creating(key, True)
        try:
            with tempfile.TemporaryDirectory(prefix="pyspector-satori-sync-") as tmp:
                _stage(report, Path(tmp), ref)
                client.local_sync(Path(tmp), repository, tags)
        finally:
            state.creating(key, False)
    # wait until Satori has materialized every finding of this execution and marked each one EXPLOITABLE
    deadline = clock() + materialize_timeout_s
    execution_id: Optional[str] = None
    issues: List[Dict[str, Any]] = []
    seen: List[Dict[str, Any]] = []
    while not cancelled():
        for rep in client.reports_for_key(key):
            rid = rep.get("id")
            if isinstance(rid, str) and rid:
                found = client.issues(rid)
                if _materialized(found, repository, len(approved)):
                    seen = found
                    if all(_exploitable(i) for i in found):
                        execution_id, issues = rid, found
                        break
        if execution_id is not None or clock() >= deadline:
            break
        sleep(poll_s)
    if execution_id is None:
        result.exploitability = _exploitability(seen)
        if cancelled():
            result.error = "cancelled"
        elif seen:
            result.error = "Satori did not mark the %d finding(s) %s in time (%s)" % (
                len(approved), EXPLOITABLE, ", ".join("%s %d" % kv for kv in sorted(result.exploitability.items())))
        else:
            result.error = "Satori did not materialize the %d finding(s) in time" % len(approved)
        return
    result.execution_id, result.issues = execution_id, len(issues)
    result.exploitability = _exploitability(issues)
    ids = set()
    for issue in issues:
        iid = issue.get("id")
        if not isinstance(iid, str) or not iid:
            raise SatoriError("a materialized Satori issue has no id")
        ids.add(iid)
        if issue.get("status") != "TP":
            client.set_status(iid, "TP")
    deadline = clock() + confirm_timeout_s
    while not cancelled():
        current = client.issues(execution_id)
        if {i.get("id") for i in current if i.get("status") == "TP" and _exploitable(i)
                and i.get("source") == "TOOL" and (i.get("repository") == repository if repository else
                                                    not i.get("repository"))} >= ids:
            return
        if clock() >= deadline:
            result.error = "Satori did not confirm the TP status in time"
            return
        sleep(1.0)
    result.error = "cancelled"


def resume_pending(state: SyncState, client: SatoriClient, *, due_only: bool = False,
                   refusal: Optional[AccountRefusal] = None, cancelled: Callable[[], bool] = lambda: False,
                   stop: Optional[Callable[[], bool]] = None,
                   **options: Any) -> Iterator[Tuple[str, Dict[str, Any], SyncResult]]:
    """Retry the syncs ``state`` holds pending, oldest first: every one at the start of a pass, those whose backoff
    has passed later in it (``due_only``).  Each is redone from its payload (the resumed sync finds the execution it
    may already have created, by its key) and yields ``(key, entry, result)``.  No further sync starts once the
    account is refused or ``stop`` (default ``cancelled``) says so; ``cancelled`` also ends the one in flight, which
    stays pending.  A sync another thread is running now is left to it.  ``options`` go to :func:`synchronize`."""
    stop = stop or cancelled
    for key, entry in state.due(due_only=due_only):
        if stop() or (refusal is not None and refusal.is_set()):
            return
        payload = state.payload(key)
        findings = payload.get("findings") if payload is not None else None
        problem = None
        if not isinstance(findings, list) or not isinstance(payload.get("document"), dict):
            problem = "the pending sync has no payload to resume from"
        else:
            try:
                if sync_key(str(entry.get("repository") or ""), str(entry.get("revision") or ""),
                            approved_findings(findings),
                            source_kind=str(entry.get("source_kind") or "git"),
                            source_url=entry.get("source_url")) != key:
                    problem = "the pending sync's findings do not match its key"
            except SatoriError as exc:
                problem = "the pending sync's findings cannot be synchronized: %s" % exc
        if problem is not None:
            left = state.failed_attempt(key, problem, final=True)
            yield key, entry, SyncResult(success=False, key=key, error=problem, gave_up=bool(left.get("gave_up")),
                                         attempts=int(left.get("attempts") or 0))
            continue
        checkout = payload.get("checkout")
        tags = [(str(t[0]), str(t[1])) for t in payload.get("extra_tags") or []
                if isinstance(t, (list, tuple)) and len(t) == 2]
        result = synchronize(payload["document"], findings, repository=str(entry.get("repository") or ""),
                             revision=str(entry["revision"]), client=client, state=state,
                             source_kind=str(entry.get("source_kind") or "git"),
                             source_url=entry.get("source_url"),
                             checkout=Path(checkout) if isinstance(checkout, str) and checkout else None,
                             ref=payload.get("ref") if isinstance(payload.get("ref"), str) else None,
                             extra_tags=tags, cancelled=cancelled, refusal=refusal, wait=False, **options)
        if result.error == BUSY:
            continue
        yield key, entry, result


__all__ = ["AccountRefusal", "EXPLOITABLE", "MAX_SYNC_ATTEMPTS", "SatoriClient", "SatoriError", "SyncResult",
           "SyncState", "approved_findings", "resume_pending", "satori_error", "sync_key", "sync_report",
           "synchronize"]
