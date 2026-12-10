"""Satori synchronization of peer-reviewed findings (as JSSpector's ``synchronize``).

Explicit opt-in only (``pyspector online --satori-sync``).  For one repository it:

1. keeps only the findings the Opus peer review approved (``publish_fixed`` / ``publish_unfixed``) and refuses
   any other; checkout paths are made repository-relative;
2. derives an idempotency key from the repository, the revision and the exact reviewed evidence, and looks for a
   Satori report already tagged with it (a resumed run never creates a second execution);
3. otherwise creates ONE private execution with ``satori-v2 local --sync``: the already-proven report is replayed
   through a tiny command named ``pyspector-jsspector-compat`` (``scan --json``), which selects Satori's
   verification-aware parser: it reads the report's ``findings`` (see ``pyspector.satori_format``) with the exploit
   verdict, the reproduction and the proven fix, so the issues are marked exploitable.  Nothing is re-run or
   weakened.  ``satori-v2`` clones the default branch; the playbook first
   checks out the reviewed revision (or a given branch) so the issues refer to the verified code;
4. waits until Satori has materialized every finding for the repository, promotes them to ``TP`` (the dashboard
   inbox defaults to true positives) and confirms the status with a fresh read before recording the sync.

The sync is recorded in a JSON state file (pending before the external mutation, synced after confirmation), so a
crash between the two resumes instead of duplicating.  A refused account (HTTP 401/402/403) stops every later
sync of the run.  Nothing else in PySpector talks to Satori.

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
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from pyspector.online.peer_review import POLICY as PEER_REVIEW_POLICY, PUBLISHABLE, _relativize
from pyspector.satori_format import PROOF_HEADING, advisory_markdown, jsspector_findings

ACCOUNT_STATUSES = frozenset({401, 402, 403})
_EMPTY_LISTING = re.compile(r"^No [A-Za-z ]+ found\.?$")
_BOX_ERROR = re.compile(r"╭─ Error ─+╮\n(.*?)╰", re.S)
CAMPAIGN = "verified_research"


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

    def query(self, args: Sequence[str]) -> Dict[str, Any]:
        done = self.run(["--json"] + list(args), timeout_s=90.0)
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

    def local_sync(self, stage: Path, repository: str, tags: Sequence[Tuple[str, str]]) -> str:
        args = ["--json", "local", str(stage), "--repo", repository, "--visibility", "private"]
        for key, value in tags:
            args += ["--tag", key, value]
        args.append("--sync")
        done = self.run(args, timeout_s=600.0)
        if done.returncode:
            status, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("satori local --sync failed: %s" % (message or "exit %d" % done.returncode), status)
        return (done.stdout or "") + (done.stderr or "")

    def advisory_draft(self, issue_id: str) -> Dict[str, Any]:
        """The security advisory of a Satori issue: its draft, created when the issue has none."""
        return self.query(["issue", issue_id, "advisory"])

    def edit_advisory(self, advisory_id: str, *, vector: Optional[str] = None, severity: Optional[str] = None,
                      body: Optional[str] = None) -> None:
        """Set a draft advisory's CVSS vector and severity and/or its description."""
        args = ["advisory", advisory_id, "edit"]
        if vector is not None and severity is not None:
            args += ["--cvss-vector", vector, "--severity", severity.lower()]
        with tempfile.TemporaryDirectory(prefix="pyspector-advisory-") as tmp:
            if body is not None:
                path = Path(tmp) / "body.md"
                path.write_text(body, encoding="utf-8")
                args += ["--body-file", str(path)]
            if len(args) == 3:
                return
            done = self.run(args, timeout_s=60.0)
        if done.returncode:
            code, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("update of advisory %s failed: %s" % (advisory_id, message or "exit %d"
                                                                    % done.returncode), code)

    def delete_report(self, report_id: str) -> None:
        done = self.run(["report", report_id, "delete"], timeout_s=60.0)
        if done.returncode:
            status, message = satori_error(done.stdout or "", done.stderr or "")
            raise SatoriError("report delete failed: %s" % (message or "exit %d" % done.returncode), status)


# --------------------------------------------------------------------------------------------
# CVSS of the advisories
# --------------------------------------------------------------------------------------------

def _issue_location(issue: Mapping[str, Any]) -> Tuple[str, int]:
    snapshot = issue.get("snapshot") if isinstance(issue.get("snapshot"), Mapping) else {}
    identity = issue.get("identity") if isinstance(issue.get("identity"), Mapping) else {}
    path = str(snapshot.get("filePath") or identity.get("path") or "")
    line = snapshot.get("lineNumber") or identity.get("start_line") or 0
    try:
        return re.sub(r"^(?:\./)+", "", path), int(line)
    except (TypeError, ValueError):
        return re.sub(r"^(?:\./)+", "", path), 0


#: the advisory layout PySpector writes; a synced execution records the one its drafts have
ADVISORY_FORMAT = 2
_SATORI_LINK = re.compile(r"^Satori finding: https?://\S+$", re.M)


def _satori_default(description: str) -> bool:
    """Whether an advisory's description is the one Satori generated for the finding (never a person's text)."""
    text = description.lstrip()
    return text.startswith("### Affected:") and "### Analysis:" in text and PROOF_HEADING not in text


def draft_advisories(client: "SatoriClient", issues: Sequence[Mapping[str, Any]],
                     findings: Sequence[Mapping[str, Any]]) -> Tuple[List[Dict[str, str]], List[str]]:
    """Create the security advisory draft of each synced Satori issue, as its issue reads: the description becomes
    the finding's exploit, fix and code (``advisory_markdown``) in place of Satori's generic text, and the draft gets
    the CVSS 4.0 vector PySpector rated the finding with and the severity CVSS derives from it (Satori publishes an
    advisory only with both, agreeing).  ``findings`` are the synced findings (``jsspector_findings``), matched to
    an issue by file and line.  A published advisory is never changed, nor a vector or a description someone else
    set.  Returns ``(drafts updated, errors)``."""
    from pyspector.cvss_rating import score

    located: Dict[Tuple[str, int], Mapping[str, Any]] = {}
    for finding in findings:
        file, line = finding.get("file"), finding.get("line")
        if file and line:
            located[(re.sub(r"^(?:\./)+", "", str(file)), int(line))] = finding
    done: List[Dict[str, str]] = []
    errors: List[str] = []
    for issue in issues:
        issue_id = issue.get("id")
        finding = located.get(_issue_location(issue))
        if not isinstance(issue_id, str):
            continue
        if finding is None:
            errors.append("%s: no synced finding at its location" % issue_id)
            continue
        vector = finding.get("cvss_vector")
        scored = score(vector) if isinstance(vector, str) else None
        if scored is None:
            errors.append("%s: its finding has no CVSS rating" % issue_id)
        try:
            advisory = client.advisory_draft(issue_id)
            advisory_id = advisory.get("id")
            if not isinstance(advisory_id, str) or advisory.get("external_id"):
                continue
            description = str(advisory.get("description") or "")
            rate = scored is not None and not advisory.get("cvss_vector")
            rewrite = _satori_default(description)
            if not (rate or rewrite):
                continue
            link = _SATORI_LINK.findall(description)
            client.edit_advisory(advisory_id, vector=vector if rate else None, severity=scored[1] if rate else None,
                                 body=advisory_markdown(finding, link[-1] if link else None) if rewrite else None)
        except SatoriError as exc:
            errors.append("%s: %s" % (issue_id, exc))
            continue
        done.append({"advisory": advisory_id, "issue": issue_id, "vector": str(vector or ""),
                     "severity": scored[1] if scored else "", "body": "rewritten" if rewrite else "kept"})
    return done, errors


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


def sync_key(repository: str, revision: str, findings: Sequence[Mapping[str, Any]]) -> str:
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
    value = json.dumps({"repository": repository.casefold(), "revision": revision, "policy": PEER_REVIEW_POLICY,
                        "findings": evidence}, sort_keys=True, separators=(",", ":"))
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
    report["findings"] = jsspector_findings(report)
    return report


# --------------------------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------------------------

#: one lock per state file, shared by every ``SyncState`` of it: the syncs of a pass and its advisory drafts each make
#: their own instance, and their read-modify-write updates must not overwrite one another
_STATE_LOCKS: Dict[str, threading.Lock] = {}
_STATE_LOCKS_GUARD = threading.Lock()


def _state_lock(path: Path) -> threading.Lock:
    with _STATE_LOCKS_GUARD:
        return _STATE_LOCKS.setdefault(os.path.realpath(str(path)), threading.Lock())


class SyncState:
    """``{"pending": {key: entry}, "synced": {key: entry}}`` in one JSON file (thread safe)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.lock = _state_lock(self.path)

    def load(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("pending", {})
        data.setdefault("synced", {})
        return data

    def update(self, fn: Callable[[Dict[str, Any]], None]) -> None:
        with self.lock:
            data = self.load()
            fn(data)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(str(tmp), str(self.path))

    def synced(self, key: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            entry = self.load()["synced"].get(key)
        return entry if isinstance(entry, dict) and entry.get("confirmed_status") == "TP" else None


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
    #: the advisory drafts given their CVSS vector (``draft_advisories``) and why any could not be
    advisories: List[Dict[str, str]] = field(default_factory=list)
    advisory_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in (None, {}, [], False, "") or k == "success"}


# --------------------------------------------------------------------------------------------
# the synchronization
# --------------------------------------------------------------------------------------------

def _materialized(issues: Sequence[Mapping[str, Any]], repository: str, expected: int) -> bool:
    return len(issues) == expected and all(
        i.get("source") == "TOOL" and i.get("repository") == repository for i in issues)


#: The replay's name: Satori picks its verification-aware (JSSpector-format) parser for ``... jsspector ... --json``
#: and its issues-only PySpector parser for ``pyspector ... -f json``; this name with ``--json`` selects the first.
REPLAY_NAME = "pyspector-jsspector-compat"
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
        "  video: https://youtu.be/FOX1lDDR_ro\n"
        "test:\n  run:\n%s" % (json.dumps(description), lines),
        encoding="utf-8",
    )
    (stage / "report.json").write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")


def synchronize(document: Mapping[str, Any], findings: Sequence[Mapping[str, Any]], *, repository: str,
                revision: str, client: SatoriClient, state: SyncState, checkout: Optional[Path] = None,
                ref: Optional[str] = None,
                extra_tags: Sequence[Tuple[str, str]] = (), materialize_timeout_s: float = 180.0,
                confirm_timeout_s: float = 60.0, poll_s: float = 3.0,
                sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                cancelled: Callable[[], bool] = lambda: False) -> SyncResult:
    """Create (or resume) one private Satori execution for the approved findings and confirm them as TP."""
    try:
        approved = approved_findings(findings)
    except SatoriError as exc:
        return SyncResult(success=False, error=str(exc))
    if not approved:
        return SyncResult(success=True)
    if not repository or not revision:
        return SyncResult(success=False, error="a repository and a pinned revision are required")
    key = sync_key(repository, revision, approved)
    if state.synced(key) is not None:
        return SyncResult(success=True, key=key, duplicate=True, issues=len(approved))
    report = sync_report(document, approved, checkout)
    result = SyncResult(success=False, key=key)
    try:
        existing = client.reports_for_key(key)
        if existing:
            result.resumed = True
        else:
            def mark_pending(data: Dict[str, Any]) -> None:
                data["pending"][key] = {"repository": repository, "revision": revision,
                                        "fingerprints": sorted(str(f.get("fingerprint")) for f in approved),
                                        "queued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            state.update(mark_pending)
            tags = [("campaign", CAMPAIGN), ("tool", "pyspector"), ("repo", repository), ("revision", revision),
                    ("sync_key", key), ("peer_review_policy", PEER_REVIEW_POLICY)] + list(extra_tags)
            if ref:
                tags.append(("ref", ref))
            with tempfile.TemporaryDirectory(prefix="pyspector-satori-sync-") as tmp:
                _stage(report, Path(tmp), ref)
                client.local_sync(Path(tmp), repository, tags)
        # wait for Satori to materialize every finding of this execution
        deadline = clock() + materialize_timeout_s
        execution_id: Optional[str] = None
        issues: List[Dict[str, Any]] = []
        while not cancelled():
            for rep in client.reports_for_key(key):
                rid = rep.get("id")
                if isinstance(rid, str) and rid:
                    found = client.issues(rid)
                    if _materialized(found, repository, len(approved)):
                        execution_id, issues = rid, found
                        break
            if execution_id is not None or clock() >= deadline:
                break
            sleep(poll_s)
        if execution_id is None:
            result.error = "Satori did not materialize the %d finding(s) in time" % len(approved)
            return result
        result.execution_id, result.issues = execution_id, len(issues)
        for issue in issues:
            ex = str(issue.get("exploitability") or "UNKNOWN")
            result.exploitability[ex] = result.exploitability.get(ex, 0) + 1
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
            if {i.get("id") for i in current if i.get("status") == "TP"} >= ids:
                break
            if clock() >= deadline:
                result.error = "Satori did not confirm the TP status in time"
                return result
            sleep(1.0)
        else:
            result.error = "cancelled"
            return result
        # every issue reaches Satori ready to publish: its advisory draft, with PySpector's CVSS vector
        result.advisories, result.advisory_errors = draft_advisories(client, issues, report["findings"])
    except SatoriError as exc:
        result.error = str(exc)
        result.account_refused = exc.account_refused
        return result

    def mark_synced(data: Dict[str, Any]) -> None:
        data["pending"].pop(key, None)
        data["synced"][key] = {"repository": repository, "revision": revision, "execution_id": result.execution_id,
                               "fingerprints": sorted(str(f.get("fingerprint")) for f in approved),
                               "confirmed_status": "TP",
                               "synced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if not result.advisory_errors:
            data["synced"][key]["advisories_format"] = ADVISORY_FORMAT
    state.update(mark_synced)
    result.success = True
    return result


def draft_synced_advisories(client: SatoriClient, state: SyncState, runs_dir: Path,
                            cancelled: Callable[[], bool] = lambda: False) -> List[Dict[str, str]]:
    """The advisory drafts of the findings synced before PySpector drafted them as they are now (``ADVISORY_FORMAT``):
    each synced execution of ``state`` whose drafts are older, rated and written from its repository's report under
    ``runs_dir``.  An execution is marked once every one of its issues has its draft."""
    done: List[Dict[str, str]] = []
    for key, entry in list((state.load().get("synced") or {}).items()):
        if cancelled():
            break
        if not isinstance(entry, dict) or entry.get("advisories_format") == ADVISORY_FORMAT \
                or not entry.get("execution_id"):
            continue
        repo_dir = Path(runs_dir) / str(entry.get("repository") or "").replace("/", "__")
        try:
            document = json.loads((repo_dir / "report.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        fingerprints = set(entry.get("fingerprints") or [])
        synced = [i for i in document.get("issues") or [] if isinstance(i, dict)
                  and str(i.get("fingerprint")) in fingerprints]
        findings = sync_report(document, synced, repo_dir / "checkout")["findings"]
        try:
            drafted, errors = draft_advisories(client, client.issues(str(entry["execution_id"])), findings)
        except SatoriError:
            continue
        done.extend(drafted)
        if not errors:
            def mark(data: Dict[str, Any], key: str = key) -> None:
                if isinstance(data["synced"].get(key), dict):
                    data["synced"][key]["advisories_format"] = ADVISORY_FORMAT
            state.update(mark)
    return done


__all__ = ["ADVISORY_FORMAT", "SatoriClient", "SatoriError", "SyncResult", "SyncState", "approved_findings",
           "draft_advisories",
           "draft_synced_advisories", "satori_error", "sync_key", "sync_report", "synchronize"]
