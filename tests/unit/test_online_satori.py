"""Satori synchronization (``pyspector.online.satori``) against a fake ``satori-v2``: only peer-approved findings,
one private execution per evidence key, resume instead of duplicate, TP confirmation, refused accounts, and the
online wiring (no real Satori is contacted)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from cvss import CVSS4

from pyspector.online.delivery import AccountRefusal
from pyspector.online.satori import (
    LOCAL_SYNC_TIMEOUT_S, MAX_SYNC_ATTEMPTS, SatoriClient, SatoriError, SyncState, approved_findings, build_label,
    playbook_commands, resume_pending, satori_error, sync_key, sync_report, synchronize,
)

REV = "a" * 40
REPO = "owner/app"


class FakeSatori:
    """Just enough of satori-v2: ``local --sync`` ingests the staged report's ``issues`` by running the replay.  An
    issue is marked EXPLOITABLE (as Satori's verification-aware parser does for a finding whose exploitation is
    verified) ``exploitable_after`` listings after it materialized, or never with ``exploitable=False``."""

    def __init__(self, *, refuse_local: Optional[int] = None, materialize_after: int = 0,
                 refuse_advisory: Optional[int] = None, exploitable_after: int = 0, exploitable: bool = True) -> None:
        self.calls: List[List[str]] = []
        #: issue id -> its security advisory (Satori creates one draft per issue)
        self.advisories: Dict[str, Dict[str, Any]] = {}
        self.refuse_advisory = refuse_advisory
        self.reports: List[Dict[str, Any]] = []
        self.issues: Dict[str, List[Dict[str, Any]]] = {}
        self.refuse_local = refuse_local
        self.materialize_after = materialize_after
        self.exploitable_after = exploitable_after
        self.exploitable = exploitable
        self.staged: Dict[str, Any] = {}
        self.envs: List[Dict[str, str]] = []

    def __call__(self, argv, env, timeout_s):
        self.calls.append(argv)
        self.envs.append(env)
        args = argv[1:]
        if args and args[0] == "--json":
            args = args[1:]
        ok = lambda out="": subprocess.CompletedProcess(argv, 0, out, "")  # noqa: E731
        if args[0] == "whoami":
            return ok("Profile: default\nName: Tester\n")
        if args[0] == "local":
            if self.refuse_local:
                return subprocess.CompletedProcess(argv, 1, json.dumps(
                    {"status_code": self.refuse_local, "detail": "PRO plan or better is required"}), "")
            stage = Path(args[1])
            yml = (stage / ".satori.yml").read_text()
            assert "video: https://youtu.be/lF5hEvF4w_I" in yml
            # the tool's own name, and which PySpector build produced the evidence (when it can tell)
            label = build_label()
            assert "  name: PySpector\n" in yml and "peer-reviewed by PySpector" in yml
            assert ("peer-reviewed by PySpector (%s)" % label in yml) if label else "PySpector (" not in yml
            commands = [json.loads(line.split("- ", 1)[1]) for line in yml.splitlines() if line.startswith("    - ")]
            self.commands = commands
            command = commands[-1]
            # PySpector's own name and JSON flag: Satori reads the report by its content (its tool and findings)
            assert command.endswith(" scan --json .") and Path(command.split()[0]).name == "pyspector"
            out = subprocess.run(command.split()[0], capture_output=True, text=True, check=True).stdout
            report = json.loads(out)
            self.staged = {"report": report, "args": args}
            tags = {args[i + 1]: args[i + 2] for i, a in enumerate(args) if a == "--tag"}
            rid = "rep-%d" % (len(self.reports) + 1)
            self.reports.append({"id": rid, "tags": tags, "polls": 0})
            repo = args[args.index("--repo") + 1] if "--repo" in args else None
            # Satori's parser locates each issue at its finding's sink
            located = report.get("findings") or []
            self.issues[rid] = [{"id": "%s-i%d" % (rid, n), "source": "TOOL", "repository": repo, "status": "OPEN",
                                 "exploitability": "UNKNOWN", "rule": i["rule_id"],
                                 "verified": n < len(located) and (located[n].get("exploitation") or {}).get(
                                     "outcome") == "verified",
                                 "snapshot": ({"filePath": located[n]["file"], "lineNumber": located[n]["line"]}
                                              if n < len(located) else {})}
                                for n, i in enumerate(report["issues"])]
            return ok("Report ID %s\n" % rid)
        if args[:2] == ["reports", "search"]:
            key = args[args.index("--tag") + 1].split(":", 1)[1]
            items = [{"id": r["id"]} for r in self.reports if r["tags"].get("sync_key") == key]
            return ok(json.dumps({"total": len(items), "items": items}) if items else "No reports found.")
        if args[0] == "issues":
            rid = args[1]
            report = next(r for r in self.reports if r["id"] == rid)
            report["polls"] += 1
            items = self.issues[rid] if report["polls"] > self.materialize_after else []
            for issue in items:
                if (self.exploitable and issue["verified"]
                        and report["polls"] > self.materialize_after + self.exploitable_after):
                    issue["exploitability"] = "EXPLOITABLE"
            return ok(json.dumps({"total": len(items), "items": items}))
        if args[0] == "issue" and args[2] == "advisory":
            if self.refuse_advisory:
                return subprocess.CompletedProcess(argv, 1, json.dumps(
                    {"status_code": self.refuse_advisory, "detail": "an advisory already represents it"}), "")
            # Satori drafts its generic text for the finding, with a link to the issue
            advisory = self.advisories.setdefault(args[1], {
                "id": "adv-%d" % (len(self.advisories) + 1), "finding_id": args[1], "kind": "SECURITY_ADVISORY",
                "external_id": None, "cvss_vector": None, "severity": "HIGH",
                "description": "### Affected:\n\n- File: app.py (line 5)\n\n### Analysis:\n\ncommand injection\n\n"
                               "Satori finding: https://dashboard.example/reports/r/issue/%s" % args[1]})
            return ok(json.dumps(advisory))
        if args[0] == "advisory" and args[2] == "edit":
            advisory = next(a for a in self.advisories.values() if a["id"] == args[1])
            assert advisory["external_id"] is None                     # a published advisory is never edited
            if "--cvss-vector" in args:
                advisory["cvss_vector"] = args[args.index("--cvss-vector") + 1]
                advisory["severity"] = args[args.index("--severity") + 1].upper()
            if "--body-file" in args:
                advisory["description"] = Path(args[args.index("--body-file") + 1]).read_text()
            return ok("updated")
        if args[0] == "issue" and args[2] == "status":
            for items in self.issues.values():
                for issue in items:
                    if issue["id"] == args[1]:
                        issue["status"] = args[3]
            return ok("updated")
        raise AssertionError("unexpected satori-v2 call %r" % argv)

    def made(self, verb: str) -> int:
        return sum(1 for c in self.calls if verb in c[1:3])


def finding(fp="fp-1", decision="publish_fixed", root="/work/checkout", line=5):
    return {"rule_id": "PY101", "fingerprint": fp, "file_path": root + "/app.py", "line_number": line,
            "description": "command injection", "severity": "High",
            "exploitation": {"outcome": "verified"}, "fix": {"outcome": "proven", "diff": "--- a\n+++ b\n"},
            "poc": {"command": "curl -sS -i 'http://app:8000/run?host=x;id'", "stdout": "HTTP/1.1 200 OK\r\n\r\nuid=0",
                    "evidence": "Payload: the query parameter `host` is set to `x;id`."},
            "peer_review": {"decision": decision, "finding_fingerprint": fp, "artifact_sha256": "f" * 64}}


def document(*findings):
    return {"schema_version": 2, "tool": "pyspector", "scan_root": "/work/checkout", "issues": list(findings)}


def sync(fake, state, *findings, **kw):
    client = SatoriClient(runner=fake, profile="research", env={"PATH": "/bin"})
    kw.setdefault("sleep", lambda s: None)
    return synchronize(document(*findings), list(findings), repository=REPO, revision=REV, client=client,
                       state=state, checkout=Path("/work/checkout"), **kw)


@pytest.fixture()
def state(tmp_path):
    return SyncState(tmp_path / "satori-sync.json")


def test_only_peer_approved_findings_are_ever_synchronized():
    assert len(approved_findings([finding(), finding("fp-2", "publish_unfixed")])) == 2
    for bad in (finding(decision="retry_fix"), finding(decision="hold_inconclusive"),
                {**finding(), "peer_review": None}, {**finding(), "fingerprint": "other"}):
        with pytest.raises(SatoriError):
            approved_findings([bad])


def test_a_refused_finding_never_reaches_satori(state):
    fake = FakeSatori()
    out = sync(fake, state, finding(), finding("fp-2", "retry_fix"))
    assert not out.success and "approved peer review" in out.error and fake.calls == []


def test_one_private_execution_is_created_confirmed_as_tp_and_never_duplicated(state):
    fake = FakeSatori(materialize_after=1)
    out = sync(fake, state, finding(), finding("fp-2", "publish_unfixed"))
    assert out.success and out.execution_id == "rep-1" and out.issues == 2 and not out.duplicate
    assert out.exploitability == {"EXPLOITABLE": 2}
    args = fake.staged["args"]
    assert args[args.index("--visibility") + 1] == "private" and args[-1] == "--sync"
    assert args[args.index("--repo") + 1] == REPO
    tags = fake.reports[0]["tags"]
    assert tags["sync_key"] == out.key and tags["revision"] == REV and tags["tool"] == "pyspector"
    assert tags["peer_review_policy"] == "pyspector-peer-review"
    staged = fake.staged["report"]
    assert [i["file_path"] for i in staged["issues"]] == ["app.py", "app.py"] and "scan_root" not in staged
    assert all(i["status"] == "TP" for i in fake.issues["rep-1"])
    assert fake.envs[0]["SATORI_PROFILE"] == "research"
    data = json.loads(state.path.read_text())
    assert data["pending"] == {} and data["synced"][out.key]["confirmed_status"] == "TP"
    assert not state.payload_path(out.key).exists()                 # a confirmed sync keeps no payload
    again = sync(fake, state, finding(), finding("fp-2", "publish_unfixed"))
    assert again.success and again.duplicate and len(fake.reports) == 1


def test_marketplace_artifact_sync_has_no_git_repository_and_resumes(state):
    fake = FakeSatori()
    app_url = "https://apps.odoo.com/apps/modules/20.0/sample_addon"
    digest = "b" * 64
    client = SatoriClient(runner=fake, profile="research", env={"PATH": "/bin"})
    args = dict(repository="", revision="sha256:" + digest, source_kind="odoo_apps",
                source_url=app_url, client=client, state=state, checkout=Path("/work/checkout"),
                sleep=lambda s: None)
    first = synchronize(document(finding()), [finding()], **args)
    assert first.success and first.issues == 1
    assert "--repo" not in fake.staged["args"]
    assert fake.staged["report"]["source"] == {"kind": "odoo_apps", "url": app_url,
                                                   "sha256": digest}
    assert fake.reports[0]["tags"]["source_sha256"] == digest
    assert fake.issues[first.execution_id][0]["repository"] is None
    again = synchronize(document(finding()), [finding()], **args)
    assert again.success and again.duplicate and len(fake.reports) == 1


def test_marketplace_sync_rejects_noncanonical_listing_identity(state):
    fake = FakeSatori()
    client = SatoriClient(runner=fake, env={"PATH": "/bin"})
    for source_url in ("https://apps.odoo.com.evil.test/apps/modules/20.0/sample_addon",
                       "https://apps.odoo.com/apps/modules/18.0/sample_addon",
                       "https://apps.odoo.com/apps/modules/20.0/sample_addon?other=1"):
        result = synchronize(document(finding()), [finding()], repository="",
                             revision="sha256:" + "b" * 64, source_kind="odoo_apps",
                             source_url=source_url, client=client, state=state)
        assert not result.success and not result.pending
    assert not fake.reports


def test_pending_marketplace_sync_retries_with_artifact_identity(tmp_path):
    fake = FakeSatori(refuse_local=403)
    state = SyncState(tmp_path / "satori-sync.json", backoff_s=0)
    client = SatoriClient(runner=fake, profile="research", env={"PATH": "/bin"})
    app_url = "https://apps.odoo.com/apps/modules/19.0/sample_addon"
    first = synchronize(document(finding()), [finding()], repository="", revision="sha256:" + "c" * 64,
                        source_kind="odoo_apps", source_url=app_url, client=client, state=state,
                        sleep=lambda s: None)
    assert first.pending and not first.success
    fake.refuse_local = None
    retried = list(resume_pending(state, client, sleep=lambda s: None))
    assert len(retried) == 1 and retried[0][2].success
    assert "--repo" not in fake.staged["args"]
    assert fake.staged["report"]["source"]["url"] == app_url


def test_a_sync_creates_no_advisory_and_hands_satori_each_findings_cvss(state):
    # as JSSpector's: an issue has no advisory until someone creates it; Satori keeps the finding's rating on the issue
    # and fills the advisory with it then
    fake = FakeSatori()
    out = sync(fake, state, finding(), finding("fp-2", "publish_unfixed", line=9))
    assert out.success and fake.advisories == {}
    assert not [c for c in fake.calls if "advisory" in c]
    for staged in fake.staged["report"]["findings"]:
        assert CVSS4(staged["cvss_vector"]).severity.upper() == staged["severity"].upper()
    assert "advisories_format" not in json.loads(state.path.read_text())["synced"][out.key]


def test_every_writer_of_a_state_file_takes_the_same_lock(tmp_path):
    import threading

    one, other = SyncState(tmp_path / "satori-sync.json"), SyncState(tmp_path / "satori-sync.json")
    assert one.lock is other.lock and SyncState(tmp_path / "elsewhere.json").lock is not one.lock

    def add(n):
        def put(data):
            data["synced"]["k%d" % n] = {"n": n}
        return put
    workers = [threading.Thread(target=lambda n=n: SyncState(tmp_path / "satori-sync.json").update(add(n)))
               for n in range(20)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert len(json.loads((tmp_path / "satori-sync.json").read_text())["synced"]) == 20


def test_the_build_label_names_the_snapshot_commit_the_pass_runs(tmp_path):
    (tmp_path / "BUILD").write_text("ef9fa0d\n")
    assert build_label(tmp_path) == "build ef9fa0d"
    (tmp_path / "BUILD").write_text("not a commit")
    assert not build_label(tmp_path).startswith("build ")


def test_the_playbook_checks_out_the_reviewed_ref_before_the_replay(state):
    fake = FakeSatori()
    out = sync(fake, state, finding(), ref="satori")
    assert out.success and fake.reports[0]["tags"]["ref"] == "satori"
    assert fake.commands[:2] == ["git fetch --quiet --depth 1 origin satori", "git checkout --quiet --detach FETCH_HEAD"]
    assert playbook_commands(Path("/x/r")) == ["/x/r scan --json ."]
    for bad in ("-u", "a b", "x;rm", "../etc", "$(id)"):
        with pytest.raises(SatoriError, match="unsafe git ref"):
            playbook_commands(Path("/x/pyspector"), bad)


def test_an_existing_execution_for_the_key_is_resumed_not_recreated(tmp_path):
    fake = FakeSatori()
    first = sync(fake, SyncState(tmp_path / "a.json"), finding())
    calls = len(fake.calls)
    resumed = sync(fake, SyncState(tmp_path / "b.json"), finding())          # the local state was lost
    assert first.success and resumed.success and resumed.resumed and len(fake.reports) == 1
    assert not any(c[1:3] == ["--json", "local"] for c in fake.calls[calls:])


def test_a_refused_account_is_reported_and_the_work_stays_pending(state):
    fake = FakeSatori(refuse_local=403)
    out = sync(fake, state, finding())
    assert not out.success and out.account_refused and "HTTP 403" in out.error
    assert out.key in json.loads(state.path.read_text())["pending"]
    assert out.pending and out.attempts == 0                       # the account, not this sync: no attempt spent


def test_a_refused_account_stops_every_later_sync_of_the_run(tmp_path):
    """As JSSpector's sync: after Satori refused the account, no other sync of the run reaches Satori; the approved
    findings wait in satori-sync.json and the next pass resumes them once the account works."""
    reported = []
    refusal = AccountRefusal(on_refused=lambda reason, status, repo: reported.append((reason, status, repo)))
    state = SyncState(tmp_path / "satori-sync.json")
    fake = FakeSatori(refuse_local=403)
    first = sync(fake, state, finding(), refusal=refusal)
    assert first.account_refused and refusal.is_set() and refusal.status == 403 and "HTTP 403" in refusal.reason
    assert reported == [(refusal.reason, 403, REPO)]
    asked = len(fake.calls)
    second = sync(fake, state, finding("fp-2"), refusal=refusal)
    assert not second.success and second.skipped and second.pending and "refused the account" in second.error
    client = SatoriClient(runner=fake, env={"PATH": "/bin"})
    assert list(resume_pending(state, client, refusal=refusal)) == []
    assert len(fake.calls) == asked and reported == [(refusal.reason, 403, REPO)]
    pending = json.loads(state.path.read_text())["pending"]
    assert set(pending) == {first.key, second.key} and all(e["attempts"] == 0 for e in pending.values())
    fake.refuse_local = None                                       # the account was fixed before the next pass
    resumed = [r for _key, _entry, r in resume_pending(state, client, refusal=AccountRefusal(), sleep=lambda s: None)]
    assert [r.success for r in resumed] == [True, True] and len(fake.reports) == 2
    assert json.loads(state.path.read_text())["pending"] == {}


def test_an_issue_is_confirmed_as_tp_only_once_satori_marks_it_exploitable(state):
    """As JSSpector's sync: Satori materializes the issue, its verification-aware parser marks it EXPLOITABLE, and
    only then is it promoted to TP."""
    fake = FakeSatori(exploitable_after=2)
    out = sync(fake, state, finding())
    assert out.success and out.exploitability == {"EXPLOITABLE": 1}
    promoted = next(n for n, c in enumerate(fake.calls) if c[1:2] == ["issue"] and "status" in c)
    # two listings still said UNKNOWN, the third EXPLOITABLE: the promotion came after it
    assert sum(1 for c in fake.calls[:promoted] if c[1:3] == ["--json", "issues"]) == 3


def test_an_issue_satori_never_marks_exploitable_is_not_confirmed_and_stays_pending(state):
    fake = FakeSatori(exploitable=False)
    ticks = iter(range(0, 10_000, 50))
    out = sync(fake, state, finding(), clock=lambda: float(next(ticks)), materialize_timeout_s=120)
    assert not out.success and "did not mark the 1 finding(s) EXPLOITABLE" in out.error
    assert out.exploitability == {"UNKNOWN": 1}
    assert not [c for c in fake.calls if "status" in c]                 # never promoted to TP
    data = json.loads(state.path.read_text())
    assert data["synced"] == {} and data["pending"][out.key]["attempts"] == 1 and out.pending


class Crash(BaseException):
    """The process ends in the middle of a sync (a kill, a crash): nothing after it runs."""


def test_a_sync_interrupted_by_a_crash_is_resumed_from_its_record_without_a_second_execution(tmp_path):
    """As JSSpector's: the reviewed sync is recorded before Satori is touched and survives a restart; resumed, it
    finds the execution it created by its key instead of creating another."""
    fake = FakeSatori()
    armed = [True]

    def crashing(argv, env, timeout_s):
        if armed[0] and argv[1:3] == ["--json", "issues"]:
            armed[0] = False
            raise Crash()
        return fake(argv, env, timeout_s)

    path = tmp_path / "satori-sync.json"
    with pytest.raises(Crash):
        sync(crashing, SyncState(path), finding(), finding("fp-2", "publish_unfixed"))
    assert fake.made("local") == 1 and fake.issues["rep-1"][0]["status"] == "OPEN"
    restarted = SyncState(path)
    [(key, entry, out)] = list(resume_pending(restarted, SatoriClient(runner=fake, env={"PATH": "/bin"}),
                                              sleep=lambda s: None))
    assert out.success and out.resumed and out.key == key and entry["repository"] == REPO
    assert fake.made("local") == 1 and all(i["status"] == "TP" for i in fake.issues["rep-1"])
    data = json.loads(path.read_text())
    assert data["pending"] == {} and data["synced"][key]["execution_id"] == "rep-1"
    assert not restarted.payload_path(key).exists()
    assert list(resume_pending(restarted, SatoriClient(runner=fake, env={"PATH": "/bin"}))) == []


def test_a_sync_cut_short_by_a_stop_spends_no_attempt_and_is_completed_later(state):
    fake = FakeSatori(materialize_after=10_000)
    stopping = []
    out = sync(fake, state, finding(), sleep=lambda s: stopping.append(1), cancelled=lambda: bool(stopping))
    assert not out.success and out.error == "cancelled" and out.pending and out.attempts == 0
    fake.materialize_after = 0
    [(_key, _entry, later)] = list(resume_pending(state, SatoriClient(runner=fake, env={"PATH": "/bin"}),
                                                  sleep=lambda s: None))
    assert later.success and later.resumed and fake.made("local") == 1


def test_pending_syncs_wait_their_backoff_and_are_given_up_after_the_last_attempt(tmp_path):
    now = [1000.0]
    state = SyncState(tmp_path / "satori-sync.json", backoff_s=60.0, clock=lambda: now[0])
    fake = FakeSatori(materialize_after=10_000)                       # Satori never materializes the issue
    client = SatoriClient(runner=fake, env={"PATH": "/bin"})
    slow = dict(clock=iter(range(0, 10 ** 6, 50)).__next__, materialize_timeout_s=120, sleep=lambda s: None)
    out = sync(fake, state, finding(), **slow)
    assert out.attempts == 1 and out.pending and "did not materialize" in out.error
    assert state.due(due_only=True) == []                              # later in the pass: after its backoff
    assert [k for k, _ in state.due(due_only=False)] == [out.key]      # at the next pass start: whatever its backoff
    now[0] += 60.0
    assert [k for k, _ in state.due(due_only=True)] == [out.key]
    for attempt in range(2, MAX_SYNC_ATTEMPTS + 1):
        [(_key, _entry, again)] = list(resume_pending(state, client, **slow))
        assert again.attempts == attempt and not again.success
    assert again.gave_up and not again.pending
    data = json.loads(state.path.read_text())
    assert data["pending"] == {} and data["failed"][out.key]["attempts"] == MAX_SYNC_ATTEMPTS
    assert state.payload(out.key) is not None                          # kept for the record
    assert list(resume_pending(state, client, **slow)) == [] and fake.made("local") == 1


def test_a_pending_sync_whose_findings_no_longer_match_its_key_is_given_up_untouched(state):
    fake = FakeSatori(materialize_after=10_000)
    out = sync(fake, state, finding(), clock=iter(range(0, 10 ** 6, 50)).__next__, materialize_timeout_s=120)
    payload = state.payload(out.key)
    payload["findings"][0]["peer_review"]["decision"] = "hold_inconclusive"
    state.payload_path(out.key).write_text(json.dumps(payload))
    asked = len(fake.calls)
    [(_key, _entry, again)] = list(resume_pending(state, SatoriClient(runner=fake, env={"PATH": "/bin"})))
    assert again.gave_up and "approved peer review" in again.error and len(fake.calls) == asked


def test_a_sync_whose_execution_may_still_be_created_elsewhere_is_not_resumed_yet(tmp_path):
    """A process that a kill ended during ``satori-v2 local --sync`` leaves that command running: resuming before it
    could have finished would create a second execution."""
    now = [1000.0]
    state = SyncState(tmp_path / "satori-sync.json", clock=lambda: now[0])
    key = "b" * 64
    state.queue(key, {"repository": REPO, "revision": REV}, {"document": {}, "findings": []})
    state.creating(key, True)
    assert state.due(due_only=False) == []
    now[0] += LOCAL_SYNC_TIMEOUT_S + 60.0
    assert [k for k, _ in state.due(due_only=False)] == [key]


def test_materialization_is_bounded_in_time(state):
    fake = FakeSatori(materialize_after=10_000)
    ticks = iter(range(0, 10_000, 50))
    out = sync(fake, state, finding(), clock=lambda: float(next(ticks)), materialize_timeout_s=120)
    assert not out.success and "did not materialize" in out.error


def test_the_key_binds_repository_revision_and_reviewed_evidence():
    base = sync_key(REPO, REV, [finding()])
    assert base == sync_key(REPO.upper(), REV, [finding()])
    assert base != sync_key(REPO, "b" * 40, [finding()])
    assert base != sync_key(REPO, REV, [finding(decision="publish_unfixed")])
    changed = finding()
    changed["fix"]["diff"] = "--- other\n"
    assert base != sync_key(REPO, REV, [changed])


def test_sync_report_keeps_only_the_given_findings_with_relative_paths():
    report = sync_report(document(finding(), finding("fp-x")), [finding()], Path("/work/checkout"))
    assert [i["fingerprint"] for i in report["issues"]] == ["fp-1"] and report["issues"][0]["file_path"] == "app.py"
    assert report["tool"]["name"] == "pyspector" and "scan_root" not in report


def test_satori_error_reads_the_status_from_either_stream():
    assert satori_error('{"status_code": 402, "detail": "no credit"}') == (402, "HTTP 402: no credit")
    assert satori_error("", 'Error\n{"detail": "bad", "status_code": 401}') == (401, "HTTP 401: bad")
    assert satori_error("", "boom\nlast line") == (None, "last line")


# ---- online wiring ---------------------------------------------------------------------------------------------

def test_online_satori_sync_is_opt_in_and_needs_the_peer_review():
    from pyspector.online.pipeline import OnlineOptions, OnlineOptionsError

    assert OnlineOptions().satori() is None
    for kwargs in (dict(satori_sync=True, local_only=True, repos_file="r"),
                   dict(satori_sync=True, peer_review=False), dict(satori_sync=True, dry_run=True),
                   dict(satori_profile="p")):
        with pytest.raises(OnlineOptionsError):
            OnlineOptions(**kwargs).validate()
    client = OnlineOptions(satori_sync=True, satori_profile="p").satori()
    assert client.profile == "p" and client.cli == "satori-v2"
    assert "satori_client" not in OnlineOptions(satori_client=object()).to_config()


def test_process_repo_syncs_the_peer_approved_findings(tmp_path_factory):
    from test_online_peer_review import verdict
    from test_online_pipeline import make_ctx, row, verified_pipeline
    from pyspector.online.peer_review import (
        PeerReviewConfig, PeerReviewRun, normalize_controller_fields, validate_verdict,
    )
    from pyspector.online.pipeline import process_repo

    def reviewer(bundle):
        raw = normalize_controller_fields(verdict(bundle), bundle, PeerReviewConfig(), 1.0)
        return PeerReviewRun(bundle=bundle, verdict=validate_verdict(raw, bundle, PeerReviewConfig()))

    plain = tmp_path_factory.mktemp("proc")
    fake = FakeSatori()
    ctx = make_ctx(plain, pipeline=verified_pipeline(), peer_reviewer=reviewer,
                   satori_client=SatoriClient(runner=fake, env={"PATH": "/bin"}))
    ctx.options.satori_sync = True              # the fake options allow local_only; the sync itself is faked
    result = process_repo(row(), ctx)
    assert result.peer_review == {"publish_fixed": 1}
    assert result.satori["success"] and result.satori["issues"] == 1 and "sync_s" in result.timings
    staged = fake.staged["report"]["issues"][0]
    assert staged["peer_review"]["decision"] == "publish_fixed" and not staged["file_path"].startswith("/")
    assert fake.staged["args"][fake.staged["args"].index("--repo") + 1] == "local/app-1"
    assert fake.commands[0] == "git fetch --quiet --depth 1 origin %s" % ("a" * 40)     # the reviewed revision
    assert (plain / "state" / "satori-sync.json").is_file()


@pytest.mark.parametrize("pyyaml", [True, False])
def test_the_api_token_is_the_one_the_cli_holds_under_the_profile(tmp_path, monkeypatch, pyyaml):
    """Satori's security callbacks act as the account the synchronization uses: the token the CLI keeps for the
    profile in its credentials file, as the CLI writes it (satori-ci 2 no longer prints it: ``config token`` sets
    it, so it is never run)."""
    if not pyyaml:
        monkeypatch.setitem(sys.modules, "yaml", None)                 # read without PyYAML
    calls = []

    def runner(argv, env, timeout):
        calls.append(argv)
        raise AssertionError("no satori-v2 command reads the token")

    (tmp_path / ".satori_credentials.yml").write_text(
        "default:\n  organization: null\n  token: default-token-0123456789\n"
        "research:\n  token: abcdefghijklmnop0123456789\n"
        "other:\n  organization: '12'\n")
    home = {"PATH": "/bin", "HOME": str(tmp_path)}
    assert SatoriClient(runner=runner, profile="research", env=home).token() == "abcdefghijklmnop0123456789"
    # a profile without a token of its own takes the default profile's, as the CLI merges them
    assert SatoriClient(runner=runner, profile="other", env=home).token() == "default-token-0123456789"
    assert SatoriClient(runner=runner, env=home).token() == "default-token-0123456789"
    assert SatoriClient(runner=runner, env=dict(home, SATORI_TOKEN=" from-env-token-123456 ")).token() == \
        "from-env-token-123456"
    assert calls == []
    # no credentials file, or no HOME to find one: no token
    assert SatoriClient(runner=runner, env={"PATH": "/bin", "HOME": str(tmp_path / "none")}).token() == ""
    assert SatoriClient(runner=runner, env={"PATH": "/bin"}).token() == ""
