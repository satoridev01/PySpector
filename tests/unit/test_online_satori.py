"""Satori synchronization (``pyspector.online.satori``) against a fake ``satori-v2``: only peer-approved findings,
one private execution per evidence key, resume instead of duplicate, TP confirmation, refused accounts, and the
online wiring (no real Satori is contacted)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from pyspector.online.satori import (
    SatoriClient, SatoriError, SyncState, approved_findings, playbook_commands, satori_error, sync_key, sync_report,
    synchronize,
)

REV = "a" * 40
REPO = "owner/app"


class FakeSatori:
    """Just enough of satori-v2: ``local --sync`` ingests the staged report's ``issues`` by running the replay."""

    def __init__(self, *, refuse_local: Optional[int] = None, materialize_after: int = 0) -> None:
        self.calls: List[List[str]] = []
        self.reports: List[Dict[str, Any]] = []
        self.issues: Dict[str, List[Dict[str, Any]]] = {}
        self.refuse_local = refuse_local
        self.materialize_after = materialize_after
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
            assert "video: https://youtu.be/FOX1lDDR_ro" in yml
            # the tool's own name, and which PySpector build produced the evidence
            assert "  name: PySpector\n" in yml and "peer-reviewed by PySpector (" in yml
            commands = [json.loads(line.split("- ", 1)[1]) for line in yml.splitlines() if line.startswith("    - ")]
            self.commands = commands
            command = commands[-1]
            assert command.endswith(" scan --json .") and Path(command.split()[0]).name == "pyspector-jsspector-compat"
            out = subprocess.run(command.split()[0], capture_output=True, text=True, check=True).stdout
            report = json.loads(out)
            self.staged = {"report": report, "args": args}
            tags = {args[i + 1]: args[i + 2] for i, a in enumerate(args) if a == "--tag"}
            rid = "rep-%d" % (len(self.reports) + 1)
            self.reports.append({"id": rid, "tags": tags, "polls": 0})
            repo = args[args.index("--repo") + 1]
            self.issues[rid] = [{"id": "%s-i%d" % (rid, n), "source": "TOOL", "repository": repo, "status": "OPEN",
                                 "exploitability": "UNKNOWN", "rule": i["rule_id"]}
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
            return ok(json.dumps({"total": len(items), "items": items}))
        if args[0] == "issue" and args[2] == "status":
            for items in self.issues.values():
                for issue in items:
                    if issue["id"] == args[1]:
                        issue["status"] = args[3]
            return ok("updated")
        raise AssertionError("unexpected satori-v2 call %r" % argv)

    def made(self, verb: str) -> int:
        return sum(1 for c in self.calls if verb in c[1:3])


def finding(fp="fp-1", decision="publish_fixed", root="/work/checkout"):
    return {"rule_id": "PY101", "fingerprint": fp, "file_path": root + "/app.py", "line_number": 5,
            "description": "command injection", "severity": "High",
            "exploitation": {"outcome": "verified"}, "fix": {"outcome": "proven", "diff": "--- a\n+++ b\n"},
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
    assert out.exploitability == {"UNKNOWN": 2}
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
    again = sync(fake, state, finding(), finding("fp-2", "publish_unfixed"))
    assert again.success and again.duplicate and len(fake.reports) == 1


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
    assert report["tool"] == "pyspector" and "scan_root" not in report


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
