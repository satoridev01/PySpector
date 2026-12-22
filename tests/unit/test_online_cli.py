"""``pyspector online``: option parsing and mapping, validation (usage errors), the ``--preflight`` / ``--estimate``
actions, exit codes and the machine-readable output.  The controller is a stub except for preflight/estimate,
which run for real against fake probes (no network, no Docker)."""
import json
import pytest
from click_compat import CliRunner

import pyspector.online.cli as online_cli
import pyspector.online.controller as ctl
from pyspector.cli import cli
from pyspector.online.controller import PreflightFailed
from pyspector.online.preflight import PreflightReport
from pyspector.online.report import Metrics, OnlineSummary
from pyspector.online.state import LockHeldError
from test_online_controller import GoodProbes


@pytest.fixture()
def plain(tmp_path_factory):
    return tmp_path_factory.mktemp("cli")


@pytest.fixture()
def repos(plain):
    path = plain / "repos.txt"
    path.write_text("owner/repo\n")
    return path


class StubController:
    """Replaces ``OnlineController`` in the CLI module: records the options, returns a canned summary."""

    created = []
    outcome = None

    def __init__(self, options, **kw):
        self.options = options
        StubController.created.append(self)
        self.progress = kw.get("progress")

    def run(self):
        out = StubController.outcome
        if isinstance(out, BaseException):
            raise out
        return out or OnlineSummary(run_id="r1", status="finished", metrics=Metrics(repos_processed=1, verified=1))

    def preflight_report(self, check_lock=True):  # pragma: no cover - not used with the stub
        raise AssertionError


@pytest.fixture()
def stub(monkeypatch):
    StubController.created = []
    StubController.outcome = None
    monkeypatch.setattr(online_cli, "OnlineController", StubController)
    return StubController


def invoke(*args):
    return CliRunner().invoke(cli, ["online", *[str(a) for a in args]])


def test_watch_uses_catalog_dashboard_for_a_pinned_odoo_batch(monkeypatch, plain):
    from pyspector.online import odoo_catalog_tui, tui

    batch = plain / "batch"
    (batch / "apps").mkdir(parents=True)
    (batch / "urls.txt").write_text("https://apps.odoo.com/loempia/download/example_addon/20.0/example_addon.zip\n")
    called = []
    monkeypatch.setattr(odoo_catalog_tui, "run_catalog_dashboard", lambda path: called.append(path) or 0)
    monkeypatch.setattr(tui, "run_dashboard", lambda *args, **kwargs: pytest.fail("single-run TUI selected"))

    result = invoke("--watch", "--state-dir", batch)

    assert result.exit_code == 0, result.output
    assert called == [batch]


def test_watch_keeps_the_single_run_dashboard(monkeypatch, plain):
    from pyspector.online import odoo_catalog_tui, tui

    state = plain / "run"
    state.mkdir()
    called = []
    monkeypatch.setattr(odoo_catalog_tui, "run_catalog_dashboard", lambda *args: pytest.fail("catalog TUI selected"))
    monkeypatch.setattr(tui, "run_dashboard", lambda path, watch: called.append((path, watch)) or 0)

    result = invoke("--watch", "--state-dir", state)

    assert result.exit_code == 0, result.output
    assert called == [(state, True)]


# --------------------------------------------------------------------------------------------
# registration and help
# --------------------------------------------------------------------------------------------

def test_commands_are_registered_on_the_main_group():
    assert "online" in cli.commands and "recipes" in cli.commands
    assert {"scan", "triage", "watch"} <= set(cli.commands)             # existing commands untouched


def test_help_documents_every_option_and_the_safety_semantics():
    result = invoke("--help")
    assert result.exit_code == 0
    for flag in ("--since", "--until", "--limit", "--min-stars", "--max-size-kb", "--language", "--repos",
                 "--concurrency", "--utilization", "--docker-cpus", "--docker-memory", "--pids-limit", "--run-minutes",
                 "--run-drain-minutes", "--verify-timeout", "--fix-timeout", "--build-timeout", "--max-attempts",
                 "--state-dir", "--preflight", "--estimate", "--resume", "--no-resume", "--runtime", "--local-only",
                 "--no-evolve", "--corpus", "--include-candidates", "--publish", "--dry-run", "--json", "--debug",
                 "--analyze-contactable"):
        assert flag in result.output, flag
    text = " ".join(result.output.split())
    assert "no remote effects at all" in text and "nothing is learned, staged or promoted" in text
    assert "never the default" in text and "GITHUB_TOKEN" in text and "stop.flag" in text


# --------------------------------------------------------------------------------------------
# option mapping
# --------------------------------------------------------------------------------------------

def test_defaults_map_to_the_documented_values(stub, plain, repos):
    result = invoke("--repos", repos)
    assert result.exit_code == 0, result.output
    o = stub.created[0].options
    assert (o.since, o.until, o.limit, o.min_stars, o.max_size_kb, o.language) == ("24h", None, 0, 0, 102400, "Python")
    assert (o.concurrency, o.utilization, o.docker_cpus, o.docker_memory, o.pids_limit) == (None, 0.8, None, None, None)
    assert (o.run_minutes, o.drain_minutes, o.state_dir) == (None, None, "runs/pyspector-online")
    assert (o.resume, o.runtime, o.local_only, o.no_evolve, o.corpus_dir) == (True, "auto", False, False, None)
    assert (o.include_candidates, o.publish, o.dry_run, o.json_output, o.fix, o.recipes) == \
        (False, False, False, False, True, True)
    assert o.repos_file == str(repos) and o.repo_attempts == 3 and not o.preflight and not o.estimate
    assert not o.analyze_uncontactable and not o.analyze_contactable


def test_odoo_contact_filter_is_opt_in(stub, plain):
    apps = plain / "apps.txt"
    apps.write_text("https://apps.odoo.com/apps/modules/20.0/example_addon\n")
    result = invoke("--odoo-apps", apps)
    assert result.exit_code == 0, result.output
    assert not stub.created[-1].options.analyze_contactable
    result = invoke("--odoo-apps", apps, "--analyze-contactable")
    assert result.exit_code == 0, result.output
    assert stub.created[-1].options.analyze_contactable


def test_every_flag_reaches_the_options(stub, plain, repos):
    corpus = plain / "corpus"
    corpus.mkdir()
    result = invoke("--since", "7d", "--until", "2030-01-01", "--limit", 9, "--min-stars", 5, "--max-size-kb", 2048,
                    "--language", "Go", "--repos", repos, "--concurrency", 3, "--utilization", 0.5, "--docker-cpus", 2,
                    "--docker-memory", "3g", "--pids-limit", 99, "--run-minutes", 90, "--run-drain-minutes", 4,
                    "--verify-timeout", 11, "--fix-timeout", 22, "--build-timeout", 33, "--clone-timeout", 44,
                    "--max-attempts", 6, "--repo-attempts", 2, "--state-dir", plain / "st", "--no-resume",
                    "--runtime", "docker", "--no-evolve", "--corpus", corpus, "--json", "--debug", "--skip-preflight",
                    "--no-fix", "--no-recipes", "--dry-run")
    assert result.exit_code == 0, result.output
    o = stub.created[0].options
    assert (o.since, o.until, o.limit, o.min_stars, o.max_size_kb, o.language) == ("7d", "2030-01-01", 9, 5, 2048, "Go")
    assert (o.concurrency, o.utilization, o.docker_cpus, o.docker_memory, o.pids_limit) == (3, 0.5, 2.0, "3g", 99)
    assert (o.run_minutes, o.drain_minutes) == (90.0, 4.0)
    assert (o.verify_timeout, o.fix_timeout, o.build_timeout, o.clone_timeout, o.max_attempts, o.repo_attempts) == \
        (11, 22, 33, 44, 6, 2)
    assert (o.state_dir, o.resume, o.runtime, o.no_evolve, o.corpus_dir) == (str(plain / "st"), False, "docker", True,
                                                                              str(corpus))
    assert (o.json_output, o.debug, o.skip_preflight, o.fix, o.recipes, o.dry_run) == (True, True, True, False, False, True)


def test_the_disk_floor_and_the_link_ceiling_reach_the_options(stub, repos):
    result = invoke("--repos", repos, "--min-free-gb", 60, "--network-ceiling-mbps", 13.6)
    assert result.exit_code == 0, result.output
    o = stub.created[0].options
    assert (o.min_free_gb, o.network_ceiling_mbps) == (60.0, 13.6)
    assert invoke("--repos", repos).exit_code == 0
    o = stub.created[-1].options
    assert (o.min_free_gb, o.network_ceiling_mbps) == (10.0, None)
    text = " ".join(invoke("--help").output.split())
    assert "--min-free-gb" in text and "--network-ceiling-mbps" in text
    assert "no repository is lost" in text and "measured, never pruned" in text and "0 turns it off" in text


def test_publish_and_include_candidates_flags(stub, plain, repos):
    corpus = plain / "corpus"
    corpus.mkdir()
    result = invoke("--publish", "--include-candidates", "--corpus", corpus)
    assert result.exit_code == 0, result.output
    o = stub.created[0].options
    assert o.publish and o.include_candidates and not o.local_only and not o.no_evolve


# --------------------------------------------------------------------------------------------
# validation -> usage errors (exit 2), nothing is started
# --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("args,needle", [
    (["--publish", "--local-only", "--repos", "{repos}"], "--local-only"),
    (["--publish", "--no-evolve"], "--no-evolve"),
    (["--publish", "--dry-run"], "--dry-run"),
    (["--include-candidates", "--no-evolve"], "--no-evolve"),
    (["--include-candidates", "--no-recipes"], "--no-recipes"),
    (["--preflight", "--estimate"], "one at a time"),
    (["--local-only"], "--repos"),
    (["--since", "soon"], "invalid"),
    (["--since", "1d", "--until", "2000-01-01"], "earlier"),
    (["--docker-memory", "lots"], "--docker-memory"),
    (["--utilization", "2"], "utilization"),
    (["--concurrency", "0"], "concurrency"),
    (["--pids-limit", "3"], "pids-limit"),
    (["--runtime", "podman"], "runtime"),
    (["--limit", "-1"], "limit"),
    (["--min-free-gb", "-1"], "--min-free-gb"),
    (["--network-ceiling-mbps", "0"], "--network-ceiling-mbps"),
    (["--analyze-contactable", "--repos", "{repos}"], "--analyze-contactable"),
])
def test_conflicts_and_bad_values_are_usage_errors(stub, repos, args, needle):
    args = [str(repos) if a == "{repos}" else a for a in args]
    result = invoke(*args)
    assert result.exit_code == 2, result.output
    assert needle in result.output
    assert stub.created == []                                          # no controller was even built


def test_a_missing_repos_file_or_corpus_is_a_usage_error(stub, plain):
    assert invoke("--repos", plain / "missing.txt").exit_code == 2
    assert invoke("--corpus", plain / "missing-corpus").exit_code == 2
    assert stub.created == []


# --------------------------------------------------------------------------------------------
# run outcome, exit codes, output
# --------------------------------------------------------------------------------------------

def test_json_output_is_one_document_on_stdout(stub, repos):
    stub.outcome = OnlineSummary(run_id="rid", status="finished", metrics=Metrics(repos_processed=2, verified=3))
    result = invoke("--repos", repos, "--json")
    doc = json.loads(result.stdout)
    assert result.exit_code == 0 and doc["run_id"] == "rid" and doc["metrics"]["verified"] == 3
    text = invoke("--repos", repos)
    assert text.exit_code == 0 and "pyspector online: finished" in text.stdout
    with pytest.raises(ValueError):
        json.loads(text.stdout)                                        # text mode is for humans


@pytest.mark.parametrize("status,code", [("finished", 0), ("stopped", 0), ("dry-run", 0), ("failed", 1)])
def test_exit_code_follows_the_summary_status(stub, repos, status, code):
    stub.outcome = OnlineSummary(run_id="r", status=status)
    assert invoke("--repos", repos).exit_code == code


def test_lock_contention_exits_3_with_a_clear_message(stub, repos, plain):
    stub.outcome = LockHeldError(plain / "online.lock", {"pid": 4242, "host": "box", "run_id": "other"})
    result = invoke("--repos", repos)
    assert result.exit_code == 3 and "locked by another process" in result.stderr and "4242" in result.stderr


def test_preflight_failure_before_a_pass_exits_1_and_prints_the_checks(stub, repos):
    from pyspector.online.preflight import Check

    stub.outcome = PreflightFailed(PreflightReport([Check("docker", "fail", "Docker daemon is not reachable", "start it")]))
    result = invoke("--repos", repos)
    assert result.exit_code == 1 and "NOT READY" in result.stderr and "--skip-preflight" in result.stderr


def test_unexpected_errors_exit_1_without_a_traceback(stub, repos):
    stub.outcome = RuntimeError("kaboom")
    result = invoke("--repos", repos)
    assert result.exit_code == 1 and "kaboom" in result.stderr and "Traceback" not in result.output


def test_options_errors_raised_by_the_controller_are_usage_errors(stub, repos):
    from pyspector.online.pipeline import OnlineOptionsError

    stub.outcome = OnlineOptionsError("--publish needs an evolution-enabled corpus checkout (x)")
    result = invoke("--repos", repos)
    assert result.exit_code == 2 and "evolution-enabled" in result.output


# --------------------------------------------------------------------------------------------
# --preflight and --estimate (real, with fake probes)
# --------------------------------------------------------------------------------------------

@pytest.fixture()
def probes(monkeypatch, plain):
    monkeypatch.setattr(ctl, "Probes", lambda: GoodProbes(env={"PYSPECTOR_DISPOSABLE": "1"}))
    monkeypatch.setattr(ctl, "DOCKERENV_PATH", str(plain / "no-dockerenv"))


def test_preflight_ready_exits_0(probes, plain):
    result = invoke("--preflight", "--runtime", "local", "--local-only", "--state-dir", plain / "st")
    assert result.exit_code == 0, result.output
    assert "preflight: READY" in result.output and "[ ok ] isolation" in result.output
    assert not (plain / "st" / "queue.sqlite").exists()                # preflight changes nothing


def test_preflight_failure_exits_nonzero(monkeypatch, plain):
    monkeypatch.setattr(ctl, "Probes", lambda: GoodProbes(docker=None, env={}))
    monkeypatch.setattr(ctl, "DOCKERENV_PATH", str(plain / "no-dockerenv"))
    result = invoke("--preflight", "--runtime", "docker", "--state-dir", plain / "st")
    assert result.exit_code == 1 and "NOT READY" in result.output and "[FAIL] docker" in result.output
    bad_local = invoke("--preflight", "--runtime", "local", "--local-only", "--state-dir", plain / "st")
    assert bad_local.exit_code == 1 and "[FAIL] isolation" in bad_local.output


def test_preflight_json(probes, plain):
    result = invoke("--preflight", "--runtime", "local", "--local-only", "--json", "--state-dir", plain / "st")
    doc = json.loads(result.stdout)
    assert result.exit_code == 0 and doc["ok"] is True and any(c["name"] == "isolation" for c in doc["checks"])


def test_preflight_reports_a_held_lock(monkeypatch, plain):
    class Held(GoodProbes):
        def lock_held(self, path):
            return True
    monkeypatch.setattr(ctl, "Probes", lambda: Held(env={"PYSPECTOR_DISPOSABLE": "1"}))
    result = invoke("--preflight", "--runtime", "local", "--local-only", "--state-dir", plain / "st")
    assert result.exit_code == 1 and "[FAIL] lock" in result.output


def test_estimate_uses_history_and_prints_the_plan(plain):
    state = plain / "st"
    state.mkdir()
    rows = [{"event": "repo.end", "duration_s": 120.0 * (i + 1), "docker_s": 60.0, "outcome": "done"} for i in range(4)]
    (state / "events.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
    result = invoke("--estimate", "--limit", 10, "--concurrency", 2, "--run-minutes", 600, "--state-dir", state)
    assert result.exit_code == 0, result.output
    assert "repositories to process: 10" in result.output and "concurrency: 2" in result.output
    assert "per-repository mean: 5.0 min (history, 4 samples)" in result.output
    assert "fits --run-minutes budget at p95: yes" in result.output
    assert not (state / "queue.sqlite").exists()                       # nothing created


def test_estimate_json_and_defaults(plain):
    result = invoke("--estimate", "--json", "--state-dir", plain / "fresh")
    doc = json.loads(result.stdout)
    assert result.exit_code == 0 and doc["estimate"]["source"] == "defaults" and doc["plan"]["concurrency"] >= 1
    assert doc["estimate"]["repos"] == 10                               # documented default when nothing is known
    assert not (plain / "fresh").exists()


def test_estimate_never_touches_the_network(plain, monkeypatch):
    import socket

    def no_socket(*a, **kw):
        raise AssertionError("--estimate must not use the network")
    monkeypatch.setattr(socket, "create_connection", no_socket)
    monkeypatch.setattr(socket.socket, "connect", no_socket)
    assert invoke("--estimate", "--state-dir", plain / "st").exit_code == 0
