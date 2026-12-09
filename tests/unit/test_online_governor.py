"""The live CPU/memory/disk governor (``online.governor``) and its wiring into the controller and dashboard."""
from __future__ import annotations

import threading

from pyspector.online.governor import (CPU_WINDOW_S, INCREASE_COOLDOWN_S, Governor, GovernorState, Sample,
                                       UsageReader, busy_between, govern, governed_ceiling, linux_memory,
                                       parse_size_gib, proc_cpu_times, psi)


def sample(t, cpu=0.3, mem=0.3, disk=100.0, limit=5, in_use=5, waiting=10, pressure=None):
    return Sample(t=t, cpu_fraction=cpu, mem_fraction=mem, mem_used_gib=mem * 16, mem_total_gib=16.0,
                  disk_free_gib=disk, mem_pressure=pressure, limit=limit, in_use=in_use, waiting=waiting)


def window(n=40, step=5.0, **kw):
    return [sample(i * step, **kw) for i in range(n)]


def state(limit=5, floor=3, ceiling=15):
    return GovernorState(limit=limit, floor=floor, ceiling=ceiling)


def test_headroom_with_every_slot_busy_and_work_waiting_adds_slots():
    w = window(cpu=0.6)
    assert govern(state(), w, target=0.8, now=w[-1].t) == (6, "headroom: cpu 60%, memory 30%")
    w = window()                      # far below the target: a quarter of the way to the ceiling
    assert govern(state(), w, target=0.8, now=w[-1].t) == (7, "headroom: cpu 30%, memory 30%")


def test_no_slot_is_added_without_waiting_work_history_or_after_a_recent_change():
    w = window(waiting=0)
    assert govern(state(), w, target=0.8, now=w[-1].t)[1] is None
    short = window(n=int(CPU_WINDOW_S / 5) - 2)
    assert govern(state(), short, target=0.8, now=short[-1].t)[1] is None
    w = window()
    recent = state()
    recent.last_increase = w[-1].t - INCREASE_COOLDOWN_S / 2
    assert govern(recent, w, target=0.8, now=w[-1].t)[1] is None
    assert govern(state(limit=15), w, target=0.8, now=w[-1].t)[1] is None          # at the ceiling


def test_memory_is_guarded_first_and_cuts_a_quarter():
    w = window(cpu=0.95, mem=0.9)
    assert govern(state(limit=12), w, target=0.8, now=w[-1].t) == (9, "memory 90%")
    w = window(mem=0.6, pressure=25.0)
    assert govern(state(limit=8), w, target=0.8, now=w[-1].t) == (6, "memory pressure")
    roomy = window(mem=0.12, pressure=25.0)          # I/O stalls with plenty of free memory: not memory pressure
    assert govern(state(limit=8), roomy, target=0.8, now=roomy[-1].t)[1] != "memory pressure"
    assert govern(state(limit=3), w, target=0.8, now=w[-1].t)[1] is None             # never below the floor


def test_cpu_above_the_band_sheds_one_slot_and_low_disk_holds_and_sheds():
    w = window(cpu=0.95)
    assert govern(state(limit=8), w, target=0.8, now=w[-1].t) == (7, "cpu 95%")
    w = window(disk=4.0)
    assert govern(state(limit=8), w, target=0.8, now=w[-1].t, min_free_gib=10.0) == (7, "disk 4.0 GiB free")
    assert govern(state(limit=3), w, target=0.8, now=w[-1].t, min_free_gib=10.0)[1] is None


def test_readers_parse_proc_top_and_docker_stats():
    before = proc_cpu_times("cpu  100 0 100 800 0 0 0 0\n")
    after = proc_cpu_times("cpu  200 0 200 1000 0 0 0 0\n")
    assert busy_between(before, after) == 0.5
    assert linux_memory("MemTotal: 16777216 kB\nMemAvailable: 4194304 kB\n") == (16.0, 4.0)
    assert psi("some avg10=1.00 avg60=0\nfull avg10=12.50 avg60=0\n", "full") == 12.5
    assert abs(parse_size_gib("512MiB / 2GiB") - 0.5) < 1e-9 and parse_size_gib("1.5GiB") == 1.5

    def run(argv, timeout=0):
        if argv[0] == "top":
            return "CPU usage: 10.0% user, 5.0% sys, 85.0% idle\nCPU usage: 30.0% user, 10.0% sys, 60.0% idle\n"
        return "512MiB / 2GiB\n1GiB / 2GiB\n"

    reader = UsageReader(docker_vm=True, vm_memory_gib=16.0, platform="darwin", run=run, read=lambda p: None)
    cpu, used, total, pressure = reader.read()
    assert abs(cpu - 0.4) < 1e-9 and used == 2.5 and total == 16.0 and pressure is None


def test_the_ceiling_is_three_slots_per_cpu_within_bounds():
    assert governed_ceiling(10, 1.0, 5) == 30
    assert governed_ceiling(1, 1.0, 5) == 5
    assert governed_ceiling(64, 1.0, 5) == 64


def test_the_governor_applies_decisions_only_while_enabled_and_reports_every_sample(tmp_path):
    class Reader:
        def read(self):
            return 0.2, 3.0, 16.0, None

    limit = {"v": 5}
    reports = []
    enabled = {"v": True}
    clock = iter(range(0, 100000, 5))

    def apply(n):
        limit["v"] = n
        return n

    g = Governor(Reader(), floor=3, ceiling=8, initial=5, target=0.8, disk_path=str(tmp_path), apply=apply,
                 occupancy=lambda: (limit["v"], limit["v"], 4), enabled=lambda: enabled["v"], report=reports.append,
                 stop=threading.Event(), clock=lambda: float(next(clock)))
    changes = [g.step() for _ in range(60)]
    assert [c for c in changes if c] and limit["v"] > 5 and len(reports) == 60
    assert reports[-1]["governed"] and reports[-1]["ceiling"] == 8 and "disk_free_gib" in reports[-1]
    enabled["v"] = False
    before = limit["v"]
    assert all(g.step() is None for _ in range(60)) and limit["v"] == before
    assert reports[-1]["governed"] is False


def test_the_dashboard_shows_the_machine_and_the_governor_decisions():
    from pyspector.online.tui import DashboardState

    s = DashboardState()
    s.apply({"event": "online.resources", "ts": 1.0, "cpu_fraction": 0.41, "mem_fraction": 0.4,
             "mem_used_gib": 6.2, "mem_total_gib": 15.6, "disk_free_gib": 151.2, "governed": True, "floor": 3,
             "ceiling": 15, "target": 0.8})
    assert s.resource_line() == ("machine: cpu 41% · memory 6.2/15.6 GiB (40%) · disk 151 GiB free · "
                                 "governor auto 3-15 (target 80%)")
    assert s.resource_line() in s.improvement_lines()
    s.apply({"event": "online.slots", "ts": 2.0, "limit": 6, "size": 15, "requested": "governor",
             "reason": "headroom: cpu 41%, memory 40%"})
    assert s.activity[-1] == "governor: job limit now 6 of 15 (headroom: cpu 41%, memory 40%)"


def test_online_runs_skip_low_value_families_unless_asked():
    from pyspector.online.pipeline import LOW_VALUE_FAMILIES, OnlineOptions

    assert "file-operation" in LOW_VALUE_FAMILIES and "sql-injection" not in LOW_VALUE_FAMILIES
    assert "ssrf" not in LOW_VALUE_FAMILIES and "command-injection" not in LOW_VALUE_FAMILIES
    assert OnlineOptions().verify_all_families is False


def test_intentionally_vulnerable_projects_are_recognised(tmp_path):
    from pyspector.online.pipeline import intentionally_vulnerable

    (tmp_path / "README.md").write_text("# Training\\n⚠️ 教育目的の教材である。アプリケーションは意図的に脆弱性を含む。\\n")
    assert "意図的に脆弱" in intentionally_vulnerable(tmp_path)
    other = tmp_path / "x"
    other.mkdir()
    (other / "README.md").write_text("# Shop API\\nA FastAPI backend.\\n")
    assert intentionally_vulnerable(other) is None
    (other / "README.md").write_text("This app is deliberately vulnerable. Do not deploy.\\n")
    assert intentionally_vulnerable(other)


def test_a_finished_repository_removes_the_images_built_for_it(tmp_path, monkeypatch):
    import subprocess as sp

    from pyspector.online import pipeline

    (tmp_path / "pipeline-events.jsonl").write_text(
        '{"event": "sandbox.image.build.start", "tag": "pyspector-verify:abc123"}\n'
        '{"event": "sandbox.image.build.start", "tag": "pyspector-probe:run1"}\n'
        '{"event": "x", "tag": "postgres:16"}\n{"event": "sandbox.image.build.start", "tag": "pyspector-verify:abc123"}\n')
    calls = []
    monkeypatch.setattr(pipeline.subprocess, "run", lambda argv, **kw: calls.append(argv) or sp.CompletedProcess(argv, 0))
    assert pipeline._remove_repo_images(tmp_path) == ["pyspector-probe:run1", "pyspector-verify:abc123"]
    assert calls == [["docker", "rmi", "pyspector-probe:run1", "pyspector-verify:abc123"]]   # never --force
    assert pipeline._remove_repo_images(tmp_path / "missing") == []


def test_a_run_far_below_the_target_ramps_up_faster():
    w = window(cpu=0.3, mem=0.1)
    assert govern(state(limit=3, ceiling=15), w, target=0.8, now=w[-1].t)[0] == 6
    w = window(cpu=0.65, mem=0.1)
    assert govern(state(limit=3, ceiling=15), w, target=0.8, now=w[-1].t)[0] == 4


def test_the_dashboard_shows_the_fix_funnel():
    from pyspector.online.tui import DashboardState

    s = DashboardState()
    s.apply({"event": "repo.end", "ts": 1.0, "repo": "a/b", "outcome": "done", "lane": "ai", "verified": 2,
             "fixed": 1, "fix_failed_steps": {"build-and-tests": 1}})
    assert "fixes: 1 proven of 2 verified (50%; goal 80%); lost at build-and-tests 1" in s.improvement_lines()


def test_old_pyspector_images_are_swept_and_nothing_else(monkeypatch):
    import subprocess as sp

    from pyspector.online import controller

    listing = ("pyspector-verify:old\t2026-12-08 10:00:00 -0300 -03\npyspector-verify:new\t2026-12-08 12:50:00 -0300 -03\n"
               "pyspector-probe:x\t2026-12-08 09:00:00 -0300 -03\npostgres:16\t2026-01-01 00:00:00 +0000 UTC\n"
               "jsspector-verify:a\t2026-12-01 00:00:00 +0000 UTC\n")
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return sp.CompletedProcess(argv, 0, listing if argv[1] == "images" else "", "")

    monkeypatch.setattr(sp, "run", run)
    now = controller.datetime.strptime("2026-12-08 13:00:00 -0300", "%Y-%m-%d %H:%M:%S %z").timestamp() \
        if hasattr(controller, "datetime") else __import__("datetime").datetime.strptime(
            "2026-12-08 13:00:00 -0300", "%Y-%m-%d %H:%M:%S %z").timestamp()
    removed = controller.sweep_old_images(3600, now=now)
    assert removed == ["pyspector-verify:old", "pyspector-probe:x"]
    assert calls[-1] == ["docker", "rmi", "pyspector-verify:old", "pyspector-probe:x"]


def test_a_test_double_server_is_not_a_target(tmp_path):
    from pyspector.online.pipeline import intentionally_vulnerable

    (tmp_path / "README.md").write_text("This is an OAuth server that performs zero actual authentication and\n"
                                        "is to be used for TESTING ONLY!\n")
    assert intentionally_vulnerable(tmp_path)


def test_github_clones_carry_the_token_in_git_env_never_in_argv(tmp_path):
    from pyspector.online import github

    seen = {}

    def runner(argv, cwd, env, timeout):
        seen["argv"], seen["env"] = list(argv), dict(env)
        return github.CommandResult(returncode=1, stdout="", stderr="boom", timed_out=False) \
            if hasattr(github, "CommandResult") else None

    try:
        github.clone_repo("https://github.com/acme/app", tmp_path / "d", runner=runner,
                          env={"GITHUB_TOKEN": "ghp_secret123", "PATH": "/bin"})
    except Exception:
        pass
    assert "ghp_secret123" not in " ".join(seen["argv"])
    keys = {k: v for k, v in seen["env"].items() if k.startswith("GIT_CONFIG_")}
    assert keys["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert keys["GIT_CONFIG_VALUE_0"].startswith("AUTHORIZATION: basic ") and keys["GIT_CONFIG_COUNT"] == "1"
    assert "GITHUB_TOKEN" not in seen["env"]


def test_heavy_ml_projects_are_recognised(tmp_path):
    from pyspector.online.pipeline import heavy_ml_dependencies

    (tmp_path / "requirements.txt").write_text("fastapi\nTorch==2.5.1\nsentence_transformers\n")
    assert heavy_ml_dependencies(tmp_path) == ["sentence-transformers", "torch"]
    other = tmp_path / "web"
    other.mkdir()
    (other / "requirements.txt").write_text("flask\nrequests\n")
    assert heavy_ml_dependencies(other) == []


def test_intentionally_vulnerable_projects_can_be_opted_in():
    from pyspector.online.cli import online_command as online_cmd, options_from_params

    assert "verify_intentionally_vulnerable" in {p.name for p in online_cmd.params}
    params = online_cmd.make_context("online", ["--verify-intentionally-vulnerable"]).params
    assert options_from_params(params).verify_intentionally_vulnerable is True
    params = online_cmd.make_context("online", []).params
    assert options_from_params(params).verify_intentionally_vulnerable is False
