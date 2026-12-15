"""The live CPU/memory/disk governor (``online.governor``) and its wiring into the controller and dashboard."""
from __future__ import annotations

import threading

from pyspector.online.governor import (CPU_WINDOW_S, INCREASE_COOLDOWN_S, DiskFloor, Governor, GovernorState, Sample,
                                       UsageReader, VerificationControl, buildkit_cache_usage, busy_between, govern,
                                       govern_verification, governed_ceiling, linux_memory, parse_size_gib,
                                       proc_cpu_times, psi, psi_values)
from pyspector.online.resources import JobSlots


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


# --------------------------------------------------------------------------------------------
# the Docker verification slots: pressure stall information, downloads, JSSpector's governor
# --------------------------------------------------------------------------------------------

# /proc/pressure/* as the PGX reported them while an online run built images (load average 15)
IO_PSI = ("some avg10=27.22 avg60=29.61 avg300=27.69 total=155230557308\n"
          "full avg10=22.34 avg60=25.87 avg300=24.50 total=138693397741\n")
MEMORY_PSI = ("some avg10=0.00 avg60=0.02 avg300=0.02 total=1144057125\n"
              "full avg10=0.00 avg60=0.02 avg300=0.02 total=988254642\n")
CPU_PSI = "some avg10=2.92 avg60=1.86 avg300=1.57 total=23695348953\n"


def test_pressure_stall_information_reads_some_and_full_averages():
    assert psi_values(IO_PSI) == {"some": {"avg10": 27.22, "avg60": 29.61}, "full": {"avg10": 22.34, "avg60": 25.87}}
    assert psi_values(None) == {} and psi_values("") == {}
    files = {"/proc/pressure/io": IO_PSI, "/proc/pressure/memory": MEMORY_PSI, "/proc/pressure/cpu": CPU_PSI}
    reader = UsageReader(docker_vm=False, vm_memory_gib=0.0, platform="linux", read=files.get, exists=lambda p: False)
    stalls = reader.pressure()
    assert stalls["io"]["full"] == {"avg10": 22.34, "avg60": 25.87} and stalls["memory"]["full"]["avg60"] == 0.02
    assert stalls["cpu"] == {"some": {"avg10": 2.92, "avg60": 1.86}}
    no_psi = UsageReader(docker_vm=False, vm_memory_gib=0.0, platform="linux", read=lambda p: None)
    assert no_psi.pressure() == {}                                   # a kernel without PSI
    mac = UsageReader(docker_vm=True, vm_memory_gib=8.0, platform="darwin", run=lambda *a, **k: None,
                      read=lambda p: None)
    assert mac.pressure() == {} and mac.network() is None


def test_the_download_rate_counts_only_physical_interfaces():
    dev = {}

    def write(eth, bridge):
        dev["text"] = ("Inter-|   Receive\n face |bytes    packets\n"
                       "  eth0: %d 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" % eth
                       + "docker0: %d 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" % bridge
                       + "    lo: 999999 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")

    now = [1000.0]
    write(1000000, 5000000)
    reader = UsageReader(docker_vm=False, vm_memory_gib=0.0, platform="linux",
                         read=lambda p: dev["text"] if p == "/proc/net/dev" else None,
                         exists=lambda p: p == "/sys/class/net/eth0/device", clock=lambda: now[0])
    write(11000000, 50000000)
    now[0] = 1002.0                                         # two seconds later
    assert reader.network() == 5.0                          # eth0 only: bridges, veths and lo have no device
    assert reader.network() is None                         # the clock did not move


def vsample(t, cpu=0.5, memory=0.3, active=4, waiting=0, limit=4, mem_pressure=None, io_pressure=None, net=None):
    return Sample(t=t, cpu_fraction=cpu, mem_fraction=memory, mem_used_gib=memory * 100, mem_total_gib=100.0,
                  disk_free_gib=500.0, mem_pressure=mem_pressure, io_pressure=io_pressure, net_rx_mbps=net,
                  verify_limit=limit, verify_in_use=active, verify_waiting=waiting)


def vwindow(until, **kw):
    return [vsample(float(t), **kw) for t in range(0, int(until) + 1, 5)]


def test_verification_memory_over_the_band_cuts_a_quarter_and_stalls_cut_below_it():
    limit, reason = govern_verification(GovernorState(limit=12, floor=3, ceiling=18), vwindow(30, memory=0.9),
                                        target=0.8, now=30)
    assert limit == 9 and "memory" in reason
    stalled = vwindow(30, memory=0.75, mem_pressure=25.0)
    assert govern_verification(GovernorState(limit=8, floor=3, ceiling=18), stalled, target=0.8,
                               now=30) == (6, "memory pressure")


def test_verification_io_pressure_alone_keeps_a_quarter_of_the_ceiling():
    busy_six = vwindow(150, memory=0.15, io_pressure=35.0, active=6, waiting=3)
    assert govern_verification(GovernorState(limit=6, floor=1, ceiling=17), busy_six, target=0.8,
                               now=150) == (5, "io pressure 35%")
    at_floor = GovernorState(limit=5, floor=1, ceiling=17)           # ceil(17 / 4) = 5
    busy = vwindow(150, memory=0.15, io_pressure=35.0, active=5, waiting=3)
    assert govern_verification(at_floor, busy, target=0.8, now=150) == (5, None)
    hot = vwindow(150, cpu=0.95, memory=0.15, io_pressure=35.0, active=5, waiting=3)
    assert govern_verification(at_floor, hot, target=0.8, now=150) == (4, "cpu 95%")      # CPU still cuts below it


def test_verification_memory_stalls_with_ram_to_spare_are_left_to_the_io_set_point():
    state = GovernorState(limit=6, floor=1, ceiling=8)
    quiet_io = vwindow(150, memory=0.15, mem_pressure=13.0, io_pressure=5.0)
    assert govern_verification(state, quiet_io, target=0.8, now=150) == (6, None)
    busy = vwindow(150, memory=0.15, mem_pressure=13.0, io_pressure=40.0, active=6, waiting=3)
    assert govern_verification(state, busy, target=0.8, now=150) == (5, "io pressure 40%")


def test_verification_cpu_over_the_band_sheds_one_slot_after_enough_history():
    state = GovernorState(limit=12, floor=3, ceiling=18)
    assert govern_verification(state, vwindow(30, cpu=0.95), target=0.8, now=30)[0] == 12
    assert govern_verification(state, vwindow(120, cpu=0.95), target=0.8, now=120) == (11, "cpu 95%")


def test_verification_headroom_adds_one_slot_only_when_work_waits_and_after_the_cooldown():
    state = GovernorState(limit=12, floor=3, ceiling=18)
    assert govern_verification(state, vwindow(200, cpu=0.5), target=0.8, now=200)[0] == 12
    busy = vwindow(200, cpu=0.5, active=12, limit=12, waiting=5)
    assert govern_verification(state, busy, target=0.8, now=200) == (13, "headroom: cpu 50%, memory 30%")
    state.last_increase = 150
    assert govern_verification(state, busy, target=0.8, now=200)[0] == 12


def test_verification_storage_stalls_shed_a_slot_and_block_growth():
    def io_window(io, active=10, waiting=8):
        return [vsample(float(t), cpu=0.3, active=active, limit=10, waiting=waiting, io_pressure=io)
                for t in range(0, 201, 5)]

    state = GovernorState(limit=10, floor=3, ceiling=18)
    assert govern_verification(state, io_window(40.0), target=0.8, now=200) == (9, "io pressure 40%")
    state.last_decrease = 180
    assert govern_verification(state, io_window(40.0), target=0.8, now=200)[0] == 10      # cooldown
    state = GovernorState(limit=10, floor=3, ceiling=18)
    # another process's I/O while the slots sit idle: shedding them frees nothing
    assert govern_verification(state, io_window(40.0, active=0, waiting=0), target=0.8, now=200) == (10, None)
    assert govern_verification(state, io_window(40.0, active=6, waiting=0), target=0.8, now=200) == (10, None)
    # at or above the set point no slot is added; under it the headroom rule applies
    assert govern_verification(state, io_window(25.0), target=0.8, now=200) == (9, "io pressure 25%")
    assert govern_verification(state, io_window(20.0), target=0.8, now=200)[0] == 11
    assert govern_verification(state, io_window(2.0), target=0.8, now=200)[0] == 11
    floor = GovernorState(limit=3, floor=3, ceiling=18)
    assert govern_verification(floor, io_window(90.0), target=0.8, now=200)[0] == 3


def test_verification_headroom_respects_the_links_ceiling():
    def busy_window(network):
        return [vsample(float(t), cpu=0.5, active=12, limit=12, waiting=8, net=network) for t in range(0, 201, 5)]

    state = GovernorState(limit=12, floor=3, ceiling=18, network_ceiling=13.3)
    assert govern_verification(state, busy_window(12.8), target=0.8, now=200)[0] == 12   # 96% of the link
    raised, reason = govern_verification(state, busy_window(6.0), target=0.8, now=200)
    assert raised == 13 and "network 6.0 MB/s" in reason
    unknown = GovernorState(limit=12, floor=3, ceiling=18)
    assert govern_verification(unknown, busy_window(12.8), target=0.8, now=200)[0] == 13


def test_verification_inside_the_band_holds_and_bounds_are_respected():
    steady = vwindow(300, cpu=0.8, memory=0.6, waiting=3)
    assert govern_verification(GovernorState(limit=12, floor=3, ceiling=18), steady, target=0.8, now=300) == (12, None)
    low = GovernorState(limit=3, floor=3, ceiling=18)
    assert govern_verification(low, vwindow(300, cpu=0.99, memory=0.95), target=0.8, now=300)[0] == 3
    high = GovernorState(limit=18, floor=3, ceiling=18)
    assert govern_verification(high, vwindow(300, cpu=0.3, active=18, limit=18, waiting=9), target=0.8,
                               now=300)[0] == 18


class StallReader:
    """A Linux host as the governor reads it: CPU and memory, pressure stalls and downloads the test sets."""

    def __init__(self, io=40.0, memory_stall=0.0, used=3.0, psi=True):
        self.io, self.memory_stall, self.used, self.psi = io, memory_stall, used, psi

    def read(self):
        return 0.3, self.used, 16.0, self.memory_stall

    def pressure(self):
        if not self.psi:
            return {}
        return {"io": {"some": {"avg10": self.io, "avg60": self.io}, "full": {"avg10": self.io, "avg60": self.io}},
                "memory": {"full": {"avg10": self.memory_stall, "avg60": self.memory_stall}}}

    def network(self):
        return 3.5


def verification_governor(reader, slots, waiting, tmp_path, reports):
    control = VerificationControl(slots, waiting=lambda: waiting["n"])
    clock = iter(range(0, 100000, 5))
    governor = Governor(reader, floor=1, ceiling=4, initial=2, target=0.8, disk_path=str(tmp_path),
                        apply=lambda n: n, occupancy=lambda: (2, 2, 0), enabled=lambda: False, report=reports.append,
                        stop=threading.Event(), clock=lambda: float(next(clock)), verification=control)
    return governor, control


def test_the_governor_sheds_verification_slots_on_io_stalls_and_adds_them_back_when_healthy(tmp_path):
    reader, slots, waiting, reports = StallReader(io=40.0), JobSlots(8), {"n": 2}, []
    for _ in range(8):
        assert slots.acquire(False)                                   # every verification slot busy
    governor, control = verification_governor(reader, slots, waiting, tmp_path, reports)
    changes = [governor.step() for _ in range(13)]                    # 60 s of samples
    assert not any(changes)                                           # the job pool is not governed here
    decision = reports[-1]["verification"]
    assert slots.limit == 7 and decision["new_limit"] == 7 and decision["reason"] == "io pressure 40%"
    assert decision["signal"] == "io" and decision["limited_by"] == "io pressure 40%" and decision["governed"]
    assert reports[-1]["io_pressure"] == 40.0 and reports[-1]["net_rx_mbps"] == 3.5
    assert reports[-1]["pressure"]["io"]["full"]["avg60"] == 40.0
    reader.io = 5.0                                                   # storage recovers
    for _ in range(30):
        governor.step()
    assert slots.limit == 8 and control.limited_by is None
    assert reports[-1]["verification"]["limit"] == 8
    assert [r["verification"]["reason"] for r in reports if r["verification"].get("reason")] == [
        "io pressure 40%", "headroom: cpu 30%, memory 19%, network 3.5 MB/s"]


def test_an_operator_hold_gives_way_to_the_memory_guard_only(tmp_path):
    reader, slots, waiting, reports = StallReader(io=60.0), JobSlots(8), {"n": 2}, []
    for _ in range(8):
        assert slots.acquire(False)
    governor, control = verification_governor(reader, slots, waiting, tmp_path, reports)
    assert control.set_manual(5) == 5 and control.manual and control.limited_by == "manual"
    for _ in range(20):
        governor.step()
    assert slots.limit == 5                                           # I/O stalls do not move a hold
    reader.used, reader.memory_stall = 12.0, 30.0                     # 75% of memory used, tasks stalled on it
    governor.step()
    assert slots.limit == 4 and reports[-1]["verification"]["reason"] == "memory pressure" and control.manual
    assert control.set_manual(None) == 4 and not control.manual       # the governor goes on from the held limit


def test_without_pressure_stall_information_the_verification_slots_stay_fixed(tmp_path):
    reader, slots, waiting, reports = StallReader(psi=False), JobSlots(8), {"n": 2}, []
    for _ in range(8):
        assert slots.acquire(False)
    governor, control = verification_governor(reader, slots, waiting, tmp_path, reports)
    for _ in range(40):
        governor.step()
    assert slots.limit == 8 and reports[-1]["verification"]["governed"] is False
    assert not any(r["verification"].get("reason") for r in reports)
    assert control.set_manual(3) == 3 and control.set_manual(None) == 8      # back to the ceiling, as before


def test_the_disk_floor_holds_work_under_it_and_reports_each_crossing_once():
    free = {"/state": 50.0, "/docker": 80.0}
    now = [0.0]
    changes = []
    floor = DiskFloor(10.0, {"state": "/state", "docker": "/docker", "gone": "/missing"}, free=free.get,
                      clock=lambda: now[0], interval=5.0, on_change=changes.append)
    assert not floor.below() and floor.free_gib() == 50.0 and changes == []
    free["/docker"] = 8.0
    assert not floor.below()                                          # the reading is reused for the interval
    now[0] = 5.0
    assert floor.below() and changes == [{"below": True, "free_gib": 8.0, "floor_gib": 10.0,
                                          "free": {"state": 50.0, "docker": 8.0}}]
    now[0], free["/docker"] = 65.0, 12.0
    assert not floor.below() and len(changes) == 2 and changes[-1]["below"] is False
    floor.note_wait()
    summary = floor.to_dict()
    assert (summary["engaged"], summary["below_s"], summary["jobs_waited"], summary["lowest_free_gib"]) == (
        1, 60.0, 1, 8.0)
    assert not DiskFloor(0, {"state": "/state"}, free=lambda p: 1.0).below()              # 0 turns it off
    unknown = DiskFloor(10.0, {"state": "/state"}, free=lambda p: None)
    assert not unknown.below() and unknown.free_gib() is None                             # unreadable: not held


def test_the_buildkit_cache_is_measured_from_buildx_du_and_nothing_is_pruned():
    calls = []

    def run(argv, timeout=0):
        calls.append(argv)
        return ("ID                           RECLAIMABLE   SIZE      LAST ACCESSED\n"
                "a1b2c3d4e5f6g7h8i9j0k1l2m*   true          56.04MB   50 minutes ago\n"
                "Shared:\t\t43.79GB\nPrivate:\t22.57GB\nReclaimable:\t64.27GB\nTotal:\t\t66.36GB\n")

    assert buildkit_cache_usage(run=run) == {"shared_gib": 40.78, "private_gib": 21.02, "reclaimable_gib": 59.86,
                                             "total_gib": 61.8}
    assert calls == [["docker", "buildx", "du"]]
    assert buildkit_cache_usage(run=lambda argv, timeout=0: None) is None
