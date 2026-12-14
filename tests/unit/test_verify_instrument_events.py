"""Probe event reading and binding of observations to a planned sink and to ONE request."""
from __future__ import annotations

import json

from pyspector.verify.instrument.events import (
    audit_events, corroboration, events_after, events_carrying, events_for_sink, matches_planned_sink,
    normalise_path, observation_for, parse_event_line, paths_match, read_events, read_events_from, sink_events,
)
from pyspector.verify.models import ProbeObservation, SinkTarget

SINK = SinkTarget(sink_id="pys1-a", file="app/views.py", line=10, end_line=12, call="subprocess.run",
                  argument_index=0)


def ev(**kw):
    base = {"v": 1, "kind": "sink", "sink_id": "pys1-a", "file": "app/views.py", "line": 11,
            "call": "subprocess.run", "ts": 100.0, "seq": 1, "canaries": ["pysCANARY1"],
            "carries_canary": True, "arg_index": 0, "digest": "d" * 64}
    base.update(kw)
    return base


def write(path, lines, tail=""):
    path.write_text("".join(json.dumps(l) + "\n" if isinstance(l, dict) else l + "\n" for l in lines) + tail,
                    encoding="utf-8")


# ------------------------------------------------------------------ reading

def test_read_events_missing_file_is_empty(tmp_path):
    assert read_events(tmp_path / "nope.jsonl") == []


def test_read_events_skips_garbage_and_partial_lines(tmp_path):
    p = tmp_path / "e.jsonl"
    write(p, [ev(seq=1), "not json", "", "[1,2]", '{"truncated": ', ev(seq=2)], tail='{"seq": 3, "ki')
    got = read_events(p)
    assert [e["seq"] for e in got] == [1, 2]


def test_final_line_without_newline_is_accepted_when_complete(tmp_path):
    p = tmp_path / "e.jsonl"
    write(p, [ev(seq=1)], tail=json.dumps(ev(seq=2)))
    assert [e["seq"] for e in read_events(p)] == [1, 2]


def test_incremental_reading_waits_for_complete_lines(tmp_path):
    p = tmp_path / "e.jsonl"
    full = json.dumps(ev(seq=1)) + "\n"
    half = json.dumps(ev(seq=2))
    p.write_text(full + half[:20])
    events, off = read_events_from(p, 0)
    assert [e["seq"] for e in events] == [1] and off == len(full)
    with open(p, "a") as fh:
        fh.write(half[20:] + "\n")
    events, off2 = read_events_from(p, off)
    assert [e["seq"] for e in events] == [2] and off2 > off
    assert read_events_from(p, off2) == ([], off2)
    p.write_text("")  # truncated/rotated: restart from 0
    assert read_events_from(p, off2) == ([], 0)


def test_parse_event_line():
    assert parse_event_line('{"a": 1}') == {"a": 1}
    assert parse_event_line("  ") is None and parse_event_line("garbage") is None and parse_event_line("[1]") is None


# ------------------------------------------------------------------ matching

def test_matched_and_carrying_observation():
    obs = observation_for(SINK, [ev()], ["pysCANARY1"])
    assert isinstance(obs, ProbeObservation)
    assert obs.matched_planned_sink and obs.carries_canary
    assert (obs.sink_id, obs.file, obs.line, obs.call, obs.argument_index) == ("pys1-a", "app/views.py", 11, "subprocess.run", 0)
    assert obs.argument_digest == "d" * 64 and obs.ts == 100.0


def test_line_span_boundaries():
    for line, ok in ((9, False), (10, True), (12, True), (13, False)):
        assert matches_planned_sink(ev(line=line), SINK) is ok
    single = SinkTarget(sink_id="x", file="a.py", line=5, call="f")
    assert matches_planned_sink(ev(file="a.py", call="f", line=5), single)
    assert not matches_planned_sink(ev(file="a.py", call="f", line=6), single)


def test_wrong_line_is_not_matched_even_with_same_sink_id():
    obs = observation_for(SINK, [ev(line=99)], ["pysCANARY1"])
    assert obs is not None and not obs.matched_planned_sink


def test_wrong_call_is_not_matched():
    obs = observation_for(SINK, [ev(call="subprocess.Popen")], ["pysCANARY1"])
    assert obs is not None and not obs.matched_planned_sink
    assert not matches_planned_sink(ev(call=""), SINK)


def test_wrong_file_is_not_matched():
    assert not matches_planned_sink(ev(file="app/other.py"), SINK)
    assert not matches_planned_sink(ev(file="views.py"), SINK)           # planned path is longer: no
    assert matches_planned_sink(ev(file="/srv/copy/app/views.py"), SINK)  # absolute sandbox path extends it


def test_call_text_equality_ignores_whitespace_only():
    assert matches_planned_sink(ev(call="subprocess . run"), SINK)
    assert not matches_planned_sink(ev(call="run"), SINK)


def test_no_canary_means_not_carrying():
    obs = observation_for(SINK, [ev(canaries=[], carries_canary=False)], ["pysCANARY1"])
    assert obs.matched_planned_sink and not obs.carries_canary


def test_foreign_canary_does_not_count():
    obs = observation_for(SINK, [ev(canaries=["pysOTHERRUN"])], ["pysCANARY1"])
    assert obs.matched_planned_sink and not obs.carries_canary
    # an empty list of run canaries cannot be carried, whatever the probe flagged
    assert not observation_for(SINK, [ev()], []).carries_canary


def test_events_for_other_sinks_do_not_produce_an_observation():
    assert observation_for(SINK, [ev(sink_id="pys1-b", line=99)], ["pysCANARY1"]) is None
    assert observation_for(SINK, [], ["pysCANARY1"]) is None
    assert observation_for(SINK, [{"kind": "audit", "event": "os.system"}], ["pysCANARY1"]) is None


def test_prefers_matched_carrying_event():
    events = [ev(seq=1, ts=1.0, canaries=[]), ev(seq=2, ts=2.0, line=99), ev(seq=3, ts=3.0)]
    obs = observation_for(SINK, events, ["pysCANARY1"])
    assert obs.matched_planned_sink and obs.carries_canary and obs.ts == 3.0


# ------------------------------------------------------------------ binding to ONE request

def test_binding_by_timestamp_and_token():
    old = ev(seq=1, ts=10.0, canaries=["pysOLD"])
    mine = ev(seq=2, ts=20.0, canaries=["pysMINE"])
    later = ev(seq=3, ts=30.0, canaries=["pysLATER"])
    canaries = ["pysOLD", "pysMINE", "pysLATER"]
    assert observation_for(SINK, [old, mine, later], canaries, after_ts=15.0, before_ts=25.0).ts == 20.0
    assert observation_for(SINK, [old, later], canaries, after_ts=15.0, before_ts=25.0) is None
    assert observation_for(SINK, [old, mine, later], canaries, token="pysMINE").ts == 20.0
    assert observation_for(SINK, [old, mine, later], ["pysOLD"], token="pysMINE").carries_canary is False
    assert observation_for(SINK, [old, later], canaries, token="pysMINE") is None


def test_selection_helpers():
    events = [ev(seq=1, ts=1.0), ev(seq=2, ts=5.0, canaries=["t2"]), {"kind": "audit", "event": "open", "ts": 6.0},
              ev(seq=3, ts=7.0, sink_id="other"), {"seq": 9, "ts": "bad"}]
    assert [e["seq"] for e in events_after(events, 5.0) if "seq" in e] == [2, 3]
    assert [e["seq"] for e in events_carrying(events, "t2")] == [2]
    assert len(sink_events(events)) == 4          # kind absent counts as sink
    assert len(audit_events(events)) == 1 and audit_events(events, ["os.system"]) == []
    assert [e["seq"] for e in events_for_sink(events, "other")] == [3]


def test_path_helpers():
    assert normalise_path(".\\app\\\\views.py") == "app/views.py"
    assert paths_match("/x/app/views.py", "app/views.py") and not paths_match("views.py", "app/views.py")
    assert not paths_match("", "a.py") and not paths_match("a.py", "")
    assert paths_match("pkgappviews.py", "views.py") is False  # boundary must be a path separator


# ------------------------------------------------------------------ corroboration

def test_corroboration_matches_caller_or_stack_frames():
    audit_hit = {"kind": "audit", "event": "os.system", "file": "app/views.py", "line": 11, "ts": 5.0,
                 "stack": ["app/views.py:11"]}
    via_stack = {"kind": "audit", "event": "subprocess.Popen", "file": "app/util.py", "line": 3, "ts": 6.0,
                 "stack": ["app/util.py:3", "app/views.py:12"]}
    miss = {"kind": "audit", "event": "os.system", "file": "app/views.py", "line": 50, "ts": 7.0,
            "stack": ["app/views.py:50"]}
    got = corroboration([audit_hit, via_stack, miss, ev()], SINK)
    assert got == [audit_hit, via_stack]
    assert corroboration([audit_hit, via_stack], SINK, ["os.system"]) == [audit_hit]
    assert corroboration([audit_hit, via_stack], SINK, after_ts=5.5) == [via_stack]


def test_the_call_a_command_sink_made_is_the_same_through_a_shell_or_without_one():
    from pyspector.verify.instrument.events import exec_call
    from pyspector.verify.models import SinkTarget

    sink = SinkTarget(sink_id="s1", file="dockerized_labs/command_injection_lab/app.py", line=29, end_line=31,
                      call="subprocess.Popen")

    def audit(preview, event="subprocess.Popen", line=29, file="dockerized_labs/command_injection_lab/app.py"):
        return {"kind": "audit", "event": event, "file": file, "line": line, "ts": 10.0, "arg": preview}

    # what an online run's command-injection lab asked for, before (shell=True) and after the shell-free fix
    shell = audit("/bin/sh ['/bin/sh', '-c', 'dig example.com'] cwd=None")
    direct = audit("dig ['dig', 'example.com'] cwd=None")
    assert exec_call([shell], sink) == exec_call([direct], sink) == ["dig", "example.com"]
    assert exec_call([audit("/bin/sh ['/bin/sh', '-c', 'dig example.com; id'] cwd=None")], sink) is None
    # the fix adds a helper above the call: the same file, another line
    assert exec_call([audit("dig ['dig', 'example.com'] cwd=None", line=38)], sink) == ["dig", "example.com"]
    assert exec_call([audit("dig ['dig', 'example.com'] cwd=None", file="tools.py")], sink) is None
    assert exec_call([audit("/bin/sh ['/bin/sh', '-c', 'dig exam")], sink) is None              # a cut preview
    assert exec_call([shell], sink, after_ts=11.0) is None
