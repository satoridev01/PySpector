"""OracleServer on loopback: callbacks, hits, probe sink, canary store, bounds."""
from __future__ import annotations

import http.client
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest

from pyspector.verify.oracle import server as oracle_server
from pyspector.verify.oracle.server import OracleServer


def call(srv: OracleServer, method: str, path: str, body: Optional[bytes] = None,
         headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes, Dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read(), {k.lower(): v for k, v in resp.getheaders()}
    finally:
        conn.close()


@pytest.fixture()
def srv(tmp_path: Path):
    s = OracleServer("127.0.0.1", 0, str(tmp_path / "state")).start()
    yield s
    s.stop()


def test_callback_hits_recorded_for_any_method(srv: OracleServer) -> None:
    assert srv.base_url == "http://127.0.0.1:%d" % srv.port and srv.port != 0
    st, body, _ = call(srv, "GET", "/cb/tok123/deep/path?x=1&y=2", headers={"X-Probe": "a"})
    assert (st, body) == (200, b"ok")
    st, _, _ = call(srv, "POST", "/cb/tok123", body=b"A" * 5000, headers={"Content-Type": "text/plain"})
    assert st == 200
    call(srv, "PUT", "/cb/other", body=b"zz")
    st, raw, _ = call(srv, "GET", "/hits?token=tok123")
    hits = json.loads(raw)["hits"]
    assert [h["method"] for h in hits] == ["GET", "POST"]
    first, second = hits
    assert first["path"] == "/cb/tok123/deep/path" and first["query"] == "x=1&y=2"
    assert first["headers"]["x-probe"] == "a" and first["remote"] == "127.0.0.1" and first["ts"] > 0
    assert second["body_length"] == 5000 and len(second["body_head"]) == 2048
    assert len(json.loads(call(srv, "GET", "/hits")[1])["hits"]) == 3
    assert [h["token"] for h in srv.hits("other")] == ["other"]
    assert json.loads(call(srv, "DELETE", "/hits")[1]) == {"cleared": 3}
    assert srv.hits() == []


def test_redirect_landing_page_records_hit_and_escapes(srv: OracleServer) -> None:
    st, body, headers = call(srv, "GET", "/r/abc%3Cb%3E")
    assert st == 200 and headers["content-type"].startswith("text/html")
    assert b"<b>" not in body
    st, body, _ = call(srv, "GET", "/r/plain")
    assert b"plain" in body
    assert [h["kind"] for h in srv.hits("plain")] == ["redirect-landing"]
    assert call(srv, "POST", "/r/plain")[0] == 404


def test_probe_sink_and_events_filter(srv: OracleServer, tmp_path: Path) -> None:
    ev = {"sink_id": "s1", "file": "a.py", "line": 3}
    assert call(srv, "POST", "/probe", json.dumps(ev).encode())[0] == 200
    assert call(srv, "POST", "/probe", json.dumps([{"sink_id": "s2"}, {"sink_id": "s1", "n": 2}]).encode())[0] == 200
    assert call(srv, "POST", "/probe", b"not json")[0] == 400
    assert call(srv, "POST", "/probe", b"[1,2]")[0] == 400
    assert call(srv, "GET", "/probe")[0] == 405
    all_events = json.loads(call(srv, "GET", "/events")[1])["events"]
    assert [e["sink_id"] for e in all_events] == ["s1", "s2", "s1"]
    only = json.loads(call(srv, "GET", "/events?sink_id=s1")[1])["events"]
    assert len(only) == 2 and only[1]["n"] == 2
    lines = (tmp_path / "state" / "probe-events.jsonl").read_text().splitlines()
    assert len(lines) == 3 and json.loads(lines[0]) == ev


def test_canary_store(srv: OracleServer) -> None:
    assert call(srv, "GET", "/canary/k1")[0] == 404
    assert call(srv, "PUT", "/canary/k1", b"value-1")[0] == 200
    st, body, _ = call(srv, "GET", "/canary/k1")
    assert (st, body) == (200, b"value-1")
    assert srv.get_canary("k1") == "value-1"
    assert call(srv, "PUT", "/canary/bad%20name!", b"x")[0] == 400
    assert json.loads(call(srv, "DELETE", "/canary/k1")[1]) == {"deleted": True}
    assert call(srv, "GET", "/canary/k1")[0] == 404


def test_healthz_unknown_and_head(srv: OracleServer) -> None:
    assert call(srv, "GET", "/healthz") [:2] == (200, b"ok")
    st, body, headers = call(srv, "GET", "/healthz/api/tags")
    assert st == 200 and json.loads(body) == {"models": []}
    assert headers["content-type"].startswith("application/json")
    st, body, _ = call(srv, "POST", "/healthz/api/chat", body=b"{}")
    assert st == 200 and json.loads(body) == {"message": {"content": "ok"}}
    assert srv.hits() == []
    assert call(srv, "GET", "/nope")[0] == 404
    st, body, _ = call(srv, "HEAD", "/healthz")
    assert st == 200 and body == b""


def test_bounds_are_enforced(tmp_path: Path) -> None:
    with OracleServer("127.0.0.1", 0, str(tmp_path / "s"), max_hits=5, max_event_bytes=200, max_body_bytes=100) as s:
        for i in range(12):
            call(s, "GET", "/cb/t%d" % i)
        hits = s.hits()
        assert len(hits) == 5 and hits[0]["token"] == "t7"
        for _ in range(10):
            call(s, "POST", "/probe", json.dumps({"sink_id": "x" * 30}).encode())
        assert len(s.events()) < 10 and s.dropped_events > 0
        call(s, "POST", "/cb/big", body=b"B" * 10_000)
        assert len(s.hits("big")[0]["body_head"]) == 100       # body read capped
        for i in range(oracle_server.MAX_CANARIES + 5):
            s.put_canary("c%d" % i, "v")
        assert s.put_canary("c-new", "v") is False
        assert s.put_canary("big", "x" * (oracle_server.MAX_CANARY_BYTES + 1)) is False


def test_thread_safety_under_concurrent_hits(srv: OracleServer) -> None:
    def worker(n: int) -> None:
        for i in range(10):
            call(srv, "GET", "/cb/th%d-%d" % (n, i))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    hits = srv.hits()
    assert len(hits) == 80 and len({h["id"] for h in hits}) == 80


def test_runnable_as_script(tmp_path: Path) -> None:
    script = Path(oracle_server.__file__)
    proc = subprocess.Popen([sys.executable, "-I", str(script), "--host", "127.0.0.1", "--port", "0",
                             "--state-dir", str(tmp_path / "st")], stdout=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        assert line.startswith("ORACLE_READY http://127.0.0.1:")
        port = int(line.strip().rsplit(":", 1)[1])
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/healthz")
        assert conn.getresponse().status == 200
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_stop_removes_own_state_dir_only(tmp_path: Path) -> None:
    s = OracleServer().start()
    own = Path(s.state_dir)
    assert own.is_dir()
    s.stop()
    assert not own.exists()
    given = tmp_path / "keep"
    s2 = OracleServer("127.0.0.1", 0, str(given)).start()
    s2.stop()
    assert given.is_dir()
