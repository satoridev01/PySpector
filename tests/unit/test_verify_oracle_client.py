"""oracle/client.py: request building, redirects, caps, timeouts, health, CLI (all on loopback)."""
from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator

import pytest

from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle import client
from pyspector.verify.sandbox.base import HttpResult


class _Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a: Any) -> None:
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path.startswith("/redirect-same"):
            self.send_response(302)
            self.send_header("Location", "/landed?via=redirect")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/redirect-307"):
            self.send_response(307)
            self.send_header("Location", "/echo")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/redirect-own-host"):
            # an absolute URL built from the request's Host, as a framework's url_for() builds it
            self.send_response(302)
            self.send_header("Location", "http://%s/landed?via=own-host" % self.headers.get("Host"))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/redirect-out"):
            self.send_response(302)
            self.send_header("Location", "http://203.0.113.9:1/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/redirect-loop"):
            self.send_response(302)
            self.send_header("Location", "/redirect-loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/slow"):
            time.sleep(3)
        if self.path.startswith("/big"):
            payload = b"A" * 100_000
        else:
            payload = json.dumps({
                "method": self.command, "path": self.path, "body": body.decode("utf-8", "replace"),
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle


@pytest.fixture()
def base_url() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d" % httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def _echo(result: Dict[str, Any]) -> Dict[str, Any]:
    assert result["error"] is None, result
    return json.loads(base64.b64decode(result["body_b64"]))


def test_build_request_encodings() -> None:
    method, target, headers, body = client.build_request(
        RequestSpec(method="post", path="/a b/ü", query={"q": ["1 2", "x&y"]}, cookies={"s": "1", "t": "2"},
                    json={"k": "v"}).to_dict())
    assert method == "POST"
    assert target == "/a%20b/%C3%BC?q=1+2&q=x%26y"
    assert headers["Content-Type"] == "application/json" and headers["Cookie"] == "s=1; t=2"
    assert json.loads(body) == {"k": "v"} and headers["Content-Length"] == str(len(body))
    _, _, h, b = client.build_request(RequestSpec(method="POST", form={"a": ["1", "2"], "b": ["x y"]}).to_dict())
    assert b == b"a=1&a=2&b=x+y" and h["Content-Type"] == "application/x-www-form-urlencoded"
    _, _, h, b = client.build_request(RequestSpec(method="POST", body="raw\r\ntext").to_dict())
    assert b == b"raw\r\ntext" and "Content-Type" not in h
    _, _, h, b = client.build_request(RequestSpec(method="POST", files={"up": {"filename": "f.txt", "content": "DATA", "content_type": "text/plain"}},
                                                  form={"note": ["hi"]}).to_dict())
    assert h["Content-Type"].startswith("multipart/form-data; boundary=")
    boundary = h["Content-Type"].split("boundary=")[1].encode()
    assert b'name="up"; filename="f.txt"' in b and b"DATA" in b and b'name="note"' in b and b.endswith(boundary + b"--\r\n")
    # explicit headers win; empty POST gets a zero length
    _, _, h, _ = client.build_request({"method": "POST", "headers": {"content-type": "x/y", "Accept-Encoding": "gzip"}, "body": "z"})
    assert h["content-type"] == "x/y" and "Content-Type" not in h and h["Accept-Encoding"] == "gzip"
    assert client.build_request({"method": "POST"})[2]["Content-Length"] == "0"


def test_perform_request_roundtrip(base_url: str) -> None:
    res = client.perform_request(RequestSpec(method="POST", path="/echo", query={"a": ["1"]}, json={"x": 1},
                                             headers={"X-Test": "yes"}).to_dict(), base_url)
    data = _echo(res)
    assert res["status"] == 200 and data["method"] == "POST" and data["path"] == "/echo?a=1"
    assert json.loads(data["body"]) == {"x": 1} and data["headers"]["x-test"] == "yes"
    assert data["headers"]["host"] == base_url.split("//")[1]
    assert res["headers"]["set-cookie"] == "a=1, b=2" and [p[1] for p in res["header_list"] if p[0] == "Set-Cookie"] == ["a=1", "b=2"]
    assert res["final_url"] == base_url + "/echo?a=1" and res["elapsed_s"] > 0
    hr = HttpResult.from_client_dict(res)
    assert hr.status == 200 and hr.json()["method"] == "POST" and hr.ok and "x" in hr.text()
    assert hr.header("Content-Type").startswith("application/json")


def test_redirects(base_url: str) -> None:
    plain = client.perform_request(RequestSpec(path="/redirect-same").to_dict(), base_url)
    assert plain["status"] == 302 and plain["headers"]["location"] == "/landed?via=redirect" and plain["redirects"] == []
    followed = client.perform_request(RequestSpec(path="/redirect-same", follow_redirects=True).to_dict(), base_url)
    assert followed["status"] == 200 and _echo(followed)["path"] == "/landed?via=redirect"
    assert followed["redirects"] == [base_url + "/landed?via=redirect"]
    # POST + 302 becomes GET without body; 307 keeps method and body
    r302 = client.perform_request(RequestSpec(method="POST", path="/redirect-same", body="p", follow_redirects=True).to_dict(), base_url)
    assert _echo(r302)["method"] == "GET"
    r307 = client.perform_request(RequestSpec(method="POST", path="/redirect-307", body="payload", follow_redirects=True).to_dict(), base_url)
    d = _echo(r307)
    assert d["method"] == "POST" and d["body"] == "payload"
    # a redirect to the Host the request presented (localhost, for an app that serves only localhost) is the app
    own = client.perform_request(RequestSpec(path="/redirect-own-host", headers={"Host": "localhost:8000"},
                                             follow_redirects=True).to_dict(), base_url)
    assert own["status"] == 200 and _echo(own)["path"] == "/landed?via=own-host"
    assert _echo(own)["headers"]["host"] == "localhost:8000" and own["redirect_blocked"] is None
    # off-origin redirects are never followed by the driver
    out = client.perform_request(RequestSpec(path="/redirect-out", follow_redirects=True).to_dict(), base_url)
    assert out["status"] == 302 and out["redirect_blocked"] == "http://203.0.113.9:1/steal" and out["error"] is None
    # redirect loops are bounded
    loop = client.perform_request(RequestSpec(path="/redirect-loop", follow_redirects=True).to_dict(), base_url)
    assert loop["status"] == 302 and len(loop["redirects"]) == 10


def test_timeout_refused_and_body_cap(base_url: str) -> None:
    slow = client.perform_request(RequestSpec(path="/slow", timeout_s=0.5).to_dict(), base_url)
    assert slow["status"] == 0 and slow["error"].startswith("timeout") and slow["elapsed_s"] < 2.5
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    refused = client.perform_request(RequestSpec(path="/").to_dict(), "http://127.0.0.1:%d" % dead)
    assert refused["status"] == 0 and "ConnectionRefusedError" in refused["error"]
    assert HttpResult.from_client_dict(refused).ok is False
    capped = client.perform_request(RequestSpec(path="/big").to_dict(), base_url, max_body_bytes=1000)
    assert capped["truncated"] is True and len(base64.b64decode(capped["body_b64"])) == 1000
    full = client.perform_request(RequestSpec(path="/big").to_dict(), base_url)
    assert full["truncated"] is False and len(base64.b64decode(full["body_b64"])) == 100_000


def test_invalid_header_is_an_error_not_a_crash(base_url: str) -> None:
    res = client.perform_request(RequestSpec(headers={"X-Bad": "a\r\nInjected: 1"}).to_dict(), base_url)
    assert res["status"] == 0 and res["error"]


def test_wait_health(base_url: str) -> None:
    ok = client.wait_health(base_url + "/", 5)
    assert ok["ok"] and ok["status"] == 200
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    t0 = time.monotonic()
    bad = client.wait_health("http://127.0.0.1:%d/" % dead, 0.6, interval_s=0.1)
    assert not bad["ok"] and 0.5 <= time.monotonic() - t0 < 3
    gone = client.wait_health("http://127.0.0.1:%d/" % dead, 30, alive=lambda: False)
    assert gone["exited"] is True and not gone["ok"]


def test_wait_health_5xx_never_counts_but_404_does() -> None:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(500 if self.path == "/boom" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % httpd.server_address[1]
        assert client.wait_health(base + "/missing", 3)["ok"]
        res = client.wait_health(base + "/boom", 0.5, interval_s=0.1)
        assert not res["ok"] and res["status"] == 500 and "500" in res["detail"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_wait_health_tcp_fallback_for_non_http_listener() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.recv(1024)
                conn.sendall(b"NOT-HTTP\r\n\r\n")
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        res = client.wait_health("http://127.0.0.1:%d/" % srv.getsockname()[1], 5)
        assert res["ok"] and res["status"] is None and "tcp-connect" in res["detail"]
    finally:
        stop.set()
        t.join()
        srv.close()


def test_cli_request_and_wait_health(base_url: str, tmp_path: Path) -> None:
    script = Path(client.__file__)
    spec = RequestSpec(method="POST", path="/echo", json={"a": 1}).to_dict()
    proc = subprocess.run([sys.executable, "-I", str(script), "request", "--base-url", base_url],
                          input=json.dumps(spec), capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["status"] == 200 and json.loads(base64.b64decode(out["body_b64"]))["method"] == "POST"
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(RequestSpec(path="/redirect-same", follow_redirects=True).to_dict()))
    proc = subprocess.run([sys.executable, "-I", str(script), "request", "--base-url", base_url, "--spec", str(spec_file)],
                          capture_output=True, text=True, timeout=30)
    assert json.loads(proc.stdout)["redirects"]
    bad = subprocess.run([sys.executable, "-I", str(script), "request", "--base-url", base_url],
                         input="{not json", capture_output=True, text=True, timeout=30)
    assert json.loads(bad.stdout)["error"].startswith("bad-spec")
    health = subprocess.run([sys.executable, "-I", str(script), "wait-health", "--url", base_url + "/", "--timeout", "5"],
                            capture_output=True, text=True, timeout=30)
    assert health.returncode == 0 and json.loads(health.stdout)["ok"] is True


@pytest.mark.parametrize("module", ["client.py", "server.py"])
def test_shipped_oracle_scripts_are_stdlib_only(module: str) -> None:
    import ast

    tree = ast.parse((Path(client.__file__).parent / module).read_text())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    assert mods and "pyspector" not in mods
    stdlib = getattr(sys, "stdlib_module_names", None)        # Python 3.10+
    if stdlib is not None:
        assert mods <= set(stdlib)
