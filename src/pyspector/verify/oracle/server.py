"""Stdlib-only oracle service (script AND importable module).

The oracle is the *controlled* HTTP endpoint the sandboxed application is allowed to reach.  It
records callbacks (SSRF / deserialization / open-redirect oracles), stores tiny key/value canaries
and collects probe events.  In the Docker sandbox it runs in its own container on the per-run
``--internal`` network under the alias ``oracle``; the local sandbox runs it in-process on loopback.

API (all JSON unless noted)::

    ANY  /cb/<token>[/...]   record a hit, answer 200 "ok"
    GET  /r/<token>          open-redirect landing page (records a hit, 200 html)
    GET  /hits[?token=T]     {"hits": [...]}          DELETE /hits   -> {"cleared": N}
    POST /probe              append a JSON event (or list of events) to <state>/probe-events.jsonl
    GET  /events[?sink_id=S] {"events": [...]}
    PUT  /canary/<name>      store the request body    GET /canary/<name> -> text | 404
    GET  /healthz            200 "ok"
    ANY  /healthz/api/tags   200 {"models": []}
    ANY  /healthz/api/chat   200 {"message": {"content": "ok"}}

Invariants
----------
* Python 3.8+ syntax, no third-party imports (copied into a bare ``python:*-slim`` image).
* Thread-safe and bounded: at most ``max_hits`` hits (oldest dropped), request bodies are read up to
  ``max_body_bytes`` and only the first 2 KiB are kept, the event file stops growing at
  ``max_event_bytes`` (further events are counted in ``dropped_events``), the canary store holds at
  most ``MAX_CANARIES`` small values.
* Trust model: the oracle is reachable by the untrusted app, so hits and events prove only "something
  in the sandbox sent this"; causal proof additionally requires the sink binding and negative
  controls (see ``VerificationResult.proof_errors``).  Run tokens are unguessable per run.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

BODY_HEAD_BYTES = 2048
MAX_CANARIES = 1000
MAX_CANARY_BYTES = 64 * 1024
_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")


class OracleServer:
    """Threaded HTTP oracle.  ``OracleServer(host, port, state_dir).start()`` then ``base_url``."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        state_dir: Optional[str] = None,
        *,
        max_hits: int = 2000,
        max_body_bytes: int = 1024 * 1024,
        max_event_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        self.host = host
        self.port = port
        self._own_state_dir = state_dir is None
        self.state_dir = str(state_dir) if state_dir is not None else tempfile.mkdtemp(prefix="pyspector-oracle-")
        self.max_hits = max_hits
        self.max_body_bytes = max_body_bytes
        self.max_event_bytes = max_event_bytes
        self.dropped_events = 0
        self._lock = threading.Lock()
        self._hits: Deque[Dict[str, Any]] = deque(maxlen=max_hits)
        self._seq = 0
        self._canaries: Dict[str, str] = {}
        self._event_bytes = 0
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        os.makedirs(self.state_dir, exist_ok=True)
        self.events_path = os.path.join(self.state_dir, "probe-events.jsonl")

    # -- lifecycle ---------------------------------------------------------------------------
    def start(self) -> "OracleServer":
        if self._httpd is not None:
            return self
        oracle = self

        class Handler(_Handler):
            server_oracle = oracle

        httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        httpd.daemon_threads = True
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1},
                                        name="pyspector-oracle", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=5)
        if self._own_state_dir:
            shutil.rmtree(self.state_dir, ignore_errors=True)

    def __enter__(self) -> "OracleServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    @property
    def base_url(self) -> str:
        host = "127.0.0.1" if self.host in ("0.0.0.0", "", "::") else self.host
        return "http://%s:%d" % (host, self.port)

    # -- state API (also used in-process by the local sandbox) ----------------------------------
    def record_hit(self, hit: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            hit["id"] = self._seq
            self._hits.append(hit)
        return hit

    def hits(self, token: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._hits)
        if token:
            items = [h for h in items if h.get("token") == token]
        return items

    def clear_hits(self) -> int:
        with self._lock:
            n = len(self._hits)
            self._hits.clear()
        return n

    def add_event(self, event: Dict[str, Any]) -> bool:
        line = json.dumps(event, default=str, separators=(",", ":")) + "\n"
        data = line.encode("utf-8")
        with self._lock:
            if self._event_bytes + len(data) > self.max_event_bytes:
                self.dropped_events += 1
                return False
            with open(self.events_path, "ab") as fh:
                fh.write(data)
            self._event_bytes += len(data)
        return True

    def events(self, sink_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            try:
                with open(self.events_path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                return []
        out: List[Dict[str, Any]] = []
        for line in raw.decode("utf-8", "replace").splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and (sink_id is None or obj.get("sink_id") == sink_id):
                out.append(obj)
        return out

    def put_canary(self, name: str, value: str) -> bool:
        if not _NAME_RE.match(name) or len(value.encode("utf-8", "replace")) > MAX_CANARY_BYTES:
            return False
        with self._lock:
            if name not in self._canaries and len(self._canaries) >= MAX_CANARIES:
                return False
            self._canaries[name] = value
        return True

    def get_canary(self, name: str) -> Optional[str]:
        with self._lock:
            return self._canaries.get(name)

    def delete_canary(self, name: str) -> bool:
        with self._lock:
            return self._canaries.pop(name, None) is not None


class _Handler(BaseHTTPRequestHandler):
    server_oracle: OracleServer
    protocol_version = "HTTP/1.0"
    timeout = 15
    server_version = "pyspector-oracle/1"

    def log_message(self, fmt: str, *args: Any) -> None:  # silence request logging
        return

    # every method goes through one dispatcher
    def _dispatch(self) -> None:
        oracle = self.server_oracle
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)
        body = self._read_body(oracle.max_body_bytes)
        method = self.command
        try:
            if path == "/healthz":
                return self._send(200, b"ok", "text/plain")
            # The SSRF verifier uses /healthz as a harmless base URL.  Applications commonly append a fixed
            # upstream API path to that base, so provide tiny protocol-shaped responses for Ollama's two public
            # endpoints.  These are controls, not callbacks: they deliberately never record a hit.
            if path == "/healthz/api/tags":
                return self._json({"models": []})
            if path == "/healthz/api/chat":
                return self._json({"message": {"content": "ok"}})
            if path == "/hits":
                if method == "DELETE":
                    return self._json({"cleared": oracle.clear_hits()})
                token = (query.get("token") or [None])[0]
                return self._json({"hits": oracle.hits(token)})
            if path == "/events":
                sink = (query.get("sink_id") or [None])[0]
                return self._json({"events": oracle.events(sink), "dropped": oracle.dropped_events})
            if path == "/probe":
                if method != "POST":
                    return self._send(405, b"method not allowed", "text/plain")
                try:
                    payload = json.loads(body.decode("utf-8", "replace") or "null")
                except ValueError:
                    return self._send(400, b"invalid json", "text/plain")
                items = payload if isinstance(payload, list) else [payload]
                if not items or not all(isinstance(i, dict) for i in items):
                    return self._send(400, b"expected a JSON object or a list of objects", "text/plain")
                stored = sum(1 for i in items if oracle.add_event(i))
                return self._json({"ok": True, "stored": stored})
            if path.startswith("/canary/"):
                name = path[len("/canary/"):]
                if method == "PUT":
                    ok = oracle.put_canary(name, body.decode("utf-8", "replace"))
                    return self._json({"ok": ok}, 200 if ok else 400)
                if method == "DELETE":
                    return self._json({"deleted": oracle.delete_canary(name)})
                value = oracle.get_canary(name)
                if value is None:
                    return self._send(404, b"not found", "text/plain")
                return self._send(200, value.encode("utf-8"), "text/plain; charset=utf-8")
            if path == "/cb" or path.startswith("/cb/"):
                token = path[4:].split("/", 1)[0] if path.startswith("/cb/") else ""
                self._record(token, "callback", parts, body)
                return self._send(200, b"ok", "text/plain")
            if path.startswith("/r/") and method in ("GET", "HEAD"):
                token = path[3:].split("/", 1)[0]
                self._record(token, "redirect-landing", parts, body)
                page = ("<html><head><title>oracle</title></head><body>pyspector oracle landing %s</body></html>"
                        % html.escape(token)).encode("utf-8")
                return self._send(200, page, "text/html; charset=utf-8")
            return self._send(404, b"not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            return

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _dispatch

    def _read_body(self, cap: int) -> bytes:
        try:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                data = b""
                while len(data) <= cap:
                    size_line = self.rfile.readline(64).strip().split(b";")[0]
                    if not size_line:
                        break
                    size = int(size_line, 16)
                    if size == 0:
                        break
                    data += self.rfile.read(size)
                    self.rfile.readline(4)
                return data[:cap]
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return b""
        except OSError:
            return b""
        if length <= 0:
            return b""
        try:
            return self.rfile.read(min(length, cap))
        except OSError:
            return b""

    def _record(self, token: str, kind: str, parts: Any, body: bytes) -> None:
        declared = self.headers.get("Content-Length")
        hit = {
            "ts": time.time(),
            "kind": kind,
            "token": token,
            "method": self.command,
            "path": parts.path,
            "query": parts.query,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body_length": int(declared) if (declared or "").isdigit() else len(body),
            "body_head": body[:BODY_HEAD_BYTES].decode("utf-8", "replace"),
            "remote": self.client_address[0] if self.client_address else "",
        }
        self.server_oracle.record_hit(hit)

    def _json(self, obj: Any, status: int = 200) -> None:
        self._send(status, json.dumps(obj, default=str).encode("utf-8"), "application/json")

    def _send(self, status: int, data: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PySpector verification oracle")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--state-dir", default=None)
    args = parser.parse_args(argv)
    server = OracleServer(args.host, args.port, args.state_dir).start()
    sys.stdout.write("ORACLE_READY %s\n" % server.base_url)
    sys.stdout.flush()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
