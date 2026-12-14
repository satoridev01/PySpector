#!/usr/bin/env python3
"""Local HTTP server that mimics GitHub's release download endpoints (offline testing only).

Serves a directory of release assets as::

    /<owner>/<repo>/releases/latest/download/<asset>      -> 302 -> /_objects/<tag>/<asset>
    /<owner>/<repo>/releases/download/<tag>/<asset>       -> 302 -> /_objects/<tag>/<asset>
    /_objects/<tag>/<asset>                               -> 200 (bytes)

Invariants: binds 127.0.0.1 on an ephemeral port by default; serves only plain files that sit
directly in the asset directory (no path traversal); unknown assets answer 404 exactly like GitHub
does for a missing release asset; ``tamper_checksums`` flips the first hex digit of every ``.sha256``
body so clients can prove they reject a bad checksum; ``missing`` hides named assets.

Python API: ``with ReleaseServer(dir) as srv: srv.latest_url``.  CLI: ``--dir D [--port N]``.
"""
from __future__ import annotations

import argparse
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterable, Optional, Set
from urllib.parse import unquote, urlsplit

_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


def _tamper(body: bytes) -> bytes:
    text = body.decode("utf-8", "replace")
    if not text:
        return body
    first = "0" if text[0] != "0" else "1"
    return (first + text[1:]).encode("utf-8")


class _Handler(BaseHTTPRequestHandler):
    server: "ReleaseHTTPServer"  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - keep tests quiet
        return

    def _send(self, code: int, body: bytes = b"", headers: Optional[dict] = None) -> None:
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        path = unquote(urlsplit(self.path).path)
        self.server.requests.append(path)
        parts = [p for p in path.split("/") if p]
        srv = self.server
        if len(parts) == 5 and parts[2] == "releases" and parts[3] == "latest" and parts[4] == "download":
            return self._send(404)
        if len(parts) == 6 and parts[2] == "releases" and parts[3] == "latest" and parts[4] == "download":
            return self._redirect(srv.tag, parts[5])
        if len(parts) == 6 and parts[2] == "releases" and parts[3] == "download":
            return self._redirect(parts[4], parts[5])
        if len(parts) == 3 and parts[0] == "_objects":
            return self._object(parts[1], parts[2])
        self._send(404, b"Not Found")

    def _redirect(self, tag: str, asset: str) -> None:
        if tag != self.server.tag or not _SAFE_NAME.match(asset) or asset in self.server.missing:
            return self._send(404, b"Not Found")
        self._send(302, b"", {"Location": "/_objects/%s/%s" % (tag, asset)})

    def _object(self, tag: str, asset: str) -> None:
        srv = self.server
        file_path = srv.directory / asset
        if (tag != srv.tag or not _SAFE_NAME.match(asset) or asset in srv.missing
                or not file_path.is_file() or file_path.parent != srv.directory):
            return self._send(404, b"Not Found")
        body = file_path.read_bytes()
        if srv.tamper_checksums and asset.endswith(".sha256"):
            body = _tamper(body)
        self._send(200, body, {"Content-Type": "application/octet-stream"})


class ReleaseHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, directory: Path, tag: str, missing: Set[str], tamper: bool) -> None:
        super().__init__(address, _Handler)
        self.directory = Path(directory).resolve()
        self.tag = tag
        self.missing = missing
        self.tamper_checksums = tamper
        self.requests: list = []


class ReleaseServer:
    """Context manager running the simulator in a background thread."""

    def __init__(self, directory: Path, *, tag: str = "v0.0.0-satori", owner: str = "satoridev01",
                 repo: str = "PySpector", port: int = 0, missing: Iterable[str] = (),
                 tamper_checksums: bool = False) -> None:
        self._server = ReleaseHTTPServer(("127.0.0.1", port), Path(directory), tag, set(missing),
                                         tamper_checksums)
        self.owner, self.repo = owner, repo
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:%d" % self._server.server_address[1]

    @property
    def latest_url(self) -> str:
        """Equivalent of ``https://github.com/<owner>/<repo>/releases/latest/download``."""
        return "%s/%s/%s/releases/latest/download" % (self.base_url, self.owner, self.repo)

    @property
    def requests(self) -> list:
        return self._server.requests

    def __enter__(self) -> "ReleaseServer":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=10)


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Simulate GitHub release downloads from a directory.")
    parser.add_argument("--dir", required=True, type=Path)
    parser.add_argument("--tag", default="v0.0.0-satori")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--tamper-checksums", action="store_true")
    parser.add_argument("--missing", action="append", default=[])
    args = parser.parse_args(argv)
    with ReleaseServer(args.dir, tag=args.tag, port=args.port, missing=args.missing,
                       tamper_checksums=args.tamper_checksums) as srv:
        print(srv.latest_url, flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
