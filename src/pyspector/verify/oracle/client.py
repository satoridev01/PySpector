"""Stdlib-only HTTP driver used by the verification sandboxes (script AND importable module).

Purpose: send one ``RequestSpec`` (JSON dict, same shape as ``pyspector.verify.models.RequestSpec``)
to an application and report the response as a JSON object.  In the Docker sandbox this script runs
*inside the oracle container* (``docker exec <oracle> python /oracle/client.py request ...``) so the
host never talks to the app directly; the local sandbox imports :func:`perform_request`.

Invariants
----------
* No third-party imports and Python 3.8+ syntax (the file is copied into a bare ``python:*-slim``
  image).
* Redirects are followed only when the spec asks for it and only to the *same origin* as the
  request (a driver running on the host must never be steered to arbitrary hosts by the app).
* Response bodies are capped (``max_body_bytes``); every call is bounded by ``timeout_s`` as a wall
  clock deadline; failures are reported in the ``error`` field, never raised.

CLI::

    client.py request --base-url http://app:8000 [--spec FILE|-]    # prints one JSON object
    client.py wait-health --url http://app:8000/ --timeout 30       # prints JSON, exit 0 when healthy
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import socket
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode, urljoin, urlsplit

DEFAULT_MAX_BODY = 4 * 1024 * 1024
_MAX_REDIRECTS = 10
_PATH_SAFE = "/%:@!$&'()*+,;=~-._[]"


# --------------------------------------------------------------------------------------------
# Request construction
# --------------------------------------------------------------------------------------------

def _multipart(files: Dict[str, Dict[str, Any]], form: Optional[Dict[str, List[str]]]) -> Tuple[bytes, str]:
    material = json.dumps([files, form], sort_keys=True, default=str).encode("utf-8")
    boundary = "----pyspector" + hashlib.sha1(material).hexdigest()[:16]
    chunks: List[bytes] = []
    for name, values in (form or {}).items():
        for value in values:
            chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n" % (boundary, name)).encode("utf-8"))
            chunks.append(str(value).encode("utf-8") + b"\r\n")
    for name, part in (files or {}).items():
        part = part or {}
        filename = part.get("filename", name)
        ctype = part.get("content_type", "application/octet-stream")
        content = part.get("content", "")
        if part.get("content_b64") is not None:       # binary content (an archive), carried through JSON
            data = base64.b64decode(str(part["content_b64"]))
        else:
            data = content if isinstance(content, bytes) else str(content).encode("utf-8")
        chunks.append((
            "--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n"
            % (boundary, name, filename, ctype)
        ).encode("utf-8"))
        chunks.append(data + b"\r\n")
    chunks.append(("--%s--\r\n" % boundary).encode("utf-8"))
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


def build_request(spec: Dict[str, Any]) -> Tuple[str, str, Dict[str, str], Optional[bytes]]:
    """``(method, target, headers, body)`` for a RequestSpec dict; ``target`` is path + query."""
    method = str(spec.get("method") or "GET").upper()
    path = str(spec.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    target = quote(path, safe=_PATH_SAFE)
    query = spec.get("query") or {}
    pairs: List[Tuple[str, str]] = []
    for key, values in query.items():
        for value in (values if isinstance(values, list) else [values]):
            pairs.append((str(key), str(value)))
    if pairs:
        target += "?" + urlencode(pairs)
    headers: Dict[str, str] = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
    lower = {k.lower() for k in headers}
    cookies = spec.get("cookies") or {}
    if cookies and "cookie" not in lower:
        headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in cookies.items())
    body: Optional[bytes] = None
    ctype: Optional[str] = None
    if spec.get("json") is not None:
        body = json.dumps(spec["json"], separators=(",", ":")).encode("utf-8")
        ctype = "application/json"
    elif spec.get("files") is not None:
        body, ctype = _multipart(spec["files"], spec.get("form"))
    elif spec.get("form") is not None:
        fpairs = []
        for key, values in spec["form"].items():
            for value in (values if isinstance(values, list) else [values]):
                fpairs.append((str(key), str(value)))
        body = urlencode(fpairs).encode("utf-8")
        ctype = "application/x-www-form-urlencoded"
    elif spec.get("body") is not None:
        body = str(spec["body"]).encode("utf-8")
    if ctype and "content-type" not in lower:
        headers["Content-Type"] = ctype
    if body is not None and method in ("POST", "PUT", "PATCH", "DELETE", "GET", "OPTIONS") and "content-length" not in lower:
        headers["Content-Length"] = str(len(body))
    elif body is None and method in ("POST", "PUT", "PATCH") and "content-length" not in lower:
        headers["Content-Length"] = "0"
    for key, value in (("Accept-Encoding", "identity"), ("Connection", "close"), ("User-Agent", "pyspector-verify/1")):
        if key.lower() not in lower:
            headers[key] = value
    return method, target, headers, body


# --------------------------------------------------------------------------------------------
# Request execution
# --------------------------------------------------------------------------------------------

def _origin(url: str) -> Tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme or "http"
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, (parts.hostname or "").lower(), port


def _connection(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    if scheme == "https":
        import ssl

        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context())
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _read_capped(resp: http.client.HTTPResponse, cap: int, deadline: float) -> Tuple[bytes, bool]:
    chunks: List[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise socket.timeout("deadline exceeded while reading the response body")
        chunk = resp.read(min(65536, cap - total + 1))
        if not chunk:
            return b"".join(chunks), False
        total += len(chunk)
        if total > cap:
            chunks.append(chunk[: len(chunk) - (total - cap)])
            return b"".join(chunks), True
        chunks.append(chunk)


def perform_request(
    spec: Dict[str, Any],
    base_url: str,
    *,
    timeout_s: Optional[float] = None,
    max_body_bytes: int = DEFAULT_MAX_BODY,
) -> Dict[str, Any]:
    """Execute ``spec`` against ``base_url``; always returns a result dict (never raises).

    Result keys: ``status`` (0 when no response), ``headers`` (lower-cased, joined), ``header_list``,
    ``body_b64``, ``elapsed_s``, ``error``, ``final_url``, ``truncated``, ``redirects`` and
    ``redirect_blocked`` (the off-origin URL a followed redirect refused to visit).
    """
    if spec.get("socketio"):
        return perform_socketio(spec, base_url, timeout_s=timeout_s)
    started = time.monotonic()
    timeout = float(timeout_s if timeout_s is not None else spec.get("timeout_s") or 10.0)
    deadline = started + timeout
    result: Dict[str, Any] = {
        "status": 0, "headers": {}, "header_list": [], "body_b64": "", "elapsed_s": 0.0,
        "error": None, "final_url": None, "truncated": False, "redirects": [], "redirect_blocked": None,
    }
    try:
        method, target, headers, body = build_request(spec)
        base = base_url.rstrip("/")
        scheme, host, port = _origin(base + "/")
        base_origin = (scheme, host, port)
        url = base + target
        follow = bool(spec.get("follow_redirects", False))
        hops = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("request timed out after %.1fs" % timeout)
            parts = urlsplit(url)
            hdrs = dict(headers)
            if "host" not in {k.lower() for k in hdrs}:
                hdrs["Host"] = parts.netloc
            conn = _connection(parts.scheme or "http", parts.hostname or host, parts.port or port, remaining)
            try:
                path_q = parts.path or "/"
                if parts.query:
                    path_q += "?" + parts.query
                conn.request(method, path_q, body=body, headers=hdrs)
                resp = conn.getresponse()
                data, truncated = _read_capped(resp, max_body_bytes, deadline)
                pairs = [(k, v) for k, v in resp.getheaders()]
                status = resp.status
            finally:
                conn.close()
            result.update(status=status, header_list=[list(p) for p in pairs], truncated=truncated,
                          final_url=url, body_b64=base64.b64encode(data).decode("ascii"))
            merged: Dict[str, str] = {}
            for name, value in pairs:
                key = name.lower()
                merged[key] = (merged[key] + ", " + value) if key in merged else value
            result["headers"] = merged
            location = merged.get("location")
            if follow and status in (301, 302, 303, 307, 308) and location and hops < _MAX_REDIRECTS:
                nxt = urljoin(url, location)
                presented = next((v for k, v in headers.items() if k.lower() == "host"), None)
                if presented and urlsplit(nxt).netloc.lower() == presented.lower():
                    # the app redirects to the Host the request presented to it (``localhost:8000``): itself
                    moved = urlsplit(nxt)
                    nxt = base + (moved.path or "/") + ("?" + moved.query if moved.query else "")
                if _origin(nxt) != base_origin:
                    result["redirect_blocked"] = nxt
                    break
                hops += 1
                result["redirects"].append(nxt)
                if status in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method, body = "GET", None
                    headers = {k: v for k, v in headers.items()
                               if k.lower() not in ("content-length", "content-type")}
                url = nxt
                continue
            break
    except (OSError, http.client.HTTPException, ValueError, UnicodeError) as exc:
        kind = "timeout" if isinstance(exc, socket.timeout) else type(exc).__name__
        result["error"] = "%s: %s" % (kind, exc)
        if not result["status"]:
            result["status"] = 0
    result["elapsed_s"] = round(time.monotonic() - started, 6)
    return result


# --------------------------------------------------------------------------------------------
# Socket.IO events
# --------------------------------------------------------------------------------------------

_SIO_SEPARATOR = "\x1e"          # Engine.IO v4 separates the packets of one polling payload with a record separator
_SIO_FILLER = "pyspector"


def _sio_call(base_url: str, method: str, target: str, headers: Dict[str, str], body: Optional[str],
              deadline: float) -> Tuple[int, str]:
    """One long-polling HTTP call: ``(status, text)``; a timeout or a closed connection raises."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("deadline exceeded")
    scheme, host, port = _origin(base_url.rstrip("/") + "/")
    conn = _connection(scheme, host, port, remaining)
    hdrs = dict(headers)
    hdrs.setdefault("Host", "%s:%d" % (host, port) if ":" not in host else "[%s]:%d" % (host, port))
    data = None
    if body is not None:
        data = body.encode("utf-8")
        hdrs["Content-Type"] = "text/plain;charset=UTF-8"
        hdrs["Content-Length"] = str(len(data))
    try:
        conn.request(method, target, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw, _truncated = _read_capped(resp, DEFAULT_MAX_BODY, deadline)
        return resp.status, raw.decode("utf-8", "replace")
    finally:
        conn.close()


def perform_socketio(spec: Dict[str, Any], base_url: str, *, timeout_s: Optional[float] = None) -> Dict[str, Any]:
    """Emit the Socket.IO event ``spec["socketio"]`` describes and report its acknowledgement as a result dict shaped
    like :func:`perform_request`'s (never raises).

    Speaks Engine.IO v4 long-polling (the transport a Socket.IO client starts on, plain HTTP): open a session, connect
    the namespace, emit ``[event, *args]`` with an acknowledgement id, poll until the server acknowledges it, then
    disconnect.  ``spec["json"]`` is the argument at ``position`` among the handler's ``arity`` data arguments; the
    others carry a fixed filler.  The result's body is ``{"ack": [...], "emitted": [[event, ...], ...]}``: the
    handler's reply and the events the server emitted to this client meanwhile; status 200 once acknowledged, 204 when
    the event was delivered but no acknowledgement came before the deadline.  Only the protocol revision Socket.IO 3+
    servers speak (``EIO=4``) at the path the app serves it under is supported."""
    started = time.monotonic()
    timeout = float(timeout_s if timeout_s is not None else spec.get("timeout_s") or 10.0)
    deadline = started + timeout
    info = spec.get("socketio") or {}
    path = "/" + str(info.get("path") or "socket.io").strip("/") + "/"
    namespace = str(info.get("namespace") or "/")
    prefix = "" if namespace == "/" else namespace + ","
    arity = max(int(info.get("arity") or 1), 1)
    position = min(max(int(info.get("position") or 0), 0), arity - 1)
    args: List[Any] = [_SIO_FILLER] * arity
    args[position] = spec.get("json")
    headers: Dict[str, str] = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
    cookies = spec.get("cookies") or {}
    if cookies and "cookie" not in {k.lower() for k in headers}:
        headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in cookies.items())
    for key, value in (("Accept-Encoding", "identity"), ("Connection", "close"), ("User-Agent", "pyspector-verify/1")):
        if key.lower() not in {k.lower() for k in headers}:
            headers[key] = value
    opening = path + "?EIO=4&transport=polling&t=%x" % int(time.time() * 1000)
    result: Dict[str, Any] = {
        "status": 0, "headers": {}, "header_list": [], "body_b64": "", "elapsed_s": 0.0, "error": None,
        "final_url": base_url.rstrip("/") + opening, "truncated": False, "redirects": [], "redirect_blocked": None,
    }
    session = ""
    try:
        status, text = _sio_call(base_url, "GET", opening, headers, None, deadline)
        first = text.split(_SIO_SEPARATOR)[0]
        if status != 200 or not first.startswith("0{"):
            raise ValueError("no Engine.IO open packet (HTTP %d: %s)" % (status, text[:120]))
        sid = str(json.loads(first[1:]).get("sid") or "")
        session = path + "?EIO=4&transport=polling&sid=" + quote(sid, safe="")
        _sio_call(base_url, "POST", session, headers, "40" + prefix, deadline)
        connected = False
        while not connected:
            _status, text = _sio_call(base_url, "GET", session, headers, None, deadline)
            for packet in text.split(_SIO_SEPARATOR):
                if packet.startswith("44" + prefix):
                    raise ValueError("the namespace refused the connection: %s" % packet[2 + len(prefix):][:200])
                if packet.startswith("40" + prefix):
                    connected = True
                elif packet == "2":
                    _sio_call(base_url, "POST", session, headers, "3", deadline)
        packet = "42%s1%s" % (prefix, json.dumps([str(info.get("event") or "")] + args, separators=(",", ":")))
        _sio_call(base_url, "POST", session, headers, packet, deadline)
        ack: Any = None
        emitted: List[Any] = []
        acknowledged = False
        try:
            while not acknowledged:
                _status, text = _sio_call(base_url, "GET", session, headers, None, deadline)
                for item in text.split(_SIO_SEPARATOR):
                    if item.startswith("43%s1[" % prefix):
                        ack, acknowledged = json.loads(item[3 + len(prefix):]), True
                    elif item.startswith("42" + prefix) and "[" in item:
                        emitted.append(json.loads(item[item.index("["):]))
                    elif item == "2":
                        _sio_call(base_url, "POST", session, headers, "3", deadline)
                    elif item.startswith("1"):
                        raise ValueError("the server closed the session")
        except socket.timeout:
            pass                    # delivered, not acknowledged before the deadline
        body = json.dumps({"ack": ack, "emitted": emitted}).encode("utf-8")
        result.update(status=200 if acknowledged else 204, body_b64=base64.b64encode(body).decode("ascii"),
                      headers={"content-type": "application/json"},
                      header_list=[["Content-Type", "application/json"]])
    except (OSError, http.client.HTTPException, ValueError, UnicodeError) as exc:
        kind = "timeout" if isinstance(exc, socket.timeout) else type(exc).__name__
        result["error"] = "%s: %s" % (kind, exc)
    finally:
        if session:
            try:
                _sio_call(base_url, "POST", session, headers, "41" + prefix, time.monotonic() + 2.0)
            except (OSError, http.client.HTTPException, ValueError):
                pass
    result["elapsed_s"] = round(time.monotonic() - started, 6)
    return result


# --------------------------------------------------------------------------------------------
# Health probing
# --------------------------------------------------------------------------------------------

def probe_http(url: str, timeout_s: float = 2.0) -> Tuple[Optional[int], Optional[str]]:
    """GET ``url`` once: ``(status, None)`` or ``(None, error)``."""
    parts = urlsplit(url)
    try:
        conn = _connection(parts.scheme or "http", parts.hostname or "127.0.0.1",
                           parts.port or (443 if parts.scheme == "https" else 80), timeout_s)
        try:
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn.request("GET", path, headers={"Connection": "close", "User-Agent": "pyspector-verify/1",
                                               "Accept-Encoding": "identity"})
            resp = conn.getresponse()
            resp.read(65536)
            return resp.status, None
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)


def tcp_connect(host: str, port: int, timeout_s: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True
    except OSError:
        return False


def wait_health(
    url: str,
    timeout_s: float,
    *,
    interval_s: float = 0.2,
    alive: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Poll until ``url`` answers with status < 500 (or, when HTTP itself fails but the TCP port
    accepts connections, until the port is open).  ``alive`` (optional) aborts early when it returns
    False (process died).  Returns ``{ok, status, elapsed_s, detail, exited}``."""
    started = time.monotonic()
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    last_status: Optional[int] = None
    detail = ""
    while True:
        if alive is not None and not alive():
            return {"ok": False, "status": last_status, "elapsed_s": round(time.monotonic() - started, 3),
                    "detail": "process exited before becoming healthy", "exited": True}
        status, err = probe_http(url, min(2.0, max(0.2, timeout_s)))
        if status is not None:
            last_status = status
            if status < 500:
                return {"ok": True, "status": status, "elapsed_s": round(time.monotonic() - started, 3),
                        "detail": "", "exited": False}
            detail = "health endpoint answered %d" % status
        else:
            detail = err or ""
            # The TCP connection was accepted but the peer does not speak HTTP (bad status line,
            # dropped without a response): the listener is up, which is all a health check needs.
            if err and err.startswith(("BadStatusLine", "RemoteDisconnected", "LineTooLong", "IncompleteRead")) \
                    and tcp_connect(host, port):
                return {"ok": True, "status": None, "elapsed_s": round(time.monotonic() - started, 3),
                        "detail": "tcp-connect fallback (%s)" % err, "exited": False}
        if time.monotonic() - started >= timeout_s:
            return {"ok": False, "status": last_status, "elapsed_s": round(time.monotonic() - started, 3),
                    "detail": detail or "timeout", "exited": False}
        time.sleep(interval_s)


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="client.py", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    req = sub.add_parser("request", help="send one RequestSpec and print the result as JSON")
    req.add_argument("--base-url", required=True)
    req.add_argument("--spec", default="-", help="RequestSpec JSON file, or - for stdin")
    req.add_argument("--timeout", type=float, default=None)
    req.add_argument("--max-body", type=int, default=DEFAULT_MAX_BODY)
    wait = sub.add_parser("wait-health", help="wait until a URL answers (<500) or the port opens")
    wait.add_argument("--url", required=True)
    wait.add_argument("--timeout", type=float, default=30.0)
    wait.add_argument("--interval", type=float, default=0.2)
    args = parser.parse_args(argv)
    if args.cmd == "request":
        try:
            raw = sys.stdin.read() if args.spec == "-" else open(args.spec, "r", encoding="utf-8").read()
            spec = json.loads(raw or "{}")
            if not isinstance(spec, dict):
                raise ValueError("spec must be a JSON object")
        except (OSError, ValueError) as exc:
            out = {"status": 0, "headers": {}, "header_list": [], "body_b64": "", "elapsed_s": 0.0,
                   "error": "bad-spec: %s" % exc, "final_url": None}
        else:
            out = perform_request(spec, args.base_url, timeout_s=args.timeout, max_body_bytes=args.max_body)
        sys.stdout.write(json.dumps(out) + "\n")
        return 0
    result = wait_health(args.url, args.timeout, interval_s=args.interval)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
