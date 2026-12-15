"""Socket.IO event handlers as entry points: the scanner's sources (``@socketio.on("run")``, ``@sio.event``), the routes
the Flask adapter gives them, the event a payload rides in, which families are driven over an event, the reproduction
command, and the stdlib Engine.IO v4 long-polling client the oracle container runs (against an in-process server that
speaks the protocol)."""
from __future__ import annotations

import ast
import json
import queue
import textwrap
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlsplit

from pyspector.findings import enrich
from pyspector.findings.model import FindingDescriptor, SinkInfo, Location, SourceInfo
from pyspector.verify.adapters._socketio import (
    data_params,
    event_of,
    socket_refusal,
    socket_request,
    socket_routes,
)
from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.models import RequestSpec
from pyspector.verify.oracle.client import perform_request

APP = '''\
import os
import subprocess

from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app)


@socketio.on("run job")
def run_job(data):
    os.system("echo " + data["cmd"])  # sink: field


@socketio.on("connect")
def on_connect(auth):
    os.system("echo " + str(auth))  # connection event


def register(bus):
    @bus.on("run")
    def other(data):
        os.system("echo " + data)  # not a socket server
'''

SIO_APP = '''\
import subprocess

import socketio

sio = socketio.Server()


@sio.event
def convert(sid, name):
    subprocess.run("convert " + name, shell=True)  # sink: argument


@sio.on("export", namespace="/files")
def export(sid, options):
    subprocess.run("tar czf " + options["target"], shell=True)  # sink: namespaced
'''


def write(root: Path, files: Dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def scan(root: Path) -> List[FindingDescriptor]:
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    payload = []
    for path in sorted(root.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            payload.append({"file_path": str(path.resolve()), "content": code,
                            "ast_json": json.dumps(ast.parse(code), cls=AstEncoder)})
    issues = list(run_scan(str(root.resolve()), get_default_rules(), {"exclude": []}, payload))
    return enrich.descriptors_from_issues(issues, str(root.resolve()))


def line_of(root: Path, rel: str, marker: str) -> int:
    for i, text in enumerate((root / rel).read_text().split("\n"), 1):
        if marker in text:
            return i
    raise AssertionError(marker)


# --------------------------------------------------------------------------------------------
# the scanner's sources
# --------------------------------------------------------------------------------------------

def test_event_data_of_a_flask_socketio_handler_is_attacker_input(tmp_path):
    root = write(tmp_path, {"app.py": APP})
    found = {d.line_number: d for d in scan(root) if d.file_path == "app.py" and d.family == "command-injection"}
    sink = line_of(root, "app.py", "# sink: field")
    assert set(found) == {sink}                    # the connection event and the other receiver are no sources
    d = found[sink]
    assert d.classification == "causal" and d.source.kind == "socket-event"
    assert d.source.name == "cmd" and d.source.expression == "data" and d.request_encoding == "socketio"
    assert d.is_request_driven


def test_python_socketio_handlers_skip_the_session_id(tmp_path):
    root = write(tmp_path, {"server.py": SIO_APP})
    found = {d.line_number: d for d in scan(root) if d.file_path == "server.py" and d.family == "command-injection"}
    argument, namespaced = line_of(root, "server.py", "# sink: argument"), line_of(root, "server.py", "# sink: namespaced")
    assert set(found) == {argument, namespaced}
    assert found[argument].source.kind == "socket-event" and found[argument].source.name == "name"
    assert found[namespaced].source.name == "target"


# --------------------------------------------------------------------------------------------
# routes and requests
# --------------------------------------------------------------------------------------------

def test_handlers_become_socketio_routes_with_their_event_and_data_arguments(tmp_path):
    root = write(tmp_path, {"app.py": APP, "server.py": SIO_APP})
    routes = {r.handler: r for r in socket_routes(root, [root / "app.py", root / "server.py"])}
    assert set(routes) == {"run_job", "convert", "export"}
    run = routes["run_job"]
    assert run.methods == ["SOCKETIO"] and run.path == "/socket.io/" and run.file == "app.py"
    assert run.extras["socketio"] == {"event": "run job", "namespace": "/", "path": "socket.io", "args": ["data"]}
    assert routes["convert"].extras["socketio"]["event"] == "convert"
    assert routes["convert"].extras["socketio"]["args"] == ["name"]
    assert routes["export"].extras["socketio"]["namespace"] == "/files"
    assert run.line <= line_of(root, "app.py", "# sink: field") <= run.end_line


def test_event_of_and_data_params_read_the_decorators():
    tree = ast.parse(textwrap.dedent(SIO_APP))
    funcs = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}
    assert event_of(funcs["convert"]) == ("convert", None)
    assert event_of(funcs["export"]) == ("export", "/files")
    assert data_params(funcs["export"]) == ["options"]


def socket_descriptor(name, expression, family="command-injection") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "e" * 16, fingerprint="f" * 40, rule_id="PY103", family=family, sink_family="os-system",
        classification="causal", sink=SinkInfo(call="os.system", location=Location(file="app.py", line=13)),
        source=SourceInfo(expression=expression, kind="socket-event", name=name), request_encoding="socketio")


def route(args=("data",), namespace="/") -> RouteSpec:
    return RouteSpec(path="/socket.io/", methods=["SOCKETIO"], handler="h", handler_qualname="h", file="app.py",
                     extras={"socketio": {"event": "run job", "namespace": namespace, "path": "socket.io",
                                          "args": list(args)}})


def test_the_payload_rides_in_the_field_or_the_argument_the_source_reads():
    field = socket_request(route(), socket_descriptor("cmd", "data"), "pysvalue")
    assert field.socketio == {"event": "run job", "namespace": "/", "path": "socket.io", "position": 0, "arity": 1}
    assert field.json == {"cmd": "pysvalue"} and field.method == "SOCKETIO" and field.encoding == "socketio"
    whole = socket_request(route(("room", "text")), socket_descriptor("text", "text"), "pysvalue")
    assert whole.json == "pysvalue" and whole.socketio["position"] == 1 and whole.socketio["arity"] == 2
    assert whole.socketio_packet() == '421["run job","pyspector","pysvalue"]'
    named = socket_request(route(namespace="/jobs"), socket_descriptor("cmd", "data"), "v")
    assert named.socketio_packet() == '42/jobs,1["run job",{"cmd":"v"}]'
    again = RequestSpec.from_dict(json.loads(json.dumps(field.to_dict())))
    assert again.socketio == field.socketio and again.json == field.json


def test_only_the_families_the_event_driver_serves_are_driven_and_only_from_the_handlers_route():
    assert socket_refusal(route(), socket_descriptor("cmd", "data")) is None
    assert "not driven yet" in socket_refusal(route(), socket_descriptor("cmd", "data", family="sql-injection"))
    http = RouteSpec(path="/run", methods=["POST"], handler="h", handler_qualname="h")
    assert "not one the application's routes serve" in socket_refusal(http, socket_descriptor("cmd", "data"))
    http_finding = FindingDescriptor(
        finding_id="pys1-" + "f" * 16, fingerprint="f" * 40, rule_id="PY103", family="command-injection",
        sink_family="os-system", classification="causal", sink=SinkInfo(call="os.system", location=Location("a", 1)),
        source=SourceInfo(expression="request.args.get('x')", kind="http-query", name="x"))
    assert socket_refusal(http, http_finding) is None


def test_the_reproduction_is_a_curl_exchange_over_long_polling():
    spec = socket_request(route(), socket_descriptor("cmd", "data"), "pysvalue")
    command = spec.curl("http://127.0.0.1:8000")
    assert command.startswith("sid=$(curl -sS 'http://127.0.0.1:8000/socket.io/?EIO=4&transport=polling'")
    assert "--data-raw 40 " in command and "--data-raw '421[\"run job\",{\"cmd\":\"pysvalue\"}]'" in command
    assert command.count("&sid=$sid") == 4


# --------------------------------------------------------------------------------------------
# the Engine.IO client
# --------------------------------------------------------------------------------------------

class EngineIO:
    """An Engine.IO v4 long-polling server with one Socket.IO namespace: acknowledges every event with its arguments
    upper-cased, emits a ``progress`` event first, and pings once before answering."""

    def __init__(self, namespace: str = "/", refuse: bool = False) -> None:
        self.namespace = namespace
        self.refuse = refuse
        self.packets: "queue.Queue[str]" = queue.Queue()
        self.received: List[str] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _send(self, text: str) -> None:
                data = text.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=UTF-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                query = parse_qs(urlsplit(self.path).query)
                if "sid" not in query:
                    self._send('0{"sid":"s1","upgrades":[],"pingInterval":25000,"pingTimeout":20000}')
                    return
                try:
                    items = [outer.packets.get(timeout=5)]
                except queue.Empty:
                    items = ["6"]                       # noop: nothing to deliver within the poll
                while not outer.packets.empty():
                    items.append(outer.packets.get())
                self._send("\x1e".join(items))

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
                with outer.lock:
                    outer.received.append(body)
                prefix = "" if outer.namespace == "/" else outer.namespace + ","
                if body == "40" + prefix:
                    outer.packets.put(("44%s{\"message\":\"refused\"}" if outer.refuse else "40%s{\"sid\":\"n1\"}")
                                      % prefix)
                elif body.startswith("42" + prefix):
                    rest = body[2 + len(prefix):]
                    ack, args = rest[:rest.index("[")], json.loads(rest[rest.index("["):])
                    outer.packets.put("2")
                    outer.packets.put("42%s[\"progress\",\"started\"]" % prefix)
                    reply = [json.dumps(a).upper() for a in args[1:]]
                    outer.packets.put("43%s%s%s" % (prefix, ack, json.dumps(reply)))
                self._send("ok")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "EngineIO":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d" % self.server.server_address[1]


def test_the_client_emits_the_event_and_reports_its_acknowledgement():
    spec = socket_request(route(), socket_descriptor("cmd", "data"), "pysvalue")
    with EngineIO() as server:
        result = perform_request(spec.to_dict(), server.url, timeout_s=10)
    assert result["error"] is None and result["status"] == 200
    import base64

    body = json.loads(base64.b64decode(result["body_b64"]))
    assert body == {"ack": ['{"CMD": "PYSVALUE"}'], "emitted": [["progress", "started"]]}
    assert server.received[0] == "40" and server.received[1] == '421["run job",{"cmd":"pysvalue"}]'
    assert "3" in server.received and server.received[-1] == "41"        # the ping answered, then disconnected


def test_the_client_connects_the_handlers_namespace():
    spec = socket_request(route(namespace="/jobs"), socket_descriptor("cmd", "data"), "v")
    with EngineIO(namespace="/jobs") as server:
        result = perform_request(spec.to_dict(), server.url, timeout_s=10)
    assert result["status"] == 200 and server.received[0] == "40/jobs,"
    assert server.received[1] == '42/jobs,1["run job",{"cmd":"v"}]'


def test_a_refused_connection_is_an_error_not_a_response():
    spec = socket_request(route(), socket_descriptor("cmd", "data"), "v")
    with EngineIO(refuse=True) as server:
        result = perform_request(spec.to_dict(), server.url, timeout_s=10)
    assert result["status"] == 0 and "refused the connection" in result["error"]


def test_a_server_that_speaks_no_engine_io_is_an_error():
    class Plain(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Plain)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        spec = socket_request(route(), socket_descriptor("cmd", "data"), "v")
        result = perform_request(spec.to_dict(), "http://127.0.0.1:%d" % server.server_address[1], timeout_s=5)
    finally:
        server.shutdown()
        server.server_close()
    assert result["status"] == 0 and "no Engine.IO open packet" in result["error"]
