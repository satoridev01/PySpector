"""Statically resolved paths corrected with the route table a running app publishes (its OpenAPI document)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from pyspector.verify import route_table as RT
from pyspector.verify.adapters.base import RouteSpec
from pyspector.verify.engine import VerificationEngine
from pyspector.verify.sandbox.base import HttpResult

TABLE = {
    "/api/v1/events/{event_id}/messages": {"POST", "GET"},
    "/api/v1/items": {"GET"},
    "/api/v2/items": {"GET"},
    "/health": {"GET"},
    "/api/v1/files/{file_path}": {"GET"},
}


@pytest.mark.parametrize("path,methods,expected", [
    ("/events/{event_id}/messages", ["POST"], "/api/v1/events/{event_id}/messages"),
    ("/events/{id}/messages", ["GET"], "/api/v1/events/{event_id}/messages"),   # parameters compared by position
    ("/files/{file_path:path}", ["GET"], "/api/v1/files/{file_path}"),
    ("/health", ["GET"], None),                                                 # served as resolved
    ("/items", ["GET"], None),                                                  # two prefixes serve it: no guess
    ("/events/{event_id}/messages", ["DELETE"], None),                          # the method is not served
    ("/unknown", ["GET"], None),
    ("/", ["GET"], None),
])
def test_a_missing_prefix_is_taken_from_the_served_routes(path, methods, expected):
    assert RT.served_path(path, methods, TABLE) == expected


def test_only_an_openapi_document_yields_a_table():
    assert RT.openapi_paths({"openapi": "3.1.0", "paths": {"/a": {"get": {}, "parameters": []}, "b": {"get": {}}}}) \
        == {"/a": {"GET"}}
    assert RT.openapi_paths({"detail": "Not Found"}) == {} and RT.openapi_paths([]) == {}


class Serving:
    """A running app that publishes an OpenAPI document at ``url``."""

    def __init__(self, url, document):
        self.url, self.document, self.asked = url, document, []

    def request(self, spec):
        self.asked.append(spec.path)
        if spec.path == self.url:
            return HttpResult(status=200, headers={"content-type": "application/json"},
                              body=json.dumps(self.document).encode())
        return HttpResult(status=404, headers={}, body=b'{"detail":"Not Found"}')


def _route(path, methods=("POST",)):
    return RouteSpec(path=path, methods=list(methods), handler="post_message", handler_qualname="post_message")


def test_the_engine_moves_the_routes_of_a_started_app_to_the_paths_it_serves():
    shared = _route("/events/{event_id}/messages")
    served = _route("/health", ("GET",))
    descriptors = [SimpleNamespace(_pyspector_route=shared), SimpleNamespace(_pyspector_route=shared),
                   SimpleNamespace(_pyspector_route=served)]
    app = SimpleNamespace(framework="fastapi", health_path="/health", routes=[shared, served])
    running = Serving("/openapi.json", {"paths": {"/api/v1/events/{event_id}/messages": {"post": {}},
                                                  "/health": {"get": {}}}})
    assert VerificationEngine._align_routes(app, descriptors, running) == 2
    moved = descriptors[0]._pyspector_route
    assert moved.path == "/api/v1/events/{event_id}/messages" and moved is descriptors[1]._pyspector_route
    assert moved.extras["static_path"] == "/events/{event_id}/messages" and moved.extras["path_from"] == "openapi"
    assert descriptors[2]._pyspector_route is served and app.routes[0].path == moved.path


def test_no_document_or_another_framework_leaves_the_routes_alone():
    route = _route("/events/{event_id}/messages")
    descriptors = [SimpleNamespace(_pyspector_route=route)]
    silent = Serving("/elsewhere.json", {})
    app = SimpleNamespace(framework="fastapi", health_path="/", routes=[route])
    assert VerificationEngine._align_routes(app, descriptors, silent) == 0
    assert descriptors[0]._pyspector_route is route and silent.asked == ["/openapi.json"]
    flask = SimpleNamespace(framework="flask", health_path="/", routes=[route])
    asked = Serving("/openapi.json", {"paths": {"/api/events/{x}/messages": {"post": {}}}})
    assert VerificationEngine._align_routes(flask, descriptors, asked) == 0 and asked.asked == []
