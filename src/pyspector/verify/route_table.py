"""The routes a running application says it serves, used to correct statically resolved paths.

Static route resolution can miss a prefix the application adds at runtime: routers included in a loop
(``app.include_router(import_module(name).router, prefix="/api/v1")``), a prefix read from settings, a router
built by a factory.  Every request to such a route answers 404 and the finding is never exercised.  A FastAPI
application publishes its own route table in its OpenAPI document; when the statically resolved path is not in
it, the one served path that ends with it (segment-wise, path parameters compared by position, the route's
method served) is the route the application actually exposes.  Nothing is guessed: no candidate or several
candidates leave the route as it was.

Python 3.9 compatible.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from pyspector.verify.models import RequestSpec

_PARAM = re.compile(r"\{[^{}]+\}|<[^<>]+>")
_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


def _segments(path: str) -> List[str]:
    """Path segments with every parameter (``{id}``, ``{p:path}``, ``<int:id>``) reduced to ``{}``."""
    return [("{}" if _PARAM.fullmatch(part) else part) for part in path.strip("/").split("/") if part]


def openapi_paths(document: Any) -> Dict[str, Set[str]]:
    """``{path: {METHOD, ...}}`` of an OpenAPI document (empty when it is not one)."""
    paths = document.get("paths") if isinstance(document, dict) else None
    if not isinstance(paths, dict):
        return {}
    table: Dict[str, Set[str]] = {}
    for path, operations in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(operations, dict):
            continue
        table[path] = {m.upper() for m in operations if isinstance(m, str) and m.lower() in _METHODS}
    return table


def fetch_route_table(running: Any, urls: Iterable[str]) -> Optional[Dict[str, Set[str]]]:
    """The route table of the first OpenAPI document one of ``urls`` serves on the running app, else ``None``."""
    for url in dict.fromkeys(u for u in urls if isinstance(u, str) and u.startswith("/")):
        try:
            response = running.request(RequestSpec(method="GET", path=url))
        except Exception:  # noqa: BLE001 - the route table is an aid, never a requirement
            continue
        if getattr(response, "status", None) != 200:
            continue
        try:
            document = json.loads((getattr(response, "body", b"") or b"").decode("utf-8", "replace"))
        except ValueError:
            continue
        table = openapi_paths(document)
        if table:
            return table
    return None


def served_path(path: str, methods: Sequence[str], table: Dict[str, Set[str]]) -> Optional[str]:
    """The served path for a statically resolved ``path`` the app does not serve as such: the only route of
    ``table`` that ends with it and serves one of ``methods``.  ``None`` when the path is served already, or when
    no route or several routes match."""
    wanted = _segments(path)
    if not wanted:
        return None
    asked = {m.upper() for m in methods or []} or {"GET"}
    by_shape = {tuple(_segments(p)): p for p in table}
    if tuple(wanted) in by_shape:
        return None
    candidates = [p for shape, p in by_shape.items()
                  if len(shape) > len(wanted) and list(shape[-len(wanted):]) == wanted and asked & table[p]]
    return candidates[0] if len(candidates) == 1 else None


__all__ = ["fetch_route_table", "openapi_paths", "served_path"]
