"""Can the attacker-controlled input carry a payload at all?  (checked before any attempt is spent)

The framework validates some inputs before the handler runs.  A finding whose only tainted inputs are such
carriers can never be reproduced over HTTP, whatever the payload:

* an input the framework types as a non-text scalar (FastAPI ``bool``/``int``/``float``/``UUID``/``date``...
  annotations, Flask ``<int:x>``/``<float:x>``/``<uuid:x>`` converters, ``Literal[...]``): anything else is
  refused with 404/422 before the handler;
* a path-traversal, file-operation, open-redirect or SSRF payload (it needs ``/``) in a path parameter that matches
  ONE segment
  (``{x}``, ``<x>``, ``<str:x>``): a ``/`` - encoded or not - never matches it.  ``{x:path}``, ``<path:x>`` and
  regex converters that accept ``/`` can carry it.

Such findings are reported ``skipped`` with the reason (no request, no Docker time, no budget), which is also
what run evidence showed for them: every attempt answered 404 or 422 and none reached the sink.
"""
from __future__ import annotations

import re
from typing import Any, Optional

#: Annotations (last dotted part, lower-cased) a framework parses into a non-text scalar.
_SCALARS = frozenset({"bool", "int", "float", "decimal", "complex", "uuid", "uuid1", "uuid4", "uuid5", "date",
                      "datetime", "time", "timedelta", "positiveint", "negativeint", "nonnegativeint",
                      "nonpositiveint", "positivefloat", "negativefloat", "strictint", "strictbool",
                      "strictfloat", "pastdate", "futuredate", "awaredatetime", "naivedatetime"})
#: Families whose payloads always contain ``/``: paths, and URLs (``//host``, ``http://host``) for redirects and SSRF.
_SLASH_FAMILIES = frozenset({"path-traversal", "file-operation", "symlink", "cookie-file", "open-redirect", "ssrf"})


def scalar_type(hint: Optional[str]) -> Optional[str]:
    """The non-text scalar ``hint`` denotes (``Optional[int]`` -> ``int``), or ``None`` for text/unknown."""
    text = (hint or "").strip()
    if not text:
        return None
    text = re.sub(r"^(typing\.)?(Optional|Annotated)\[(.*)\]$", r"\3", text).split(",")[0].strip()
    if text.startswith(("Literal[", "typing.Literal[")):
        return "Literal"
    if text.startswith(("conint(", "confloat(", "condecimal(", "condate(")):
        return text.split("(")[0]
    if "|" in text:
        parts = [p.strip() for p in text.split("|") if p.strip() not in ("None", "")]
        if len(parts) != 1:
            return None
        text = parts[0]
    base = text.split(".")[-1].lower()
    return base if base in _SCALARS else None


def _path_token(route_path: str, name: str) -> Optional[str]:
    """The converter of path parameter ``name`` in ``route_path`` ("" for a plain segment), or ``None``."""
    for m in re.finditer(r"<(?:([^<>:]+):)?([^<>:]+)>", route_path):           # Flask / Django
        if m.group(2) == name:
            return (m.group(1) or "").strip()
    for m in re.finditer(r"\{([A-Za-z_][\w]*)(?::([^{}]*))?\}", route_path):    # FastAPI / Starlette / aiohttp
        if m.group(1) == name:
            return (m.group(2) or "").strip()
    return None


def _segment_only(converter: str) -> bool:
    """True when a path converter matches one segment only (cannot carry ``/``)."""
    conv = converter.lower()
    if conv in ("path",) or ".*" in conv or ".+" in conv or "/" in conv:
        return False
    return True


def carrier_refusal(route: Any, descriptor: Any) -> Optional[str]:
    """Why no tainted input of ``descriptor`` can carry a payload through ``route`` (``None``: at least one can,
    or nothing is known about them)."""
    tainted = [s for s in getattr(descriptor, "required_inputs", []) or [] if getattr(s, "role", "") == "tainted"]
    if not tainted:
        return None
    family = getattr(descriptor, "family", "") or ""
    path = getattr(route, "path", "") or ""
    reasons = []
    for spec in tainted:
        param = route.input(spec.name, spec.location) if hasattr(route, "input") else None
        if param is None and hasattr(route, "input"):
            param = route.input(spec.name)
        location = (param.location if param is not None else spec.location) or ""
        converter = _path_token(path, spec.name) if location == "path" else None
        hint = (param.type_hint if param is not None else None) or spec.type_hint
        scalar = scalar_type(hint) or (scalar_type(converter) if converter else None)
        if scalar:
            reasons.append("%s %r is parsed as %s by the framework" % (location or "input", spec.name, scalar))
        elif location == "path" and family in _SLASH_FAMILIES and converter is not None and _segment_only(converter):
            reasons.append("path parameter %r matches one segment: a '/' never reaches the handler" % spec.name)
        else:
            return None
    return "the tainted input cannot carry a payload: " + "; ".join(reasons)


def single_segment_path_input(route: Any, descriptor: Any) -> bool:
    """Whether a tainted input of ``descriptor`` reaches the handler through a path parameter of ``route`` that matches
    one segment: a payload for it must not contain ``/``, which never matches it (the request answers 404)."""
    path = getattr(route, "path", "") or ""
    for spec in getattr(descriptor, "required_inputs", []) or []:
        if getattr(spec, "role", "") != "tainted":
            continue
        param = route.input(spec.name, spec.location) if hasattr(route, "input") else None
        location = (param.location if param is not None else spec.location) or ""
        converter = _path_token(path, spec.name) if location == "path" else None
        if converter is not None and _segment_only(converter):
            return True
    return False


__all__ = ["carrier_refusal", "scalar_type", "single_segment_path_input"]
