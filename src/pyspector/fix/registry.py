"""Allowlisted registry of fix operators.

Purpose
    The single place that turns an operator *id* (as named in a recipe or a CLI flag) into compiled
    code.  Only operators discovered under ``pyspector.fix.operators`` (one module each, exposing a
    module-level ``OPERATOR``) exist; nothing can be registered from data at runtime.

Invariants
    * Discovery uses :func:`pkgutil.iter_modules`; adding an operator never edits this file.  Modules
      whose name starts with ``_`` and ``base`` are skipped.
    * Every operator id is unique, kebab-case and every module's ``OPERATOR`` is a :class:`FixOperator`.
    * Order is deterministic: ``(priority, id)``; ``for_family`` returns operators in that order.
    * ``validate_params`` rejects unknown operators, unknown parameters, wrong types, out-of-range
      values and missing required ones, and returns the parameters with defaults filled in.  Recipes
      can therefore select and parameterise operators but never inject code.
"""
from __future__ import annotations

import importlib
import pkgutil
import re
import threading
from types import ModuleType
from typing import Any, Dict, Iterable, List, Optional

from pyspector.fix.operators.base import FixOperator

#: Causal families no deterministic operator rewrites: their fixes come from the AI lane alone (the engine answers
#: ``NoSafeFix`` and the lane proposes a fix that the same proof checks).  A regular expression's catastrophic
#: backtracking has no general rewrite that keeps what the pattern accepts; a query field's type (a string, an
#: ``ObjectId``, a number) is the application's to state before it reaches a NoSQL filter; a JWT's key and algorithm
#: are the application's configuration, which no operator can know; an archive's safe extraction depends on the
#: Python version (tarfile's filter argument) and on what the application keeps of each member.  The origins a response
#: may grant with credentials are the application's trusted sites, which only its configuration names (granting none,
#: or only its own origin, would break the cross-origin client it serves); the stored name and served type that keep an
#: upload usable (which extensions, which directory, inline or as a download) are the application's choice.
AI_FIX_FAMILIES = ("redos", "nosql-injection", "jwt-forgery", "zip-slip", "cross-origin-access",
                   "unrestricted-upload")


class RegistryError(Exception):
    """The registry is inconsistent (duplicate id, bad operator module...)."""


class UnknownOperator(RegistryError, KeyError):
    """The operator id is not in the allowlist."""

    def __str__(self) -> str:  # KeyError would repr() the message
        return Exception.__str__(self)


class ParamError(RegistryError, ValueError):
    """Parameters do not satisfy the operator's ``param_schema``."""


_ID_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_SKIP = ("base",)


def _check_value(schema: Dict[str, Any], value: Any, path: str) -> Any:
    """Validate ``value`` against ``schema`` (JSON-schema dialect); return the normalised value."""
    kind = schema.get("type")
    if kind == "boolean":
        if not isinstance(value, bool):
            raise ParamError("%s must be a boolean" % path)
    elif kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ParamError("%s must be an integer" % path)
    elif kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ParamError("%s must be a number" % path)
    elif kind == "string":
        if not isinstance(value, str):
            raise ParamError("%s must be a string" % path)
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise ParamError("%s is shorter than %d" % (path, schema["minLength"]))
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise ParamError("%s is longer than %d" % (path, schema["maxLength"]))
    elif kind == "array":
        if not isinstance(value, (list, tuple)):
            raise ParamError("%s must be an array" % path)
        item_schema = schema.get("items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ParamError("%s has more than %d items" % (path, schema["maxItems"]))
        if item_schema:
            return [_check_value(item_schema, v, "%s[%d]" % (path, i)) for i, v in enumerate(value)]
        return list(value)
    elif kind == "object":
        if not isinstance(value, dict):
            raise ParamError("%s must be an object" % path)
        return _check_object(schema, value, path)
    elif kind is not None:
        raise ParamError("%s: unsupported schema type %r" % (path, kind))
    if "enum" in schema and value not in schema["enum"]:
        raise ParamError("%s must be one of %s" % (path, ", ".join(repr(e) for e in schema["enum"])))
    if kind in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            raise ParamError("%s must be >= %s" % (path, schema["minimum"]))
        if "maximum" in schema and value > schema["maximum"]:
            raise ParamError("%s must be <= %s" % (path, schema["maximum"]))
    return value


def _check_object(schema: Dict[str, Any], value: Dict[str, Any], path: str) -> Dict[str, Any]:
    props: Dict[str, Any] = schema.get("properties", {})
    out: Dict[str, Any] = {}
    for key in value:
        if not isinstance(key, str):
            raise ParamError("%s has a non-string key" % path)
        if key not in props and schema.get("additionalProperties", True) is False:
            raise ParamError("unknown parameter %r%s" % (key, "" if path == "params" else " in " + path))
    for key, sub in props.items():
        if key in value:
            out[key] = _check_value(sub, value[key], "%s.%s" % (path, key) if path != "params" else key)
        elif "default" in sub:
            out[key] = sub["default"]
    for key in schema.get("required", ()):
        if key not in value:
            raise ParamError("missing required parameter %r" % key)
    if schema.get("additionalProperties", True) is not False:
        for key, v in value.items():
            if key not in props:
                out[key] = v
    return out


class Registry:
    """An immutable mapping of operator id -> operator, built from operators or a package."""

    def __init__(self, operators: Iterable[FixOperator]) -> None:
        by_id: Dict[str, FixOperator] = {}
        for op in operators:
            if not isinstance(op, FixOperator):
                raise RegistryError("%r is not a FixOperator" % (op,))
            if not _ID_RE.match(op.id or ""):
                raise RegistryError("invalid operator id %r (must be kebab-case)" % (op.id,))
            if op.id in by_id:
                raise RegistryError("duplicate operator id %r" % op.id)
            if not op.families:
                raise RegistryError("operator %r declares no families" % op.id)
            by_id[op.id] = op
        self._ops = dict(sorted(by_id.items(), key=lambda kv: (kv[1].priority, kv[0])))

    @classmethod
    def from_package(cls, package: Any) -> "Registry":
        """Discover ``OPERATOR`` in every non-private module of ``package`` (a module or its name)."""
        pkg: ModuleType = importlib.import_module(package) if isinstance(package, str) else package
        found: List[FixOperator] = []
        for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda i: i.name):  # type: ignore[attr-defined]
            if info.name.startswith("_") or info.name in _SKIP:
                continue
            module = importlib.import_module("%s.%s" % (pkg.__name__, info.name))
            op = getattr(module, "OPERATOR", None)
            if op is None:
                raise RegistryError("operator module %s has no OPERATOR" % module.__name__)
            found.append(op)
        return cls(found)

    # -- queries -----------------------------------------------------------------------------
    def ids(self) -> List[str]:
        return list(self._ops)

    def get(self, operator_id: str) -> FixOperator:
        try:
            return self._ops[operator_id]
        except (KeyError, TypeError):
            raise UnknownOperator("unknown fix operator %r" % (operator_id,))

    def __contains__(self, operator_id: object) -> bool:
        return operator_id in self._ops

    def for_family(self, family: str) -> List[FixOperator]:
        return [op for op in self._ops.values() if family in op.families]

    def validate_params(self, operator_id: str, params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        op = self.get(operator_id)
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ParamError("params must be an object")
        schema = dict(op.param_schema)
        schema.setdefault("type", "object")
        return _check_object(schema, params, "params")


_DEFAULT: Optional[Registry] = None
_LOCK = threading.Lock()


def default_registry() -> Registry:
    """The registry of all operators shipped in ``pyspector.fix.operators`` (built once)."""
    global _DEFAULT
    with _LOCK:
        if _DEFAULT is None:
            _DEFAULT = Registry.from_package("pyspector.fix.operators")
        return _DEFAULT


def get(operator_id: str) -> FixOperator:
    return default_registry().get(operator_id)


def ids() -> List[str]:
    return default_registry().ids()


def for_family(family: str) -> List[FixOperator]:
    return default_registry().for_family(family)


def validate_params(operator_id: str, params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return default_registry().validate_params(operator_id, params)
