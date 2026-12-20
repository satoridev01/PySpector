"""Registry of framework adapters (auto-discovered).

Every sibling module that exposes a module-level ``ADAPTER`` (an instance of
:class:`~pyspector.verify.adapters.base.FrameworkAdapter`) is registered under ``ADAPTER.name``.
Adding a framework means adding one module; no registry file is edited.

Invariants: discovery imports only modules of this package (never repository code); a module that
fails to import is skipped and its error recorded in :func:`load_errors` instead of breaking the
other adapters; results are ordered by adapter name so detection ties are deterministic.

Python 3.9 compatible.
"""
from __future__ import annotations

import importlib
import pkgutil
from typing import Dict, List, Optional

from pyspector.verify.adapters.base import (  # noqa: F401  (re-exported API)
    AppModel,
    DbInfo,
    Detection,
    FrameworkAdapter,
    RouteSpec,
)

_NON_ADAPTER_MODULES = frozenset({"base", "detect", "common", "depinfer"})
_REGISTRY: Optional[Dict[str, FrameworkAdapter]] = None
_ERRORS: Dict[str, str] = {}


def _load() -> Dict[str, FrameworkAdapter]:
    global _REGISTRY
    if _REGISTRY is not None:
        return _REGISTRY
    found: Dict[str, FrameworkAdapter] = {}
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):  # type: ignore[name-defined]
        if info.name in _NON_ADAPTER_MODULES or info.name.startswith("_"):
            continue
        try:
            module = importlib.import_module("%s.%s" % (__name__, info.name))
        except Exception as exc:  # noqa: BLE001 - one broken adapter must not hide the others
            _ERRORS[info.name] = "%s: %s" % (type(exc).__name__, exc)
            continue
        adapter = getattr(module, "ADAPTER", None)
        if isinstance(adapter, FrameworkAdapter) and adapter.name:
            found[adapter.name] = adapter
    _REGISTRY = found
    return found


def all_adapters() -> List[FrameworkAdapter]:
    """Every registered adapter, ordered by name."""
    registry = _load()
    return [registry[name] for name in sorted(registry)]


def get_adapter(name: str) -> Optional[FrameworkAdapter]:
    """The adapter registered for ``name`` (framework aliases such as ``starlette`` are normalised)."""
    from pyspector.findings.model import FRAMEWORK_ALIASES

    key = (name or "").strip().lower()
    return _load().get(FRAMEWORK_ALIASES.get(key, key))


def load_errors() -> Dict[str, str]:
    """Import errors of adapter modules that could not be loaded (module name -> message)."""
    _load()
    return dict(_ERRORS)


def reload_adapters() -> None:
    """Forget the registry (tests that add modules call this)."""
    global _REGISTRY
    _REGISTRY = None
    _ERRORS.clear()
