"""Semantic validation of recipe parameters (run after the JSON-schema shape check).

A recipe is DATA selecting an operator and its parameters; the schema only proves the *shape*.  Several
parameters, however, decide what stays reachable after the fix: a pickle class allowlist that names
``os.system`` still lets the payload run code, an SSRF/redirect host allowlist of ``.com`` allows the whole
internet, an import allowlist of ``subprocess`` re-opens the hole.  These validators reject such values
whoever supplied them (a recipe never widens what a fix permits beyond a public, harmless set).

Python 3.9 compatible; pure functions.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, List, Optional

#: Top-level modules whose members must never be on a class/module allowlist.
DANGEROUS_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib", "runpy", "pickle", "_pickle",
    "cpickle", "marshal", "shelve", "dill", "cloudpickle", "shutil", "socket", "sys", "ctypes", "pty", "commands",
    "popen2", "code", "codeop", "types", "imp", "pkgutil", "zipimport", "multiprocessing", "threading", "signal",
    "tempfile", "pathlib", "io", "inspect", "gc", "operator", "functools", "asyncio", "webbrowser", "smtplib",
    "ftplib", "telnetlib", "http", "urllib", "requests", "yaml", "jsonpickle", "pdb", "timeit", "platform",
})
#: Narrower set for MODULE allowlists (importing a module by name is harmless unless the module itself runs code
#: or reaches the system).
DANGEROUS_IMPORTS = frozenset({
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "importlib", "runpy", "pickle", "_pickle",
    "marshal", "shutil", "socket", "sys", "ctypes", "pty", "commands", "popen2", "code", "codeop", "imp",
    "pkgutil", "zipimport", "multiprocessing", "pdb", "webbrowser", "dill", "cloudpickle", "shelve",
})
DANGEROUS_NAMES = frozenset({
    "system", "popen", "exec", "eval", "compile", "execfile", "getattr", "setattr", "delattr", "open", "input",
    "__import__", "import_module", "loads", "load", "run", "call", "check_call", "check_output", "spawn",
    "reduce", "fork", "remove", "unlink", "rmtree", "load_module",
})
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "mil", "nom", "gob"})
_INTERNAL_SUFFIXES = ("internal", "local", "localhost", "lan", "intranet", "corp", "home", "localdomain", "arpa")


def class_problem(entry: str) -> Optional[str]:
    """Why ``entry`` (``package.module.Class``) must not be allow-listed for unpickling, or ``None``."""
    parts = entry.split(".")
    if len(parts) < 2 or not all(_IDENT.match(p) for p in parts):
        return "%r is not a dotted package.module.Class name" % entry
    if parts[0].lower() in DANGEROUS_MODULES:
        return "%r is in a module that can run code or reach the system (%s)" % (entry, parts[0])
    last = parts[-1]
    if last in DANGEROUS_NAMES or (last.startswith("__") and last.endswith("__")):
        return "%r names a callable that runs code or is a dunder" % entry
    return None


def module_problem(entry: str) -> Optional[str]:
    """Why ``entry`` must not be an importable module/plugin name on an import allowlist, or ``None``."""
    if "/" in entry or "\\" in entry or entry.startswith(".") or entry.endswith("."):
        return None if re.match(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*$", entry) and ".." not in entry else \
            "%r is not a plain module or plugin name" % entry
    head = entry.split(".")[0].lower()
    if head in DANGEROUS_IMPORTS:
        return "%r can run code or reach the system and must not be importable by request data" % entry
    return None


def host_problem(entry: str, *, allow_private: bool = False, loopback_with_port: bool = True) -> Optional[str]:
    """Why ``entry`` (``host``, ``host:port`` or ``.suffix``) is not an acceptable allowlist entry, or ``None``."""
    text = entry.lower()
    if not text or text != text.strip() or text in ("*", "."):
        return "%r is not a host name" % entry
    suffix = text.startswith(".")
    body = text[1:] if suffix else text
    host, _, port = body.partition(":")
    if port and not (port.isdigit() and 0 < int(port) < 65536):
        return "%r has an invalid port" % entry
    if not host:
        return "%r is not a host name" % entry
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    # a loopback service the application itself talks to is a legitimate, narrow entry - but only with a port
    loopback_ok = loopback_with_port and bool(port)
    if ip is not None:
        if suffix:
            return "%r: an IP address cannot be a suffix" % entry
        if not allow_private and (not ip.is_global or ip.is_multicast) and not (ip.is_loopback and loopback_ok):
            return "%r is not a public address" % entry
        return None
    labels = host.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return "%r is not a valid host name" % entry
    if host == "localhost" and not suffix and loopback_ok:
        return None
    if labels[-1] in _INTERNAL_SUFFIXES and not allow_private:
        return "%r is an internal/private name" % entry
    if len(labels) == 1:
        return "%r is a single label (a TLD or an intranet name): the allowlist would be too broad" % entry
    if suffix and (len(labels) == 1 or (len(labels) == 2 and labels[0] in _SECOND_LEVEL and len(labels[1]) == 2)):
        return "%r is a public suffix: the allowlist would cover unrelated sites" % entry
    return None


def problems(values: Iterable[str], check) -> List[str]:
    return [p for p in (check(str(v)) for v in values) if p]
