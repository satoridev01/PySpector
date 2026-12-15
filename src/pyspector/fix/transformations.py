"""The kind of transformation a proven model-written fix made, named from a closed vocabulary.

A fix the AI fix lane wrote and proved, that no allowlisted operator reproduces, is learned as an inert guidance fix
recipe (:mod:`pyspector.evolve.anonymize`): its family, sink family, flow shape, framework and the *kind* of
transformation, never the change itself.  :func:`classify` reads that kind from the change's added and removed lines
(comment-only lines ignored) with one rule per kind proven model fixes of online runs showed; a change no rule
recognises yields ``None`` and no recipe.  The names are ``evolve.operator_ids.FIX_TRANSFORMATIONS``.

* command-injection
    ``shell-positional-argument``    a fixed shell script receives the value as a quoted positional parameter
                                     (``"$1"`` / ``"$@"``);
    ``argument-list-without-shell``  ``shell=True`` is gone from the changed lines: the command runs as an argument
                                     list;
    ``shell-quoted-argument``        ``shlex.quote`` quotes the value for the shell that still runs it.
* path-traversal ``resolved-path-confined-to-base``: ``realpath`` plus a ``commonpath`` or ``startswith`` check.
* sql-injection ``bound-query-parameters``: a query string with a ``?`` placeholder followed by a tuple of
  parameters.
* ssrf, with redirects not followed (``allow_redirects=False``, ``follow_redirects=False`` or a redirect handler)
    ``resolved-address-check``       ``getaddrinfo`` plus an address property check (``is_global``, ``is_private`` ...);
    ``destination-allowlist``        ``urlsplit`` / ``urlparse`` plus a ``hostname`` comparison.

:data:`DESCRIPTIONS` holds the fixed sentence the AI fix lane's prompt shows for each kind (code, never recipe data).

Pure functions; Python 3.9 compatible.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from pyspector.evolve import operator_ids as ids

_SHELL_TRUE = re.compile(r"\bshell\s*=\s*True\b")
_POSITIONAL = re.compile(r'"\$[1@]"')
_SHLEX_QUOTE = re.compile(r"\bshlex\.quote\s*\(")
_REALPATH = re.compile(r"\brealpath\s*\(")
_CONTAINMENT = re.compile(r"\bcommonpath\s*\(|\.startswith\s*\(")
_BOUND_QUERY = re.compile(r"""(?:"[^"\n]*\?[^"\n]*"|'[^'\n]*\?[^'\n]*')\s*,\s*\(""")
_NO_REDIRECTS = re.compile(r"\b(?:allow_redirects|follow_redirects)\s*=\s*False\b|\bredirect_request\b|"
                           r"\bHTTPRedirectHandler\b")
_GETADDRINFO = re.compile(r"\bgetaddrinfo\s*\(")
_ADDRESS_PROPERTY = re.compile(r"\.is_(?:global|private|loopback|link_local|reserved|multicast|unspecified)\b")
_URL_SPLIT = re.compile(r"\burl(?:split|parse)\s*\(")
_HOSTNAME = re.compile(r"\.hostname\b")

#: What the AI fix lane's prompt says about a kind of transformation.
DESCRIPTIONS: Dict[str, str] = {
    "argument-list-without-shell": "the command runs as an argument list without a shell (no shell=True), so the "
                                   "request value stays one argument",
    "shell-quoted-argument": "the request value is quoted for the shell with shlex.quote before the command runs",
    "shell-positional-argument": "a fixed shell script receives the request value as a quoted positional parameter "
                                 "(\"$1\"), never inside the script text",
    "resolved-path-confined-to-base": "the joined path is resolved with os.path.realpath and refused unless it stays "
                                      "below its base directory (os.path.commonpath, or a prefix check ending in "
                                      "os.sep)",
    "bound-query-parameters": "the request value is passed as a bound parameter of the query (a placeholder plus a "
                              "parameters argument) instead of being formatted into the SQL text",
    "destination-allowlist": "only destinations whose scheme, host and port match an explicit allowlist (the "
                             "configured upstream or a fixed set) are fetched, and redirects are not followed",
    "resolved-address-check": "the destination host is resolved and every resolved address is checked with ipaddress "
                              "properties (is_global, is_link_local ...) before the request, and redirects are not "
                              "followed unchecked",
}


def changed_lines(diff: str) -> Tuple[List[str], List[str]]:
    """``(added, removed)`` code lines of a unified diff, without their ``+``/``-`` and without comment-only lines."""
    added: List[str] = []
    removed: List[str] = []
    for line in diff.splitlines():
        if line.startswith(("+++", "---")) or line[:1] not in ("+", "-"):
            continue
        text = line[1:]
        if text.strip().startswith("#"):
            continue
        (added if line[0] == "+" else removed).append(text)
    return added, removed


def classify(family: Optional[str], diff: str) -> Optional[str]:
    """The kind of transformation of a proven change of a ``family`` finding (see the module docstring), or ``None``."""
    added_lines, removed_lines = changed_lines(diff or "")
    added, removed = "\n".join(added_lines), "\n".join(removed_lines)
    found: Optional[str] = None
    if family == "command-injection":
        if _POSITIONAL.search(added) and not _POSITIONAL.search(removed):
            found = "shell-positional-argument"
        elif _SHELL_TRUE.search(removed) and not _SHELL_TRUE.search(added):
            found = "argument-list-without-shell"
        elif _SHLEX_QUOTE.search(added) and not _SHLEX_QUOTE.search(removed):
            found = "shell-quoted-argument"
    elif family == "path-traversal":
        if _REALPATH.search(added) and _CONTAINMENT.search(added):
            found = "resolved-path-confined-to-base"
    elif family == "sql-injection":
        if _BOUND_QUERY.search(added) and not _BOUND_QUERY.search(removed):
            found = "bound-query-parameters"
    elif family == "ssrf" and _NO_REDIRECTS.search(added):
        if _GETADDRINFO.search(added) and _ADDRESS_PROPERTY.search(added):
            found = "resolved-address-check"
        elif _URL_SPLIT.search(added) and _HOSTNAME.search(added):
            found = "destination-allowlist"
    if found is None or family not in ids.FIX_TRANSFORMATION_CLASSES.get(found, ()):
        return None
    return found


def describe(transformation: Optional[str]) -> str:
    """The prompt sentence of a kind of transformation (empty for an unknown name)."""
    return DESCRIPTIONS.get(str(transformation), "")


__all__ = ["DESCRIPTIONS", "changed_lines", "classify", "describe"]
