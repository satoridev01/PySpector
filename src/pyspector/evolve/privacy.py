"""Privacy lint for recipes (and for arbitrary text).

Plan invariant: repository names, exact paths, private routes, payloads, credentials, responses,
canaries and customer code are *private run evidence*; they never enter a recipe or the public corpus.
This module is the deterministic, strict gate that enforces it.

Public API:

* :func:`lint_text` - pattern checks over free text (URLs, hosts, owner/repo pairs, paths, source
  locations, IPs, e-mails, credentials and high-entropy secrets, canaries, concrete payloads,
  response/body transcripts, customer identifiers, quoted string literals);
* :func:`lint_recipe` - the same checks over every string of a recipe plus structural rules (forbidden
  keys; every free string must be a short lowercase vocabulary token; dotted identifiers only where a
  field is an API name);
* :func:`lint_corpus` - lints every recipe file below a corpus directory.

Invariants:

* Deterministic: same input, same ordered output; no network, no clock, no randomness.
* Strict: when in doubt a value is a violation (a false alarm costs a rename, a leak is permanent).
* A :class:`Violation` never contains the offending text - only its location, a code and a generic
  message - so lint output can itself be logged safely.
* ``id`` and ``gates.review_sha256`` (validated hex digests) are the only exempt values.

Python 3.9 compatible, standard library only.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Sequence, Tuple

__all__ = ["Violation", "lint_text", "lint_recipe", "lint_corpus", "VIOLATION_CODES", "shannon_entropy"]


@dataclass(frozen=True, order=True)
class Violation:
    """One privacy finding.  ``path`` is the JSON path (``applicability.class``) or ``<text>``."""

    path: str
    code: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"path": self.path, "code": self.code, "message": self.message}


# --------------------------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------------------------

_SRC_EXT = r"(?:py|pyi|pyw|js|mjs|cjs|ts|tsx|jsx|rb|php|go|java|rs|c|cc|cpp|h|hpp|cs|kt|swift|sh|toml|ya?ml|cfg|ini|conf|env|lock|pem|crt|sqlite3?|ipynb|properties|gradle|xml)"
_ALL_EXT = r"(?:%s|json|txt|md|html?|log|key|db|csv|sql)" % _SRC_EXT[3:-1]
_TLDS = r"(?:com|org|net|io|edu|gov|info|biz|xyz|cloud|dev|app|ai|co|me|us|uk|de|ru|cn)"
#: Unambiguous TLDs only (used for dotted API identifiers such as ``flask.app.route``).
_TLDS_STRICT = r"(?:com|org|net|edu|gov|info|biz|xyz|cloud)"

_RE_URL = re.compile(r"(?i)\b(?:https?|ftp|ssh|git|gopher|file|ws|wss|s3|jdbc|postgres(?:ql)?|mysql|mongodb|redis|amqp)://|\bwww\.[a-z0-9-]+\.")
_HOST_TAIL = r"(?:internal|local|corp|lan|intranet|localdomain)"
_RE_HOST = re.compile(r"(?i)\b(?:[a-z0-9][a-z0-9-]*\.)+(?:%s|%s)\b(?::\d+)?(?![\w(]|\.\w)" % (_TLDS, _HOST_TAIL))
_RE_HOST_STRICT = re.compile(r"(?i)\b(?:[a-z0-9][a-z0-9-]*\.)+(?:%s)\b(?::\d+)?(?![\w(]|\.\w)" % _TLDS_STRICT)
_RE_PATH_WIN = re.compile(r"(?:\b[A-Za-z]:[\\/]|\\\\[\w.-]+\\)[^\s'\"]*|[\w.-]+(?:\\[\w.\-]+)+\\?")
_RE_PATH_ABS = re.compile(r"(?<![\w.\-@:/])(?:~)?/(?:[\w.\-@+~%{}<>:*]+/?)*")
_RE_PATH_REL = re.compile(r"(?<![\w.\-/])(?:\.{1,2}/)+[\w.\-@+/]*|(?<![\w.\-/@:])[\w.\-@+]+(?:/[\w.\-@+]+){2,}")
_RE_OWNER_REPO = re.compile(r"(?<![\w.\-/@:])[A-Za-z0-9][\w.\-]*/[A-Za-z0-9][\w.\-]*(?![\w/])")
_RE_FILE = re.compile(r"(?<![\w.\-])[\w\-]+(?:\.[\w\-]+)*\.%s\b(?!\()" % _ALL_EXT, re.IGNORECASE)
_RE_FILE_STRICT = re.compile(r"(?<![\w.\-])[\w\-]+(?:\.[\w\-]+)*\.%s\b(?!\()" % _SRC_EXT, re.IGNORECASE)
_RE_LOCATION = re.compile(r"(?i)\.%s\s*[:(]\s*\d+|\bline\s+\d+\b|:\d+:\d+\b" % _SRC_EXT)
_RE_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
_RE_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_RE_EMAIL = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")

_CREDENTIAL_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{8,}\b"),
    re.compile(r"\b(?:sk|pk|rk)[_-](?:live|test|proj|ant)?[_-]?[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b|\bpypi-[A-Za-z0-9_\-]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{4,}"),
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE|PGP)[A-Z ]*-----"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{8,}"),
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/]{8,}={0,2}(?![\w-])"),
    re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|authorization|credential)s?\s*[:=]\s*\S+"),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
)

_RE_CANARY = re.compile(
    r"(?i)\bpys[0-9a-f]{8,}|\bjss[-_]?canary[-_][\w\-]+|\bcanary[-_ :=#]+[0-9a-f]{8,}\b|\b18ebf[0-9a-f]{6,}\b"
)

_PAYLOAD_PATTERNS = (
    re.compile(r"\$\(|`|&&|\|\||;\s*\w|\|\s*\w"),                                   # shell metacharacters
    re.compile(r"\.\.[/\\]|%2e%2e|%2f|%5c|%00|\\x00"),                              # traversal / encoding
    re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|\bdrop\s+table\b|\bsleep\s*\(|\bselect\b[^;]*\bfrom\b|--\s"),
    re.compile(r"(?i)<\s*(?:script|img|svg|iframe|body|a\s)|\bon(?:error|load|click|mouseover)\s*=|javascript:"),
    re.compile(r"\{\{.*\}\}|\{%.*%\}|\$\{.*\}|#\{.*\}"),                            # template injection
    re.compile(r"__(?:import|class|reduce|globals|subclasses|builtins|bases|mro)__"),
    re.compile(r"\b(?:eval|exec|compile|__import__)\s*\("),
    re.compile(r"(?i)%0d%0a|\\r\\n|[\r\n]"),                                         # CRLF
    re.compile(r"(?i)/etc/(?:passwd|shadow|hosts)|/proc/self|169\.254\.169\.254|\bgopher:|\bjndi:|!!python/|\brO0AB"),
    re.compile(r"\b\d{2,}\s*\*\s*\d{2,}\b"),                                         # arithmetic oracle expressions
)
_PAYLOAD_WORDS = frozenset(
    "ls cat id whoami uname pwd sleep curl wget nc ncat bash sh zsh cmd powershell rm echo ping touch env printenv "
    "chmod chown nslookup dig tee python perl ruby php".split()
)

_RE_RESPONSE = (
    re.compile(r"\bHTTP/\d(?:\.\d)?\s+\d{3}\b"),
    re.compile(r"(?im)^\s*(?:content-type|content-length|set-cookie|cookie|authorization|host|location|user-agent|x-[\w-]+)\s*:"),
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"\buid=\d+|root:[x*]:0:0"),
    re.compile(r"(?is)^\s*[\[{].*:.*[\]}]\s*$|<!doctype|<html|<body"),
)

_RE_UUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_RE_CUSTOMER = (
    re.compile(r"(?i)\b(?:cust|customer|acct|account|tenant|org|client|workspace)[-_ :=#]*(?:id[-_ :=#]*)?[A-Za-z]*\d{3,}\b"),
    re.compile(r"(?i)\b(?:cus|acct|sub|pi|ch|in|org|usr)_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\b\d{9,}\b"),
)
_RE_QUOTED = re.compile(r"\"([^\"\n]{4,})\"|'([^'\n]{4,})'")
_RE_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,63}$")
_RE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,7}$")
_RE_HEX_ID = re.compile(r"^[0-9a-f]{16}$")
_RE_HEX_SHA = re.compile(r"^[0-9a-f]{64}$")
_RE_RULE_ID = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
_RE_SECRET_TOKEN = re.compile(r"[A-Za-z0-9+/_=\-]{20,}")

#: Quoted literals tolerated inside free text (language keywords / generic words).
LITERAL_ALLOWLIST = frozenset(
    "get post put patch delete head options return receiver self cls none true false list dict tuple set str int "
    "bytes float bool text json form query path header body native strict lenient safe argv".split()
)
#: Literal string values tolerated in a recipe outside vocabulary tokens.
RECIPE_LITERAL_ALLOWLIST = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ShellSanitized", "HtmlSanitized", "SqlSanitized"})

#: Exact key names that are private data by definition.
FORBIDDEN_KEYS = frozenset(
    "repo repository repositories commit revision sha file filename filepath path paths route routes url uri payload "
    "canary credential credentials password passwd token secret apikey api_key response body poc command cmd before "
    "after diff snippet email customer owner host hostname ip endpoint request headers cookie cookies".split()
)
#: Words that make any non-schema key suspicious (``repo_name``, ``customer_id`` ...).
FORBIDDEN_WORDS = frozenset(
    "repo repository commit revision filename filepath route url uri payload canary credential credentials password "
    "passwd token secret apikey response poc snippet email customer".split()
)
#: Keys defined by the recipe schema (their *names* are public vocabulary).
KNOWN_KEYS = frozenset(
    """schema_version kind id applicability maturity gates stats evidence quarantine preconditions negative_constraints
    operators payload_family oracle_family controls operator params proof capability predicates class sink_family
    source_kind entry_shape flow_shape framework peer_reviewed review_sha256 positive_fixtures negative_fixtures
    holdout_passed matched attempted timed_out independent_shapes regressions false_matches sink_reached
    oracle_verified accelerated fix_materialized fix_proven detected duration_s docker_minutes rejected events
    positive_passes negative_passes holdout_positive_passes independent_repositories reasons type callee call_shape
    argument_index argument_keyword receiver triggers_on rule_id transforms_to from_argument to guard_kind module
    transformation""".split()
)

#: Longest string any recipe field may hold (characters); longer values are a violation without scanning.
MAX_RECIPE_STRING = 512

VIOLATION_CODES = (
    "forbidden-key", "url", "hostname", "repository", "absolute-path", "relative-path", "route-path", "file-path",
    "source-location", "ip-address", "email", "credential", "high-entropy-string", "canary", "payload", "response",
    "customer-id", "string-literal", "private-term", "unparseable",
)

_FS_ROOTS = frozenset("etc usr var home tmp opt proc srv mnt root bin sbin lib dev sys app src users private".split())
_GENERIC = {
    "url": "contains a URL",
    "hostname": "contains a host name",
    "repository": "contains an owner/repository pair",
    "absolute-path": "contains an absolute filesystem path",
    "relative-path": "contains a relative filesystem path",
    "route-path": "contains a route path",
    "file-path": "contains a file name",
    "source-location": "contains a source location",
    "ip-address": "contains an IP address",
    "email": "contains an e-mail address",
    "credential": "contains credential material",
    "high-entropy-string": "contains a high-entropy secret-like string",
    "canary": "contains a canary token",
    "payload": "contains a concrete payload",
    "response": "contains a response or request transcript",
    "customer-id": "contains a customer-style identifier",
    "string-literal": "contains a string literal outside the allowlist",
    "private-term": "contains a private run term",
    "forbidden-key": "uses a forbidden key",
    "unparseable": "is not parseable JSON",
}


# --------------------------------------------------------------------------------------------
# Pattern checks
# --------------------------------------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0.0 for an empty string)."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log(c / n, 2) for c in counts.values())


def _looks_like_secret(token: str) -> bool:
    if len(token) < 20:
        return False
    has_digit = any(c.isdigit() for c in token)
    has_alpha = any(c.isalpha() for c in token)
    if re.fullmatch(r"[0-9a-fA-F]{32,}", token):
        return True
    if not (has_digit and has_alpha):
        return False
    return shannon_entropy(token) >= 3.3


def _ip_hits(text: str) -> bool:
    for m in _RE_IPV4.finditer(text):
        try:
            ipaddress.IPv4Address(m.group(0))
            return True
        except ValueError:
            continue
    for m in _RE_IPV6.finditer(text):
        cand = m.group(0)
        if cand.count(":") < 2:
            continue
        try:
            ipaddress.IPv6Address(cand)
            return True
        except ValueError:
            continue
    return False


def _path_codes(text: str, *, strict_ext: bool) -> List[str]:
    codes: List[str] = []
    if _RE_PATH_WIN.search(text):
        codes.append("absolute-path")
    for m in _RE_PATH_ABS.finditer(text):
        found = m.group(0)
        if len(found.rstrip("/")) <= 1 and found.strip("~/") == "":
            continue
        first = found.lstrip("~/").split("/", 1)[0]
        has_ext = re.search(r"\.[A-Za-z0-9]{1,6}$", found.rstrip("/")) is not None
        if has_ext or first.lower() in _FS_ROOTS or found.startswith("~"):
            codes.append("absolute-path")
        else:
            codes.append("route-path")
    if _RE_PATH_REL.search(text):
        codes.append("relative-path")
    ext_pat = _RE_FILE_STRICT if strict_ext else _RE_FILE
    for m in _RE_OWNER_REPO.finditer(text):
        pair = m.group(0)
        if ext_pat.fullmatch(pair.split("/")[-1]) or re.search(r"\.%s$" % _ALL_EXT, pair, re.IGNORECASE):
            codes.append("relative-path")
        else:
            codes.append("repository")
    return codes


def _text_codes(text: str, *, literals: bool, strict_ext: bool = False) -> List[str]:
    codes: List[str] = []
    if _RE_URL.search(text):
        codes.append("url")
    if (_RE_HOST_STRICT if strict_ext else _RE_HOST).search(text):
        codes.append("hostname")
    codes.extend(_path_codes(text, strict_ext=strict_ext))
    if (_RE_FILE_STRICT if strict_ext else _RE_FILE).search(text):
        codes.append("file-path")
    if _RE_LOCATION.search(text):
        codes.append("source-location")
    if _ip_hits(text):
        codes.append("ip-address")
    if _RE_EMAIL.search(text):
        codes.append("email")
    if any(p.search(text) for p in _CREDENTIAL_PATTERNS):
        codes.append("credential")
    if any(_looks_like_secret(t) for t in _RE_SECRET_TOKEN.findall(text)):
        codes.append("high-entropy-string")
    if _RE_CANARY.search(text):
        codes.append("canary")
    if any(p.search(text) for p in _PAYLOAD_PATTERNS):
        codes.append("payload")
    if any(p.search(text) for p in _RE_RESPONSE):
        codes.append("response")
    if _RE_UUID.search(text) or any(p.search(text) for p in _RE_CUSTOMER):
        codes.append("customer-id")
    if literals:
        for m in _RE_QUOTED.finditer(text):
            inner = (m.group(1) or m.group(2) or "").strip()
            if inner.lower() not in LITERAL_ALLOWLIST:
                codes.append("string-literal")
                break
    return codes


def _violations(path: str, codes: Iterable[str]) -> List[Violation]:
    return [Violation(path, c, "value %s" % _GENERIC[c]) for c in sorted(set(codes))]


def _private_term_codes(text: str, terms: Sequence[str]) -> List[str]:
    low = text.lower()
    return ["private-term"] if any(t and t.lower() in low for t in terms) else []


def lint_text(text: str, *, path: str = "<text>", private_terms: Sequence[str] = ()) -> List[Violation]:
    """Pattern checks over free text, including quoted string literals beyond a small allowlist.

    ``private_terms`` are run-specific strings (repository names, canaries, payloads) that must not
    appear (case-insensitive substring)."""
    if not isinstance(text, str):
        raise TypeError("lint_text expects a string")
    codes = _text_codes(text, literals=True)
    codes += _private_term_codes(text, private_terms)
    return _violations(path, codes)


# --------------------------------------------------------------------------------------------
# Recipe lint
# --------------------------------------------------------------------------------------------

_EXEMPT_ID_PATHS = {"id": _RE_HEX_ID, "gates.review_sha256": _RE_HEX_SHA}
_IDENT_PATHS = ("capability.callee",)
_IDENT_PATTERN_PATHS = (re.compile(r"^predicates\.\d+\.module$"),)
_RULE_ID_PATHS = ("capability.rule_id",)


def _walk(value: Any, path: Tuple[str, ...]) -> Iterator[Tuple[Tuple[str, ...], Any, bool, Any]]:
    """Yield ``(path, item, is_key, node)``: keys yield ``(path+(key,), key, True, mapped value)``,
    scalars yield ``(path, scalar, False, scalar)``."""
    if isinstance(value, Mapping):
        for key in sorted(value, key=str):
            yield path + (str(key),), str(key), True, value[key]
            yield from _walk(value[key], path + (str(key),))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            yield from _walk(child, path + (str(index),))
    else:
        yield path, value, False, value


def _key_forbidden(path: Tuple[str, ...], key: str) -> bool:
    norm = key.strip().lower()
    if norm in FORBIDDEN_KEYS:
        return True
    in_params = "params" in path[:-1]
    if in_params or norm in KNOWN_KEYS:
        return False
    return any(word in FORBIDDEN_WORDS for word in re.split(r"[^a-z0-9]+", norm))


def _value_nonempty(value: Any) -> bool:
    return not (value is None or (isinstance(value, (str, list, tuple, dict)) and len(value) == 0))


def lint_recipe(recipe: Mapping[str, Any], *, private_terms: Sequence[str] = ()) -> List[Violation]:
    """Privacy lint of a whole recipe (any schema version).  An empty list means clean."""
    if not isinstance(recipe, Mapping):
        raise TypeError("lint_recipe expects a mapping")
    out: List[Violation] = []
    for path, value, is_key, node in _walk(recipe, ()):
        dotted = ".".join(path)
        if is_key:
            if _key_forbidden(path, str(value)) and _value_nonempty(node):
                out.append(Violation(dotted, "forbidden-key", _GENERIC["forbidden-key"]))
            if private_terms:
                out.extend(_violations(dotted, _private_term_codes(str(value), private_terms)))
            continue
        if not isinstance(value, str):
            continue
        exempt = _EXEMPT_ID_PATHS.get(dotted)
        if exempt is not None:
            if not exempt.match(value):
                out.append(Violation(dotted, "high-entropy-string", _GENERIC["high-entropy-string"]))
            continue
        if dotted in _RULE_ID_PATHS:
            if not _RE_RULE_ID.match(value):
                out.append(Violation(dotted, "string-literal", _GENERIC["string-literal"]))
            continue
        if len(value) > MAX_RECIPE_STRING:
            # no legitimate recipe value is this long; and the scanners below are quadratic on long tokens
            out.append(Violation(dotted, "string-literal", _GENERIC["string-literal"]))
            continue
        is_ident = dotted in _IDENT_PATHS or any(p.match(dotted) for p in _IDENT_PATTERN_PATHS)
        codes = _text_codes(value, literals=False, strict_ext=is_ident)
        codes += _private_term_codes(value, private_terms)
        if is_ident:
            if not _RE_IDENT.match(value):
                codes.append("string-literal")
        elif value not in RECIPE_LITERAL_ALLOWLIST and not _RE_TOKEN.match(value):
            codes.append("string-literal")
        if "params" in path and _RE_TOKEN.match(value) and value in _PAYLOAD_WORDS:
            codes.append("payload")
        out.extend(_violations(dotted, codes))
    return sorted(set(out))


# --------------------------------------------------------------------------------------------
# Corpus lint
# --------------------------------------------------------------------------------------------

def lint_corpus(directory: Any) -> Dict[str, List[Violation]]:
    """Lint every ``*.json`` recipe below ``directory`` (``manifest.json`` is checked by the corpus
    loader, not here).  Returns ``{posix-relative-path: violations}`` for files with findings only; a
    missing directory is an empty corpus."""
    root = Path(directory)
    result: Dict[str, List[Violation]] = {}
    if not root.is_dir():
        return result
    for file in sorted(root.rglob("*.json")):
        rel = file.relative_to(root).as_posix()
        if rel == "manifest.json":
            continue
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result[rel] = [Violation("<file>", "unparseable", _GENERIC["unparseable"])]
            continue
        if not isinstance(data, Mapping):
            result[rel] = [Violation("<file>", "unparseable", _GENERIC["unparseable"])]
            continue
        found = lint_recipe(data)
        if found:
            result[rel] = found
    return result
