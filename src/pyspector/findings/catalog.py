"""Rule catalog: per-rule family, sink family, classification and verifier.

The data lives in ``pyspector/rules/rule-catalog.toml`` (one ``[[entry]]`` per rule id and per taint-sink
``vulnerability_id`` of the built-in rule files).  This module loads it, answers lookups, checks that it
stays complete, and derives the *finding-level* classification.

Invariants:

* The catalog classification is the ceiling.  :func:`finding_classification` only ever moves a finding
  *down* (``causal`` -> ``unsupported-framework`` / ``static-only``, ``unsupported-framework`` ->
  ``static-only``); a ``static-only`` entry is never upgraded.
* A ``causal`` entry names a verifier from :data:`ALLOWED_VERIFIERS` (module names under
  ``pyspector.verify.families``) and its family belongs to ``CAUSAL_FAMILIES``.
* A ``static-only`` entry carries a documented ``reason``.
* :func:`classify` never raises: ids missing from the catalog are treated as ``static-only``.

Python 3.9 compatible.
"""
from __future__ import annotations

import functools
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

import toml

from pyspector.findings.model import (
    CAUSAL_FAMILIES,
    CLASSIFICATIONS,
    DRIVEN_SOURCE_KINDS,
    FRAMEWORK_ALIASES,
    SUPPORTED_FRAMEWORKS,
)

_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
DEFAULT_CATALOG_PATH = _RULES_DIR / "rule-catalog.toml"
RULE_FILES = ("built-in-rules.toml", "built-in-rules-ai.toml")

#: Family -> family verifier id (module name under ``pyspector.verify.families``).
FAMILY_VERIFIERS: Dict[str, str] = {
    "command-injection": "command",
    "code-injection": "code",
    "ssti": "ssti",
    "deserialization": "deserialization",
    "dynamic-import": "dynamic_import",
    "sql-injection": "sql",
    "orm-injection": "orm",
    "path-traversal": "path",
    "file-operation": "fileops",
    "symlink": "fileops",
    "cookie-file": "fileops",
    "ssrf": "ssrf",
    "open-redirect": "redirect",
    "xss": "xss",
    "log-injection": "log",
    "dynamic-attribute": "attribute",
    "unsafe-format": "fmt",
    "plaintext-password": "password",
    "xxe": "xxe",
    "redos": "redos",
    "nosql-injection": "nosql",
    "jwt-forgery": "jwt",
    "zip-slip": "zipslip",
    "cross-origin-access": "cors",
    "unrestricted-upload": "upload",
    "mass-assignment": "mass_assignment",
}

#: Every verifier id a causal catalog entry may name.
ALLOWED_VERIFIERS: Tuple[str, ...] = tuple(sorted(set(FAMILY_VERIFIERS.values())))

#: Families used by static-only entries (plus the causal families, which static-only entries may also
#: carry when the specific rule cannot claim runtime proof, e.g. a regex heuristic).
NON_CAUSAL_FAMILIES: Tuple[str, ...] = (
    "hardcoded-secret", "weak-crypto", "weak-random", "insecure-tls", "config-smell", "container-config",
    "ldap-injection", "xpath-injection", "xxe", "dos", "insecure-temp-file", "sandbox-escape",
    "serialization", "sensitive-file-access", "privilege-escalation", "race-condition", "info-disclosure",
    "header-injection", "file-upload", "cache-poisoning", "auth-weakness", "archive-extraction",
    "ai-prompt-injection", "ai-agent-tool", "ai-supply-chain", "ai-config",
)

#: Source kinds that are request-driven: attacker data arrives over HTTP, with a Socket.IO event the app serves, as
#: the arguments of an MCP tool, which the client that calls it chooses, or as the domain of an Odoo model's search,
#: which the signed-in user who searches over JSON-RPC chooses.
REQUEST_DRIVEN_SOURCE_KINDS: Tuple[str, ...] = tuple(DRIVEN_SOURCE_KINDS) + ("mcp", "odoo-rpc")
#: The sink families the Odoo adapter drives a search domain (source kind ``odoo-rpc``) to: a search of it as
#: superuser.  A finding of any other family with that source stays static-only.
ODOO_SINK_FAMILIES: Tuple[str, ...] = ("odoo-sudo-search",)

_UNCLASSIFIED_REASON = "rule id is not present in rule-catalog.toml"


class CatalogError(ValueError):
    """The catalog file is malformed."""


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    family: str
    sink_family: str
    classification: str
    verifier: Optional[str] = None
    reason: str = ""

    @property
    def is_causal(self) -> bool:
        return self.classification == "causal"


class FindingClassification(NamedTuple):
    """Finding-level result of :func:`finding_classification`."""

    classification: str
    reason: str
    verifier: Optional[str]


@dataclass
class CoverageReport:
    """Result of :func:`coverage_report`; ``ok`` is the acceptance criterion of the catalog test."""

    missing: List[str] = field(default_factory=list)            # rule/sink ids absent from the catalog
    unknown_verifier: List[str] = field(default_factory=list)   # causal entries with a bad/missing verifier
    missing_reason: List[str] = field(default_factory=list)     # non-causal entries without a reason
    invalid: List[str] = field(default_factory=list)            # bad classification / family mismatch
    extra: List[str] = field(default_factory=list)              # catalog ids no rule or sink refers to
    total_ids: int = 0

    @property
    def ok(self) -> bool:
        return not (self.missing or self.unknown_verifier or self.missing_reason or self.invalid)


# --------------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------------

def _parse_entries(data: dict, origin: str) -> Dict[str, CatalogEntry]:
    entries: Dict[str, CatalogEntry] = {}
    for raw in data.get("entry", []) or []:
        rid = str(raw.get("id", "")).strip()
        if not rid:
            raise CatalogError("%s: entry without id" % origin)
        if rid in entries:
            raise CatalogError("%s: duplicate entry %r" % (origin, rid))
        verifier = raw.get("verifier")
        entries[rid] = CatalogEntry(
            id=rid,
            family=str(raw.get("family", "")),
            sink_family=str(raw.get("sink_family", "")),
            classification=str(raw.get("classification", "")),
            verifier=str(verifier) if verifier else None,
            reason=str(raw.get("reason", "")),
        )
    return entries


@functools.lru_cache(maxsize=4)
def _load_cached(path: str) -> Dict[str, CatalogEntry]:
    try:
        data = toml.load(path)
    except (OSError, toml.TomlDecodeError) as exc:
        raise CatalogError("cannot read rule catalog %s: %s" % (path, exc))
    return _parse_entries(data, path)


def load_catalog(path: Optional[Path] = None) -> Dict[str, CatalogEntry]:
    """Return ``{id: CatalogEntry}`` (cached per path; treat the dict as read-only)."""
    return _load_cached(str(path or DEFAULT_CATALOG_PATH))


def get_entry(rule_id: str) -> Optional[CatalogEntry]:
    return load_catalog().get(rule_id)


def classify(rule_id: str) -> CatalogEntry:
    """Catalog entry for ``rule_id``; unknown ids yield a conservative ``static-only`` entry."""
    entry = load_catalog().get(rule_id)
    if entry is not None:
        return entry
    return CatalogEntry(
        id=rule_id, family="unclassified", sink_family="unknown",
        classification="static-only", verifier=None, reason=_UNCLASSIFIED_REASON,
    )


# --------------------------------------------------------------------------------------------
# Finding-level classification
# --------------------------------------------------------------------------------------------

def normalize_framework(framework: Optional[str]) -> Optional[str]:
    """Lower-case a framework name and resolve aliases (``starlette`` -> ``fastapi``)."""
    fw = (framework or "").strip().lower()
    if not fw:
        return None
    return FRAMEWORK_ALIASES.get(fw, fw)


def finding_classification(
    entry: CatalogEntry,
    source_kind: Optional[str],
    framework: Optional[str],
) -> FindingClassification:
    """Classification of one finding: the catalog value, only ever downgraded.

    * catalog ``static-only`` stays ``static-only``;
    * a missing or non-request-driven source (cli/env/file/network/unknown/None) -> ``static-only``;
    * a detected framework without an adapter -> ``unsupported-framework`` (an undetected framework is
      left to the adapter detection, which sees dependencies and imports);
    * ``verifier`` is only set while the result is ``causal``.
    """
    base = entry.classification if entry.classification in CLASSIFICATIONS else "static-only"
    if base == "static-only":
        return FindingClassification("static-only", entry.reason or _UNCLASSIFIED_REASON, None)
    kind = (source_kind or "").strip().lower()
    if not kind:
        return FindingClassification(
            "static-only", "no attacker-controlled source was identified for this finding", None)
    if kind not in REQUEST_DRIVEN_SOURCE_KINDS:
        return FindingClassification(
            "static-only",
            "source kind %r is not request-driven; there is no HTTP flow to exploit" % kind, None)
    if kind == "odoo-rpc" and entry.sink_family not in ODOO_SINK_FAMILIES:
        return FindingClassification(
            "static-only", "an Odoo search domain is driven only to a search of it as superuser", None)
    fw = normalize_framework(framework)
    if base == "unsupported-framework":
        return FindingClassification("unsupported-framework", entry.reason, None)
    if fw is not None and fw not in SUPPORTED_FRAMEWORKS:
        return FindingClassification(
            "unsupported-framework", "no verification adapter for framework %r" % fw, None)
    return FindingClassification("causal", entry.reason, entry.verifier)


# --------------------------------------------------------------------------------------------
# Completeness
# --------------------------------------------------------------------------------------------

def ruleset_ids(rule_files: Optional[Iterable[Path]] = None) -> List[str]:
    """Every rule id and every taint-sink ``vulnerability_id`` of the built-in rule files, ordered by
    first appearance, without duplicates."""
    paths = list(rule_files) if rule_files is not None else [_RULES_DIR / n for n in RULE_FILES]
    seen: Dict[str, None] = {}
    for path in paths:
        data = toml.load(str(path))
        for rule in data.get("rule", []) or []:
            seen.setdefault(str(rule["id"]), None)
        for sink in data.get("taint_sink", []) or []:
            vid = sink.get("vulnerability_id")
            if vid:
                seen.setdefault(str(vid), None)
    return list(seen)


def coverage_report(
    catalog: Optional[Dict[str, CatalogEntry]] = None,
    rule_files: Optional[Sequence[Path]] = None,
    allowed_verifiers: Optional[Sequence[str]] = None,
) -> CoverageReport:
    """Check the catalog against the rule files.

    ``missing`` lists ids without an entry; ``unknown_verifier`` lists causal entries whose verifier is
    not in the allowed list; ``missing_reason`` lists non-causal entries without a reason; ``invalid``
    lists entries with an unknown classification or a causal family/verifier mismatch.
    """
    cat = catalog if catalog is not None else load_catalog()
    allowed = tuple(allowed_verifiers) if allowed_verifiers is not None else ALLOWED_VERIFIERS
    ids = ruleset_ids(rule_files)
    report = CoverageReport(total_ids=len(ids))
    report.missing = [i for i in ids if i not in cat]
    known = set(ids)
    report.extra = sorted(i for i in cat if i not in known)
    for rid, entry in cat.items():
        if entry.classification not in CLASSIFICATIONS:
            report.invalid.append("%s: unknown classification %r" % (rid, entry.classification))
            continue
        if entry.classification == "causal":
            if entry.verifier not in allowed:
                report.unknown_verifier.append(rid)
            if entry.family not in CAUSAL_FAMILIES:
                report.invalid.append("%s: causal entry has non-causal family %r" % (rid, entry.family))
            elif FAMILY_VERIFIERS.get(entry.family) != entry.verifier:
                report.invalid.append("%s: verifier %r does not serve family %r" % (rid, entry.verifier, entry.family))
        else:
            if not entry.reason.strip():
                report.missing_reason.append(rid)
            if entry.verifier:
                report.invalid.append("%s: non-causal entry names verifier %r" % (rid, entry.verifier))
            if entry.family not in CAUSAL_FAMILIES and entry.family not in NON_CAUSAL_FAMILIES:
                report.invalid.append("%s: unknown family %r" % (rid, entry.family))
        if not entry.sink_family:
            report.invalid.append("%s: empty sink_family" % rid)
    return report
