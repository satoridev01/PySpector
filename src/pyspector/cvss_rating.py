"""PySpector's own CVSS 4.0 rating of the vulnerabilities it verifies, as JSSpector rates each class it reports.

A verified finding gets a CVSS 4.0 Base vector from what its verification proved:

* the exploit is an HTTP request to a route of the running application: ``AV:N``, ``AC:L``, ``AT:N`` (an MCP tool
  called over Streamable HTTP alike); a tool of an MCP server that speaks only stdio is reached only through the
  local client that starts it: ``AV:L``, ``AT:P``, ``PR:L``, ``UI:A``, which no class rates above Medium (JSSpector
  caps such findings at medium too);
* ``PR:L`` when that request needed the sandbox's signed-in ordinary user, else ``PR:N``;
* ``UI:A`` for the classes whose payload acts in a victim's browser (the victim has to follow the attacker's link),
  else ``UI:N``;
* the class's impact on the application (``VC/VI/VA``) and on the systems it reaches through it (``SC/SI/SA``),
  narrowed by what the proof showed (a file written rather than read, a file read rather than changed).

The severity is the one CVSS derives from that vector (``Critical``, ``High``, ``Medium`` or ``Low``).  A finding
carries the vector and that severity to Satori, whose security advisories require both and require them to agree.

Python 3.9 compatible.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

#: class -> (VC, VI, VA, SC, SI, SA, UI, the impact in words)
_IMPACT: Dict[str, Tuple[str, str, str, str, str, str, str, str]] = {
    "command-injection": ("H", "H", "H", "N", "N", "N", "N", "attacker-chosen commands run on the server"),
    "code-injection": ("H", "H", "H", "N", "N", "N", "N", "attacker-supplied code runs on the server"),
    "ssti": ("H", "H", "H", "N", "N", "N", "N", "the template engine runs attacker-supplied code on the server"),
    "deserialization": ("H", "H", "H", "N", "N", "N", "N", "deserializing attacker data runs code on the server"),
    "dynamic-import": ("H", "H", "H", "N", "N", "N", "N", "the server imports and runs attacker-chosen code"),
    "sql-injection": ("H", "L", "N", "N", "N", "N", "N", "attacker-controlled SQL reads the application's database"),
    "orm-injection": ("H", "L", "N", "N", "N", "N", "N", "attacker-controlled SQL reads the application's database"),
    "path-traversal": ("H", "N", "N", "N", "N", "N", "N", "the server reads attacker-chosen files"),
    "xxe": ("H", "N", "N", "N", "N", "N", "N", "the XML parser discloses attacker-chosen files"),
    "unsafe-format": ("H", "N", "N", "N", "N", "N", "N", "an attacker's format string reads the application's objects"),
    "plaintext-password": ("H", "N", "N", "N", "N", "N", "N", "user passwords are stored readable"),
    "file-operation": ("N", "H", "H", "N", "N", "N", "N", "the server changes or removes attacker-chosen files"),
    "symlink": ("N", "H", "N", "N", "N", "N", "N", "the server links attacker-chosen paths"),
    "cookie-file": ("L", "L", "N", "N", "N", "N", "N", "the server reads and writes an attacker-chosen cookie file"),
    "dynamic-attribute": ("L", "L", "N", "N", "N", "N", "N", "the server reads or sets attacker-chosen attributes"),
    "log-injection": ("N", "L", "N", "N", "N", "N", "N", "the attacker forges the application's log entries"),
    "ssrf": ("N", "N", "N", "L", "L", "N", "N", "the server sends attacker-chosen requests to internal services"),
    "open-redirect": ("N", "N", "N", "L", "L", "N", "A", "the application sends its users to an attacker's site"),
    "xss": ("N", "N", "N", "L", "L", "N", "A", "attacker script runs in the victim's browser session"),
    "redos": ("N", "N", "H", "N", "N", "N", "N",
              "one request keeps the application busy matching a regular expression for seconds"),
    "nosql-injection": ("H", "L", "N", "N", "N", "N", "N",
                        "an attacker-chosen query operator reads records of the application's database"),
    "jwt-forgery": ("H", "H", "N", "N", "N", "N", "N",
                    "the application trusts claims in a token anyone can sign, so a client chooses who it is"),
    "zip-slip": ("N", "H", "H", "N", "N", "N", "N",
                 "an uploaded archive writes attacker-chosen files outside its extraction directory"),
    "cross-origin-access": ("H", "L", "N", "N", "N", "N", "A",
                            "a page on any site the user visits reads the application's responses with the user's "
                            "cookies and acts on what it reads"),
    "unrestricted-upload": ("N", "N", "N", "L", "L", "N", "A",
                            "an uploaded page runs attacker script in the victim's browser session on the "
                            "application's own origin"),
    "mass-assignment": ("N", "H", "N", "N", "N", "N", "N",
                        "a client stores values in fields of the application's records it was never meant to set"),
}
#: sink family -> the impact of a class that shares its family with others (an Odoo search evaluated as superuser is an
#: ORM injection that reads, and writes nothing)
_SINK_IMPACT: Dict[str, Tuple[str, str, str, str, str, str, str, str]] = {
    "odoo-sudo-search": ("H", "N", "N", "N", "N", "N", "N",
                         "a signed-in user's search is evaluated as superuser and answers questions about field values "
                         "that user's access rights hide"),
}
_OTHER = ("L", "L", "N", "N", "N", "N", "N", "the attacker controls a security-sensitive operation")
#: the classes PySpector rates with an impact of their own (any other class gets ``_OTHER``)
CLASSES = tuple(_IMPACT)
BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")


@dataclass(frozen=True)
class Rating:
    """A CVSS 4.0 Base vector, its score and severity, and why (in words)."""

    vector: str
    score: float
    severity: str          # "Critical" | "High" | "Medium" | "Low"
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return {"vector": self.vector, "score": self.score, "severity": self.severity, "rationale": self.rationale}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def base_vector(issue: Mapping[str, Any]) -> Tuple[str, str]:
    """``(CVSS 4.0 Base vector, rationale)`` for a verified report ``issue``; needs no scoring library."""
    exploitation = _mapping(issue.get("exploitation"))
    family = str(issue.get("family") or "")
    vc, vi, va, sc, si, sa, ui, impact = (_SINK_IMPACT.get(str(issue.get("sink_family") or ""))
                                          or _IMPACT.get(family, _OTHER))
    oracle = str(_mapping(exploitation.get("plan")).get("oracle") or "")
    if family == "path-traversal" and oracle == "canary-file":
        vc, vi, impact = "N", "H", "the server writes attacker-chosen files"    # the proof wrote a file
    if family == "file-operation" and oracle == "distinctive-system":
        vc, vi, va, impact = "H", "N", "N", "the server reads attacker-chosen files"    # the proof read a system file
    if _mapping(exploitation.get("mcp")).get("transport") == "stdio":
        # an MCP server that speaks only stdio answers the one client that starts it, on its user's machine: its
        # tool's arguments are what that client's model chose from text it read.  As JSSpector caps such findings
        # at medium, the vector says so: a local attack vector (AV:L), through the user's own client session (PR:L),
        # once the model is led to the call (AT:P) the user lets it make (UI:A).  No class rates above Medium.
        vector = "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:A/VC:%s/VI:%s/VA:%s/SC:%s/SI:%s/SA:%s" % (vc, vi, va, sc, si, sa)
        return vector, ("reached only through a stdio MCP server, whose tool arguments the model of the local client "
                        "that starts it chooses; %s" % impact)
    authenticated = bool(exploitation.get("authenticated"))
    pr = "L" if authenticated else "N"
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:%s/UI:%s/VC:%s/VI:%s/VA:%s/SC:%s/SI:%s/SA:%s" % (
        pr, ui, vc, vi, va, sc, si, sa)
    access = "reached over HTTP by a signed-in ordinary user" if authenticated else \
        "reached over HTTP without signing in"
    if ui == "A":
        access += ", once the victim follows the attacker's link"
    return vector, "%s; %s" % (access, impact)


def score(vector: str) -> Optional[Tuple[float, str]]:
    """``(base score, severity)`` CVSS 4.0 derives from ``vector`` (the computation Satori validates against), or
    ``None`` when the vector is not a complete CVSS 4.0 Base vector or the ``cvss`` package is missing."""
    try:
        from cvss import CVSS4
    except ImportError:
        return None
    if not isinstance(vector, str) or not vector.startswith("CVSS:4.0/"):
        return None
    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
        if set(metrics) != set(BASE_METRICS):
            return None
        rated = CVSS4(vector)
    except Exception:  # noqa: BLE001 - the library raises its own malformed-vector errors
        return None
    return float(rated.base_score), str(rated.severity)


def rate(issue: Mapping[str, Any]) -> Optional[Rating]:
    """PySpector's CVSS 4.0 rating of a verified ``issue``, or ``None`` (not verified, or no scoring library)."""
    if _mapping(issue.get("exploitation")).get("outcome") != "verified":
        return None
    vector, rationale = base_vector(issue)
    scored = score(vector)
    if scored is None or scored[1] not in ("Critical", "High", "Medium", "Low"):
        return None
    return Rating(vector=vector, score=scored[0], severity=scored[1], rationale=rationale)


def severity_line(rating: Rating) -> str:
    """The rating as one line of a finding's description."""
    return "**Severity:** %.1f %s (CVSS 4.0 `%s`): %s." % (rating.score, rating.severity, rating.vector,
                                                          rating.rationale)


__all__ = ["BASE_METRICS", "CLASSES", "Rating", "base_vector", "rate", "score", "severity_line"]
