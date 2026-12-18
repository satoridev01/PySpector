"""``pyspector explain``: what a rule detects and how PySpector proves it, or what one finding of a report is.

A rule is explained from the built-in rule files (description, severity, CWE, remediation, the taint sinks and
patterns that raise it), the rule catalog (whether a request can exploit it and which verifier proves it) and the
fix operators of its family.  A finding is found by a unique prefix of its ``finding_id`` or of its
fingerprint (at least four characters, not counting ``pys1-``), in a JSON report of ``pyspector scan`` or - as JSSpector's explain - by scanning
the project again (static: nothing of it runs).

Python 3.9 compatible.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import toml

_RULES_DIR = Path(__file__).resolve().parent / "rules"
RULE_FILES = ("built-in-rules.toml", "built-in-rules-ai.toml")


class ExplainError(ValueError):
    """Nothing to explain: an unknown rule, or no finding of the report matches."""


def _rules() -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    sinks: List[Dict[str, Any]] = []
    for name in RULE_FILES:
        try:
            data = toml.load(str(_RULES_DIR / name))
        except (OSError, toml.TomlDecodeError):
            continue
        for rule in data.get("rule", []) or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules.setdefault(str(rule["id"]).upper(), dict(rule, origin=name))
        sinks.extend(s for s in data.get("taint_sink", []) or [] if isinstance(s, dict))
    return {"rules": rules, "sinks": sinks}


def rule_ids() -> List[str]:
    return sorted(_rules()["rules"])


def explain_rule(rule_id: str) -> Dict[str, Any]:
    """Everything PySpector knows about ``rule_id`` (case-insensitive)."""
    from pyspector.findings.catalog import get_entry

    data = _rules()
    key = rule_id.strip().upper()
    rule = data["rules"].get(key)
    if rule is None:
        raise ExplainError("no rule %r (pyspector explain --list shows them)" % rule_id)
    entry = get_entry(rule["id"])
    sinks = [s for s in data["sinks"] if str(s.get("vulnerability_id", "")).upper() == key]
    operators: List[str] = []
    if entry is not None and entry.family:
        try:
            from pyspector.fix.registry import for_family

            operators = sorted(op.id for op in for_family(entry.family))
        except Exception:  # noqa: BLE001 - the explanation never depends on the fix registry loading
            operators = []
    detection: List[str] = []
    for sink in sinks:
        index = sink.get("vulnerable_parameter_index")
        if sink.get("subscript_key"):           # an assignment sink: `response.headers["<key>"] = value`
            line = "taint assigned to a [%s] subscript" % json.dumps(str(sink["subscript_key"]))
        else:
            # only the domain an Odoo model's _search override receives triggers an `odoo_domain` sink
            what = "an Odoo model's search domain" if sink.get("triggers_on") == "odoo_domain" else "taint"
            line = "%s reaching %s%s" % (what, sink.get("function_call"),
                                         "" if index is None else " (argument %s)" % index)
            if sink.get("sudo_receiver"):       # only on a receiver that calls .sudo() (Odoo's superuser environment)
                line += " on a .sudo() receiver"
        if line not in detection:               # the same sink declared by two rule files reads once
            detection.append(line)
    if rule.get("ast_match"):
        detection.append("code matching %s" % rule["ast_match"])
    if rule.get("pattern"):
        detection.append("text matching %s" % rule["pattern"])
    return {
        "id": rule["id"], "description": rule.get("description", ""), "severity": rule.get("severity"),
        "confidence": rule.get("confidence"), "cwe": rule.get("cwe"), "remediation": rule.get("remediation", ""),
        "detection": detection, "ai_rules": rule.get("origin") == "built-in-rules-ai.toml",
        "classification": entry.classification if entry is not None else None,
        "family": entry.family if entry is not None else None,
        "verifier": entry.verifier if entry is not None else None,
        "classification_reason": entry.reason if entry is not None else None,
        "fix_operators": operators,
    }


def render_rule(info: Dict[str, Any]) -> str:
    lines = ["%s  %s" % (info["id"], info["description"]),
             "Severity: %s%s%s" % (info.get("severity") or "?",
                                   "  Confidence: %s" % info["confidence"] if info.get("confidence") else "",
                                   "  %s" % info["cwe"] if info.get("cwe") else "")]
    if info.get("ai_rules"):
        lines.append("Scanned only with --ai (AI and LLM rules).")
    if info.get("detection"):
        lines.append("Detected by: " + "; ".join(info["detection"]))
    if info.get("classification") == "causal":
        lines.append("Exploitability: a request can trigger it; `scan --verify` proves it with the %s verifier "
                     "(%s): %s" % (info.get("verifier"), info.get("family"), info.get("classification_reason")))
    elif info.get("classification"):
        lines.append("Exploitability: %s, never claimed exploitable: %s" % (info["classification"],
                                                                          info.get("classification_reason")))
    if info.get("fix_operators"):
        lines.append("Proven fixes (`scan --verify --fix`): " + ", ".join(info["fix_operators"]))
    if info.get("remediation"):
        lines.append("Remediation: " + info["remediation"])
    return "\n".join(lines) + "\n"


FINDING_ID_PREFIX = "pys1-"


def find_in_report(report: Dict[str, Any], ref: str) -> Dict[str, Any]:
    """The issue of a v2 JSON report whose ``finding_id`` or fingerprint starts with ``ref`` (at least four
    characters, not counting the ``pys1-`` of a finding id)."""
    ref = ref.strip().lower()
    if len(ref[len(FINDING_ID_PREFIX):] if ref.startswith(FINDING_ID_PREFIX) else ref) < 4:
        raise ExplainError("give at least four characters of a finding id (after %s) or of a fingerprint"
                           % FINDING_ID_PREFIX)
    issues = [i for i in (report.get("issues") or []) if isinstance(i, dict)]
    matches = [i for i in issues if str(i.get("finding_id", "")).lower().startswith(ref)
               or str(i.get("fingerprint", "")).lower().startswith(ref)]
    if not matches:
        raise ExplainError("no finding of the report has an id or fingerprint starting with %r" % ref)
    if len({str(m.get("finding_id") or m.get("fingerprint")) for m in matches}) > 1:
        raise ExplainError("%r matches %d findings; give more of the id or fingerprint" % (ref, len(matches)))
    return matches[0]


#: Lines of a proven fix diff the console and HTML reports show (the JSON report and this command show all of it):
#: 63 of the 65 proven diffs of verified findings in the online runs had at most 120 lines.
PROOF_DIFF_LINES = 120
#: Characters of their evidence line (the ``how`` of a verified exploitation had at most 249 in the same runs).
PROOF_EVIDENCE_CHARS = 500


def exploitation_line(exploitation: Dict[str, Any]) -> str:
    return "Exploitation: %s%s" % (exploitation.get("outcome"),
                                   ": %s" % exploitation["reason"] if exploitation.get("reason") else "")


def reproduction_line(poc: Dict[str, Any]) -> Optional[str]:
    return "Reproduction: %s" % poc["command"] if poc.get("command") else None


def fix_line(fix: Dict[str, Any]) -> str:
    return "Fix: %s%s" % (fix.get("outcome"), " (%s)" % fix["operator"] if fix.get("operator") else "")


def render_proof(issue: Dict[str, Any], max_diff_lines: int = PROOF_DIFF_LINES,
                 max_evidence_chars: int = PROOF_EVIDENCE_CHARS) -> List[str]:
    """The proof of a *verified* finding of a v2 report, as the console and HTML reports show it below the finding:
    the outcome, the reproduction command, one evidence line and the fix - with its diff, indented, when the fix
    was proven (at most ``max_diff_lines`` lines, then a note).  Empty for a finding that was not verified."""
    exploitation = issue.get("exploitation") or {}
    if exploitation.get("outcome") != "verified":
        return []
    lines = [exploitation_line(exploitation)]
    reproduction = reproduction_line(issue.get("poc") or {})
    if reproduction:
        lines.append(reproduction)
    evidence = " ".join(str(exploitation.get("how") or "").split())
    if evidence:
        if len(evidence) > max_evidence_chars:
            evidence = evidence[:max_evidence_chars - 3].rstrip() + "..."
        lines.append("Evidence: %s" % evidence)
    fix = issue.get("fix") or {}
    if fix:
        lines.append(fix_line(fix))
        diff = str(fix.get("diff") or "").rstrip("\n") if fix.get("outcome") == "proven" else ""
        if diff:
            diff_lines = diff.split("\n")
            lines.extend("  " + line for line in diff_lines[:max_diff_lines])
            if len(diff_lines) > max_diff_lines:
                lines.append("  [%d more lines of the diff: the JSON report (-f json) has all of it]"
                             % (len(diff_lines) - max_diff_lines))
    return lines


def render_finding(issue: Dict[str, Any]) -> str:
    """One finding: what, where, the flow, whether it was proven exploitable, and its fix."""
    lines = ["%s  %s" % (issue.get("finding_id") or issue.get("fingerprint", "")[:16], issue.get("description", "")),
             "Rule: %s  Severity: %s  %s" % (issue.get("rule_id"), issue.get("severity"), issue.get("cwe") or ""),
             "Location: %s:%s" % (issue.get("file_path"), issue.get("line_number"))]
    entry = (issue.get("entry") or {}).get("route") or {}
    if entry.get("path"):
        lines.append("Entry point: %s %s" % (",".join(entry.get("methods") or []), entry["path"]))
    source, sink = issue.get("source") or {}, issue.get("sink") or {}
    if source or sink:
        lines.append("Flow: %s (%s) -> %s" % (source.get("expression") or source.get("name") or "?",
                                              source.get("kind") or "?", sink.get("call") or "?"))
    if issue.get("classification"):
        lines.append("Classification: %s%s" % (issue["classification"],
                                               " (%s)" % issue["family"] if issue.get("family") else ""))
    exploitation = issue.get("exploitation") or {}
    if exploitation:
        lines.append(exploitation_line(exploitation))
    if issue.get("cvss_vector") or issue.get("cvss"):
        lines.append("CVSS: %s" % (issue.get("cvss_vector") or json.dumps(issue.get("cvss"))))
    reproduction = reproduction_line(issue.get("poc") or {})
    if reproduction:
        lines.append(reproduction)
    fix = issue.get("fix") or {}
    if fix:
        lines.append(fix_line(fix))
        if fix.get("diff"):
            lines.append(fix["diff"].rstrip())
    if issue.get("remediation"):
        lines.append("Remediation: %s" % issue["remediation"])
    return "\n".join(lines) + "\n"


def load_report(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ExplainError("cannot read the report %s: %s" % (path, exc))
    if not isinstance(data, dict) or not isinstance(data.get("issues"), list):
        raise ExplainError("%s is not a JSON report of `pyspector scan -f json`" % path)
    return data


def scan_report(path: Path) -> Dict[str, Any]:
    """The v2 JSON report ``pyspector scan PATH -f json`` would write (static: no verification)."""
    from pyspector.findings.enrich import descriptors_from_issues
    from pyspector.online.pipeline import scan_repository
    from pyspector.reporting import Reporter

    root = Path(path).resolve()
    issues = list(scan_repository(root, severity="LOW").issues)
    descriptors = descriptors_from_issues(issues, str(root))
    return json.loads(Reporter(issues, "json", scan_root=root, descriptors=descriptors).generate())


def explain(ref: str, report: Optional[Path] = None, as_json: bool = False, path: Optional[Path] = None) -> str:
    """The text (or JSON) explanation of a rule id, or of a finding of ``report`` or - when ``ref`` is no rule - of
    the project at ``path``."""
    if report is None:
        try:
            info = explain_rule(ref)
        except ExplainError:
            if path is None:
                raise
        else:
            return json.dumps(info, indent=2) + "\n" if as_json else render_rule(info)
    issue = find_in_report(load_report(report) if report is not None else scan_report(Path(path or ".")), ref)
    return json.dumps(issue, indent=2) + "\n" if as_json else render_finding(issue)


def list_rules(ids: Optional[Sequence[str]] = None) -> str:
    data = _rules()["rules"]
    keys = list(ids) if ids is not None else sorted(data)
    return "".join("%-12s %-9s %s\n" % (k, data[k].get("severity", ""), data[k].get("description", "")) for k in keys)
