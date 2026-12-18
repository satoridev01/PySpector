"""PySpector findings in the shape Satori's verification-aware parser reads (JSSpector's ``findings``).

Satori parses ``pyspector ... -f json`` with a parser that keeps only rule/file/line/severity of ``issues``: the
exploit proof, the reproduction and the proven fix never reach it, so a verified finding cannot be marked
exploitable nor turned into a private security advisory for the maintainers.  Satori's JSSpector parser does read
them: a top-level ``findings`` array whose entries carry ``title``/``class``/``description``/``sink``/
``severity``, an inline ``exploitation`` verdict with its ``poc`` (reproduction command + output + evidence) and a ``fix``
(unified diff + the outcome of proving it).  The JSON v2 report therefore also carries ``findings`` in exactly that
shape (``issues`` is unchanged for every existing consumer), and the Satori sync replays it under a command name
that selects that parser (``pyspector-jsspector-compat scan --json``).

Satori labels what that parser reads as ``jsspector`` (fixed in its parser).  The finding uses the same concise
presentation as native JSSpector findings: the title and description state the vulnerability, while Satori's
official proof and fix panels render the structured ``poc`` and ``fix`` exactly once.

Python 3.9 compatible.
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, Mapping, Optional, Tuple

from pyspector.cvss_rating import rate, severity_line

_TITLES = {
    "command-injection": "OS command injection", "code-injection": "Code injection", "ssti": "Server-side template "
    "injection", "deserialization": "Unsafe deserialization", "dynamic-import": "Dynamic import of attacker input",
    "sql-injection": "SQL injection", "orm-injection": "SQL injection through the ORM",
    "path-traversal": "Path traversal", "file-operation": "Attacker-controlled file operation",
    "symlink": "Attacker-controlled symlink", "cookie-file": "Attacker-controlled cookie file", "ssrf": "Server-side "
    "request forgery (SSRF)", "open-redirect": "Open redirect", "xss": "Cross-site scripting (XSS)",
    "log-injection": "Log injection", "dynamic-attribute": "Attacker-controlled attribute access",
    "unsafe-format": "Unsafe format string", "plaintext-password": "Plaintext password storage",
    "xxe": "XML external entity (XXE)", "redos": "Regular expression denial of service (ReDoS)",
    "nosql-injection": "NoSQL injection", "jwt-forgery": "Forged JWT accepted (signature not verified)",
    "zip-slip": "Archive extraction outside its directory (Zip Slip)",
    "cross-origin-access": "Cross-origin access to authenticated data (CORS with credentials)",
    "unrestricted-upload": "Unrestricted file upload served as a page (stored XSS)",
    "mass-assignment": "Mass assignment of model fields",
}
#: sink family -> the title of a class that shares its family with others (an Odoo search evaluated as superuser is no
#: SQL injection).
_SINK_TITLES = {
    "odoo-sudo-search": "Search domain evaluated as superuser (Odoo ORM access bypass)",
}
#: PySpector exploitation outcome -> the outcome Satori's parser understands.
_OUTCOMES = {"verified": "verified", "not-reproduced": "not-reproduced"}


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _location(issue: Mapping[str, Any]) -> tuple:
    sink = _mapping(issue.get("sink"))
    loc = _mapping(sink.get("location"))
    file = loc.get("file") or issue.get("file_path") or ""
    line = loc.get("line") or issue.get("line_number") or 0
    return str(file), int(line) if isinstance(line, int) else 0


def _mcp_entry(issue: Mapping[str, Any]) -> str:
    """The MCP tool a finding is in (``MCP tool `run` of server `notes` (stdio)``), or ``""`` for any other entry."""
    exploitation = _mapping(issue.get("exploitation"))
    called = _mapping(exploitation.get("mcp")) if exploitation.get("outcome") == "verified" else {}
    declared = _mapping(_mapping(issue.get("entry")).get("mcp"))
    if not called and not declared:
        return ""
    tool = called.get("tool") or declared.get("tool")
    server = declared.get("name") or called.get("server") or declared.get("server")
    text = "MCP tool `%s`" % tool if tool else "the call_tool handler of an MCP server"
    if server:
        text += " of server `%s`" % server
    if called.get("transport") == "stdio":
        text += " (stdio)"
    return text


def _odoo_entry(issue: Mapping[str, Any]) -> str:
    """The Odoo model method a finding's search domain arrives in (`` `_search` of Odoo model `x.y` ``), or ``""``."""
    odoo = _mapping(_mapping(issue.get("entry")).get("odoo"))
    if not odoo.get("model"):
        return ""
    return "`%s` of Odoo model `%s`" % (odoo.get("method") or "_search", odoo["model"])


def _entry(issue: Mapping[str, Any]) -> str:
    mcp = _mcp_entry(issue) or _odoo_entry(issue)
    if mcp:
        return mcp
    exploitation = _mapping(issue.get("exploitation"))
    if exploitation.get("outcome") == "verified":
        plan = _mapping(exploitation.get("plan"))
        method = plan.get("method")
        # the route the exploit targeted: its concrete path carries the payload when that travels in the path
        path = plan.get("route") or plan.get("path")
        if isinstance(method, str) and method and isinstance(path, str) and path:
            return "%s %s" % (method, path)
    entry = _mapping(issue.get("entry"))
    route = _mapping(entry.get("route"))
    path = route.get("path")
    if not path:
        return ""
    methods = [m for m in (route.get("methods") or []) if isinstance(m, str)]
    return "%s %s" % ("/".join(methods) or "ANY", path)


def _exploitation(issue: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    ex = issue.get("exploitation") if isinstance(issue.get("exploitation"), Mapping) else None
    if ex is None:
        return None
    outcome = str(ex.get("outcome") or "")
    if outcome in ("static-only", "not-attempted", "unsupported-framework"):
        return None
    out: Dict[str, Any] = {"outcome": _OUTCOMES.get(outcome, "skipped")}
    for key in ("how", "reason", "tried"):
        if ex.get(key) not in (None, ""):
            out[key] = ex[key]
    if out["outcome"] == "skipped" and "reason" not in out:
        out["reason"] = outcome
    return out


def _integer(value: Any) -> int:
    return int(value) if isinstance(value, int) and value > 0 else 0


def _location_from(value: Any, default_file: str = "") -> Tuple[str, int]:
    loc = value if isinstance(value, Mapping) else {}
    return str(loc.get("file") or default_file), _integer(loc.get("line"))


def _source_line(issue: Mapping[str, Any], step: Mapping[str, Any], same_line_assign: Optional[Mapping[str, Any]]) -> str:
    if same_line_assign is not None and same_line_assign.get("expression"):
        return str(same_line_assign["expression"])
    return str(step.get("expression") or _mapping(issue.get("source")).get("expression") or "attacker input")


def _sink_line(issue: Mapping[str, Any], step: Mapping[str, Any]) -> str:
    expression = str(step.get("expression") or issue.get("code") or "")
    code = str(issue.get("code") or "").rstrip("\n")
    if code and expression:
        lines = expression.splitlines()
        if lines and ("=" in code or not lines[0].strip()):
            lines[0] = code
            expression = "\n".join(lines)
    return expression or code


def _affected_steps(issue: Mapping[str, Any], file: str, line: int) -> List[Tuple[str, int, str, str]]:
    """Source-shaped entry/flow/sink lines for Satori's native code-snippet panel."""
    result: List[Tuple[str, int, str, str]] = []
    entry = _mapping(issue.get("entry"))
    route = _mapping(entry.get("route"))
    route_file, route_line = _location_from(route.get("location"), file)
    decorators = [str(value) for value in (route.get("decorators") or []) if value]
    if route_file and route_line and decorators:
        decorator = decorators[0]
        if not decorator.lstrip().startswith("@"):
            decorator = "@" + decorator
        auth = _mapping(entry.get("authentication"))
        auth_note = "authentication detected" if auth.get("required") is True else "no authentication check detected"
        result.append((route_file, route_line, decorator, "entry: %s, %s" % (_entry(issue), auth_note)))

    trace = [step for step in (issue.get("trace") or []) if isinstance(step, Mapping)]
    same_line_assigns: Dict[Tuple[str, int], Mapping[str, Any]] = {}
    for step in trace:
        step_file, step_line = _location_from(step.get("location"), file)
        if step.get("kind") == "assign" and step_file and step_line:
            same_line_assigns[(step_file, step_line)] = step
    consumed_assigns = set()
    source = _mapping(issue.get("source"))
    source_expression = str(source.get("expression") or "attacker input")
    source_kind = str(source.get("kind") or "unknown")
    sink = _mapping(issue.get("sink"))
    sink_call = str(sink.get("call") or issue.get("rule_id") or "the dangerous sink")
    for step in trace:
        step_file, step_line = _location_from(step.get("location"), file)
        if not step_file or not step_line:
            continue
        kind = str(step.get("kind") or "flow")
        if kind == "source":
            assign = same_line_assigns.get((step_file, step_line))
            if assign is not None:
                consumed_assigns.add(id(assign))
            result.append((step_file, step_line, _source_line(issue, step, assign),
                           "origin: %s (%s)" % (source_expression, source_kind)))
        elif kind == "sink":
            result.append((step_file, step_line, _sink_line(issue, step),
                           "VULNERABLE: %s reaches %s" % (source_expression, sink_call)))
        elif id(step) not in consumed_assigns:
            expression = str(step.get("expression") or "")
            if expression:
                result.append((step_file, step_line, expression, "through %s" % kind.replace("_", " ")))

    if not any(note.startswith("VULNERABLE:") for _, _, _, note in result):
        result.append((file, line, str(issue.get("code") or sink_call),
                       "VULNERABLE: %s reaches %s" % (source_expression, sink_call)))
    return result


def _render_affected(issue: Mapping[str, Any], file: str, line: int) -> str:
    steps = _affected_steps(issue, file, line)
    grouped: "OrderedDict[str, List[Tuple[int, str, str]]]" = OrderedDict()
    for step_file, step_line, expression, note in steps:
        grouped.setdefault(step_file, []).append((step_line, expression, note))
    blocks: List[str] = []
    for step_file, file_steps in grouped.items():
        physical_lines: List[Tuple[int, str, str]] = []
        for step_line, expression, note in file_steps:
            lines = str(expression).rstrip("\n").splitlines() or [""]
            for offset, source_text in enumerate(lines):
                physical_lines.append((step_line + offset, source_text.rstrip(), note if offset == 0 else ""))
        width = max([len(str(number)) for number, _, _ in physical_lines] or [1])
        rendered: List[str] = []
        previous_end: Optional[int] = None
        annotation_index = 0
        for number, source_text, note in physical_lines:
            if previous_end is not None and number > previous_end + 1:
                rendered.append("...")
            if note:
                annotation_index += 1
            source_with_note = source_text + (("  # [%d] %s" % (annotation_index, note)) if note else "")
            rendered.append(("%*d  %s" % (width, number, source_with_note)).rstrip())
            previous_end = max(previous_end or number, number)
        escaped_file = step_file.replace("`", "\\`")
        blocks.append("- `%s`\n\n  ```python\n%s\n  ```" % (escaped_file, "\n".join("  " + row for row in rendered)))
    return "\n\n".join(blocks)


#: The name Satori identifies this tool's findings under (part of each finding's fingerprint there): never change it.
TOOL_NAME = "pyspector"


def tool_identity(version: Any) -> Dict[str, str]:
    """The report's top-level ``tool`` object of the spector report contract: ``{"name", "version"}``."""
    return {"name": TOOL_NAME, "version": str(version or "unknown")}


def _one_line(text: str) -> str:
    return " ".join(str(text).split())


def jsspector_findings(document: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The report's ``issues`` as the ``findings`` Satori's verification-aware parser reads."""
    out: List[Dict[str, Any]] = []
    for issue in document.get("issues") or []:
        if not isinstance(issue, Mapping):
            continue
        file, line = _location(issue)
        if not file or not line:
            continue
        family = str(issue.get("family") or "")
        title = (_SINK_TITLES.get(str(issue.get("sink_family") or "")) or _TITLES.get(family)
                 or str(issue.get("description") or issue.get("rule_id") or "Finding").split(".")[0])
        where = _entry(issue) or "%s:%d" % (file, line)
        finding: Dict[str, Any] = {
            "title": _one_line("%s in %s" % (title, where)),
            "class": str(issue.get("rule_id") or family or "pyspector"),
            "description": str(issue.get("description") or title),
            "severity": str(issue.get("severity") or "").lower() or None,
            "cwe": issue.get("cwe"),
            "remediation": issue.get("remediation"),
            "resource": "%s:%d" % (file, line),
            "sink": {"file": file, "line": line},
            "file": file,
            "line": line,
            "fingerprint": issue.get("fingerprint") or issue.get("finding_id"),
        }
        source = _mapping(issue.get("source"))
        if source.get("expression"):
            finding["source"] = {"expr": source["expression"]}
        sink = _mapping(issue.get("sink"))
        if sink.get("function"):
            finding["function"] = sink["function"]
        entry = _entry(issue)
        if entry:
            finding["entry"] = entry
        finding["affected"] = _render_affected(issue, file, line)
        rating = rate(issue)
        if rating is not None:
            # PySpector's own CVSS 4.0 rating: the severity Satori shows and every advisory starts from is the one
            # the vector derives, and the vector travels with the finding (in its text, where Satori keeps it)
            finding["severity"] = rating.severity.lower()
            finding["cvss_vector"] = rating.vector
            finding["security_severity"] = "%.1f" % rating.score
            finding["description"] = "%s\n\n%s" % (finding["description"].rstrip(), severity_line(rating))
        exploitation = _exploitation(issue)
        if exploitation is not None:
            finding["exploitation"] = exploitation
        if exploitation is not None and exploitation["outcome"] == "verified" and isinstance(issue.get("poc"), Mapping):
            # the excerpt around the evidence is what a consumer that truncates outputs shows; the full transcript
            # stays in the local report
            finding["poc"] = {k: v for k, v in dict(issue["poc"]).items() if k != "stdout_full"}
        fix = issue.get("fix") if isinstance(issue.get("fix"), Mapping) else None
        if fix is not None and fix.get("diff"):
            finding["fix"] = {k: fix[k] for k in ("outcome", "strategy", "file", "diff", "benign_status") if k in fix}
        out.append({k: v for k, v in finding.items() if v not in (None, "")})
    return out


__all__ = ["TOOL_NAME", "jsspector_findings", "tool_identity"]
