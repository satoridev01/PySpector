"""``pyspector online --show QUERY``: print the verified findings of a finished (or running) online pass.

One card per matching verified finding, read only from the pass's own artifacts in ``--state-dir``:

* the finding: rule, CWE, severity, the sink line and the source-to-sink trace;
* the exploit: how the oracle observed the effect, the reproducible request (``poc.command``) and the
  relevant part of the response the sandboxed application really returned, plus the control verdicts;
* the fix: the unified diff and every step of the six-step proof;
* the Opus peer review: decision, conclusion and the bypasses it checked;
* Satori: the private execution the finding was synchronized to (``satori-sync.json``) and, when the
  ``satori-v2`` CLI answers, the issues of that execution (a read-only query).

``QUERY`` matches a rule id (``PY102``), a finding id or fingerprint prefix, or any text of the file path,
family or description; ``all`` shows every verified finding.  Nothing is executed against the target.

Python 3.9 compatible.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from pyspector.verify.presentation import HTTP_SECTION, id_output

_ANSI = {"b": "\033[1m", "d": "\033[2m", "r": "\033[31m", "g": "\033[32m", "y": "\033[33m", "c": "\033[36m",
         "m": "\033[35m", "x": "\033[0m"}
_PLAIN = {k: "" for k in _ANSI}


def verified_findings(state_dir: Path) -> List[Tuple[str, Dict[str, Any]]]:
    """``(owner/repo, issue)`` for every verified issue of every repository report under ``state_dir``."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    for report_path in sorted(Path(state_dir).glob("runs/*/report.json")):
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        repo = report_path.parent.name.replace("__", "/", 1)
        for issue in report.get("issues") or []:
            if isinstance(issue, dict) and (issue.get("exploitation") or {}).get("outcome") == "verified":
                out.append((repo, issue))
    return out


def matches(issue: Mapping[str, Any], query: str) -> bool:
    query = query.strip()
    if not query or query.lower() == "all":
        return True
    if query == issue.get("rule_id"):
        return True
    for key in ("finding_id", "fingerprint"):
        value = str(issue.get(key) or "")
        if value and (value.startswith(query) or value.startswith("pys1-" + query)):
            return True
    haystack = " ".join(str(issue.get(k) or "") for k in ("file_path", "family", "description", "rule_id"))
    return query.lower() in haystack.lower()


def response_excerpt(stdout: str, limit: int = 1500) -> str:
    """What a reader needs from a captured HTTP response: the ``<pre>`` blocks of an HTML page (where
    command output lands), else the body as text."""
    body = stdout.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in stdout else stdout.split("\n\n", 1)[-1]
    blocks = re.findall(r"<pre[^>]*>(.*?)</pre>", body, flags=re.S | re.I)
    if blocks:
        text = "\n".join(html.unescape(b).strip() for b in blocks)
    else:
        stripped = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", body, flags=re.S | re.I)
        stripped = re.sub(r"<[^>]+>", " ", stripped)
        text = "\n".join(" ".join(line.split()) for line in html.unescape(stripped).splitlines() if line.strip())
    return text[:limit]


def _relative(path: str) -> str:
    return path.replace("\\", "/").split("/checkout/", 1)[-1]


def _one_line(text: Any) -> str:
    return " ".join(str(text or "").split())


def _synced_execution(state_dir: Path, fingerprint: str) -> Optional[Dict[str, Any]]:
    path = Path(state_dir) / "satori-sync.json"
    try:
        synced = json.loads(path.read_text(encoding="utf-8")).get("synced") or {}
    except (OSError, ValueError, AttributeError):
        return None
    for entry in synced.values():
        if isinstance(entry, dict) and fingerprint and fingerprint in (entry.get("fingerprints") or []):
            return entry
    return None


def render(repo: str, issue: Mapping[str, Any], *, state_dir: Path, colour: bool = False,
           satori_issues: Optional[Callable[[str], Optional[Sequence[Mapping[str, Any]]]]] = None) -> str:
    """The card of one verified finding (``satori_issues(execution_id)`` lists the synced execution's issues;
    ``None`` means they were already listed by an earlier card)."""
    c = _ANSI if colour else _PLAIN
    lines: List[str] = []

    def head(title: str) -> None:
        lines.append("")
        lines.append("%s%s━━ %s %s%s" % (c["b"], c["c"], title, "━" * max(3, 76 - len(title)), c["x"]))

    route = (issue.get("entry") or {}).get("route") or {}
    head("FINDING  %s" % repo)
    lines.append("%s%s%s  %s  (%s, %s)" % (c["b"], issue.get("rule_id"), c["x"], issue.get("description"),
                                           issue.get("cwe"), issue.get("severity")))
    lines.append("sink    %s:%s  %s%s%s" % (_relative(str(issue.get("file_path") or "")), issue.get("line_number"),
                                            c["y"], _one_line(issue.get("code")), c["x"]))
    if route:
        lines.append("route   %s %s" % ("/".join(route.get("methods") or []), route.get("path", "")))
    for step in (issue.get("trace") or [])[:8]:
        location = step.get("location") or {}
        lines.append("  %s↳ line %-4s %-7s %s%s" % (c["d"], location.get("line", "?"), step.get("kind", ""),
                                                   _one_line(step.get("expression")), c["x"]))

    exploitation, poc = issue.get("exploitation") or {}, issue.get("poc") or {}
    environment = poc.get("environment") or {}
    head("EXPLOIT  %s sandbox, real output" % (environment.get("runtime") or exploitation.get("runtime") or ""))
    if environment.get("base_image"):
        built = environment["base_image"]
        if environment.get("declared_by"):
            built += " (declared by %s)" % environment["declared_by"]
        if environment.get("base_image_digest"):
            built += "  %s" % environment["base_image_digest"]
        lines.append("%sbuilt on%s %s" % (c["d"], c["x"], built))
    lines.append("%sverified%s: %s" % (c["g"], c["x"], exploitation.get("how", "")))
    if poc.get("payload"):
        lines.append("%spayload%s: %s" % (c["b"], c["x"], poc["payload"]))
    if poc.get("observed"):
        lines.append("%sobserved%s: %s" % (c["b"], c["x"], poc["observed"]))
    negative = poc.get("negative_control") or {}
    if negative.get("observed"):
        lines.append("%snegative control%s: %s" % (c["b"], c["x"], negative["observed"]))
    demo = poc.get("demonstration") or {}
    if demo.get("output"):
        lines.append("%sdemonstration%s (%s): %s" % (c["b"], c["x"], demo.get("what") or "",
                                                    id_output(demo["output"])))
    documented = poc.get("documented_usage") or {}
    if documented.get("value"):
        lines.append("%sdocumented use%s: %r (%s) answers HTTP %s; the fix proof compares it before and after" % (
            c["b"], c["x"], documented["value"], documented.get("source"), documented.get("status")))
    if poc.get("command"):
        lines.append("")
        lines.append("%s$ %s%s" % (c["b"], poc["command"], c["x"]))
    if poc.get("stdout"):
        output = str(poc["stdout"])
        if output.startswith("== ") and HTTP_SECTION in output:    # an out-of-band effect leads the output
            effect, _, output = output.partition(HTTP_SECTION)
            for line in effect.strip().splitlines():
                lines.append("%s%s%s" % (c["d"] if line.startswith("== ") else c["r"], line, c["x"]))
            lines.append("%s%s%s" % (c["d"], HTTP_SECTION, c["x"]))
            output = output.lstrip("\n")
        if output.strip():
            lines.append("%s%s%s" % (c["d"], output.splitlines()[0].strip(), c["x"]))
            lines.append("%s%s%s" % (c["r"], response_excerpt(output), c["x"]))
    for control in exploitation.get("controls") or []:
        if isinstance(control, dict):
            lines.append("%scontrol %-10s passed=%s  %s%s" % (c["d"], control.get("name"), control.get("passed"),
                                                              control.get("detail", ""), c["x"]))

    fix = issue.get("fix") or {}
    head("FIX  %s" % (fix.get("outcome") or "none"))
    for line in str(fix.get("diff") or "").splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            lines.append("%s%s%s" % (c["g"], line, c["x"]))
        elif line.startswith("-") and not line.startswith("---"):
            lines.append("%s%s%s" % (c["r"], line, c["x"]))
        else:
            lines.append(line)
    steps = (fix.get("validation") or {}).get("steps") or []
    if steps:
        lines.append("")
        lines.append("%sproof%s" % (c["b"], c["x"]))
        for number, step in enumerate(steps, 1):
            mark = ("%s✔%s" if step.get("passed") else "%s✘%s") % (c["g"] if step.get("passed") else c["r"], c["x"])
            lines.append("  %s %d. %-22s %s" % (mark, number, step.get("name"), step.get("detail", "")))
    elif fix.get("reason"):
        lines.append(str(fix["reason"]))

    peer = issue.get("peer_review") or {}
    verdict = peer.get("verdict") if isinstance(peer.get("verdict"), dict) else peer
    head("PEER REVIEW  %s" % ((verdict.get("reviewer") or {}).get("model") or ""))
    decision = verdict.get("decision")
    if decision:
        lines.append("%s%s%s" % (c["g"] if str(decision).startswith("publish") else c["y"], decision, c["x"]))
        for agent in verdict.get("agents") or []:
            if agent.get("conclusion"):
                lines.append(str(agent["conclusion"]))
        for item in (verdict.get("fix") or {}).get("bypasses_tested") or []:
            lines.append("  %s• %s%s" % (c["d"], item, c["x"]))
    else:
        lines.append("not reviewed")

    head("SATORI")
    entry = _synced_execution(state_dir, str(issue.get("fingerprint") or ""))
    if entry is None:
        lines.append("not synchronized")
    else:
        lines.append("execution %s%s%s  %s  status %s  synced %s" % (c["m"], entry.get("execution_id"), c["x"],
                     entry.get("repository"), entry.get("confirmed_status"), entry.get("synced_at")))
        if satori_issues is not None and entry.get("execution_id"):
            try:
                items = satori_issues(str(entry["execution_id"]))
                if items is None:
                    lines.append("  %s(issues listed above)%s" % (c["d"], c["x"]))
                for item in items or []:
                    lines.append("  %-24s %-4s %s" % (item.get("id"), item.get("status"), item.get("title")))
            except Exception as exc:  # noqa: BLE001 - the local record above is the evidence; the listing is a bonus
                lines.append("  %s(issues not listed: %s)%s" % (c["d"], str(exc)[:120], c["x"]))
    return "\n".join(lines) + "\n"


def show(state_dir: Path, query: str, *, colour: bool = False, satori_profile: Optional[str] = None,
         satori_cli: str = "satori-v2", list_satori: bool = True) -> Tuple[int, str]:
    """``(exit code, text)`` for ``pyspector online --show``."""
    found = verified_findings(state_dir)
    if not found:
        return 1, "no verified finding under %s/runs/*/report.json yet\n" % state_dir
    selected = [(repo, issue) for repo, issue in found if matches(issue, query)]
    if not selected:
        rules = sorted({str(issue.get("rule_id")) for _repo, issue in found})
        return 1, "no verified finding matches %r (verified rules: %s)\n" % (query, ", ".join(rules))
    lister = None
    if list_satori:
        from pyspector.online.satori import SatoriClient

        client = SatoriClient(cli=satori_cli, profile=satori_profile)
        listed: set = set()

        def lister(execution_id: str) -> Optional[Sequence[Mapping[str, Any]]]:
            # one read-only query per execution; later cards of the same execution point back to it
            if execution_id in listed:
                return None
            listed.add(execution_id)
            return client.issues(execution_id)
    cards: Iterable[str] = (render(repo, issue, state_dir=state_dir, colour=colour, satori_issues=lister)
                            for repo, issue in selected)
    return 0, "".join(cards)
