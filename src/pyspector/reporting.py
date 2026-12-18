import json
import html as html_module
import importlib.metadata
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from sarif_om import (
    SarifLog,
    Tool,
    ToolComponent,
    Run,
    ReportingDescriptor,
    ReportingConfiguration,
    MultiformatMessageString,
    Result,
    ArtifactLocation,
    Location,
    PhysicalLocation,
    Region,
    Message,
)


# Maps internal severity levels to SARIF-compliant level strings.
_SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _get_version():
    """Return installed PySpector version dynamically."""
    try:
        return importlib.metadata.version("pyspector")
    except importlib.metadata.PackageNotFoundError:
        return "dev"


_PYSPECTOR_VERSION = _get_version()


def _severity_key(issue) -> str:
    """Normalize enum-like severity values."""
    return str(issue.severity).split(".")[-1].upper()


def _clean(obj):

    if isinstance(obj, list):
        return [_clean(item) for item in obj]

    if isinstance(obj, dict):
        return {
            k: _clean(v)
            for k, v in obj.items()
            if v is not None
        }

    # sarif_om classes are attrs classes whose field names are snake_case;
    # the SARIF spec name (e.g. "ruleId", "$schema") lives in field metadata.
    attrs_fields = getattr(type(obj), "__attrs_attrs__", None)
    if attrs_fields is not None:
        return {
            f.metadata.get("schema_property_name", f.name): _clean(getattr(obj, f.name))
            for f in attrs_fields
            if getattr(obj, f.name) is not None
        }

    if hasattr(obj, "__dict__"):
        return {
            k: _clean(v)
            for k, v in obj.__dict__.items()
            if v is not None
        }

    return obj


def _git_revision(scan_root) -> Optional[str]:
    """HEAD revision when ``scan_root`` is inside a git work tree (best effort: any problem -> None)."""
    if not scan_root:
        return None
    try:
        root = Path(scan_root)
        cwd = str(root if root.is_dir() else root.parent)
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    revision = proc.stdout.decode("utf-8", "replace").strip()
    return revision if revision and all(c in "0123456789abcdef" for c in revision) else None


class Reporter:
    """Renders scan results.

    The JSON report is the v1 object (``summary`` + ``issues`` with every v1 key unchanged) plus the
    additive v2 keys (see ``docs/online/ARCHITECTURE.md`` 3.3): per issue ``finding_id`` ...
    ``flow_shape`` (and ``exploitation``/``poc``/``fix`` when verification/fixing ran) and the top-level
    ``schema_version``, ``scanner``, ``git`` and ``verify``.  The v2 keys are emitted as soon as any of the
    keyword-only context arguments (``scan_root``, ``descriptors``, ``verification``, ``fixes``, ``meta``) is
    given - the CLI always gives them; a ``Reporter(issues, fmt)`` built exactly as before produces exactly the
    v1 output it always did.  Console, SARIF and HTML are v1-shaped; after a verification, console and HTML add
    below each verified finding its proof and fix (``explain.render_proof``).
    """

    def __init__(
        self,
        issues: list,
        report_format: str,
        *,
        scan_root: Optional[Any] = None,
        descriptors: Optional[list] = None,
        verification: Optional[Dict[str, Any]] = None,
        fixes: Optional[Dict[str, Any]] = None,
        meta: Optional[Dict[str, Any]] = None,
    ):
        self.issues = issues
        self.format = report_format
        self.scan_root = scan_root
        self.descriptors = descriptors
        self.verification = verification
        self.fixes = fixes
        self.meta = meta

    def _descriptors(self) -> Optional[list]:
        """Descriptors aligned with ``issues`` (computed on demand; ``None`` when they cannot be built,
        in which case the JSON report degrades to the v1 per-issue keys)."""
        if self.descriptors is not None and len(self.descriptors) == len(self.issues):
            return self.descriptors
        try:
            from pyspector.findings.enrich import descriptors_from_issues

            self.descriptors = descriptors_from_issues(
                list(self.issues), str(self.scan_root) if self.scan_root else None
            )
        except Exception:
            self.descriptors = None
        return self.descriptors

    def _proofs(self) -> Dict[int, Dict[str, Any]]:
        """The JSON report's ``exploitation``, ``poc`` and ``fix`` fields of each verified finding, by its index in
        ``issues`` (empty when the scan did not verify)."""
        if not self.verification:
            return {}
        descriptors = self._descriptors()
        if descriptors is None:
            return {}
        proofs: Dict[int, Dict[str, Any]] = {}
        for index, descriptor in enumerate(descriptors):
            verification = self.verification.get(descriptor.finding_id)
            if verification is None:
                continue
            fields = verification.to_report_fields()
            if fields["exploitation"].get("outcome") != "verified":
                continue
            fix = (self.fixes or {}).get(descriptor.finding_id)
            if fix is not None:
                fields.update(fix.to_report_fields())
            proofs[index] = fields
        return proofs

    def generate(self) -> str:
        if self.format == "json":
            return self.to_json()
        if self.format == "sarif":
            return self.to_sarif()
        if self.format == "html":
            return self.to_html()
        return self.to_console()


    def to_console(self) -> str:
        if not self.issues:
            return "\nNo issues found."

        output = []
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        proofs = self._proofs()
        position = {id(issue): index for index, issue in enumerate(self.issues)} if proofs else {}

        issues_by_severity: dict[str, list] = {}
        for issue in self.issues:
            severity = _severity_key(issue)
            issues_by_severity.setdefault(severity, []).append(issue)

        for severity in severity_order:
            if severity not in issues_by_severity:
                continue

            sorted_issues = sorted(
                issues_by_severity[severity],
                key=lambda i: (i.file_path, i.line_number),
            )

            output.append(f"\n{'='*60}")
            output.append(
                f"  {severity} ({len(sorted_issues)} issue{'s' if len(sorted_issues) != 1 else ''})"
            )
            output.append(f"{'='*60}")

            for issue in sorted_issues:
                block = (
                    f"\n[+] Rule ID: {issue.rule_id}\n"
                    f"    Description: {issue.description}\n"
                    f"    File: {issue.file_path}:{issue.line_number}\n"
                    f"    Code: `{issue.code.strip()}`"
                )
                proof = proofs.get(position.get(id(issue), -1))
                if proof is not None:
                    from pyspector.explain import render_proof

                    block += "".join("\n    " + line for line in render_proof(proof))
                output.append(block)

        return "\n".join(output)

    # ------------------------------------------------------------------ #
    #  JSON                                                              #
    # ------------------------------------------------------------------ #

    def _v1_issue(self, issue) -> Dict[str, Any]:
        return {
            "rule_id": issue.rule_id,
            "cwe": issue.cwe,
            "description": issue.description,
            "file_path": issue.file_path,
            "line_number": issue.line_number,
            "code": issue.code,
            "severity": str(issue.severity).split(".")[-1],
            "remediation": issue.remediation,
        }

    @property
    def _v2(self) -> bool:
        """True when the caller supplied any v2 context (see the class docstring)."""
        return any(value is not None for value in (
            self.scan_root, self.descriptors, self.verification, self.fixes, self.meta))

    def _issue_dicts(self) -> List[Dict[str, Any]]:
        """Per-issue JSON objects: v1 keys first and unchanged, then the additive v2 keys."""
        from pyspector.findings.enrich import report_fields

        descriptors = self._descriptors() if self._v2 else None
        out: List[Dict[str, Any]] = []
        for index, issue in enumerate(self.issues):
            item = self._v1_issue(issue)
            if descriptors is not None:
                descriptor = descriptors[index]
                item.update(report_fields(descriptor))
                finding_id = descriptor.finding_id
                verification = (self.verification or {}).get(finding_id)
                if verification is not None:
                    item.update(verification.to_report_fields())
                fix = (self.fixes or {}).get(finding_id)
                if fix is not None:
                    item.update(fix.to_report_fields())
            out.append(item)
        return out

    def to_json(self) -> str:
        report: Dict[str, Any] = {
            "summary": {"issue_count": len(self.issues)},
            "issues": self._issue_dicts(),
        }
        if not self._v2:
            return json.dumps(report, indent=2)
        # v2 top level (additive; the v1 keys above keep their position and shape)
        report["schema_version"] = 2
        # the spector report contract: Satori recognizes the report, and names its findings, by `tool`
        from pyspector.satori_format import tool_identity
        report["tool"] = tool_identity(_PYSPECTOR_VERSION)
        report["scanner"] = {"name": "pyspector", "version": _PYSPECTOR_VERSION}
        revision = _git_revision(self.scan_root)
        if revision:
            report["git"] = {"revision": revision}
        if self.meta is not None and self.meta.get("verified", True):
            summary = self.meta.get("summary")
            report["verify"] = {
                "mode": self.meta.get("mode"),
                "runtime": self.meta.get("runtime"),
                "summary": summary if summary is not None else {},
            }
            for key in ("fix", "runtimes_used", "infrastructure_errors", "recipes", "timing"):
                if self.meta.get(key) not in (None, [], {}):
                    report["verify"][key] = self.meta[key]
        # the same findings in the shape Satori's verification-aware parser reads (see satori_format)
        from pyspector.satori_format import jsspector_findings
        report["findings"] = jsspector_findings(report)

        return json.dumps(report, indent=2)

    # ------------------------------------------------------------------ #
    #  SARIF                                                             #
    # ------------------------------------------------------------------ #

    def _sarif_properties(self, index: int) -> Optional[Dict[str, Any]]:
        """Verification/fix facts for one SARIF result (``None`` - and no ``properties`` key - when the
        scan did not verify, so plain SARIF output is unchanged)."""
        if not self.verification and not self.fixes:
            return None
        descriptors = self._descriptors()
        if descriptors is None:
            return None
        finding_id = descriptors[index].finding_id
        props: Dict[str, Any] = {"finding_id": finding_id}
        verification = (self.verification or {}).get(finding_id)
        if verification is not None:
            exploitation = verification.to_report_fields().get("exploitation", {})
            props["exploitation"] = exploitation.get("outcome")
            props["verified"] = exploitation.get("outcome") == "verified"
        fix = (self.fixes or {}).get(finding_id)
        if fix is not None:
            fix_fields = fix.to_report_fields().get("fix", {})
            props["fix"] = fix_fields.get("outcome")
            if fix_fields.get("diff"):
                props["fix_operator"] = fix_fields.get("operator")
        return {"pyspector": props}

    def to_sarif(self) -> str:

        rule_index_map: dict[str, int] = {}
        rules: list[ReportingDescriptor] = []

        for issue in self.issues:

            if issue.rule_id in rule_index_map:
                continue

            severity_key = _severity_key(issue)

            rule = ReportingDescriptor(
                id=issue.rule_id,
                name=issue.rule_id,
                short_description=MultiformatMessageString(
                    text=issue.description
                ),
                help=MultiformatMessageString(
                    text=issue.remediation or issue.description,
                    markdown=(
                        f"**Remediation:** {issue.remediation}"
                        if issue.remediation
                        else None
                    ),
                ),
                default_configuration=ReportingConfiguration(
                    level=_SEVERITY_TO_SARIF_LEVEL.get(
                        severity_key,
                        "warning",
                    )
                ),
                properties={"tags": [f"external/cwe/{issue.cwe.lower()}"]} if issue.cwe else None,
            )

            rule_index_map[issue.rule_id] = len(rules)
            rules.append(rule)

        driver = ToolComponent(
            name="PySpector",
            version=_PYSPECTOR_VERSION,
            information_uri="https://github.com/your-org/pyspector",
            rules=rules,
        )

        tool = Tool(driver=driver)

        results: list[Result] = []

        for issue_index, issue in enumerate(self.issues):

            severity_key = _severity_key(issue)
            level = _SEVERITY_TO_SARIF_LEVEL.get(
                severity_key,
                "warning",
            )

            region = Region(
                start_line=issue.line_number,
                snippet=MultiformatMessageString(
                    text=issue.code.strip()
                ),
            )

            location = Location(
                physical_location=PhysicalLocation(
                    artifact_location=ArtifactLocation(
                        uri=issue.file_path,
                        uri_base_id="%SRCROOT%",
                    ),
                    region=region,
                )
            )

            result = Result(
                rule_id=issue.rule_id,
                rule_index=rule_index_map[issue.rule_id],
                level=level,
                message=Message(text=issue.description),
                locations=[location],
                properties=self._sarif_properties(issue_index),
            )

            results.append(result)

        run = Run(tool=tool, results=results)

        log = SarifLog(
            version="2.1.0",
            schema_uri=(
                "https://raw.githubusercontent.com/oasis-tcs/"
                "sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
            ),
            runs=[run],
        )

        return json.dumps(_clean(log), indent=2)

    # ------------------------------------------------------------------ #
    #  HTML                                                              #
    # ------------------------------------------------------------------ #

    def to_html(self) -> str:
        html = f"""
        <html>
        <head><title>PySpector Scan Report</title></head>
        <body>
        <h1>PySpector Scan Report</h1>
        <h2>Found {len(self.issues)} issues.</h2>
        <table border='1' style='border-collapse: collapse; width: 100%;'>
        <tr style='background-color: #f2f2f2;'>
            <th style='padding: 8px;'>File</th>
            <th style='padding: 8px;'>Line</th>
            <th style='padding: 8px;'>Severity</th>
            <th style='padding: 8px;'>Description</th>
            <th style='padding: 8px;'>Code</th>
        </tr>
        """

        proofs = self._proofs()
        for index, issue in enumerate(self.issues):
            html += f"""
            <tr>
                <td style='padding: 8px;'>{html_module.escape(issue.file_path)}</td>
                <td style='padding: 8px;'>{issue.line_number}</td>
                <td style='padding: 8px;'>{html_module.escape(str(issue.severity))}</td>
                <td style='padding: 8px;'>{html_module.escape(issue.description)}</td>
                <td style='padding: 8px;'><pre><code>{html_module.escape(issue.code)}</code></pre></td>
            </tr>
            """
            if index in proofs:
                from pyspector.explain import render_proof

                proof = html_module.escape("\n".join(render_proof(proofs[index])))
                html += f"""
            <tr>
                <td colspan='5' style='padding: 8px;'><pre><code>{proof}</code></pre></td>
            </tr>
            """

        html += "</table></body></html>"

        return html
