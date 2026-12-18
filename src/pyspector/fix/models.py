"""Fix-result models for the typed deterministic fixer and its proof sandwich.

A fix is publishable only after the complete proof sandwich (plan section 3); :meth:`FixResult.proof_errors`
encodes that rule once.  Operators come from the allowlisted registry (``pyspector.fix.registry``);
recipe data may only *select and parameterise* an operator, never execute code.

Extend by adding fields with defaults.  Python 3.9 compatible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pyspector.findings.model import to_plain
from pyspector.verify.models import RecipeAttribution

FIX_OUTCOMES = (
    "proven",         # complete proof sandwich passed
    "unproven",       # a candidate was produced but a sandwich step failed
    "no-safe-fix",    # behavioural contract could not be inferred safely - report the vulnerability only
    "not-attempted",
    "regressed",      # fix blocked the exploit but broke a legitimate control / tests
)

#: The six steps, in order (plan section 3).  The names are stable (the v2 report schema, the fix-recipe proof gates
#: and the attestations key on them); the bypass-variant checks and the re-application of the fix are recorded in the
#: ``detail``/``data`` of steps 1, 4 and 6 (``pyspector.fix.proof``).
PROOF_SANDWICH_STEPS = (
    "reproduce-original",     # 1. reproduce the exploit (and replay its bypass variants) on the vulnerable tree
    "apply-codemod",          # 2. apply the codemod
    "build-and-tests",        # 3. build and run existing tests
    "exploit-blocked",        # 4. original exploit, and every variant that reproduced in 1, no longer works
    "controls-preserved",     # 5. negative and legitimate controls still behave correctly
    "restore-and-reproduce",  # 6. restore the vulnerable tree and reproduce the exploit again, then apply the fix
                              #    again and see it blocked again
)


@dataclass
class ProofStep:
    name: str                             # one of PROOF_SANDWICH_STEPS
    passed: bool
    detail: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    duration_s: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProofStep":
        return cls(
            name=str(data.get("name", "")),
            passed=bool(data.get("passed", False)),
            detail=str(data.get("detail", "")),
            data=dict(data.get("data") or {}),
            duration_s=float(data.get("duration_s", 0.0)),
        )


@dataclass
class FixResult:
    finding_id: str
    outcome: str = "not-attempted"        # one of FIX_OUTCOMES
    reason: str = ""
    operator: Optional[str] = None        # allowlisted operator id
    params: Dict[str, Any] = field(default_factory=dict)     # typed operator parameters (no code)
    recipe: Optional[RecipeAttribution] = None
    file: Optional[str] = None            # primary file changed (POSIX, relative)
    files: List[str] = field(default_factory=list)
    diff: str = ""                        # unified diff, kept whole or not at all
    steps: List[ProofStep] = field(default_factory=list)
    benign_status: Optional[int] = None   # HTTP status of the legitimate control after the fix
    timing: Dict[str, float] = field(default_factory=dict)
    ai: Dict[str, Any] = field(default_factory=dict)      # AI fix lanes asked (models, candidates, cost)

    def proof_errors(self) -> List[str]:
        """Reasons why ``outcome == 'proven'`` is NOT justified; empty when the sandwich is complete."""
        errs: List[str] = []
        by_name = {s.name: s for s in self.steps}
        for name in PROOF_SANDWICH_STEPS:
            step = by_name.get(name)
            if step is None:
                errs.append("missing proof step %r" % (name,))
            elif not step.passed:
                errs.append("proof step %r failed" % (name,))
        if [s.name for s in self.steps if s.name in PROOF_SANDWICH_STEPS] != [
            n for n in PROOF_SANDWICH_STEPS if n in by_name
        ]:
            errs.append("proof steps are out of order")
        if not self.diff.strip():
            errs.append("no diff recorded")
        if not self.operator:
            errs.append("no operator recorded")
        return errs

    def is_proven(self) -> bool:
        return self.outcome == "proven" and not self.proof_errors()

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FixResult":
        return cls(
            finding_id=str(data.get("finding_id", "")),
            outcome=str(data.get("outcome", "not-attempted")),
            reason=str(data.get("reason", "")),
            operator=data.get("operator"),
            params=dict(data.get("params") or {}),
            recipe=RecipeAttribution.from_dict(data["recipe"]) if data.get("recipe") else None,
            file=data.get("file"),
            files=[str(f) for f in (data.get("files") or [])],
            diff=str(data.get("diff", "")),
            steps=[ProofStep.from_dict(s) for s in (data.get("steps") or [])],
            benign_status=data.get("benign_status"),
            timing={str(k): float(v) for k, v in (data.get("timing") or {}).items()},
            ai=dict(data.get("ai") or {}),
        )

    def to_report_fields(self) -> Dict[str, Any]:
        """JSON v2 per-finding ``fix`` object; the report contract's findings carry its ``diff``/
        ``outcome``/``strategy``/``file``/``benign_status`` to Satori, whose PR workflow consumes them."""
        errors = self.proof_errors() if self.outcome == "proven" else []
        outcome = self.outcome if not errors else "unproven"
        fix: Dict[str, Any] = {"outcome": outcome}
        if self.reason or errors:
            fix["reason"] = self.reason if not errors else "; ".join(errors)
        if self.operator:
            fix["strategy"] = self.operator
            fix["operator"] = self.operator
        if self.params:
            fix["params"] = dict(self.params)
        if self.recipe is not None:
            fix["recipe"] = self.recipe.to_dict()
        if self.file:
            fix["file"] = self.file
        if self.files:
            fix["files"] = list(self.files)
        if self.diff.strip():
            fix["diff"] = self.diff
        if self.benign_status is not None:
            fix["benign_status"] = self.benign_status
        if self.steps:
            fix["validation"] = {"steps": [s.to_dict() for s in self.steps]}
        if self.ai:
            fix["ai"] = dict(self.ai)
        if self.timing:
            fix["timing"] = dict(self.timing)
        return {"fix": to_plain(fix)}
