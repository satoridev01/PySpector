"""The fix engine: choose an operator, produce a validated whole diff, never guess.

Flow of :meth:`FixEngine.propose`
    1. Candidate order: operators selected by *stable/candidate* recipes first (guidance and
       quarantined recipes are inert; unknown operators, wrong family and invalid parameters are
       rejected and recorded), then the native operators registered for the finding's family, in
       registry order.
    2. For each candidate: ``match`` (an operator may return ``None`` = not applicable, or refuse with
       :class:`NoSafeFix`) -> ``apply`` (pure, returns whole-file text) -> validation.
    3. Validation of every edit: the new text re-encodes losslessly, parses (``ast``), differs from the
       original, **changed the targeted lines**, satisfies the operator's postconditions and applies
       cleanly to a scratch COPY of the touched files.
    4. The proposal carries a single complete unified diff (never truncated), the operator id, the
       typed parameters, every edit and the recipe attribution.

Invariants
    * The project tree is never written; ``propose`` only reads it.
    * No safe fix -> a :class:`NoSafeFix` *value* (``propose``) or exception (``propose_or_raise``);
      the first refusal reason is preserved.  Nothing is ever invented.
    * A recipe can only choose ``(operator id, typed params)``; both are validated by the registry.
    * Deterministic: same tree + descriptor + recipes -> same proposal.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple, Union

from pyspector.findings.model import FindingDescriptor
from pyspector.fix import diffing, registry as _registry
from pyspector.fix.models import FixResult
from pyspector.fix.operators.base import Edit, Match, MatchContext, NoSafeFix, build_context
from pyspector.fix.registry import ParamError, Registry, UnknownOperator
from pyspector.fix.treecopy import remove_tree, restore_files, snapshot_files, write_file_atomic
from pyspector.telemetry import EventLog
from pyspector.verify.models import RecipeAttribution, VerificationResult

#: Recipe maturities whose operators may run (guidance is inert, quarantined is disabled).
RUNNABLE_MATURITIES = ("candidate", "stable")


@dataclass
class FixCandidate:
    """An operator selection made by a recipe: id + typed parameters, nothing else."""

    operator: str
    params: Dict[str, Any] = field(default_factory=dict)
    recipe_id: Optional[str] = None
    maturity: str = "stable"
    deferred_preconditions: Tuple[str, ...] = ()    # proven by the operator against the code (see FixEngine)


class RecipeProvider(Protocol):
    def fix_candidates(self, descriptor: FindingDescriptor) -> List[FixCandidate]: ...


class StaleTreeError(Exception):
    """A tree does not hold the original bytes a proposal was made against."""


@dataclass
class FixProposal:
    finding_id: str
    operator: str
    params: Dict[str, Any]
    edits: List[Edit]
    diff: str
    file: str
    files: List[str]
    originals: Dict[str, Optional[bytes]]          # rel path -> original bytes (None = new file)
    new_contents: Dict[str, bytes]                 # rel path -> new bytes
    recipe: Optional[RecipeAttribution] = None
    rejected_recipes: List[RecipeAttribution] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    timing: Dict[str, float] = field(default_factory=dict)

    def apply_to(self, tree: Union[str, Path]) -> None:
        """Write the edited files into ``tree`` (which must hold the original bytes)."""
        root = Path(tree)
        current = snapshot_files(root, self.originals)
        for rel, original in self.originals.items():
            if current[rel] != original:
                raise StaleTreeError("%s does not match the file this fix was proposed against" % rel)
        for rel, data in self.new_contents.items():
            write_file_atomic(root / rel, data)

    def restore(self, tree: Union[str, Path]) -> None:
        """Put the original bytes back (removing files the fix created)."""
        restore_files(Path(tree), self.originals)

    def original_digests(self) -> Dict[str, Optional[str]]:
        return {rel: (hashlib.sha256(d).hexdigest() if d is not None else None) for rel, d in self.originals.items()}

    def fix_result(self, outcome: str = "unproven", reason: str = "") -> FixResult:
        """A :class:`FixResult` pre-filled with this proposal (steps/outcome to be set by the proof)."""
        return FixResult(finding_id=self.finding_id, outcome=outcome, reason=reason, operator=self.operator,
                         params=dict(self.params), recipe=self.recipe, file=self.file, files=list(self.files),
                         diff=self.diff)


def _deduplicate_inserted_definitions(original: bytes, combined: bytes, rel: str) -> bytes:
    """Remove byte-identical top-level helpers independently inserted at different safe locations."""
    try:
        before = ast.parse(original, filename=rel)
        after = ast.parse(combined, filename=rel)
    except (SyntaxError, ValueError):
        return combined
    existing = {getattr(node, "name", "") for node in before.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    lines = combined.splitlines(keepends=True)
    seen: Dict[Tuple[type, str, bytes], int] = {}
    duplicate_ranges: List[Tuple[int, int]] = []
    for node in after.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or node.name in existing:
            continue
        first = min([node.lineno] + [decorator.lineno for decorator in getattr(node, "decorator_list", [])]) - 1
        last = int(node.end_lineno or node.lineno)
        source = b"".join(lines[first:last]).strip()
        key = (type(node), node.name, source)
        if key in seen:
            duplicate_ranges.append((first, last))
        else:
            seen[key] = first
    for first, last in reversed(duplicate_ranges):
        del lines[first:last]
    return b"".join(lines)


def combine_proposals(project_root: Union[str, Path], finding_id: str,
                      proposals: Sequence[FixProposal]) -> FixProposal:
    """Compose independent validated proposals against one original tree.

    A request can reach several sinks after the targeted sink is removed.  In that case the strict replay
    correctly rejects a single-sink patch because the external effect still happens.  This function combines
    the deterministic patches for those sibling sinks without weakening that proof.  Every proposal must be
    based on the same bytes; identical insertions are coalesced and overlapping edits are refused.
    """
    root = Path(project_root)
    if len(proposals) < 2:
        raise NoSafeFix("at least two safe fixes are required for a combined fix", "combined-safe-fixes")
    originals: Dict[str, Optional[bytes]] = {}
    by_file: Dict[str, List[Tuple[Optional[bytes], bytes]]] = {}
    for proposal in proposals:
        for rel, new_bytes in proposal.new_contents.items():
            original = proposal.originals[rel]
            if rel in originals and originals[rel] != original:
                raise NoSafeFix("the sibling fixes were proposed against different bytes for %s" % rel,
                                "combined-safe-fixes")
            originals[rel] = original
            by_file.setdefault(rel, []).append((original, new_bytes))

    new_contents: Dict[str, bytes] = {}
    changes: List[Tuple[str, Optional[str], Optional[str]]] = []
    for rel in sorted(by_file):
        original = originals[rel]
        current = (root / rel).read_bytes() if (root / rel).is_file() else None
        if current != original:
            raise NoSafeFix("%s no longer matches the sibling fixes' original tree" % rel,
                            "combined-safe-fixes")
        variants = by_file[rel]
        if original is None:
            created = {new for _old, new in variants}
            if len(created) != 1:
                raise NoSafeFix("the sibling fixes create %s with different contents" % rel,
                                "combined-safe-fixes")
            combined = next(iter(created))
            old_text: Optional[str] = None
        else:
            base = original.splitlines(keepends=True)
            edits: List[Tuple[int, int, Tuple[bytes, ...]]] = []
            for _old, new_bytes in variants:
                revised = new_bytes.splitlines(keepends=True)
                for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
                        a=base, b=revised, autojunk=False).get_opcodes():
                    if tag != "equal":
                        edit = (i1, i2, tuple(revised[j1:j2]))
                        if edit not in edits:
                            edits.append(edit)
            edits.sort(key=lambda item: (item[0], item[1], item[2]))
            for left, right in zip(edits, edits[1:]):
                l1, l2, _lr = left
                r1, r2, _rr = right
                overlaps = (l1 == l2 and r1 <= l1 <= r2) or (r1 == r2 and l1 <= r1 <= l2) \
                    or (l1 < r2 and r1 < l2)
                if overlaps:
                    raise NoSafeFix("the sibling fixes overlap in %s" % rel, "combined-safe-fixes")
            combined_lines = list(base)
            for i1, i2, replacement in reversed(edits):
                combined_lines[i1:i2] = replacement
            combined = b"".join(combined_lines)
            if rel.endswith(".py"):
                combined = _deduplicate_inserted_definitions(original, combined, rel)
            try:
                old_text = original.decode("utf-8")
            except UnicodeDecodeError:
                raise NoSafeFix("%s is not UTF-8: sibling fixes cannot be combined safely" % rel,
                                "combined-safe-fixes")
        try:
            new_text = combined.decode("utf-8")
        except UnicodeDecodeError:
            raise NoSafeFix("the combined contents of %s are not UTF-8" % rel, "combined-safe-fixes")
        if rel.endswith(".py"):
            try:
                ast.parse(combined, filename=rel)
            except (SyntaxError, ValueError) as exc:
                raise NoSafeFix("the combined file %s does not parse: %s" % (rel, exc),
                                "combined-safe-fixes")
        if combined != original:
            new_contents[rel] = combined
            changes.append((rel, old_text, new_text))
    if not new_contents:
        raise NoSafeFix("the combined fix changes nothing", "combined-safe-fixes")

    ids = list(dict.fromkeys(proposal.finding_id for proposal in proposals))
    operators = list(dict.fromkeys(proposal.operator for proposal in proposals))
    notes = list(dict.fromkeys(note for proposal in proposals for note in proposal.notes))
    proposal = FixProposal(
        finding_id=finding_id,
        operator="combined-safe-fixes",
        params={"finding_ids": ids, "operators": operators},
        edits=[edit for candidate in proposals for edit in candidate.edits],
        diff=diffing.multi_file_diff(changes),
        file=sorted(new_contents)[0],
        files=sorted(new_contents),
        originals={rel: originals[rel] for rel in new_contents},
        new_contents=new_contents,
        notes=notes,
    )
    FixEngine._scratch_check(root, proposal, proposal.operator)
    FixEngine._diff_roundtrip_check(proposal, proposal.operator)
    return proposal


def project_facts(root: Path, descriptor: FindingDescriptor,
                  verification: Optional[VerificationResult]) -> Dict[str, Any]:
    facts: Dict[str, Any] = {
        "framework": descriptor.normalized_framework,
        "verified": bool(verification is not None and verification.outcome == "verified"),
        "family": descriptor.family,
    }
    # the app's documented use of the tainted input, which the verification replayed as a legitimate control
    documented = (getattr(verification, "presentation", None) or {}).get("documented_usage") if verification else None
    if isinstance(documented, dict) and documented.get("value"):
        facts["documented_values"] = [str(documented["value"])] + [
            str(other.get("value")) for other in documented.get("others") or []
            if isinstance(other, dict) and other.get("value")]
    pv = root / ".python-version"
    try:
        if pv.is_file():
            facts["python_version"] = pv.read_text(encoding="utf-8", errors="replace").split()[0]
    except (OSError, IndexError):
        pass
    return facts


class FixEngine:
    def __init__(self, registry: Optional[Registry] = None, events: Optional[EventLog] = None) -> None:
        self.registry = registry or _registry.default_registry()
        self.events = events

    # -- public ------------------------------------------------------------------------------
    def propose(self, project_root: Union[str, Path], descriptor: FindingDescriptor,
                verification: Optional[VerificationResult] = None,
                recipes: Optional[RecipeProvider] = None) -> Union[FixProposal, NoSafeFix]:
        """A validated :class:`FixProposal`, or the :class:`NoSafeFix` explaining the refusal."""
        started = time.monotonic()
        rejected: List[RecipeAttribution] = []
        attempts = self._attempts(descriptor, recipes, rejected)
        refusals: List[Tuple[Optional[str], str]] = []
        try:
            ctx = build_context(project_root, descriptor, project_facts(Path(project_root), descriptor, verification))
        except NoSafeFix as exc:
            return self._refuse(descriptor, [(None, exc.reason)])
        for op_id, params, candidate in attempts:
            try:
                if candidate is not None:
                    self._prove_recipe_preconditions(ctx, op_id, candidate)
                proposal = self._try(ctx, op_id, params)
            except NoSafeFix as exc:
                refusals.append((op_id, exc.reason))
                self._emit("fix.refused", operator=op_id, reason=exc.reason, finding_id=descriptor.finding_id)
                if candidate is not None:
                    rejected.append(RecipeAttribution(id=candidate.recipe_id or "", kind="fix",
                                                      maturity=candidate.maturity, role="rejected"))
                continue
            if proposal is None:
                continue  # operator not applicable
            if candidate is not None and candidate.recipe_id:
                proposal.recipe = RecipeAttribution(
                    id=candidate.recipe_id, kind="fix", maturity=candidate.maturity,
                    role="accelerated" if self._native_would_fix(ctx, descriptor) else "enabled")
            proposal.rejected_recipes = rejected
            proposal.timing["propose_s"] = round(time.monotonic() - started, 6)
            self._emit("fix.proposed", operator=op_id, finding_id=descriptor.finding_id,
                       recipe=candidate.recipe_id if candidate else None, files=proposal.files)
            return proposal
        return self._refuse(descriptor, refusals)

    def propose_or_raise(self, project_root: Union[str, Path], descriptor: FindingDescriptor,
                         verification: Optional[VerificationResult] = None,
                         recipes: Optional[RecipeProvider] = None) -> FixProposal:
        result = self.propose(project_root, descriptor, verification, recipes)
        if isinstance(result, NoSafeFix):
            raise result
        return result

    @staticmethod
    def no_safe_fix_result(descriptor: FindingDescriptor, refusal: NoSafeFix) -> FixResult:
        """The report-level result for a finding that has no safe fix (the vulnerability stays reported)."""
        return FixResult(finding_id=descriptor.finding_id, outcome="no-safe-fix", reason=refusal.reason,
                         operator=refusal.operator)

    # -- internals ---------------------------------------------------------------------------
    def _emit(self, event: str, **fields: Any) -> None:
        if self.events is not None:
            self.events.emit(event, **fields)

    def _refuse(self, descriptor: FindingDescriptor, refusals: Sequence[Tuple[Optional[str], str]]) -> NoSafeFix:
        """One :class:`NoSafeFix`: the first refusal's reason (all of them when several differ)."""
        if not refusals:
            return NoSafeFix("no fix operator applies to this finding (family %r)" % (descriptor.family,))
        reasons: List[str] = []
        for _op, reason in refusals:
            if reason not in reasons:
                reasons.append(reason)
        return NoSafeFix("; ".join(reasons), refusals[0][0])

    def _attempts(self, descriptor: FindingDescriptor, recipes: Optional[RecipeProvider],
                  rejected: List[RecipeAttribution]) -> List[Tuple[str, Dict[str, Any], Optional[FixCandidate]]]:
        attempts: List[Tuple[str, Dict[str, Any], Optional[FixCandidate]]] = []
        seen: List[Tuple[str, str]] = []
        if recipes is not None:
            try:
                candidates = list(recipes.fix_candidates(descriptor))
            except Exception as exc:  # a broken provider must never break fixing
                self._emit("fix.recipes_error", error="%s: %s" % (type(exc).__name__, exc))
                candidates = []
            for cand in candidates:
                if cand.maturity not in RUNNABLE_MATURITIES:
                    continue  # guidance is inert, quarantined disabled
                try:
                    op = self.registry.get(cand.operator)
                    if descriptor.family not in op.families:
                        raise ParamError("operator %r does not handle family %r" % (cand.operator, descriptor.family))
                    params = self.registry.validate_params(cand.operator, cand.params)
                except (UnknownOperator, ParamError) as exc:
                    self._emit("fix.recipe_rejected", recipe=cand.recipe_id, operator=cand.operator, reason=str(exc))
                    rejected.append(RecipeAttribution(id=cand.recipe_id or "", kind="fix",
                                                      maturity=cand.maturity, role="rejected"))
                    continue
                key = (op.id, repr(sorted(params.items())))
                if key not in seen:
                    seen.append(key)
                    attempts.append((op.id, params, cand))
        for op in self.registry.for_family(descriptor.family):
            params = self.registry.validate_params(op.id, {})
            key = (op.id, repr(sorted(params.items())))
            if key not in seen:
                seen.append(key)
                attempts.append((op.id, params, None))
        return attempts

    def _prove_recipe_preconditions(self, ctx: MatchContext, op_id: str, candidate: FixCandidate) -> None:
        """Enforce the recipe's ``deferred_preconditions`` that the operator proves natively.

        A recipe selects an operator and its parameters; it must never override a refusal of the operator's
        own contract inference (``getattr(os, name)`` has no derivable allowlist, ``str(eval(expr))`` is a
        calculator).  For every precondition the operator declares in ``native_preconditions`` the operator is
        therefore first applied with its native (default) parameters: a refusal there is the recipe's refusal."""
        op = self.registry.get(op_id)
        needed = [p for p in (getattr(candidate, "deferred_preconditions", None) or ())
                  if p in getattr(op, "native_preconditions", ())]
        if not needed:
            return
        match = op.match(ctx)
        if match is None:
            return
        try:
            op.apply(match, self.registry.validate_params(op_id, {}))
        except NoSafeFix as exc:
            raise NoSafeFix("recipe precondition %r is not proven: %s" % (needed[0], exc.reason), op_id)

    def _native_would_fix(self, ctx: MatchContext, descriptor: FindingDescriptor) -> bool:
        """Would the native operators (default parameters) have produced a fix without the recipe?
        ``accelerated`` recipes only reorder/parameterise; ``enabled`` ones made the fix possible."""
        for op in self.registry.for_family(descriptor.family):
            try:
                if self._try(ctx, op.id, self.registry.validate_params(op.id, {})) is not None:
                    return True
            except NoSafeFix:
                continue
        return False

    def _try(self, ctx: MatchContext, op_id: str, params: Dict[str, Any]) -> Optional[FixProposal]:
        op = self.registry.get(op_id)
        match = op.match(ctx)
        if match is None:
            return None
        edit = op.apply(match, params)
        return self._validate(ctx, op, match, edit, params)

    def _validate(self, ctx: MatchContext, op: Any, match: Match, edit: Edit, params: Dict[str, Any]) -> FixProposal:
        root = ctx.project_root
        files = edit.all_files()
        originals: Dict[str, Optional[bytes]] = {}
        new_contents: Dict[str, bytes] = {}
        changes: List[Tuple[str, Optional[str], Optional[str]]] = []
        for rel in sorted(files):
            self._check_rel(root, rel)
            new_text = files[rel]
            encoding = edit.encoding if rel == edit.file else "utf-8"
            try:
                new_bytes = new_text.encode(encoding)
                if new_bytes.decode(encoding) != new_text:
                    raise ValueError("lossy re-encoding")
            except (UnicodeError, LookupError, ValueError) as exc:
                raise NoSafeFix("the edited text cannot be written back as %s: %s" % (encoding, exc), op.id)
            if rel.endswith(".py"):
                try:
                    ast.parse(new_bytes, filename=rel)
                except (SyntaxError, ValueError) as exc:
                    raise NoSafeFix("the fixed file %s does not parse: %s" % (rel, exc), op.id)
            path = root / rel
            old_bytes = path.read_bytes() if path.is_file() else None
            if old_bytes == new_bytes:
                if rel == edit.file:
                    raise NoSafeFix("the edit changes nothing", op.id)
                continue
            old_text: Optional[str]
            if old_bytes is None:
                old_text = None
            elif rel == edit.file:
                old_text = ctx.parsed.text
            else:
                old_text = old_bytes.decode("utf-8", "replace")
            originals[rel] = old_bytes
            new_contents[rel] = new_bytes
            if old_bytes is not None and old_bytes.startswith(b"\xef\xbb\xbf") and old_text is not None:
                # the parsed text excludes the byte order mark, the file (and so ``git apply``) does not: keep it
                # in the first line of the rendered diff so context and removed lines match the bytes
                if not old_text.startswith("\ufeff"):
                    old_text = "\ufeff" + old_text
                if new_text is not None and not new_text.startswith("\ufeff"):
                    new_text = "\ufeff" + new_text
            changes.append((rel, old_text, new_text))
        if edit.file not in new_contents:
            raise NoSafeFix("the edit changes nothing", op.id)
        self._check_target_changed(ctx, match, edit, op.id)
        problems = op.postconditions(ctx, edit, params)
        if problems:
            raise NoSafeFix("postcondition failed: %s" % "; ".join(problems), op.id)
        proposal = FixProposal(
            finding_id=ctx.descriptor.finding_id, operator=op.id, params=dict(params), edits=[edit],
            diff=diffing.multi_file_diff(changes), file=edit.file, files=sorted(new_contents),
            originals=originals, new_contents=new_contents, notes=list(edit.notes))
        self._scratch_check(root, proposal, op.id)
        self._diff_roundtrip_check(proposal, op.id)
        return proposal

    @staticmethod
    def _diff_roundtrip_check(proposal: FixProposal, op_id: str) -> None:
        """The published ``diff`` (rendered from decoded text) must apply to the ORIGINAL bytes and give exactly
        ``new_contents`` - the proof applies bytes, the PR workflow applies the diff.  Files whose bytes cannot be
        represented in a text patch (non-UTF-8 source encoding, lone CR line endings) are refused up front;
        when ``git`` is available the diff is also applied for real on a scratch copy."""
        for rel, data in proposal.originals.items():
            if data is None:
                continue
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                raise NoSafeFix("%s is not UTF-8: the text diff would not apply to its bytes" % rel, op_id)
            if re.search(rb"\r(?!\n)", data):
                raise NoSafeFix("%s contains lone carriage returns: the text diff would not apply" % rel, op_id)
        git = shutil.which("git")
        if git is None or not proposal.diff:
            return
        holder = tempfile.mkdtemp(prefix="pyspector-diffcheck-")
        try:
            scratch = Path(holder)
            for rel, data in proposal.originals.items():
                if data is not None:
                    target = scratch / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": holder, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}
            try:
                res = subprocess.run([git, "apply", "--whitespace=nowarn", "-"], input=proposal.diff.encode("utf-8"),
                                     cwd=holder, env=env, capture_output=True, timeout=30)
            except (OSError, subprocess.SubprocessError, UnicodeEncodeError):
                return          # cannot check here: the byte-level proof above still holds
            if res.returncode != 0:
                raise NoSafeFix("the published diff does not apply to the original file: %s"
                                % res.stderr.decode("utf-8", "replace").strip().splitlines()[0][:200], op_id)
            for rel, data in proposal.new_contents.items():
                if (scratch / rel).read_bytes() != data:
                    raise NoSafeFix("the published diff does not reproduce the fixed file (%s)" % rel, op_id)
        finally:
            remove_tree(holder)

    @staticmethod
    def _check_rel(root: Path, rel: str) -> None:
        if not rel or os.path.isabs(rel) or ".." in rel.replace("\\", "/").split("/"):
            raise NoSafeFix("the edit targets an unsafe path %r" % rel)
        real = Path(os.path.realpath(str(root / rel)))
        try:
            real.relative_to(root)
        except ValueError:
            raise NoSafeFix("the edit targets a path outside the project: %s" % rel)

    @staticmethod
    def _check_target_changed(ctx: MatchContext, match: Match, edit: Edit, op_id: str) -> None:
        try:
            span = ctx.parsed.span(match.node)
        except Exception:
            return  # the target is not part of this module (cross-file operator): nothing to compare
        if not diffing.touches_lines(ctx.parsed.text, edit.new_source, span.line, span.end_line):
            raise NoSafeFix("the edit did not change the targeted code (lines %d-%d)" % (span.line, span.end_line),
                            op_id)

    @staticmethod
    def _scratch_check(root: Path, proposal: FixProposal, op_id: str) -> None:
        """Apply the proposal to a scratch COPY of the touched files and re-verify the result."""
        holder = tempfile.mkdtemp(prefix="pyspector-propose-")
        try:
            scratch = Path(holder)
            for rel, data in proposal.originals.items():
                if data is not None:
                    target = scratch / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            try:
                proposal.apply_to(scratch)
            except (StaleTreeError, OSError) as exc:
                raise NoSafeFix("the fix does not apply cleanly: %s" % exc, op_id)
            for rel, data in proposal.new_contents.items():
                written = (scratch / rel).read_bytes()
                if written != data:
                    raise NoSafeFix("the fix did not round-trip on the scratch copy (%s)" % rel, op_id)
                if rel.endswith(".py"):
                    try:
                        ast.parse(written, filename=rel)
                    except (SyntaxError, ValueError) as exc:
                        raise NoSafeFix("the fixed file %s does not parse: %s" % (rel, exc), op_id)
        finally:
            remove_tree(holder)


def propose_fix(project_root: Union[str, Path], descriptor: FindingDescriptor,
                verification: Optional[VerificationResult] = None,
                recipes: Optional[RecipeProvider] = None,
                events: Optional[EventLog] = None) -> Union[FixProposal, NoSafeFix]:
    """Module-level convenience (``ARCHITECTURE.md`` 6.1 ``propose_fix``)."""
    return FixEngine(events=events).propose(project_root, descriptor, verification, recipes)
