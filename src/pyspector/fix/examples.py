"""Private exact replay of proven model-written fixes, and the proven examples the AI fix lane is shown.

As JSSpector's fix examples (``verify/recipes.rs``: ``Book::replay``, ``example_path``): a fix the AI fix lane wrote
and proved - and, when the run peer-reviews its findings, that the reviewer approved for its exact diff - is kept as
an *example*: the finding's stable identity (``finding_id``), its file, the SHA-256 of the file bytes the change
applies to and the exact unified diff.  When the same finding is met again on the same bytes (a rerun, a backfill
replay, a resumed pass), the fix pipeline tries that diff first (strategy ``replay``): it is validated like a model
candidate and is ``proven`` only by the complete proof sandwich again; a replay that fails is just a rejected
candidate the AI fix lane is told about.

Examples are PRIVATE run evidence: paths, code and identifiers in them can identify the repository.  The store lives
in the run's private state (``<state>/evolve/fix-examples`` for ``pyspector online``, the backfill's private output
directory), never in the public corpus or the package; directories are 0700, files 0600, writes atomic renames.
Layout: ``<dir>/<family>/<finding_id>-<sha256 of the original bytes>.json``.  Reads are bounded and validated;
anything malformed is ignored.

:func:`prompt_examples` gathers the bounded examples the AI fix lane's prompt shows (as untrusted data) for a finding:
the corpus guidance fix recipes that match it (closed-vocabulary data only) and bounded excerpts of the changes this
store holds for other findings of its family.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from pyspector.evolve import operator_ids as ids
from pyspector.findings.model import CAUSAL_FAMILIES, FLOW_SHAPES, SUPPORTED_FRAMEWORKS
from pyspector.fix import diffing, transformations

SCHEMA_VERSION = 1
#: The strategy (``FixResult.operator``) of a replayed example, and the lanes whose proven fixes are examples
#: (``ai_fix.LANE_LLM`` / ``ai_fix.LANE_ORCHESTRATED``).
STRATEGY_REPLAY = "replay"
MODEL_LANES = ("llm", "llm-orchestrated")

MAX_EXAMPLE_BYTES = 256 * 1024        # an example file larger than this is not read
MAX_DIFF_CHARS = 128 * 1024
MAX_SCANNED = 500                     # example files read for one prompt
MAX_CORPUS_GUIDANCE = 4               # corpus guidance recipes shown per prompt
MAX_RUN_EXAMPLES = 3                  # this store's examples shown per prompt
SNIPPET_LINES = 12                    # lines and characters kept of each side of a shown change
SNIPPET_CHARS = 800

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SINK_FAMILY = re.compile(r"^(?:[a-z0-9][a-z0-9_.-]{0,63})?$")


def sha256_hex(data: Union[bytes, str]) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def _safe_file(rel: Any) -> bool:
    if not isinstance(rel, str) or not rel or len(rel) > 1024 or not rel.endswith(".py"):
        return False
    if rel.startswith("/") or "\\" in rel or re.match(r"^[A-Za-z]:", rel):
        return False
    return all(part not in ("", ".", "..") for part in rel.split("/")) and not any(ord(c) < 32 for c in rel)


@dataclass
class FixExample:
    """One proven (and, when reviewed, peer-approved) model-written fix, replayable on the same bytes."""

    finding_id: str
    family: str
    sink_family: str
    flow_shape: str
    framework: Optional[str]
    file: str
    original_sha256: str
    diff: str
    lane: str
    reviewed: bool
    path: Optional[Path] = field(default=None, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "finding_id": self.finding_id, "family": self.family,
                "sink_family": self.sink_family, "flow_shape": self.flow_shape, "framework": self.framework,
                "file": self.file, "original_sha256": self.original_sha256, "diff": self.diff,
                "diff_sha256": sha256_hex(self.diff), "lane": self.lane, "reviewed": self.reviewed}

    @classmethod
    def from_dict(cls, data: Any, path: Optional[Path] = None) -> Optional["FixExample"]:
        """The example, or ``None`` when anything is malformed (the store is private but never trusted blindly)."""
        if not isinstance(data, Mapping) or data.get("schema_version") != SCHEMA_VERSION:
            return None
        diff = data.get("diff")
        framework = data.get("framework")
        ok = (isinstance(data.get("finding_id"), str) and _SAFE_ID.match(data["finding_id"])
              and data.get("family") in CAUSAL_FAMILIES
              and isinstance(data.get("sink_family"), str) and _SINK_FAMILY.match(data["sink_family"])
              and data.get("flow_shape") in FLOW_SHAPES
              and (framework is None or framework in SUPPORTED_FRAMEWORKS)
              and _safe_file(data.get("file"))
              and isinstance(data.get("original_sha256"), str) and _SHA256.match(data["original_sha256"])
              and isinstance(diff, str) and 0 < len(diff) <= MAX_DIFF_CHARS
              and data.get("diff_sha256") == sha256_hex(diff)
              and data.get("lane") in MODEL_LANES and isinstance(data.get("reviewed"), bool))
        if not ok or diffing.diff_paths(diff) != [data["file"]]:
            return None
        return cls(finding_id=data["finding_id"], family=data["family"], sink_family=data["sink_family"],
                   flow_shape=data["flow_shape"], framework=framework, file=data["file"],
                   original_sha256=data["original_sha256"], diff=diff, lane=data["lane"],
                   reviewed=data["reviewed"], path=path)


def _read_bounded(path: Path) -> Any:
    try:
        info = os.lstat(str(path))
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_EXAMPLE_BYTES:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _new_text(original: bytes, diff: str) -> Optional[str]:
    """The proven text: ``diff`` applied to the exact original bytes, changed and parseable, else ``None``."""
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError:
        return None
    new = diffing.apply_unified_diff(text, diff)
    if new is None or new == text:
        return None
    try:
        ast.parse(new.encode("utf-8"))
    except (SyntaxError, ValueError):
        return None
    return new


class FixExampleStore:
    """The private example store below ``directory`` (created on the first write)."""

    def __init__(self, directory: Union[str, Path]) -> None:
        self.directory = Path(directory)

    def path_for(self, family: str, finding_id: str, original_sha256: str) -> Optional[Path]:
        if family not in CAUSAL_FAMILIES or not _SAFE_ID.match(str(finding_id)) or not _SHA256.match(
                str(original_sha256)):
            return None
        return self.directory / family / ("%s-%s.json" % (finding_id, original_sha256))

    # -- write --------------------------------------------------------------------------------
    def record(self, *, finding_id: str, family: str, sink_family: str, flow_shape: str, framework: Optional[str],
               file: str, original: bytes, diff: str, lane: str, reviewed: bool) -> Optional[Path]:
        """Keep a proven model-written change; ``None`` (nothing written) unless it replays exactly."""
        if lane not in MODEL_LANES or _new_text(original, diff) is None:
            return None
        example = FixExample.from_dict(FixExample(
            finding_id=str(finding_id), family=str(family), sink_family=str(sink_family or ""),
            flow_shape=str(flow_shape or "unknown"), framework=framework if framework in SUPPORTED_FRAMEWORKS else None,
            file=str(file), original_sha256=sha256_hex(original), diff=str(diff), lane=lane,
            reviewed=bool(reviewed)).to_dict())          # written only in the form a read accepts
        path = self.path_for(family, finding_id, sha256_hex(original)) if example is not None else None
        if example is None or path is None:
            return None
        self._write(path, example.to_dict())
        return path

    def record_proven(self, descriptor: Any, fix: Any, original: bytes, *, reviewed: bool) -> Optional[Path]:
        """:meth:`record` for a proven ``FixResult`` of a model lane on the finding ``descriptor``."""
        if fix is None or not fix.is_proven() or fix.operator not in MODEL_LANES or not fix.file:
            return None
        return self.record(finding_id=descriptor.finding_id, family=descriptor.family,
                           sink_family=descriptor.sink_family, flow_shape=descriptor.flow_shape,
                           framework=descriptor.normalized_framework, file=fix.file, original=original,
                           diff=fix.diff, lane=fix.operator, reviewed=reviewed)

    def forget(self, family: str, finding_id: str, original_sha256: str) -> bool:
        """Drop an example (a reviewer rejected its replay); whether one was removed."""
        path = self.path_for(family, finding_id, original_sha256)
        if path is None:
            return False
        try:
            path.unlink()
            return True
        except OSError:
            return False

    def _write(self, path: Path, data: Mapping[str, Any]) -> None:
        for directory in (self.directory, path.parent):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(str(directory), 0o700)
            except OSError:
                pass
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")   # created 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
            os.replace(tmp, str(path))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- read ---------------------------------------------------------------------------------
    def lookup(self, finding_id: str, family: str, file: str, original: bytes) -> Optional[Tuple[FixExample, str]]:
        """The example of this finding on exactly these bytes of ``file``, with its proven text; else ``None``."""
        path = self.path_for(family, finding_id, sha256_hex(original))
        example = FixExample.from_dict(_read_bounded(path), path) if path is not None else None
        if (example is None or example.finding_id != finding_id or example.family != family or example.file != file
                or example.original_sha256 != sha256_hex(original)):
            return None
        new = _new_text(original, example.diff)
        return (example, new) if new is not None else None

    def examples(self, family: str) -> List[FixExample]:
        """Valid examples of ``family`` (at most :data:`MAX_SCANNED` files read), in file-name order."""
        if family not in CAUSAL_FAMILIES:
            return []
        try:
            names = sorted(p for p in (self.directory / family).glob("*.json")
                           if not p.name.startswith("."))[:MAX_SCANNED]       # not a write in flight
        except OSError:
            return []
        out: List[FixExample] = []
        for path in names:
            example = FixExample.from_dict(_read_bounded(path), path)
            if example is not None and example.family == family:
                out.append(example)
        return out


# --------------------------------------------------------------------------------------------
# prompt examples
# --------------------------------------------------------------------------------------------

@dataclass
class ProvenExample:
    """A fix proven for a similar finding, shown to the AI fix lane as untrusted example data: a corpus guidance
    recipe (``source="corpus"``: closed-vocabulary fields only) or a change of this run's store (``source="run"``,
    with bounded excerpts of its removed and added lines)."""

    source: str
    family: str
    sink_family: str = ""
    flow_shape: Optional[str] = None
    framework: Optional[str] = None
    transformation: Optional[str] = None
    operator: Optional[str] = None
    proven: int = 0
    before: str = ""
    after: str = ""


def snippet(lines: Sequence[str]) -> str:
    """Bounded excerpt of changed lines: blank and comment-only lines dropped, common indentation removed, at most
    :data:`SNIPPET_LINES` lines and :data:`SNIPPET_CHARS` characters; an ellipsis marks what was cut."""
    kept = [line.rstrip("\r\n") for line in lines if line.strip() and not line.strip().startswith("#")]
    omitted = len(kept) > SNIPPET_LINES
    kept = kept[:SNIPPET_LINES]
    indent = min((len(line) - len(line.lstrip()) for line in kept), default=0)
    text = "\n".join(line[indent:] for line in kept)
    if len(text) > SNIPPET_CHARS:
        return text[:SNIPPET_CHARS] + "\u2026"
    return text + "\n\u2026" if omitted else text


def _corpus_guidance(descriptor: Any, book: Any, limit: int) -> List[ProvenExample]:
    out: List[ProvenExample] = []
    for hint in list((book.guidance_hints(descriptor) or {}).get("fix") or []):
        loaded = book.corpus.find(getattr(hint, "recipe_id", "")) if getattr(book, "corpus", None) else None
        recipe = getattr(loaded, "recipe", None)
        if not isinstance(recipe, Mapping) or recipe.get("kind") != "fix":
            continue
        app = recipe.get("applicability") if isinstance(recipe.get("applicability"), Mapping) else {}
        operator = recipe.get("operator") if ids.is_fix_operator(recipe.get("operator")) else None
        transformation = recipe.get("transformation") if ids.is_fix_transformation(recipe.get("transformation")) \
            else None
        if (operator is None) == (transformation is None) or app.get("class") not in ids.RECIPE_CLASS_SET:
            continue
        stats = recipe.get("stats") if isinstance(recipe.get("stats"), Mapping) else {}
        proven = stats.get("fix_proven", 0)
        out.append(ProvenExample(
            source="corpus", family=str(app["class"]), sink_family=str(app.get("sink_family") or ""),
            flow_shape=app.get("flow_shape") if app.get("flow_shape") in FLOW_SHAPES else None,
            framework=app.get("framework") if app.get("framework") in SUPPORTED_FRAMEWORKS else None,
            transformation=transformation, operator=operator,
            proven=proven if isinstance(proven, int) and not isinstance(proven, bool) and proven > 0 else 0))
        if len(out) >= limit:
            break
    return out


def _run_examples(descriptor: Any, store: "FixExampleStore", exclude: Optional[str], limit: int) -> List[ProvenExample]:
    framework = getattr(descriptor, "normalized_framework", None)

    def score(example: FixExample) -> int:
        return (4 * (example.sink_family == descriptor.sink_family) + 2 * (example.flow_shape == descriptor.flow_shape)
                + (example.framework is not None and example.framework == framework))

    candidates = [e for e in store.examples(descriptor.family) if e.path is None or e.path.name != exclude]
    candidates.sort(key=lambda e: (-score(e), e.path.name if e.path is not None else ""))
    out: List[ProvenExample] = []
    for example in candidates[:limit]:
        added, removed = transformations.changed_lines(example.diff)
        out.append(ProvenExample(
            source="run", family=example.family, sink_family=example.sink_family,
            flow_shape=example.flow_shape if example.flow_shape != "unknown" else None, framework=example.framework,
            transformation=transformations.classify(example.family, example.diff),
            before=snippet(removed), after=snippet(added)))
    return out


def prompt_examples(descriptor: Any, *, book: Any = None, store: Optional[FixExampleStore] = None,
                    original: Optional[bytes] = None, max_corpus: int = MAX_CORPUS_GUIDANCE,
                    max_run: int = MAX_RUN_EXAMPLES) -> List[ProvenExample]:
    """The bounded examples the AI fix lane's prompt shows for ``descriptor``: matching corpus guidance fix recipes
    (``book.guidance_hints``), then this store's changes for its family (same sink family, flow shape and framework
    first).  The example recorded for this very finding on ``original`` is left out: it was just replayed."""
    out: List[ProvenExample] = []
    if book is not None and max_corpus > 0:
        try:
            out.extend(_corpus_guidance(descriptor, book, max_corpus))
        except Exception:  # noqa: BLE001 - examples are a hint, never a requirement
            pass
    if store is not None and max_run > 0:
        exclude = None
        if original is not None:
            path = store.path_for(descriptor.family, descriptor.finding_id, sha256_hex(original))
            exclude = path.name if path is not None else None
        try:
            out.extend(_run_examples(descriptor, store, exclude, max_run))
        except Exception:  # noqa: BLE001 - examples are a hint, never a requirement
            pass
    return out


__all__ = ["FixExample", "FixExampleStore", "MODEL_LANES", "ProvenExample", "STRATEGY_REPLAY", "prompt_examples",
           "sha256_hex", "snippet"]
