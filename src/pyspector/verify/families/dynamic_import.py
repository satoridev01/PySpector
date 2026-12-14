"""Dynamic-import family verifier (verifier id ``dynamic_import``, family ``dynamic-import``).

Sinks: file-path loaders - ``importlib.util.spec_from_file_location(name, path)`` / ``spec.loader.exec_module
(module)`` / ``imp.load_source(name, path)`` / ``runpy.run_path(path)`` - and module-name importers -
``importlib.import_module(name)`` / ``__import__(name)`` / ``runpy.run_module(name)``.

How a plan is chosen
    * **path loaders** (strong proof).  The harness creates a HARMLESS canary module file in the sandbox
      canary directory (``<canary>/<token>_mod.py``; ``precheck`` seeds it).  Importing it writes the run
      token into a marker file in the same directory.  The attacker value (shape ``absolute`` /
      ``traversal`` / ``nested`` / ``percent`` chosen exactly like the ``path`` family from the static
      slot analysis) points at the module; the oracle is the marker (``canary-file``: exists and equals
      the token) bound to the probe observation at the planned sink.  ``exec_module(module)`` sinks (the
      attacker value was handed to ``spec_from_file_location`` earlier in the function) are analysed
      through that earlier call.
    * **name importers** (attempt proof).  Python resolves a module NAME only through ``sys.path`` and
      the canary directory is not on it (and the harness never writes anywhere else), so no
      harness-provided module can be reached.  The plan sends a fresh unknown module name
      (``<token>_mod``); the effect is that the import machinery really attempted to import exactly that
      attacker-chosen name: an ``import`` audit event carrying the token at the planned sink
      (``__import__``), or the interpreter's own ``No module named '<..token..>'`` in the application log
      / response (``importlib.import_module`` raises no audit event).  Both are bound to the probe
      observation carrying the token at the planned call.  This is recorded as oracle kind
      ``state-differential`` (the module cache/lookup state changed for the attacker's name).

Invariants
    * HARMLESS: the canary module only writes the run token into a marker file inside the canary
      directory; no network, no process, no write elsewhere.  The attacker value for name importers is a
      non-existent module name, so nothing is ever executed.
    * Fresh tokens per plan (path token = ``tokens[0]`` inside the dangerous argument, marker token,
      control token); controls carry their own module/marker so exploit state can never fail them.
    * ``evaluate`` binds the effect to THIS request (probe observation matched + carries the canary for
      the malicious request); an echoed payload (an error page naming the module) is only counted when it
      has the interpreter's ``No module named`` form for a name carrying this plan's token AND the probe
      saw the planned call - a handler that never reaches the import cannot verify.
    * ``precheck`` refuses an attempt whose marker (or control marker) already exists, then seeds.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
)
from pyspector.verify.families.command import (
    _danger_node,
    _enclosing_function,
    _find_call,
    tainted_names,
)
from pyspector.verify.families.path import (
    LEGIT_STATUSES,
    PathEval,
    PathSlot,
    benign_value,
    bound_to_request,
    build_slot,
    file_dir_of,
    fs_outcome,
    last_segment,
    merged_view,
    path_shapes,
    path_value,
    precheck_fs,
    split_suffix,
)
from pyspector.verify.models import ExploitPlan, OracleSpec

KIND_PATH = "path"
KIND_NAME = "name"
KIND_UNKNOWN = "unknown"
ORACLE_FILE = "canary-file"
ORACLE_ATTEMPT = "state-differential"

#: last call segment -> (kind, positional index of the path argument, keyword names)
_PATH_LOADERS = {
    "spec_from_file_location": (1, ("location",)),
    "load_source": (1, ("pathname", "path")),
    "load_compiled": (1, ("pathname", "path")),
    "sourcefileloader": (1, ("path",)),
    "run_path": (0, ("path_name", "path")),
}
_PATH_SINKS = set(_PATH_LOADERS) | {"exec_module"}
_NAME_SINKS = {"import_module", "__import__", "run_module", "find_spec", "import_string"}
_NO_MODULE_RE = "No module named '[^']*%s[^']*'"


def import_kind(call: str) -> str:
    """``'path'`` (loads a file), ``'name'`` (resolves a module name) or ``'unknown'``."""
    last = last_segment(call)
    if last in _PATH_SINKS:
        return KIND_PATH
    if last in _NAME_SINKS:
        return KIND_NAME
    return KIND_UNKNOWN


def module_source(marker_path: str, token: str) -> str:
    """The harmless canary module: importing it writes ``token`` to ``marker_path`` (and nothing else)."""
    return (
        "# PySpector verification canary module (harmless): records that it was imported.\n"
        "import os as _os\n"
        "_MARKER = %r\n"
        "if _os.path.isdir(_os.path.dirname(_MARKER)):\n"
        "    with open(_MARKER, 'w') as _fh:\n"
        "        _fh.write(%r + '\\n')\n" % (marker_path, token)
    )


# --------------------------------------------------------------------------------------------
# static analysis
# --------------------------------------------------------------------------------------------

@dataclass
class ImportSlot:
    kind: str = KIND_UNKNOWN
    call: str = ""
    slot: PathSlot = field(default_factory=PathSlot)
    source: str = "fallback"
    notes: List[str] = field(default_factory=list)


def _loader_path_node(call: ast.Call, last: str) -> Optional[ast.AST]:
    spec = _PATH_LOADERS.get(last)
    if spec is None:
        return None
    index, keywords = spec
    for kw in call.keywords:
        if kw.arg in keywords:
            return kw.value
    return call.args[index] if len(call.args) > index else None


def _find_loader_call(func: ast.AST, before_line: int) -> Optional[ast.Call]:
    """The last path-loader call inside ``func`` before ``before_line`` (feeds an ``exec_module``)."""
    best: Optional[ast.Call] = None
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and getattr(node, "lineno", 0) <= before_line:
            name = last_segment(ast.unparse(node.func)) if hasattr(ast, "unparse") else ""
            if name in _PATH_LOADERS:
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


def analyze_import(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> ImportSlot:
    """Static analysis of the import sink (see module docstring)."""
    last = last_segment(descriptor.sink.call)
    result = ImportSlot(kind=import_kind(descriptor.sink.call), call=descriptor.sink.call)
    result.slot.call = descriptor.sink.call
    if result.kind != KIND_PATH:
        return result
    tainted = tainted_names(descriptor)
    source_expr = descriptor.source.expression if descriptor.source is not None else ""
    ev = PathEval(tainted, source_expr, file_dir_of(descriptor))
    if source_text:
        try:
            tree = parse_source(source_text)
        except (SyntaxError, ValueError):
            tree = None
        if tree is not None:
            call = _find_call(tree, descriptor)
            if call is not None:
                func = _enclosing_function(tree, call.lineno)
                for stmt in sorted((n for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
                                    and n.lineno < call.lineno), key=lambda s: s.lineno):
                    ev.assign(stmt)
                if func is not None:
                    stmts = [n for n in ast.walk(func)
                             if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno < call.lineno]
                    for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
                        ev.assign(stmt)
                node: Optional[ast.AST]
                if last == "exec_module":
                    loader = _find_loader_call(func, call.lineno) if func is not None else None
                    node = _loader_path_node(loader, last_segment(ast.unparse(loader.func))) if loader else None
                    if node is None:
                        result.notes.append("exec_module: no earlier path loader call to read the path from")
                else:
                    node = _loader_path_node(call, last)
                    if node is None:
                        node = _danger_node(call, descriptor)
                if node is not None:
                    build_slot(ev.parts(node), ev, result.slot)
                    result.source = "ast"
                    return result
    expr = (descriptor.sink.argument.expression or "").strip()
    if expr and last != "exec_module":
        try:
            node = ast.parse(expr, mode="eval").body
        except (SyntaxError, ValueError):
            node = None
        if node is not None:
            build_slot(ev.parts(node), ev, result.slot)
            result.source = "expression"
            return result
    flow = descriptor.flow_shape
    result.slot.has_prefix = flow in ("concat", "f-string", "format-call", "percent-format")
    result.slot.prefix_ends_sep = not result.slot.has_prefix
    result.slot.joined = flow == "join"
    return result


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class DynamicImportVerifier(FamilyVerifier):
    id = "dynamic_import"
    families = ("dynamic-import",)
    oracle_kinds = (ORACLE_FILE, ORACLE_ATTEMPT)

    # -- planning ---------------------------------------------------------------------------
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        info = analyze_import(ctx.descriptor, source)
        if info.kind == KIND_PATH:
            plans = self._path_plans(ctx, info)
        elif info.kind == KIND_NAME:
            plans = self._name_plans(ctx, info)
        else:
            ctx.notes.append("sink %r is not a recognised dynamic import" % (info.call,))
            return []
        ctx.notes.extend(n for n in info.notes if n not in ctx.notes)
        if not plans and not ctx.notes:
            ctx.notes.append("no dynamic-import payload applies to this slot")
        return plans

    def _path_plans(self, ctx: PlanContext, info: ImportSlot) -> List[ExploitPlan]:
        slot = info.slot
        plans: List[ExploitPlan] = []
        for shape in path_shapes(slot, ctx.descriptor.flow_shape, ctx.recipe.payload_family):
            for variant in ctx.variants():
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._path_plan(ctx, info, shape, variant)
                if plan is not None:
                    plans.append(plan)
        return plans

    def _path_plan(self, ctx: PlanContext, info: ImportSlot, shape: str, variant: str) -> Optional[ExploitPlan]:
        slot = info.slot
        f = ctx.canary_factory
        token, ctl = f.token("import").token, f.token("ctl").token
        name_suffix, sub_suffix = split_suffix(slot)
        # the app appends a literal suffix itself; without one the attacker value must carry ".py" (a loader
        # picks the source loader from the extension)
        suffix = name_suffix
        own_suffix = "" if name_suffix else ".py"

        def module(tok: str) -> Dict[str, str]:
            base = posixpath.join(ctx.canary_dir, "%s_mod" % tok)
            marker = posixpath.join(ctx.canary_dir, "%s_imported.txt" % tok)
            return {"base": base, "file": base + own_suffix + suffix + sub_suffix, "marker": marker}

        exploit, control = module(token), module(ctl)
        try:
            malicious = ctx.request(path_value(shape, exploit["base"] + own_suffix, slot), variant)
            negative = negative_control(ctx, benign_value(posixpath.basename(control["base"]) + own_suffix, slot), variant)
            legit = legitimate_control(ctx, "readme", variant, expect_status=LEGIT_STATUSES)
        except Exception as exc:
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_FILE, params={
            "tokens": [token, ctl], "canary_dir": ctx.canary_dir, "mode": "import-path",
            "target_path": exploit["file"], "marker_path": exploit["marker"],
            "seed": [{"path": exploit["file"], "content": module_source(exploit["marker"], token)}],
            "controls": {"negative": {
                "tokens": [ctl], "target_path": control["file"], "marker_path": control["marker"],
                "seed": [{"path": control["file"], "content": module_source(control["marker"], ctl)}]}},
        })
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": shape, "kind": KIND_PATH, "sink_kind": last_segment(info.call),
                               "slot": "joined" if slot.joined else ("prefixed" if slot.has_prefix else "whole")})

    def _name_plans(self, ctx: PlanContext, info: ImportSlot) -> List[ExploitPlan]:
        plans: List[ExploitPlan] = []
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                break
            f = ctx.canary_factory
            token, ctl = f.token("import").token, f.token("ctl").token
            try:
                malicious = ctx.request("%s_mod" % token, variant)
                negative = negative_control(ctx, "%s_mod" % ctl, variant)
                legit = legitimate_control(ctx, "json", variant, expect_status=LEGIT_STATUSES)
            except Exception as exc:
                ctx.notes.append("variant %r skipped: %s" % (variant, exc))
                continue
            oracle = OracleSpec(kind=ORACLE_ATTEMPT, params={
                "tokens": [token, ctl], "canary_dir": ctx.canary_dir, "mode": "import-name",
                # the control keeps the exploit's token as the thing to look for: the benign request must not
                # produce an import attempt carrying THAT token
                "controls": {"negative": {"control_token": ctl}},
            })
            plans.append(new_plan(ctx, verifier=self, request=malicious, oracle=oracle,
                                  controls=[negative, legit],
                                  shape={"payload": "unknown-module", "kind": KIND_NAME,
                                         "sink_kind": last_segment(info.call)}))
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(LEGIT_STATUSES)

    # -- evaluation ---------------------------------------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        if ctx.control is not None:
            return None
        params = ctx.plan.oracle.params
        markers = [params.get("marker_path")] + [(c or {}).get("marker_path")
                                                 for c in (params.get("controls") or {}).values()]
        for marker in markers:
            if marker and ctx.run.file_exists(str(marker)):
                return "marker file %r already exists before this attempt" % (marker,)
        return precheck_fs(ctx)

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        view = merged_view(ctx)
        if view.get("mode") == "import-name":
            return self._evaluate_name(ctx, view)
        return self._evaluate_path(ctx, view)

    def _evaluate_path(self, ctx: EvalContext, view: Dict[str, Any]) -> EvalOutcome:
        marker = str(view.get("marker_path") or "")
        tokens = [str(t) for t in (view.get("tokens") or [])]
        token = tokens[0] if tokens else ""
        if not marker or not token:
            return fs_outcome(ORACLE_FILE, False, "no marker path recorded")
        if not bound_to_request(ctx):
            return fs_outcome(ORACLE_FILE, False, "planned sink not observed carrying this run's path token")
        if not ctx.run.file_exists(marker):
            return fs_outcome(ORACLE_FILE, False, "marker %s absent: the canary module was not imported" % marker)
        data = ctx.run.read_file(marker)
        ok = data is not None and token.encode("utf-8") in data
        return fs_outcome(ORACLE_FILE, ok,
                          "marker %s %s" % (marker, "written by the imported canary module" if ok
                                            else "did not carry the token"), {"path": marker})

    def _evaluate_name(self, ctx: EvalContext, view: Dict[str, Any]) -> EvalOutcome:
        tokens = [str(t) for t in (view.get("tokens") or [])]
        token = tokens[0] if tokens else ""
        if not token:
            return fs_outcome(ORACLE_ATTEMPT, False, "no token recorded")
        if not bound_to_request(ctx):
            return fs_outcome(ORACLE_ATTEMPT, False, "planned sink not observed carrying this run's module name")
        # (1) import audit event raised by __import__ at the planned sink, carrying the token
        try:
            from pyspector.verify.instrument.events import corroboration
            hits = [e for e in corroboration(ctx.events, ctx.plan.sink, names=["import"], after_ts=ctx.request_ts)
                    if token in (e.get("canaries") or ())]
        except ImportError:  # pragma: no cover
            hits = []
        if hits:
            return fs_outcome(ORACLE_ATTEMPT, True,
                              "the interpreter imported the attacker-chosen module name at the planned sink",
                              {"audit_events": len(hits)})
        # (2) the interpreter's own ModuleNotFoundError text for a name carrying the token
        pattern = re.compile(_NO_MODULE_RE % re.escape(token))
        for resp in ctx.responses:
            if pattern.search(resp.text()):
                return fs_outcome(ORACLE_ATTEMPT, True,
                                  "the import machinery looked up the attacker-chosen module name (response)")
        log = ""
        if ctx.control is None:      # the log is not windowed per request: only the exploit may read it
            try:
                log = ctx.run.logs()
            except Exception:
                log = ""
        if pattern.search(log or ""):
            return fs_outcome(ORACLE_ATTEMPT, True,
                              "the import machinery looked up the attacker-chosen module name (application log)")
        return fs_outcome(ORACLE_ATTEMPT, False, "no import of the attacker-chosen module name observed")


VERIFIER = DynamicImportVerifier()
