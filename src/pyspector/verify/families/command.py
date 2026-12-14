"""Command-injection family verifier (verifier id ``command``, family ``command-injection``).

Sinks: ``os.system`` / ``os.popen`` / ``subprocess.*`` with ``shell=True`` or a string command /
``asyncio.create_subprocess_shell``, and argv sinks (``subprocess.*`` with a list, ``os.exec*`` /
``os.spawn*``, ``asyncio.create_subprocess_exec``).

How a plan is chosen
    1. :func:`analyze_command_context` statically works out *where the attacker value lands* in the
       command: whether the sink runs a shell string or an argv list, the shell quoting state around the
       slot (unquoted, single-quoted, double-quoted), whether the slot is the first word (command
       position) or a later argument, and whether literal text follows it on the same line.  It uses the
       project source when readable (symbolic evaluation of simple string building: concatenation,
       f-strings, ``%``-formatting, ``str.format``), falling back to the descriptor's argument expression
       and code line.
    2. :func:`shell_payload_specs` turns that context into an ordered, SMALL set of separator shapes
       (``;``, ``&&``, ``||``, ``|``, newline, ``$( )``, backticks), each closing whatever quoting the slot
       sits in.  A recipe may prefer one family (``separator`` | ``substitution`` | ``pipe``).
    3. For argv sinks (``shell=False``) a plan is only built when the attacker element is demonstrably
       passed on to the child process as a distinct argument *and* the invoked program is a shell
       interpreter reached through a literal ``-c``/``-e`` flag one slot earlier (so the shell string
       case above applies to that nested command) - this is the one option-injection shape in scope;
       every other argv sink is left unplanned (recorded in ``ctx.notes``) rather than guessed at.

Invariants
    * The injected action is HARMLESS and confined to the per-run canary directory: it writes the run's
      fresh token into ``<canary_dir>/<token>_cmd.txt``.  No payload ever touches any other path, the
      network, or an existing file.
    * Oracle kind ``canary-file``: the effect is observed iff that marker file exists.  The negative
      control places a benign word (no shell metacharacters) in the same slot with its own fresh marker
      path that nothing legitimate would create; the legitimate control is an ordinary value.  The engine
      additionally requires the probe observation at the planned sink to carry this run's token, so a
      marker created by anything else can never verify.
    * ``precheck`` refuses an attempt whose marker (or control marker) already exists before the request
      is sent: stale evidence never counts.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import posixpath
import re
import string
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.carriers import single_segment_path_input
from pyspector.verify.sandbox.base import CANARY_DIR_ENV
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
    shell_quote,
)
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec

ORACLE_KIND = "canary-file"
LEGIT_VALUE = "localhost"
BENIGN_WORD = "localhost"

_SHELL_NAMES = ("os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
                "subprocess.getoutput", "subprocess.getstatusoutput",
                "create_subprocess_shell")
_SUBPROCESS_LAST = ("run", "call", "check_call", "check_output", "Popen")
_EXEC_RE = re.compile(r"(^|\.)(exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|create_subprocess_exec)$")
_SHELL_PROGRAMS = ("sh", "bash", "dash", "zsh", "ksh", "ash")


def sink_kind(call: str) -> str:
    """``'shell'`` (command string run by a shell), ``'subprocess'`` (shell iff ``shell=True``),
    ``'exec'`` (argv) or ``'unknown'``."""
    name = re.sub(r"\s+", "", call or "")
    for shell_name in _SHELL_NAMES:
        if name == shell_name or name.endswith("." + shell_name):
            return "shell"
    if _EXEC_RE.search(name):
        return "exec"
    last = name.rsplit(".", 1)[-1]
    if last in _SUBPROCESS_LAST:
        return "subprocess"
    if last in ("system", "popen"):
        return "shell"
    return "unknown"


# --------------------------------------------------------------------------------------------
# symbolic evaluation of the dangerous string argument (concatenation / f-string / %% / .format)
# --------------------------------------------------------------------------------------------

@dataclass
class _Part:
    is_lit: bool
    text: str
    tainted: bool = False


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", (text or "").replace('"', "'"))


def tainted_names(descriptor: FindingDescriptor) -> "set[str]":
    """Identifiers that the descriptor says carry the attacker value."""
    names: set = set()
    src = descriptor.source
    if src is not None and src.name:
        names.add(src.name)
    for step in descriptor.trace:
        text = (step.expression or "").strip()
        if step.kind in ("param", "assign", "call-arg") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
            names.add(text)
    for spec in descriptor.required_inputs:
        if spec.role == "tainted" and spec.name:
            names.add(spec.name)
    return names


class _Evaluator:
    """Expands a simple string-building expression into literal/dynamic ``_Part`` runs."""

    def __init__(self, tainted: "set[str]", source_expr: str) -> None:
        self.tainted = tainted
        self.source_norm = _norm(source_expr) if source_expr else ""
        self.env: Dict[str, List[_Part]] = {}

    def _is_tainted(self, node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in self.tainted:
                return True
        if self.source_norm:
            try:
                return self.source_norm in _norm(ast.unparse(node))
            except Exception:  # pragma: no cover
                return False
        return False

    def _dyn(self, node: ast.AST) -> List[_Part]:
        try:
            text = ast.unparse(node)
        except Exception:  # pragma: no cover
            text = "?"
        return [_Part(False, text, self._is_tainted(node))]

    def parts(self, node: ast.AST) -> List[_Part]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [_Part(True, node.value)]
        if isinstance(node, ast.JoinedStr):
            out: List[_Part] = []
            for value in node.values:
                if isinstance(value, ast.Constant):
                    out.append(_Part(True, str(value.value)))
                elif isinstance(value, ast.FormattedValue):
                    out.extend(self.parts(value.value))
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.parts(node.left) + self.parts(node.right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return self._percent(node)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.Name) and node.id in self.env:
            return list(self.env[node.id])
        return self._dyn(node)

    _PCT_RE = re.compile(r"%(\([^)]*\))?[#0\- +]*(\*|\d+)?(\.(\*|\d+))?[hlL]?([a-zA-Z%])")

    def _percent(self, node: ast.BinOp) -> List[_Part]:
        left = node.left
        if not (isinstance(left, ast.Constant) and isinstance(left.value, str)):
            return self._dyn(node)
        template: str = left.value
        right = node.right
        positional: List[ast.AST] = list(right.elts) if isinstance(right, ast.Tuple) else [right]
        out: List[_Part] = []
        pos = 0
        index = 0
        for m in self._PCT_RE.finditer(template):
            if m.start() > pos:
                out.append(_Part(True, template[pos:m.start()]))
            pos = m.end()
            if m.group(5) == "%":
                out.append(_Part(True, "%"))
                continue
            arg = positional[index] if index < len(positional) else None
            index += 1
            out.extend(self.parts(arg) if arg is not None else [_Part(False, "?", False)])
        if pos < len(template):
            out.append(_Part(True, template[pos:]))
        return out

    def _call(self, node: ast.Call) -> List[_Part]:
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Constant) \
                and isinstance(func.value.value, str) and func.attr == "format":
            return self._format(func.value.value, node)
        return self._dyn(node)

    def _format(self, template: str, node: ast.Call) -> List[_Part]:
        out: List[_Part] = []
        auto = 0
        keywords = {k.arg: k.value for k in node.keywords if k.arg}
        try:
            fields = list(string.Formatter().parse(template))
        except ValueError:
            return self._dyn(node)
        for literal, field_name, _spec, _conv in fields:
            if literal:
                out.append(_Part(True, literal))
            if field_name is None:
                continue
            base = re.split(r"[.\[]", field_name, maxsplit=1)[0]
            arg: Optional[ast.AST] = None
            if base == "":
                arg = node.args[auto] if auto < len(node.args) else None
                auto += 1
            elif base.isdigit():
                idx = int(base)
                arg = node.args[idx] if idx < len(node.args) else None
            else:
                arg = keywords.get(base)
            out.extend(self.parts(arg) if arg is not None else [_Part(False, "{%s}" % field_name, False)])
        return out

    def assign(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            self.env[stmt.targets[0].id] = self.parts(stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            self.env[stmt.target.id] = self.parts(stmt.value)


# --------------------------------------------------------------------------------------------
# shell quote-state scan
# --------------------------------------------------------------------------------------------

def scan_shell_quote(prefix: str) -> str:
    """The quote state (``'none'|'single'|'double'``) at the end of ``prefix`` (a shell command's text
    up to the tainted slot); ``\\`` escapes the next character outside single quotes."""
    q = "none"
    i, n = 0, len(prefix)
    while i < n:
        c = prefix[i]
        if q == "single":
            if c == "'":
                q = "none"
        elif c == "\\":
            i += 1
        elif q == "double":
            if c == '"':
                q = "none"
        elif c == "'":
            q = "single"
        elif c == '"':
            q = "double"
        i += 1
    return q


# --------------------------------------------------------------------------------------------
# context
# --------------------------------------------------------------------------------------------

@dataclass
class CommandContext:
    """Where the attacker value lands in the executed command."""

    mode: str = "shell"                    # 'shell' (string run by a shell) | 'argv' (list element)
    quote: str = "unknown"                 # 'none' | 'single' | 'double' | 'unknown'
    position: str = "unknown"              # 'first-word' | 'argument' | 'whole' | 'unknown'
    has_suffix: bool = False               # literal command text follows the slot
    program: Optional[str] = None          # first word of the command when literal
    argv: List[Optional[str]] = field(default_factory=list)   # argv mode: literal elements (None = dynamic)
    argv_index: Optional[int] = None       # argv mode: index of the attacker-controlled element
    shell_flag: str = "unknown"            # 'true' | 'false' | 'unknown'
    source: str = "fallback"               # 'ast' | 'expression' | 'fallback'
    sink_kind: str = "unknown"


def _template_context(parts: List[_Part], source: str, kind: str) -> Optional[CommandContext]:
    dyn_idx = [i for i, p in enumerate(parts) if not p.is_lit]
    if not dyn_idx:
        return None
    tainted_idx = [i for i in dyn_idx if parts[i].tainted]
    idx = tainted_idx[0] if tainted_idx else dyn_idx[-1]
    prefix = "".join(p.text if p.is_lit else "x" for p in parts[:idx])
    suffix = "".join(p.text if p.is_lit else "x" for p in parts[idx + 1:])
    if len(parts) == 1:
        return CommandContext(mode="shell", quote="none", position="whole", has_suffix=False,
                              source=source, sink_kind=kind)
    quote = scan_shell_quote(prefix)
    stripped = prefix.rstrip()
    first_word = (not stripped) or (quote == "none" and stripped[-1] in ";|&\n")
    position = "first-word" if first_word else "argument"
    rest = suffix
    if quote == "single" and rest.startswith("'"):
        rest = rest[1:]
    elif quote == "double" and rest.startswith('"'):
        rest = rest[1:]
    words = re.split(r"[\s;|&]+", prefix.strip()) if prefix.strip() else []
    program = words[0] if words and words[0] else None
    return CommandContext(mode="shell", quote=quote, position=position, has_suffix=bool(rest.strip()),
                          program=program, source=source, sink_kind=kind)


def _literal_of(parts: List[_Part]) -> Optional[str]:
    return "".join(p.text for p in parts) if parts and all(p.is_lit for p in parts) else None


def _argv_context(elements: List[List[_Part]], source: str, kind: str) -> Optional[CommandContext]:
    argv = [_literal_of(e) for e in elements]
    dyn = [i for i, parts in enumerate(elements) if any(not p.is_lit for p in parts)]
    if not dyn:
        return None
    tainted = [i for i in dyn if any((not p.is_lit) and p.tainted for p in elements[i])]
    idx = tainted[0] if tainted else dyn[-1]
    program = argv[0] if argv and argv[0] else None
    base = re.sub(r"[\d.]+$", "", posixpath.basename(program or "").lower())
    if base in _SHELL_PROGRAMS and idx >= 1 and argv[idx - 1] == "-c":
        ctx = _template_context(elements[idx], source, kind)
        if ctx is not None:
            ctx.program = program
            return ctx
        return CommandContext(mode="shell", quote="none", position="whole", source=source, sink_kind=kind,
                              program=program)
    return CommandContext(mode="argv", quote="none", position="argument", program=program, argv=argv,
                          argv_index=idx, source=source, sink_kind=kind)


def _find_call(tree: ast.AST, descriptor: FindingDescriptor) -> Optional[ast.Call]:
    sink = descriptor.sink
    line = sink.location.line or descriptor.line_number
    last = re.sub(r"\s+", "", sink.call).rsplit(".", 1)[-1]
    cands: List[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        end = getattr(node, "end_lineno", node.lineno)
        if not (node.lineno <= line <= end):
            continue
        f = node.func
        name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
        if name == last:
            cands.append(node)
    if not cands:
        return None
    exact = [c for c in cands if c.lineno == line and (sink.location.col is None or c.col_offset == sink.location.col)]
    pool = exact or [c for c in cands if c.lineno == line] or cands
    pool.sort(key=lambda c: (c.lineno, c.col_offset))
    return pool[0]


def _enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


def _danger_node(call: ast.Call, descriptor: FindingDescriptor) -> Optional[ast.AST]:
    arg = descriptor.sink.argument
    if arg.keyword:
        for kw in call.keywords:
            if kw.arg == arg.keyword:
                return kw.value
    if arg.index is not None and arg.index < len(call.args):
        return call.args[arg.index]
    return call.args[0] if call.args else None


def _shell_flag(call: Optional[ast.Call], code: str) -> str:
    if call is not None:
        for kw in call.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                return "true" if kw.value.value else "false"
        return "false" if (call.keywords or call.args) else "unknown"
    if re.search(r"shell\s*=\s*True", code or ""):
        return "true"
    if re.search(r"shell\s*=\s*False", code or ""):
        return "false"
    return "unknown"


def _eval_from_call(call: ast.Call, descriptor: FindingDescriptor, ev: _Evaluator, kind: str,
                    source: str, shell_flag: str) -> Optional[CommandContext]:
    node = _danger_node(call, descriptor)
    if node is None:
        return None
    if kind == "exec" or (kind == "subprocess" and shell_flag != "true" and isinstance(node, (ast.List, ast.Tuple))):
        if isinstance(node, (ast.List, ast.Tuple)):
            elements = [ev.parts(e) for e in node.elts]
        else:
            elements = [ev.parts(a.value if isinstance(a, ast.Starred) else a) for a in call.args]
        ctx = _argv_context(elements, source, kind)
        if ctx is not None:
            ctx.shell_flag = shell_flag
        return ctx
    parts = ev.parts(node)
    ctx = _template_context(parts, source, kind)
    if ctx is not None:
        ctx.shell_flag = shell_flag
    return ctx


def analyze_command_context(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> CommandContext:
    """Static analysis of the executed command around the tainted slot (see module docstring)."""
    kind = sink_kind(descriptor.sink.call)
    tainted = tainted_names(descriptor)
    source_expr = descriptor.source.expression if descriptor.source is not None else ""
    ev = _Evaluator(tainted, source_expr)
    if source_text:
        try:
            tree = parse_source(source_text)
        except (SyntaxError, ValueError):
            tree = None
        if tree is not None:
            call = _find_call(tree, descriptor)
            if call is not None:
                func = _enclosing_function(tree, call.lineno)
                if func is not None:
                    stmts = [n for n in ast.walk(func)
                             if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno < call.lineno]
                    for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
                        ev.assign(stmt)
                ctx = _eval_from_call(call, descriptor, ev, kind, "ast", _shell_flag(call, descriptor.code))
                if ctx is not None:
                    return ctx
    expr = (descriptor.sink.argument.expression or "").strip()
    shell_flag = _shell_flag(None, descriptor.code)
    if expr:
        try:
            node = ast.parse(expr, mode="eval").body
        except (SyntaxError, ValueError):
            node = None
        if node is not None:
            if isinstance(node, (ast.List, ast.Tuple)) and (kind == "exec" or (kind == "subprocess" and shell_flag != "true")):
                elements = [ev.parts(e) for e in node.elts]
                ctx = _argv_context(elements, "expression", kind)
            else:
                ctx = _template_context(ev.parts(node), "expression", kind)
            if ctx is not None:
                ctx.shell_flag = shell_flag
                return ctx
    if descriptor.flow_shape == "container-element" or kind == "exec":
        return CommandContext(mode="argv", quote="none", position="argument", source="fallback", sink_kind=kind)
    if descriptor.flow_shape == "direct":
        return CommandContext(mode="shell", quote="none", position="whole", source="fallback", sink_kind=kind)
    return CommandContext(mode="shell", quote="unknown", position="unknown", source="fallback", sink_kind=kind)


# --------------------------------------------------------------------------------------------
# payload shapes (harmless identity probe plus marker-write action only)
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ShapeSpec:
    """One payload shape.  ``render(action)`` returns the attacker value that runs ``action`` (a
    harmless identity probe followed by a shell command that writes the run token to the marker path)."""

    shape_id: str                          # 'semicolon' | 'and' | 'or' | 'pipe' | 'newline' | 'substitution' | 'backtick'
    family: str                            # 'separator' | 'substitution' | 'pipe'
    label: str
    render: Callable[[str], str] = field(compare=False, default=lambda a: a)


def marker_action(token: str, path: str, slash_free: bool = False) -> str:
    """Run a harmless visible command, then write the causal token - with the identity the shell runs as, so a
    blind injection still shows ``id`` in the canary - inside the canary directory.

    ``slash_free``: the payload rides a path parameter that matches one segment, where a ``/`` never reaches the
    handler (the request answers 404), so the shell enters the canary directory through the variable the sandbox
    gives the app and writes the marker by its bare name: the same file, no ``/`` in the payload."""
    if slash_free:
        return "id; cd $%s; echo %s $(id) > %s" % (CANARY_DIR_ENV, token, shell_quote(posixpath.basename(path)))
    return "id; echo %s $(id) > %s" % (token, shell_quote(path))


def _wrap(opener: str, closer: str, op: str, body: str) -> str:
    """``opener + op + body + closer`` for a separator/pipe shape; ``op`` of ``'\\n'`` starts a new line."""
    if op == "\n":
        return "%s\n%s" % (opener, body) if opener else body
    return "%s %s %s" % (opener, op, body) if opener else "%s %s" % (op, body)


def _shell_specs(quote: str) -> List[ShapeSpec]:
    opener = {"none": BENIGN_WORD, "single": BENIGN_WORD + "'", "double": BENIGN_WORD + '"'}[quote]
    close = {"none": "", "single": "'", "double": '"'}[quote]
    label = "shell/%s" % quote

    def sep(op: str) -> Callable[[str], str]:
        return lambda a: _wrap(opener, close, op, a) + (" %s %s" % (op, close) if close else "")

    def subst() -> Callable[[str], str]:
        if quote == "single":
            return lambda a: "%s'$(%s)'" % (BENIGN_WORD, a)
        if quote == "double":
            return lambda a: '%s"$(%s)"' % (BENIGN_WORD, a)
        return lambda a: "%s$(%s)" % (BENIGN_WORD, a)

    def backtick() -> Callable[[str], str]:
        if quote == "single":
            return lambda a: "%s'`%s`'" % (BENIGN_WORD, a)
        return lambda a: "%s`%s`" % (BENIGN_WORD, a)

    return [
        ShapeSpec("semicolon", "separator", label, sep(";")),
        ShapeSpec("substitution", "substitution", label, subst()),
        ShapeSpec("and", "separator", label, sep("&&")),
        ShapeSpec("or", "separator", label, sep("||")),
        ShapeSpec("newline", "separator", label, sep("\n")),
        ShapeSpec("pipe", "pipe", label, sep("|")),
        ShapeSpec("backtick", "substitution", label, backtick()),
    ]


_FAMILY_PREFS: Dict[str, Tuple[str, ...]] = {
    "separator": ("separator",),
    "substitution": ("substitution",),
    "pipe": ("pipe",),
}


def shell_payload_specs(ctx: CommandContext, prefer: Optional[str] = None) -> List[ShapeSpec]:
    """Ordered payload shapes for a shell-string slot (see module docstring)."""
    if ctx.position == "whole":
        specs = [ShapeSpec("command", "separator", "shell/whole", lambda a: a)] + _shell_specs("none")
    elif ctx.quote in ("none", "single", "double"):
        specs = _shell_specs(ctx.quote)
    else:
        specs = []
        groups = [_shell_specs(q) for q in ("none", "double", "single")]
        for i in range(max(len(g) for g in groups)):
            for g in groups:
                if i < len(g):
                    specs.append(g[i])
    if prefer in _FAMILY_PREFS:
        wanted = _FAMILY_PREFS[prefer]
        specs = sorted(specs, key=lambda s: 0 if s.family in wanted else 1)
    return specs


def argv_option_spec(ctx: CommandContext) -> Tuple[Optional[ShapeSpec], str]:
    """The single in-scope argument-injection shape, or ``(None, reason)``.

    Only applies when the attacker-controlled argv element sits right after a literal ``-c``/``-e`` flag
    to a known shell interpreter one slot earlier in ``argv`` (``sh -c <attacker>``): the nested shell
    string is then handled exactly like a whole-command shell slot.  Every other argv sink is left
    unplanned - guessing an interpreter-specific flag for an unknown program is out of scope.
    """
    if ctx.mode != "argv" or ctx.argv_index is None or not ctx.argv:
        return None, "argument injection: the attacker-controlled argv element could not be located"
    idx = ctx.argv_index
    if idx == 0:
        return None, "argument injection: the attacker controls the program itself; no harmless payload"
    program = posixpath.basename(ctx.argv[0] or "").lower() if ctx.argv[0] else None
    program = re.sub(r"[\d.]+$", "", program or "")
    if program in _SHELL_PROGRAMS and ctx.argv[idx - 1] in ("-c",):
        return ShapeSpec("whole", "separator", "argv/%s-c" % program, lambda a: a), ""
    shown = ctx.argv[0] if ctx.argv and ctx.argv[0] else "<dynamic>"
    return None, "argument injection: no harmless gadget is known for program %r at argv[%d]" % (shown, idx)


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class CommandVerifier(FamilyVerifier):
    id = "command"
    families = ("command-injection",)
    oracle_kinds = (ORACLE_KIND,)
    legitimate_response_stable = True

    # -- planning ---------------------------------------------------------------------------
    def context_for(self, ctx: PlanContext) -> CommandContext:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        return analyze_command_context(ctx.descriptor, source)

    def specs_for(self, ctx: PlanContext, cc: CommandContext) -> List[ShapeSpec]:
        if cc.mode == "argv":
            spec, note = argv_option_spec(cc)
            if spec is None:
                if note:
                    ctx.notes.append(note)
                return []
            return [spec]
        return shell_payload_specs(cc, ctx.recipe.payload_family)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        cc = self.context_for(ctx)
        specs = self.specs_for(ctx, cc)
        variants = ctx.variants()
        plans: List[ExploitPlan] = []
        for spec in specs:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, spec, variant)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no payload shape applies to this command context")
        return plans

    def _plan(self, ctx: PlanContext, spec: ShapeSpec, variant: str) -> Optional[ExploitPlan]:
        factory = ctx.canary_factory
        token = factory.token("cmd").token
        control_token = factory.token("ctl").token
        marker_path = posixpath.join(ctx.canary_dir, "%s_cmd.txt" % token)
        control_path = posixpath.join(ctx.canary_dir, "%s_ctl.txt" % control_token)
        value = spec.render(marker_action(token, marker_path,
                                          slash_free=single_segment_path_input(ctx.active_route, ctx.descriptor)))
        try:
            malicious = ctx.request(value, variant)
            negative = negative_control(ctx, control_token, variant)
            legit = legitimate_control(ctx, LEGIT_VALUE, variant, expect_status=self.legitimate_expect())
        except Exception as exc:  # adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        oracle = OracleSpec(kind=ORACLE_KIND, params={
            "tokens": [token, control_token],
            "canary_dir": ctx.canary_dir,
            "marker_path": marker_path,
            "controls": {"negative": {"marker_path": control_path, "tokens": [control_token]}},
        })
        return new_plan(ctx, verifier=self, request=malicious, oracle=oracle, controls=[negative, legit],
                        shape={"payload": spec.shape_id, "family": spec.family, "label": spec.label,
                               "sink_kind": spec.label.split("/")[0]})

    def legitimate_expect(self) -> Optional[List[int]]:
        return None

    # -- evaluation ---------------------------------------------------------------------------
    def precheck(self, ctx: EvalContext) -> Optional[str]:
        path = ctx.params.get("marker_path") if ctx.control is None else ctx.control_params().get("marker_path")
        if path and ctx.run.file_exists(path):
            return "marker file %r already exists before this attempt" % path
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.params if ctx.control is None else ctx.control_params()
        path = params.get("marker_path")
        tokens = [str(t) for t in (params.get("tokens") or [])]
        token = tokens[0] if tokens else None
        if not path:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                      detail="no marker path recorded"))
        exists = ctx.run.file_exists(path)
        content_ok = True
        if exists and token:
            data = ctx.run.read_file(path)
            content_ok = data is not None and token.encode("utf-8") in data
        observed = bool(exists and content_ok)
        detail = "marker %s %s" % (path, "found" if observed else ("absent" if not exists else "did not carry the token"))
        evidence = OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail, data={"path": path})
        notes: List[str] = []
        if observed and ctx.control is None and token:
            unattributed = attribution_problem(ctx, token)
            if unattributed:
                # The marker exists, but a process carrying this run's token was spawned OUTSIDE the planned
                # call (another sink consuming the same request value).  Never credit the planned sink.
                evidence = OracleEvidence(kind=ORACLE_KIND, observed=False, data={"path": path},
                                          detail="effect not attributable to the planned sink: %s" % unattributed)
                return EvalOutcome(True, evidence, notes, inconclusive_reason=evidence.detail)
        if observed:
            events = corroboration_notes(ctx)
            notes.extend(events)
        return EvalOutcome(observed, evidence, notes)


def attribution_problem(ctx: EvalContext, token: str) -> Optional[str]:
    """Why the observed marker cannot be attributed to the planned sink, or ``None``.

    Causal attribution (ARCHITECTURE invariant 3): every command-execution audit event that carries this
    run's token must have been raised inside the planned call's dynamic extent.  An execution outside it
    means a different sink may have produced the marker (the planned one may be perfectly safe, e.g.
    ``os.system('echo ' + shlex.quote(x))`` next to an unrelated ``os.system('echo ' + x)``)."""
    try:
        from pyspector.verify.instrument.events import exec_attribution
    except ImportError:  # pragma: no cover
        return None
    inside, outside = exec_attribution(ctx.events, ctx.plan.sink, token, after_ts=ctx.request_ts)
    if outside:
        first = outside[0]
        return "a command carrying the token ran outside the planned call (%s at %s:%s, in_sink=%r)" % (
            first.get("event"), first.get("file"), first.get("line"), first.get("in_sink"))
    return None


def corroboration_notes(ctx: EvalContext) -> List[str]:
    """Best-effort note: whether an audit-hook event corroborates a shell/exec call at the planned sink."""
    try:
        from pyspector.verify.instrument.events import corroboration
    except ImportError:  # pragma: no cover
        return []
    sink = ctx.plan.sink
    names = ("os.system", "subprocess.Popen", "os.posix_spawn", "os.exec")
    hits = corroboration(ctx.events, sink, names=None, after_ts=ctx.request_ts)
    return ["corroborating audit events: %d" % len(hits)] if hits else []


VERIFIER = CommandVerifier()
