"""Path-traversal family verifier (verifier id ``path``, family ``path-traversal``) and the filesystem
machinery shared with :mod:`pyspector.verify.families.fileops`.

Sinks: ``open()`` / ``io.open`` / ``codecs.open`` with an attacker-controlled path (read mode: this
module; write mode: delegated to ``fileops``), ``Path.read_text`` / ``read_bytes``, ``send_file`` /
``send_from_directory`` / ``FileResponse`` style file senders.  Template-name sinks (``render``,
``render_template``, ``get_template``) are refused: every mainstream template loader confines the
name to its search path, so a harness-provided file outside the root can never be reached safely.

How a plan is chosen
    1. :func:`analyze_path_slot` statically works out *where the attacker value lands* in the path
       (project source when readable, else the descriptor's argument expression): whether it is joined
       onto a root with ``os.path.join`` / ``Path`` / ``/`` (an absolute value then replaces the root),
       concatenated behind a literal prefix (needs ``../`` hops, and a leading ``/`` when the prefix does
       not end with a separator), followed by a literal suffix (the harness names its canary file to
       end with that suffix, ``.txt`` etc.), and which naive filters are applied (``lstrip('/')``,
       ``replace('../', '')``) so the payload shapes can be ordered accordingly.
    2. :func:`path_shapes` turns that into an ordered, SMALL list of value shapes:
       ``absolute`` | ``traversal`` (``../`` x16 + path) | ``nested`` (``....//`` survives a single
       ``replace('../', '')``) | ``percent`` (``..%2f`` survives an extra ``unquote``).  A recipe may
       prefer one family (``absolute`` | ``traversal`` | ``encoded``).
    3. Read plans (this module): in the disposable Linux sandbox, try ``/etc/shadow`` first and
       ``/etc/passwd`` as the non-root fallback, exactly as JSSpector does.  A response must contain
       distinctive content, two same-route missing-file controls must not, and the planned sink must be
       observed.  Then fall back to a per-run SECRET canary file outside the intended root for handlers
       that constrain the file name.  Handlers that read without returning anything stay unverified.
    4. Fix proof (:func:`read_bypass_variants`): a verified read is replayed with the same file written in every
       other shape above - absolute (JSSpector's control for a repair that only rejects ``..``), ``../``,
       ``....//`` and ``..%2f`` - and a fix must block each one the original tree serves.

Invariants
    * Every plan is HARMLESS: read-only system-file demonstrations run only in the disposable sandbox;
      every file created, changed or removed lives under ``ctx.canary_dir``.  No network is used beyond
      the oracle.  :func:`seed_entries` refuses any path outside the canary directory.
    * Fresh values per plan: the path token (inside the dangerous argument, ``tokens[0]``), the secret
      content token and the control token all come from ``ctx.canary_factory``.
    * ``evaluate`` binds the effect to THIS request: for the malicious request the probe observation
      must have ``matched_planned_sink`` and ``carries_canary`` (events after the request, carrying
      this plan's path token) *and* the oracle must hold; controls need only the oracle (any effect from
      a benign value is a failure).  Statuses are never evidence.
    * ``precheck`` refuses an attempt whose seeded/target files already exist (stale evidence) or
      cannot be seeded; it is the only place that changes state, always inside the canary directory.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    BypassVariant,
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    isolated_container,
    legitimate_control,
    negative_control,
    new_plan,
    with_request_value,
)
from pyspector.verify.families.command import (
    _Evaluator,
    _Part,
    _danger_node,
    _enclosing_function,
    _find_call,
    tainted_names,
)
from pyspector.verify.models import ExploitPlan, OracleEvidence, OracleSpec
from pyspector.verify.sandbox.base import RunningApp

HOPS = 16
LEGIT_STATUSES = list(range(200, 600))     # a legitimate control only has to be answered (the file may not exist)

# operations
OP_READ = "read"
OP_WRITE = "write"
OP_DELETE = "delete"
OP_MKDIR = "mkdir"
OP_SYMLINK = "symlink"
OP_COOKIE = "cookie"
OP_RENDER = "render"
OP_UNKNOWN = "unknown"

_READ_LAST = {"read_text", "read_bytes", "send_file", "send_from_directory", "send_static_file",
              "fileresponse", "file_response", "readlines", "read"}
_WRITE_LAST = {"write_text", "write_bytes", "touch", "save"}
_DELETE_LAST = {"unlink", "remove", "rmdir", "rmtree", "removedirs"}
_MKDIR_LAST = {"mkdir", "makedirs"}
_SYMLINK_LAST = {"symlink", "symlink_to", "link", "hardlink_to"}
_COOKIE_LAST = {"mozillacookiejar", "lwpcookiejar", "filecookiejar"}
_RENDER_LAST = {"render", "render_to_string", "render_template", "get_template", "select_template",
                "get_or_select_template", "render_to_response", "templateresponse"}
_OPEN_LAST = {"open"}


def last_segment(call: str) -> str:
    return re.sub(r"\s+", "", call or "").rsplit(".", 1)[-1].lower()


def open_mode(call: Optional[ast.Call]) -> str:
    """The literal ``mode`` of an ``open()`` call (``'r'`` when absent or not literal)."""
    if call is None:
        return "r"
    for kw in call.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str):
        return call.args[1].value
    return "r"


def operation_of(call_name: str, node: Optional[ast.Call] = None, code: str = "") -> str:
    """Classify a sink call: ``read|write|delete|mkdir|symlink|cookie|render|unknown``."""
    last = last_segment(call_name)
    if last in _OPEN_LAST:
        mode = open_mode(node)
        if node is None and code:
            m = re.search(r"""open\s*\([^,()]*(?:\([^)]*\))?[^,()]*,\s*(?:mode\s*=\s*)?['"]([A-Za-z+]+)['"]""", code)
            if m:
                mode = m.group(1)
        return OP_WRITE if any(c in mode for c in "wax") else OP_READ
    if last in _COOKIE_LAST:
        return OP_COOKIE
    if last in _SYMLINK_LAST:
        return OP_SYMLINK
    if last in _DELETE_LAST:
        return OP_DELETE
    if last in _MKDIR_LAST:
        return OP_MKDIR
    if last in _WRITE_LAST:
        return OP_WRITE
    if last in _READ_LAST:
        return OP_READ
    if last in _RENDER_LAST:
        return OP_RENDER
    return OP_UNKNOWN


# --------------------------------------------------------------------------------------------
# static analysis of the path slot
# --------------------------------------------------------------------------------------------

_JOIN_FUNCS = {"os.path.join", "posixpath.join", "ntpath.join", "path.join"}
_PATH_CTORS = {"Path", "PurePath", "PosixPath", "PurePosixPath", "pathlib.Path", "pathlib.PurePath",
               "pathlib.PosixPath", "pathlib.PurePosixPath"}
_TRANSPARENT = {"str", "os.fspath", "os.path.normpath", "os.path.abspath", "os.path.expanduser", "fspath",
                "os.path.realpath", "bytes", "Path.resolve"}


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", "", (text or "").replace('"', "'"))


def _dotted(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover
        return ""


@dataclass
class PathSlot:
    """Where the attacker value lands inside the path handed to the sink."""

    op: str = OP_UNKNOWN
    call: str = ""
    joined: bool = False             # attacker value is a later operand of join/Path/'/' (absolute replaces root)
    has_prefix: bool = False         # non-attacker text comes before the attacker value in the path string
    prefix_ends_sep: bool = True     # that text ends with a path separator (or there is none)
    suffix: str = ""                 # literal text appended after the attacker value
    hints: List[str] = field(default_factory=list)       # 'no-abs' | 'dotdot-filter'
    arg_role: str = "path"           # 'path' | 'dir' | 'src' | 'dst' (symlink / send_from_directory)
    mode: str = "r"                  # open() mode
    link_path: Optional[str] = None  # statically resolved link name of os.symlink when the target is attacker-chosen
    literal_other: Optional[str] = None   # literal value of the sibling argument (send_from_directory filename)
    source: str = "fallback"         # 'ast' | 'expression' | 'fallback'
    notes: List[str] = field(default_factory=list)


_FILE_DIR_RE = re.compile(
    r"^(?:os\.path\.(?:dirname|abspath|realpath)\()+__file__\)+$"
    r"|^(?:pathlib\.)?Path\(__file__\)(?:\.(?:resolve|absolute)\(\))?\.parent$"
    r"|^os\.getcwd\(\)$|^(?:pathlib\.)?Path\.cwd\(\)$|^(?:pathlib\.)?Path\(\)$")


class PathEval(_Evaluator):
    """String evaluator extended with path joins (``os.path.join``, ``Path(...)``, ``a / b``,
    ``.joinpath``) and the filter hints; the attacker value stays a tainted dynamic part.

    ``os.path.dirname(os.path.abspath(__file__))``-style expressions (and the working directory) are the
    directory of the sink's source file, which is known relative to the project root: they evaluate to
    that literal (``file_dir``), so roots built that way give statically resolvable paths."""

    def __init__(self, tainted: "set[str]", source_expr: str, file_dir: str = ".") -> None:
        super().__init__(tainted, source_expr)
        self.joined = False
        self.hints: List[str] = []
        self.file_dir = file_dir or "."

    def _is_tainted(self, node: ast.AST) -> bool:
        if super()._is_tainted(node):
            return True
        # the source expression may carry defaults the descriptor dropped: ``request.args.get('n')`` vs
        # ``request.args.get('n', 'x')`` - compare up to the closing bracket of the source name
        core = self.source_norm.rstrip(")]")
        if core and "request" in core:
            try:
                return core in _norm_text(ast.unparse(node))
            except Exception:  # pragma: no cover
                return False
        return False

    def _join(self, operands: Sequence[ast.AST]) -> List[_Part]:
        out: List[_Part] = []
        for i, operand in enumerate(operands):
            sub = self.parts(operand)
            if i > 0:
                out.append(_Part(True, "/"))
                if any(p.tainted for p in sub):
                    self.joined = True
            out.extend(sub)
        return out

    def parts(self, node: ast.AST) -> List[_Part]:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._join([node.left, node.right])
        if isinstance(node, ast.Attribute) and _FILE_DIR_RE.match(re.sub(r"\s+", "", _dotted(node))):
            return [_Part(True, self.file_dir)]
        return super().parts(node)

    def _call(self, node: ast.Call) -> List[_Part]:
        func = node.func
        name = _dotted(func)
        if _FILE_DIR_RE.match(re.sub(r"\s+", "", _dotted(node))):
            return [_Part(True, self.file_dir)]
        if name in _JOIN_FUNCS or name in _PATH_CTORS:
            args = [a.value if isinstance(a, ast.Starred) else a for a in node.args]
            if args:
                return self._join(args)
        if isinstance(func, ast.Attribute):
            if func.attr == "joinpath":
                return self._join([func.value] + list(node.args))
            inner_tainted = self._is_tainted(func.value)
            if inner_tainted and func.attr in ("lstrip", "removeprefix", "strip"):
                if node.args and isinstance(node.args[0], ast.Constant) and "/" in str(node.args[0].value):
                    self.hints.append("no-abs")
                return self.parts(func.value)
            if inner_tainted and func.attr == "replace" and node.args \
                    and isinstance(node.args[0], ast.Constant) and ".." in str(node.args[0].value):
                self.hints.append("dotdot-filter")
                return self.parts(func.value)
            if inner_tainted and func.attr in ("lower", "casefold"):
                return self.parts(func.value)
        if name in _TRANSPARENT and len(node.args) == 1:
            return self.parts(node.args[0])
        return super()._call(node)


def _receiver_node(call: ast.Call) -> Optional[ast.AST]:
    return call.func.value if isinstance(call.func, ast.Attribute) else None


def _node_for(call: ast.Call, descriptor: FindingDescriptor, op: str) -> Tuple[Optional[ast.AST], str]:
    """The AST node of the dangerous path argument and its role."""
    arg = descriptor.sink.argument
    last = last_segment(descriptor.sink.call)
    if arg.receiver or (arg.index is None and not arg.keyword and isinstance(call.func, ast.Attribute)
                        and last not in _OPEN_LAST):
        if op == OP_SYMLINK:
            return _receiver_node(call), "dst"          # Path(link).symlink_to(target): receiver is the link name
        return _receiver_node(call), "path"
    node = _danger_node(call, descriptor)
    role = "path"
    if op == OP_SYMLINK:
        idx = arg.index if arg.index is not None else 0
        if arg.keyword in ("dst", "dest", "link_name", "link"):
            role = "dst"
        elif arg.keyword in ("src", "source", "target"):
            role = "src"
        else:
            role = "src" if idx == 0 else "dst"
    elif last == "send_from_directory":
        idx = arg.index if arg.index is not None else 0
        role = "dir" if idx == 0 and arg.keyword in (None, "directory") else "path"
    return node, role


def build_slot(parts: List[_Part], ev: PathEval, slot: PathSlot) -> None:
    first = next((i for i, p in enumerate(parts) if p.tainted), None)
    if first is None:
        slot.notes.append("attacker value not found in the path expression")
        return
    before = parts[:first]
    slot.has_prefix = bool(before)
    last = before[-1] if before else None
    # a dynamic last part (unknown text) is assumed to leave no separator behind it
    slot.prefix_ends_sep = True if (last is None or ev.joined) else bool(last.is_lit and last.text.endswith("/"))
    suffix = ""
    for p in parts[first + 1:]:
        if not p.is_lit:
            break
        suffix += p.text
    slot.suffix = suffix
    slot.joined = ev.joined
    slot.hints = list(dict.fromkeys(ev.hints))


def file_dir_of(descriptor: FindingDescriptor) -> str:
    """Directory of the sink's source file relative to the project root (``'.'`` for the root)."""
    rel = descriptor.sink.location.file or descriptor.file_path or ""
    return posixpath.dirname(rel.replace("\\", "/")) or "."


def analyze_path_slot(descriptor: FindingDescriptor, source_text: Optional[str] = None) -> PathSlot:
    """Static analysis of the path around the tainted slot (see module docstring)."""
    call_name = descriptor.sink.call
    slot = PathSlot(call=call_name, op=operation_of(call_name, None, descriptor.code))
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
                slot.op = operation_of(call_name, call, descriptor.code)
                slot.mode = open_mode(call) if last_segment(call_name) in _OPEN_LAST else "r"
                for stmt in sorted((n for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
                                    and n.lineno < call.lineno), key=lambda s: s.lineno):
                    ev.assign(stmt)
                func = _enclosing_function(tree, call.lineno)
                if func is not None:
                    stmts = [n for n in ast.walk(func)
                             if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno < call.lineno]
                    for stmt in sorted(stmts, key=lambda s: (s.lineno, s.col_offset)):
                        ev.assign(stmt)
                node, role = _node_for(call, descriptor, slot.op)
                if node is not None:
                    slot.arg_role = role
                    build_slot(ev.parts(node), ev, slot)
                    slot.source = "ast"
                    _sibling_info(call, descriptor, slot, ev)
                    return slot
    expr = (descriptor.sink.argument.expression or "").strip()
    if expr:
        try:
            node = ast.parse(expr, mode="eval").body
        except (SyntaxError, ValueError):
            node = None
        if node is not None:
            build_slot(ev.parts(node), ev, slot)
            slot.source = "expression"
            if slot.op == OP_SYMLINK:
                idx = descriptor.sink.argument.index
                slot.arg_role = "dst" if (descriptor.sink.argument.receiver or idx == 1) else "src"
            return slot
    flow = descriptor.flow_shape
    slot.has_prefix = flow in ("concat", "f-string", "format-call", "percent-format")
    slot.prefix_ends_sep = not slot.has_prefix
    slot.joined = flow in ("join",)
    if slot.op == OP_SYMLINK:
        idx = descriptor.sink.argument.index
        slot.arg_role = "dst" if (descriptor.sink.argument.receiver or idx == 1) else "src"
    return slot


def _sibling_info(call: ast.Call, descriptor: FindingDescriptor, slot: PathSlot, ev: PathEval) -> None:
    """Literal sibling facts: ``send_from_directory(<tainted dir>, 'x.txt')`` -> file name; ``os.symlink``
    link name when the attacker value is the target."""
    last = last_segment(descriptor.sink.call)
    if last == "send_from_directory" and slot.arg_role == "dir":
        other = None
        if len(call.args) >= 2:
            other = call.args[1]
        for kw in call.keywords:
            if kw.arg in ("path", "filename"):
                other = kw.value
        if isinstance(other, ast.Constant) and isinstance(other.value, str):
            slot.literal_other = other.value
            slot.suffix = "/" + other.value
        else:
            slot.notes.append("send_from_directory file name is not a literal")
    if slot.op == OP_SYMLINK and slot.arg_role == "src":
        dst = None
        if isinstance(call.func, ast.Attribute) and last_segment(descriptor.sink.call) == "symlink_to":
            dst = call.func.value
        elif len(call.args) >= 2:
            dst = call.args[1]
        for kw in call.keywords:
            if kw.arg in ("dst", "dest", "link_name"):
                dst = kw.value
        if dst is not None:
            parts = ev.parts(dst)
            if parts and all(p.is_lit for p in parts):
                slot.link_path = "".join(p.text for p in parts)


# --------------------------------------------------------------------------------------------
# payload values
# --------------------------------------------------------------------------------------------

SHAPES = ("absolute", "traversal", "nested", "percent")
_FAMILY_SHAPES = {"absolute": ("absolute",), "traversal": ("traversal",), "encoded": ("nested", "percent"),
                  "nested": ("nested",), "percent": ("percent",)}


def path_shapes(slot: PathSlot, flow_shape: str = "unknown", prefer: Optional[str] = None) -> List[str]:
    """Ordered value shapes for the slot (see module docstring)."""
    prefixed = slot.has_prefix and not slot.joined
    if slot.joined or (flow_shape == "direct" and not prefixed):
        order = ["absolute", "traversal", "nested", "percent"]
    elif prefixed or flow_shape in ("concat", "f-string", "format-call", "percent-format"):
        order = ["traversal", "nested", "percent"]
    else:
        order = ["traversal", "absolute", "nested", "percent"]
    if "no-abs" in slot.hints and "absolute" in order:
        order.remove("absolute")
    if "dotdot-filter" in slot.hints and "nested" in order:
        order.remove("nested")
        order.insert(0, "nested")
    if prefer:
        first = [s for s in _FAMILY_SHAPES.get(prefer, ()) if s in order]
        order = first + [s for s in order if s not in first]
    return order


def shape_value(shape: str, target: str, lead: str = "") -> str:
    """``target`` (an absolute POSIX path) written in ``shape``, after ``lead`` (``"/"`` behind a prefix that does not
    end with a separator) unless the value already starts with ``/``."""
    rel = target.lstrip("/")
    if shape == "absolute":
        value = target
    elif shape == "traversal":
        value = "../" * HOPS + rel
    elif shape == "nested":
        value = "....//" * HOPS + rel
    elif shape == "percent":
        value = "..%2f" * HOPS + rel.replace("/", "%2f")
    else:
        raise ValueError("unknown path shape %r" % (shape,))
    if lead and not value.startswith("/"):
        value = lead + value
    return value


def path_value(shape: str, target: str, slot: PathSlot) -> str:
    """The attacker value reaching ``target`` (an absolute POSIX path) in the given shape."""
    lead = "/" if slot.has_prefix and not slot.prefix_ends_sep and not slot.joined else ""
    return shape_value(shape, target, lead)


#: How each shape reads in a rejected fix's reason, and what a fix that stops every one does (the absolute spelling
#: is JSSpector's control for a repair that only rejects ``..``).
_SHAPE_VARIANTS = {
    "absolute": ("absolute-path", "the path is written absolutely, with no `..` segment",
                 "confine the resolved path to the directory the route is meant to serve instead of rejecting `..`"),
    "traversal": ("dot-dot-path", "the path climbs out of the directory with `../` segments",
                  "resolve the joined path and confine it to the directory the route is meant to serve instead of "
                  "refusing absolute paths"),
    "nested": ("nested-dot-dot", "the path climbs out with `....//` segments, which leave `../` behind once `../` "
               "is removed", "do not strip `../` from the value: resolve the final path and confine it to the "
               "directory the route is meant to serve"),
    "percent": ("percent-encoded", "the path climbs out with `..%2f` segments, which become `../` when the value is "
                "decoded again", "check the path after the last decoding: resolve the final path and confine it to "
                "the directory the route is meant to serve"),
}


def read_bypass_variants(plan: ExploitPlan) -> List[BypassVariant]:
    """The verified read ``plan`` with its path written in each other shape this family knows, every one reaching the
    same file (the system file, or the per-run secret canary) and judged by the same response oracle.  Empty for a
    plan that is not a read, or whose request does not carry the value as the family wrote it."""
    params = plan.oracle.params or {}
    tokens = [str(t) for t in params.get("tokens") or [] if t]
    if params.get("mode") == "read-system":
        target = str(params.get("system_path") or "")
    elif params.get("mode") == OP_READ and params.get("canary_dir") and tokens:
        target = posixpath.join(str(params["canary_dir"]), "%s_secret" % tokens[0])
    else:
        return []
    shape = plan.shape.get("payload") or ""
    if shape not in SHAPES or not target.startswith("/"):
        return []
    for lead in ("", "/"):
        old = shape_value(shape, target, lead)
        variants: List[BypassVariant] = []
        for other in SHAPES:
            if other == shape:
                continue
            variant = with_request_value(plan, old, shape_value(other, target, lead))
            if variant is None:
                break                   # the request does not carry the value written with this lead
            variant.shape = dict(plan.shape, payload=other)
            variant_id, label, advice = _SHAPE_VARIANTS[other]
            variants.append(BypassVariant(variant_id, label, advice, variant))
        if variants:
            return variants
    return []


def benign_value(token: str, slot: PathSlot) -> str:
    """A harmless in-root-looking value in the same slot (no traversal, nothing the harness seeded)."""
    value = token
    if slot.has_prefix and not slot.prefix_ends_sep and not slot.joined:
        value = "/" + value
    return value


def split_suffix(slot: PathSlot) -> Tuple[str, str]:
    """``(name_suffix, subpath_suffix)``: a plain extension is part of the canary file NAME, a suffix that
    starts with ``/`` is a literal sub-path below an attacker-chosen directory."""
    suffix = slot.suffix
    if suffix and "/" in suffix:
        if suffix.startswith("/"):
            return "", suffix
        head, _, tail = suffix.partition("/")
        return head, "/" + tail
    return suffix, ""


# --------------------------------------------------------------------------------------------
# harness-side seeding (always inside the canary directory)
# --------------------------------------------------------------------------------------------

class SeedError(Exception):
    """A canary file could not be created (or is outside the canary directory)."""


def _inside(path: str, base: str) -> bool:
    norm = posixpath.normpath(path)
    root = posixpath.normpath(base)
    return norm == root or norm.startswith(root.rstrip("/") + "/")


def seed_entries(run: RunningApp, canary_dir: str, entries: Sequence[Dict[str, Any]]) -> None:
    """Create each ``{"path", "content"}`` file (parents included) - or, with ``"dir": True``, an empty
    directory - inside the canary directory.

    Runtimes may provide ``RunningApp.write_file(path, data)`` / ``make_dir(path)``; the local sandbox is
    written directly (its canary directory is a host path), a Docker app container through ``docker
    exec`` (stdin -> ``cat`` / ``mkdir -p``).  A path outside ``canary_dir`` raises :class:`SeedError`
    before anything is written.
    """
    for entry in entries:
        path = str(entry.get("path") or "")
        if not path or not posixpath.isabs(path) or not _inside(path, canary_dir) or ".." in path.split("/"):
            raise SeedError("refusing to seed %r outside the canary directory" % (path,))
    for entry in entries:
        path = str(entry["path"])
        if entry.get("dir"):
            _make_dir(run, canary_dir, path)
        else:
            _write_one(run, canary_dir, path, str(entry.get("content") or "").encode("utf-8"))


def _host_guard(canary_dir: str, path: str) -> None:
    """Host-side seeding must not follow a symlink an app planted inside the canary directory."""
    root = os.path.realpath(canary_dir)
    parent = os.path.realpath(os.path.dirname(path))
    if not (parent == root or parent.startswith(root.rstrip(os.sep) + os.sep)) or os.path.islink(path):
        raise SeedError("refusing to seed %r: it resolves outside the canary directory" % (path,))


def _docker_exec(run: RunningApp, script: str, path: str, data: Optional[bytes] = None) -> Optional[bool]:
    cli = getattr(run, "cli", None)
    app_name = getattr(run, "app_name", None)
    if cli is None or not app_name:
        return None
    cancelled = getattr(run, "cancelled", None)
    cancel_kw = {"cancelled": cancelled} if cancelled is not None else {}
    res = cli.run(["exec", "-i", str(app_name), "sh", "-c", script, "sh", path], timeout=60,
                  input=data, check=False, **cancel_kw)
    if res.returncode != 0:
        raise SeedError("cannot seed %s in the app container (exit %s)" % (path, res.returncode))
    return True


def _write_one(run: RunningApp, canary_dir: str, path: str, data: bytes) -> None:
    writer = getattr(run, "write_file", None)
    if callable(writer):
        writer(path, data)
        return
    if _docker_exec(run, 'mkdir -p -- "$(dirname -- "$1")" && cat > "$1"', path, data):
        return
    if os.path.isdir(canary_dir):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            _host_guard(canary_dir, path)
            with open(path, "wb") as fh:
                fh.write(data)
        except OSError as exc:
            raise SeedError("cannot seed %s: %s" % (path, exc))
        return
    raise SeedError("this sandbox cannot create canary files")


def _make_dir(run: RunningApp, canary_dir: str, path: str) -> None:
    maker = getattr(run, "make_dir", None)
    if callable(maker):
        maker(path)
        return
    if _docker_exec(run, 'mkdir -p -- "$1"', path):
        return
    if os.path.isdir(canary_dir):
        try:
            os.makedirs(path, exist_ok=True)
            _host_guard(canary_dir, posixpath.join(path, "x"))
        except OSError as exc:
            raise SeedError("cannot seed %s: %s" % (path, exc))
        return
    raise SeedError("this sandbox cannot create canary directories")


# --------------------------------------------------------------------------------------------
# shared plan parameters / precheck / evaluation (path + fileops)
# --------------------------------------------------------------------------------------------

def merged_view(ctx: EvalContext) -> Dict[str, Any]:
    """Oracle parameters for the evaluated request: the plan's, overridden by the control's own."""
    view = dict(ctx.plan.oracle.params)
    view.pop("controls", None)
    if ctx.control is not None:
        view.update(ctx.control_params())
    return view


def all_seed_entries(params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Seeds of the exploit and of every control (controls run without their own ``precheck``)."""
    entries = list(params.get("seed") or [])
    for control in (params.get("controls") or {}).values():
        entries.extend(control.get("seed") or [])
    return entries


def precheck_fs(ctx: EvalContext) -> Optional[str]:
    """Stale-evidence check then seeding, for the exploit request (``ctx.control is None``)."""
    if ctx.control is not None:
        return None
    params = ctx.plan.oracle.params
    if params.get("mode") == "read-system":
        if not isolated_container(ctx.run):
            return "system-file proof requires the disposable Linux container"
        return None
    canary_dir = str(params.get("canary_dir") or ctx.run.canary_dir)
    entries = all_seed_entries(params)
    stale: List[str] = []
    for entry in entries:
        if ctx.run.file_exists(str(entry.get("path"))):
            stale.append(str(entry.get("path")))
    for key in ("target_path", "link_path"):
        paths = [params.get(key)] + [(c or {}).get(key) for c in (params.get("controls") or {}).values()]
        for p in paths:
            if p and ctx.run.file_exists(str(p)) and not _is_seeded(str(p), entries):
                stale.append(str(p))
    if stale:
        return "canary path %r already exists before this attempt" % (stale[0],)
    try:
        seed_entries(ctx.run, canary_dir, entries)
    except SeedError as exc:
        return "cannot prepare canary files: %s" % (exc,)
    except Exception as exc:  # docker/runtime errors must never look like a security result
        return "cannot prepare canary files: %s: %s" % (type(exc).__name__, exc)
    return None


def _is_seeded(path: str, entries: Sequence[Dict[str, Any]]) -> bool:
    norm = posixpath.normpath(path)
    return any(posixpath.normpath(str(e.get("path"))) == norm or
               posixpath.normpath(str(e.get("path"))).startswith(norm + "/") for e in entries)


def bound_to_request(ctx: EvalContext) -> bool:
    """For the malicious request: the probe saw the planned sink with this run's canary in its argument."""
    if ctx.control is not None:
        return True
    obs = ctx.observation
    return bool(obs is not None and obs.matched_planned_sink and obs.carries_canary)


def fs_outcome(kind: str, observed: bool, detail: str, data: Optional[Dict[str, Any]] = None,
               notes: Optional[List[str]] = None) -> EvalOutcome:
    return EvalOutcome(observed, OracleEvidence(kind=kind, observed=observed, detail=detail,
                                                data=dict(data or {})), list(notes or []))


def evaluate_read(ctx: EvalContext, view: Dict[str, Any]) -> EvalOutcome:
    """Read oracle: the harness-seeded secret content appears in the response of THIS request while the
    probe saw the planned sink carrying this run's path token.  Never status alone.

    An ``open`` audit event is deliberately NOT accepted as proof of a read: the audit hook fires before
    the open and its preview is truncated, so it cannot show that the path resolved to the canary file
    (a sanitised path still carries the file-name token)."""
    if view.get("mode") == "read-system":
        expected = str(view.get("expected") or "")
        if not expected:
            return fs_outcome("distinctive-system", False, "no distinctive file-content marker recorded")
        if ctx.control is None:
            obs = ctx.observation
            if obs is None or not obs.matched_planned_sink:
                return fs_outcome("distinctive-system", False, "planned sink not observed for this request")
        observed = any(expected.encode("utf-8") in (resp.body or b"") for resp in ctx.responses)
        target = str(view.get("system_path") or "system file")
        detail = ("response contains distinctive content read from %s" % target if observed
                  else "response does not contain distinctive content from %s" % target)
        return fs_outcome("distinctive-system", observed, detail, {"target": target})

    secret = str(view.get("secret") or "")
    token = str((view.get("tokens") or [""])[0])
    if not secret or not token:
        return fs_outcome("response-contains", False, "no secret/token recorded")
    if not bound_to_request(ctx):
        return fs_outcome("response-contains", False, "planned sink not observed carrying this run's path token")
    needle = secret.encode("utf-8")
    for resp in ctx.responses:
        if needle in (resp.body or b""):
            return fs_outcome("response-contains", True,
                              "response carries the secret canary file's content (path outside the root)",
                              {"target": view.get("target_path")})
    return fs_outcome("response-contains", False, "secret canary content not in the response")


# --------------------------------------------------------------------------------------------
# read plans
# --------------------------------------------------------------------------------------------

def plan_read(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, oracle_kind: str = "response-contains"
              ) -> List[ExploitPlan]:
    """Read plans for a slot (shared by ``path`` and ``fileops`` read sinks)."""
    shapes = path_shapes(slot, ctx.descriptor.flow_shape, ctx.recipe.payload_family)
    variants = ctx.variants()
    plans: List[ExploitPlan] = []
    for shape in shapes:
        for variant in variants:
            if len(plans) >= ctx.limit:
                return plans
            for system_path, expected in ((("/etc/shadow", "root:"), ("/etc/passwd", "root:x:0:0:root:"))
                                          if ctx.system_files else ()):
                if len(plans) >= ctx.limit:
                    return plans
                plan = _system_read_plan(verifier, ctx, slot, shape, variant, system_path, expected)
                if plan is not None:
                    plans.append(plan)
            if len(plans) >= ctx.limit:
                return plans
            plan = _read_plan(verifier, ctx, slot, shape, variant, oracle_kind)
            if plan is not None:
                plans.append(plan)
    return plans


def _system_read_plan(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str,
                      system_path: str, expected: str) -> Optional[ExploitPlan]:
    """JSSpector-compatible, response-visible system-file proof with two missing-file controls."""
    _name_suffix, sub_suffix = split_suffix(slot)
    if sub_suffix:
        return None
    missing_one_token = ctx.canary_factory.token("missing").token
    missing_two_token = ctx.canary_factory.token("control").token
    missing_one = "/etc/pyspector-%s-missing" % missing_one_token
    missing_two = "/etc/pyspector-%s-control" % missing_two_token
    try:
        malicious = ctx.request(path_value(shape, system_path, slot), variant)
        negative = negative_control(ctx, path_value(shape, missing_one, slot), variant)
        substitution = negative_control(ctx, path_value(shape, missing_two, slot), variant,
                                        name="negative-substitution")
        legit = legitimate_control(ctx, "readme.txt", variant, expect_status=LEGIT_STATUSES)
    except Exception as exc:
        ctx.notes.append("variant %r skipped: %s" % (variant, exc))
        return None
    oracle = OracleSpec(kind="distinctive-system", params={
        "tokens": [],
        "mode": "read-system",
        "system_path": system_path,
        "expected": expected,
        "controls": {
            "negative": {"tokens": [missing_one_token], "mode": "read-system", "system_path": missing_one,
                         "expected": expected},
            "negative-substitution": {"tokens": [missing_two_token], "mode": "read-system", "system_path": missing_two,
                                      "expected": expected},
        },
    })
    return new_plan(ctx, verifier=verifier, request=malicious, oracle=oracle,
                    controls=[negative, substitution, legit],
                    shape={"payload": shape, "op": slot.op, "sink_kind": last_segment(slot.call),
                           "slot": "joined" if slot.joined else ("prefixed" if slot.has_prefix else "whole"),
                           "proof": "system-file"})


def _read_plan(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str,
               oracle_kind: str) -> Optional[ExploitPlan]:
    factory = ctx.canary_factory
    token = factory.token("path").token
    secret = factory.token("secret").token
    control_token = factory.token("ctl").token
    name_suffix, sub_suffix = split_suffix(slot)
    base = posixpath.join(ctx.canary_dir, "%s_secret" % token)
    target = base + name_suffix + sub_suffix
    value = path_value(shape, base, slot)
    try:
        malicious = ctx.request(value, variant)
        negative = negative_control(ctx, benign_value(control_token, slot), variant)
        legit = legitimate_control(ctx, "readme.txt", variant, expect_status=LEGIT_STATUSES)
    except Exception as exc:
        ctx.notes.append("variant %r skipped: %s" % (variant, exc))
        return None
    oracle = OracleSpec(kind=oracle_kind, params={
        "tokens": [token, secret, control_token],
        "canary_dir": ctx.canary_dir,
        "mode": OP_READ,
        "target_path": target,
        "secret": secret,
        "seed": [{"path": target, "content": secret + "\n"}],
        "controls": {"negative": {"tokens": [control_token]}},
    })
    return new_plan(ctx, verifier=verifier, request=malicious, oracle=oracle, controls=[negative, legit],
                    shape={"payload": shape, "op": slot.op, "sink_kind": last_segment(slot.call),
                           "slot": "joined" if slot.joined else ("prefixed" if slot.has_prefix else "whole")})


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class PathVerifier(FamilyVerifier):
    id = "path"
    families = ("path-traversal",)
    oracle_kinds = ("distinctive-system", "response-contains", "canary-file")
    legitimate_response_stable = True

    def slot_for(self, ctx: PlanContext) -> PathSlot:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        return analyze_path_slot(ctx.descriptor, source)

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        slot = self.slot_for(ctx)
        if slot.op == OP_READ:
            plans = plan_read(self, ctx, slot)
        elif slot.op in (OP_WRITE, OP_DELETE, OP_MKDIR, OP_SYMLINK, OP_COOKIE):
            from pyspector.verify.families import fileops   # write-mode open() etc.: the file-operation oracles

            plans = fileops.plan_fileop(self, ctx, slot)
        elif slot.op == OP_RENDER:
            ctx.notes.append("template-name sinks are not exercised: template loaders confine the name to "
                             "their search path, so no harness file outside the root can be reached")
            return []
        else:
            ctx.notes.append("sink %r is not a recognised file access" % (slot.call,))
            return []
        if not plans and not ctx.notes:
            ctx.notes.append("no path payload applies to this slot")
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(LEGIT_STATUSES)

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        return precheck_fs(ctx)

    def bypass_variants(self, plan: ExploitPlan, run: RunningApp) -> List[BypassVariant]:
        return read_bypass_variants(plan)

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        view = merged_view(ctx)
        mode = view.get("mode") or OP_READ
        if mode in (OP_READ, "read-system"):
            return evaluate_read(ctx, view)
        from pyspector.verify.families import fileops

        return fileops.evaluate_fileop(ctx, view)


VERIFIER = PathVerifier()
