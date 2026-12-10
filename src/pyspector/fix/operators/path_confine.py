"""Operator ``canonical-root-confinement`` (families ``path-traversal``, ``file-operation``, ``symlink``,
``cookie-file``).

Confines a filesystem path that is built from attacker data to the directory the code obviously meant to
stay in::

    open(os.path.join(BASE, name))        ->  open(_confine_path(BASE, os.path.join(BASE, name)))
    (UPLOADS / name).write_text(data)     ->  _confine_path(UPLOADS, UPLOADS / name).write_text(data)
    open(BASE + "/" + title + ".txt")     ->  open(_confine_path(BASE, BASE + "/" + title + ".txt"))
    send_from_directory(DIR, name)        ->  send_from_directory(DIR, _confine_subpath(DIR, name))

How
    The dangerous argument (or the receiver of ``Path.read_text``-style sinks) is analysed statically:
    the *base directory* is the left-most operand of the ``os.path.join`` / ``Path(...)`` / ``/`` /
    string build, and it must be **trustworthy**: a string literal or a module constant (assigned once,
    never rebound) built from literals, ``__file__``, ``os.path``/``pathlib`` functions, environment and
    framework configuration (``app.config[...]``, ``settings.UPPER``, ``app.root_path``).  The original
    expression is kept untouched and wrapped: the injected helper resolves it with ``os.path.realpath``
    (symlinks followed, ``..`` collapsed, an absolute operand that replaced the base noticed) and requires
    ``os.path.commonpath([realpath(base), realpath(path)]) == realpath(base)``; anything else raises.  The
    helper returns the *canonical* path, so the file that was checked is the file that is opened (no
    check-then-use gap through a symlink swap of an intermediate name).  A ``pathlib`` path in gives a
    ``pathlib.Path`` out.

    Leaf-only contract: when the recipe says so (``contract=leaf-only``) or the attacker operand is an
    upload file name (``<obj>.filename``), every attacker operand is first reduced with
    ``os.path.basename`` (and the confinement check still runs).

Parameters (typed, recipe-selectable)
    ``contract``  ``auto`` (default: leaf-only for ``.filename`` operands, otherwise confinement),
                  ``confine`` or ``leaf-only``.
    ``violation`` exception raised for an escaping path: ``PermissionError`` (default), ``ValueError`` or
                  ``FileNotFoundError`` (the request then looks like a missing file).

Refuses (:class:`NoSafeFix`) when no trustworthy base directory is statically visible (the path is a bare
parameter, the base comes from request data/an argument/a function call, the base is rebound), when the
path build has no directory boundary after the base (``BASE + name``), when a *constant* operand
deliberately leaves the base (``os.path.join(BASE, "..", "shared", name)``, an absolute literal), when
the dangerous argument is not the path, when leaf-only is requested for a path that is built elsewhere
(``p = join(...)`` ... ``open(p)``), when ``send_file``/``send_from_directory`` get a base that is not
statically absolute (Flask resolves relative bases against the application root, not the working
directory), and for ``*args``/``**kwargs`` calls.

Behavioural notes (also reported in ``Edit.notes``)
    * the confined call receives the canonical (symlink-resolved, absolute) path;
    * a path that escapes the directory raises the configured exception instead of reaching the file
      system; a symlink *inside* the directory that points outside is treated as escaping.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst
from libcst.metadata import Assignment, ImportAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "canonical-root-confinement"

CONFINE_HELPER = "_confine_path"
SUBPATH_HELPER = "_confine_subpath"
LEAF_HELPER = "_leaf_name"

_CONFINE_TEMPLATE = '''def _confine_path(base, path):
    """Return the canonical form of ``path`` after checking that it stays inside ``base``."""
    import os
    import pathlib

    root = os.path.realpath(os.fsdecode(base))
    target = os.fsdecode(path)
    if chr(0) in target:
        raise __EXC__("refusing a path that contains a NUL byte")
    real = os.path.realpath(target)
    try:
        inside = os.path.commonpath([root, real]) == root
    except ValueError:
        inside = False
    if not inside:
        raise __EXC__("path escapes the permitted directory")
    return pathlib.Path(real) if isinstance(path, pathlib.PurePath) else real
'''

_SUBPATH_TEMPLATE = '''def _confine_subpath(base, subpath):
    """Return ``subpath`` unchanged after checking that it resolves inside ``base``."""
    import os

    root = os.path.realpath(os.fsdecode(base))
    sub = os.fsdecode(subpath)
    if chr(0) in sub:
        raise __EXC__("refusing a path that contains a NUL byte")
    real = os.path.realpath(os.path.join(root, sub))
    try:
        inside = os.path.commonpath([root, real]) == root
    except ValueError:
        inside = False
    if not inside:
        raise __EXC__("path escapes the permitted directory")
    return subpath
'''

LEAF_SOURCE = '''def _leaf_name(name):
    """Return the final path component of ``name`` (this code only deals in leaf file names)."""
    import os

    return os.path.basename(os.fsdecode(name))
'''

EXCEPTIONS = ("PermissionError", "ValueError", "FileNotFoundError")


def confine_helper_source(exception: str = "PermissionError") -> str:
    return _CONFINE_TEMPLATE.replace("__EXC__", exception)


def subpath_helper_source(exception: str = "PermissionError") -> str:
    return _SUBPATH_TEMPLATE.replace("__EXC__", exception)


def tidy_helpers_at_top(module: cst.Module, names: Any) -> cst.Module:
    """When an injected helper ended up as the very first statement (the file has no imports/docstring),
    drop the two blank lines :func:`cstutil.add_module_function` puts before it (shared by the sibling
    operators that inject helpers)."""
    if module.body and isinstance(module.body[0], cst.FunctionDef) and module.body[0].name.value in names:
        first = module.body[0]
        lines = list(first.leading_lines)
        while lines and lines[0].comment is None:
            lines.pop(0)
        if len(lines) != len(first.leading_lines):
            return module.with_changes(body=[first.with_changes(leading_lines=lines)] + list(module.body[1:]))
    return module


# --------------------------------------------------------------------------------------------
# static environment (also used by import_allowlist / attr_allowlist)
# --------------------------------------------------------------------------------------------

_TRUSTED_FUNCS = frozenset({
    "os.path.join", "os.path.dirname", "os.path.abspath", "os.path.realpath", "os.path.normpath",
    "os.path.expanduser", "os.path.expandvars", "posixpath.join", "os.fspath", "os.getcwd",
    "tempfile.gettempdir", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath",
    "pathlib.Path.cwd", "pathlib.Path.home", "os.environ.get", "os.getenv",
})
_TRUSTED_METHODS = frozenset({"resolve", "absolute", "joinpath", "expanduser", "as_posix"})
_CONFIG_OBJECTS = frozenset({"app", "current_app", "application"})
_CONFIG_ATTRS = frozenset({"root_path", "instance_path", "static_folder", "template_folder"})
_TRUSTED_CONSTANT_NAMES = frozenset({"os.sep", "os.curdir", "os.path.sep"})
_ABSOLUTE_CALLS = frozenset({
    "os.path.abspath", "os.path.realpath", "os.getcwd", "tempfile.gettempdir", "pathlib.Path.cwd",
    "pathlib.Path.home",
})
_CONST_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_MAX_DEPTH = 8


_SYSTEM_DIRS = frozenset({
    "/", "/etc", "/var", "/usr", "/home", "/root", "/tmp", "/opt", "/bin", "/sbin", "/lib", "/lib64", "/dev",
    "/proc", "/sys", "/mnt", "/srv", "/boot", "/run", "/users", "/private", "/system", "/library", "/volumes",
})
_DYNAMIC_BASE_RE = re.compile(r"\b(getcwd|getcwdb|expanduser|expandvars|home|cwd|os\.sep|os\.curdir|"
                              r"os\.getenv|environ)\b")


def _bad_base_literal(text: str) -> Optional[str]:
    """Why a literal base directory string is no real confinement (``None`` when it is fine)."""
    raw = text.strip()
    if raw in ("", ".", "./", "..", "~") or raw.startswith("~"):
        return "is empty, the working directory or a home shortcut (%r)" % text
    norm = posixpath.normpath(raw.replace("\\", "/")).lower()
    if norm in _SYSTEM_DIRS or re.match(r"^[a-z]:/?$", norm):
        return "is the filesystem root or a system/home directory (%r)" % text
    return None


def _meaningless_base(env: "StaticEnv", base: cst.BaseExpression) -> Optional[str]:
    """Reason when ``base`` evaluates to the filesystem root, a system/home/working directory or an
    environment value that defaults to one - a path confined to it is confined to (almost) the whole disk."""
    seen: List[cst.BaseExpression] = []

    def walk(expr: cst.BaseExpression, depth: int) -> Optional[str]:
        if depth > 4 or any(expr is s for s in seen):
            return None
        seen.append(expr)
        lit = env.static_str(expr)
        if lit is not None:
            return _bad_base_literal(lit)
        code = env.parsed.code_for(expr)
        if isinstance(expr, cst.Name):
            value = env.binding_value(expr)
            return walk(value, depth + 1) if value is not None else None
        if isinstance(expr, cst.Call):
            # os.environ.get("X", "/") / os.getenv("X", "/") : judge the default; Path(...)/str(...) wrap a value
            for arg in expr.args[1:] if code.replace(" ", "").startswith(("os.environ.get(", "os.getenv(")) \
                    else expr.args:
                found = walk(arg.value, depth + 1)
                if found:
                    return found
        if _DYNAMIC_BASE_RE.search(code) and not re.search(r"environ|getenv", code):
            return "is derived from the working or home directory (%s)" % code[:40]
        if isinstance(expr, cst.BinaryOperation):
            return walk(expr.left, depth + 1)
        return None

    return walk(base, 0)


class StaticEnv:
    """Read-only static reasoning over one parsed module: single-assignment bindings, trusted
    (operator-controlled) expressions, literal strings."""

    def __init__(self, parsed: cstutil.ParsedSource) -> None:
        self.parsed = parsed

    # -- bindings ----------------------------------------------------------------------------
    def binding_value(self, name: cst.Name, before: Optional[cst.CSTNode] = None) -> Optional[cst.BaseExpression]:
        """The right-hand side of the ONE assignment that binds ``name`` (module level, a straight-line
        statement of the enclosing function, or a statement of a block that encloses ``before``, as an
        ``if``/``try`` body building the path the same block opens; always preceding ``before``); ``None`` when
        it is bound more than once, by anything else, or in a block ``before`` is not in."""
        parsed = self.parsed
        try:
            assigns = list(parsed.scope_of(name)[name.value])
        except Exception:
            return None
        if len(assigns) != 1:
            return None
        found = assigns[0]
        if not isinstance(found, Assignment) or not isinstance(found.node, cst.Name):
            return None
        target = found.node
        parent = parsed.parent_of(target)
        stmt: Optional[cst.CSTNode] = None
        value: Optional[cst.BaseExpression] = None
        if isinstance(parent, cst.AssignTarget):
            assign = parsed.parent_of(parent)
            if isinstance(assign, cst.Assign) and len(assign.targets) == 1:
                stmt, value = assign, assign.value
        elif isinstance(parent, cst.AnnAssign) and parent.target is target and parent.value is not None:
            stmt, value = parent, parent.value
        if stmt is None or value is None:
            return None
        line = parsed.parent_of(stmt)
        if not isinstance(line, cst.SimpleStatementLine):
            return None
        holder = parsed.parent_of(line)
        if isinstance(holder, cst.Module):
            return value
        if not isinstance(holder, cst.IndentedBlock):
            return None
        if before is not None:
            a, b = parsed.span(stmt), parsed.span(before)
            if (a.end_line, a.end_col) > (b.line, b.col):
                return None
        if isinstance(parsed.parent_of(holder), cst.FunctionDef):
            return value
        if before is None:
            return None
        node: Optional[cst.CSTNode] = before
        while node is not None and not isinstance(node, cst.FunctionDef):
            if node is holder:
                return value          # every path to ``before`` runs the assignment first
            node = parsed.parent_of(node)
        return None

    def is_import_constant(self, name: cst.Name) -> bool:
        """An ALL_CAPS name bound once by ``from x import NAME`` (a configuration constant)."""
        if not _CONST_NAME_RE.match(name.value):
            return False
        try:
            assigns = list(self.parsed.scope_of(name)[name.value])
        except Exception:
            return False
        return len(assigns) == 1 and isinstance(assigns[0], ImportAssignment) \
            and isinstance(assigns[0].node, cst.ImportFrom)

    # -- literals ----------------------------------------------------------------------------
    def static_str(self, expr: cst.BaseExpression, depth: int = 0) -> Optional[str]:
        """The value of a literal string, or of a name bound once to one."""
        if depth > _MAX_DEPTH:
            return None
        lit = cstutil.literal_value(expr)
        if lit is not None:
            return lit
        if isinstance(expr, cst.Name):
            value = self.binding_value(expr)
            return None if value is None else self.static_str(value, depth + 1)
        return None

    # -- trust -------------------------------------------------------------------------------
    def _is_str_builtin(self, func: cst.BaseExpression) -> bool:
        return isinstance(func, cst.Name) and func.value == "str" and self.parsed.is_builtin(func)

    def _all_args_trusted(self, call: cst.Call, depth: int) -> bool:
        if cstutil.has_star_args(call):
            return False
        return all(self.is_trusted(a.value, depth + 1) for a in call.args)

    def _is_config_receiver(self, expr: cst.BaseExpression) -> bool:
        return isinstance(expr, cst.Name) and expr.value in _CONFIG_OBJECTS

    def is_trusted(self, expr: cst.BaseExpression, depth: int = 0) -> bool:
        """True when ``expr`` can only evaluate to an operator-controlled value (literals, module
        constants, ``__file__``, ``os.path``/``pathlib`` of those, environment, framework config)."""
        if depth > _MAX_DEPTH:
            return False
        parsed = self.parsed
        if cstutil.literal_value(expr) is not None:
            return True
        if isinstance(expr, cst.FormattedString):
            return all(isinstance(p, cst.FormattedStringText) or self.is_trusted(p.expression, depth + 1)
                       for p in expr.parts)
        if isinstance(expr, cst.Name):
            if expr.value == "__file__":
                return True
            value = self.binding_value(expr)
            if value is not None:
                return self.is_trusted(value, depth + 1)
            return self.is_import_constant(expr)
        if isinstance(expr, cst.Attribute):
            if parsed.imported_name(expr) in _TRUSTED_CONSTANT_NAMES:
                return True
            attr = expr.attr.value
            if attr == "parent" or attr == "parents":
                return self.is_trusted(expr.value, depth + 1)
            if self._is_config_receiver(expr.value) and attr in _CONFIG_ATTRS:
                return True
            if isinstance(expr.value, cst.Name) and _CONST_NAME_RE.match(attr):
                if expr.value.value == "settings":
                    return True
                try:
                    assigns = list(parsed.scope_of(expr.value)[expr.value.value])
                except Exception:
                    assigns = []
                if len(assigns) == 1 and isinstance(assigns[0], ImportAssignment):
                    return True
            return False
        if isinstance(expr, cst.Subscript):
            return self._trusted_subscript(expr, depth)
        if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, (cst.Divide, cst.Add)):
            return self.is_trusted(expr.left, depth + 1) and self.is_trusted(expr.right, depth + 1)
        if isinstance(expr, cst.Call):
            return self._trusted_call(expr, depth)
        return False

    def _trusted_subscript(self, expr: cst.Subscript, depth: int) -> bool:
        if len(expr.slice) != 1 or not isinstance(expr.slice[0].slice, cst.Index):
            return False
        index = expr.slice[0].slice.value
        base = expr.value
        if isinstance(base, cst.Attribute) and base.attr.value == "parents":
            return isinstance(index, cst.Integer) and self.is_trusted(base.value, depth + 1)
        if cstutil.literal_value(index) is None:
            return False
        if self.parsed.imported_name(base) == "os.environ":
            return True
        return isinstance(base, cst.Attribute) and base.attr.value == "config" \
            and self._is_config_receiver(base.value)

    def _trusted_call(self, call: cst.Call, depth: int) -> bool:
        parsed = self.parsed
        func = call.func
        name = parsed.imported_name(func)
        if name in _TRUSTED_FUNCS:
            if name in ("os.environ.get", "os.getenv"):
                positional = cstutil.positional_args(call)
                return bool(positional) and cstutil.literal_value(positional[0].value) is not None \
                    and all(self.is_trusted(a.value, depth + 1) for a in call.args[1:] if not a.star)
            return self._all_args_trusted(call, depth)
        if self._is_str_builtin(func):
            return self._all_args_trusted(call, depth)
        if isinstance(func, cst.Attribute):
            if func.attr.value in _TRUSTED_METHODS:
                return self.is_trusted(func.value, depth + 1) and self._all_args_trusted(call, depth)
            if func.attr.value == "get" and isinstance(func.value, cst.Attribute) \
                    and func.value.attr.value == "config" and self._is_config_receiver(func.value.value):
                positional = cstutil.positional_args(call)
                return bool(positional) and cstutil.literal_value(positional[0].value) is not None \
                    and all(self.is_trusted(a.value, depth + 1) for a in call.args[1:] if not a.star)
        return False

    # -- absolute hint -----------------------------------------------------------------------
    def absolute_hint(self, expr: cst.BaseExpression, depth: int = 0) -> bool:
        """True when ``expr`` statically evaluates to an absolute path (so the working directory and a
        framework's application root cannot make a difference)."""
        if depth > _MAX_DEPTH:
            return False
        parsed = self.parsed
        lit = cstutil.literal_value(expr)
        if lit is not None:
            return lit.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", lit))
        if isinstance(expr, cst.Name):
            value = self.binding_value(expr)
            return value is not None and self.absolute_hint(value, depth + 1)
        if isinstance(expr, cst.Attribute):
            if self._is_config_receiver(expr.value) and expr.attr.value in ("root_path", "instance_path"):
                return True
            if expr.attr.value in ("parent", "parents"):
                return self.absolute_hint(expr.value, depth + 1)
            return False
        if isinstance(expr, cst.Subscript):
            if isinstance(expr.value, cst.Attribute) and expr.value.attr.value == "parents":
                return self.absolute_hint(expr.value.value, depth + 1)
            return False
        if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, (cst.Divide, cst.Add)):
            return self.absolute_hint(expr.left, depth + 1)
        if isinstance(expr, cst.Call):
            name = parsed.imported_name(expr.func)
            if name in _ABSOLUTE_CALLS:
                return True
            first = expr.args[0].value if expr.args and not expr.args[0].star else None
            if name in ("os.path.join", "posixpath.join", "os.path.dirname", "os.path.normpath",
                        "os.path.expanduser", "os.fspath", "pathlib.Path", "pathlib.PurePath") \
                    or self._is_str_builtin(expr.func):
                return first is not None and self.absolute_hint(first, depth + 1)
            if isinstance(expr.func, cst.Attribute):
                if expr.func.attr.value in ("resolve", "absolute"):
                    return True
                if expr.func.attr.value in ("joinpath", "expanduser", "as_posix"):
                    return self.absolute_hint(expr.func.value, depth + 1)
        return False


# --------------------------------------------------------------------------------------------
# path-shape analysis
# --------------------------------------------------------------------------------------------

@dataclass
class PathShape:
    base: cst.BaseExpression                       # the trustworthy directory (an existing node or a new literal)
    attackers: List[cst.BaseExpression] = field(default_factory=list)   # operands not provably operator-controlled
    via_name: bool = False                         # the path was reached through a variable
    form: str = ""
    direct: bool = False                           # ``os.path.join(base, name)``: the input is the path under base


_PATH_WRAPPERS = frozenset({
    "os.path.abspath", "os.path.normpath", "os.path.realpath", "os.path.expanduser", "os.fspath",
})
_PATH_CLASSES = frozenset({"pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.PurePosixPath"})
_JOINS = frozenset({"os.path.join", "posixpath.join"})


def _escaping_literal(text: str) -> Optional[str]:
    """Why a constant path operand deliberately leaves the base directory (or ``None``)."""
    if text.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", text):
        return "a constant operand %r is an absolute path" % text[:40]
    if ".." in re.split(r"[\\/]", text):
        return "a constant operand %r steps out of the base directory" % text[:40]
    return None


def documented_directory(values: Any) -> Optional[Tuple[str, List[str]]]:
    """``(directory, values)`` when every documented use of the input (the values the application's own pages submit,
    which the verification replayed) is a relative path to a file of one directory: ``blogs`` for ``blogs/blog1.txt``
    ... ``blogs/blog4.txt``.  ``None`` when there are none, one leaves its directory or they share no directory."""
    paths = [v for v in values if isinstance(v, str)]
    folders = []
    for value in paths:
        parts = value.split("/")
        if len(parts) < 2 or any(p in ("", ".", "..") or "\\" in p or "\x00" in p for p in parts):
            return None
        folders.append(posixpath.dirname(value))
    if not folders:
        return None
    common = posixpath.commonpath(folders)
    return (common, paths) if common else None


class PathAnalyzer:
    def __init__(self, env: StaticEnv, at: cst.CSTNode, encoding: str) -> None:
        self.env = env
        self.at = at
        self.encoding = encoding

    def shape_of(self, expr: cst.BaseExpression, depth: int = 0) -> Optional[PathShape]:
        """The base directory and attacker operands of ``expr``; ``None`` when no trustworthy base is
        statically visible.  Raises :class:`NoSafeFix` for contracts that cannot be confined."""
        if depth > _MAX_DEPTH:
            return None
        env, parsed = self.env, self.env.parsed
        if isinstance(expr, cst.Name):
            value = env.binding_value(expr, before=self.at)
            if value is None:
                return None
            shape = self.shape_of(value, depth + 1)
            if shape is not None:
                shape.via_name = True
            return shape
        if isinstance(expr, cst.Call):
            name = parsed.imported_name(expr.func)
            args = expr.args
            if cstutil.has_star_args(expr):
                return None
            positional = cstutil.positional_args(expr)
            if (name in _PATH_WRAPPERS or env._is_str_builtin(expr.func)) and len(args) == 1 and len(positional) == 1:
                return self.shape_of(positional[0].value, depth + 1)
            if name in _JOINS and positional and len(positional) == len(args):
                return self._join([a.value for a in positional], "join", depth)
            if name in _PATH_CLASSES and positional and len(positional) == len(args):
                if len(positional) == 1:
                    return self.shape_of(positional[0].value, depth + 1)
                return self._join([a.value for a in positional], "path", depth)
            if isinstance(expr.func, cst.Attribute):
                attr = expr.func.attr.value
                if attr in ("resolve", "absolute", "expanduser") and not args:
                    return self.shape_of(expr.func.value, depth + 1)
                if attr == "joinpath" and positional and len(positional) == len(args):
                    return self._join([expr.func.value] + [a.value for a in positional], "joinpath", depth)
        if isinstance(expr, cst.BinaryOperation) and isinstance(expr.operator, cst.Divide):
            operands: List[cst.BaseExpression] = []
            node: cst.BaseExpression = expr
            while isinstance(node, cst.BinaryOperation) and isinstance(node.operator, cst.Divide):
                operands.insert(0, node.right)
                node = node.left
            operands.insert(0, node)
            return self._join(operands, "pathlib-div", depth)
        return self._build(expr, depth)

    # -- joins -------------------------------------------------------------------------------
    def _join(self, operands: List[cst.BaseExpression], form: str, depth: int) -> Optional[PathShape]:
        env = self.env
        first = operands[0]
        if env.is_trusted(first):
            shape = PathShape(base=first, form=form)
        else:
            inner = self.shape_of(first, depth + 1)
            if inner is None:
                return None
            shape = PathShape(base=inner.base, attackers=list(inner.attackers), via_name=inner.via_name, form=form)
        for op in operands[1:]:
            lit = cstutil.literal_value(op)
            if lit is not None:
                reason = _escaping_literal(lit)
                if reason:
                    raise NoSafeFix(reason + ": the path deliberately leaves the base directory", OPERATOR_ID)
            elif not env.is_trusted(op):
                shape.attackers.append(op)
        shape.direct = form == "join" and env.is_trusted(first) and shape.attackers == operands[1:] \
            and len(operands) == 2
        return shape

    # -- string builds (concatenation, f-string, %, format) ----------------------------------
    def _build(self, expr: cst.BaseExpression, depth: int) -> Optional[PathShape]:
        env = self.env
        try:
            build = cstutil.analyze_string_build(expr, env.parsed.imported_name)
        except cstutil.StringFormError:
            return None
        parts = build.parts
        if not parts:
            return None
        first = parts[0]
        rest = parts[1:]
        if first.kind == "lit":
            cut = first.text.rfind("/")
            if cut <= 0:
                return None   # no directory component to confine to (or only the filesystem root)
            reason = _escaping_literal(first.text[cut + 1:])
            if reason:
                raise NoSafeFix(reason, OPERATOR_ID)
            shape = PathShape(base=cstutil.string_node(first.text[:cut], build.quote, self.encoding),
                              form=build.kind)
        else:
            assert first.node is not None
            if env.is_trusted(first.node):
                nxt = rest[0] if rest else None
                separated = nxt is not None and nxt.kind == "lit" and nxt.text.startswith("/")
                if not separated:
                    known = env.static_str(first.node)
                    if known is None or not known.endswith("/"):
                        raise NoSafeFix("the base directory is concatenated without a path separator "
                                        "(the directory boundary is unknown)", OPERATOR_ID)
                shape = PathShape(base=first.node, form=build.kind)
            else:
                inner = self.shape_of(first.node, depth + 1)
                if inner is None:
                    return None
                shape = PathShape(base=inner.base, attackers=list(inner.attackers), via_name=inner.via_name,
                                  form=build.kind)
        for part in rest:
            if part.kind == "lit":
                reason = _escaping_literal(part.text.lstrip("/")) if ".." in part.text else None
                if reason:
                    raise NoSafeFix(reason, OPERATOR_ID)
            else:
                assert part.node is not None
                if not env.is_trusted(part.node):
                    shape.attackers.append(part.node)
        return shape


# --------------------------------------------------------------------------------------------
# sink classification
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Kind:
    name: str
    receiver: bool = False
    params: Tuple[Tuple[int, str], ...] = ()       # (positional index, keyword) of the path argument(s)
    special: str = ""                              # "send_from_directory"
    needs_absolute: bool = False                   # the framework resolves relative paths itself


_OPEN = Kind("open", params=((0, "file"),))
_FUNCTIONS: Dict[str, Kind] = {
    "io.open": _OPEN,
    "codecs.open": Kind("codecs.open", params=((0, "filename"),)),
    "os.makedirs": Kind("os.makedirs", params=((0, "name"),)),
    "os.mkdir": Kind("os.mkdir", params=((0, "path"),)),
    "os.remove": Kind("os.remove", params=((0, "path"),)),
    "os.unlink": Kind("os.unlink", params=((0, "path"),)),
    "os.rmdir": Kind("os.rmdir", params=((0, "path"),)),
    "os.removedirs": Kind("os.removedirs", params=((0, "name"),)),
    "shutil.rmtree": Kind("shutil.rmtree", params=((0, "path"),)),
    "os.symlink": Kind("os.symlink", params=((0, "src"), (1, "dst"))),
    "http.cookiejar.MozillaCookieJar": Kind("MozillaCookieJar", params=((0, "filename"),)),
    "http.cookiejar.LWPCookieJar": Kind("LWPCookieJar", params=((0, "filename"),)),
    "http.cookiejar.FileCookieJar": Kind("FileCookieJar", params=((0, "filename"),)),
}
for _mod in ("flask", "flask.helpers", "werkzeug.utils"):
    _FUNCTIONS[_mod + ".send_file"] = Kind("send_file", params=((0, "path_or_file"), (0, "filename_or_fp")),
                                           needs_absolute=True)
    _FUNCTIONS[_mod + ".send_from_directory"] = Kind(
        "send_from_directory", params=((1, "path"), (1, "filename")), special="send_from_directory",
        needs_absolute=True)
RECEIVER_METHODS = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir", "rmdir",
                              "touch"})
_TEMPLATE_SINKS = frozenset({"render", "render_template", "get_template", "select_template"})


def classify_call(parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[Kind]:
    func = call.func
    if isinstance(func, cst.Name) and func.value == "open" and parsed.is_builtin(func):
        return _OPEN
    qualified = parsed.imported_name(func)
    if qualified in _FUNCTIONS:
        return _FUNCTIONS[qualified]
    if isinstance(func, cst.Attribute) and func.attr.value in RECEIVER_METHODS:
        # ``Path.read_text(p)`` / ``mod.unlink(p)`` (a module or class reached through an import) are not
        # method calls on a path object
        if cstutil.dotted_name(func.value) is not None and parsed.imported_name(func.value) is not None:
            return None
        return Kind(func.attr.value, receiver=True)
    return None


def _is_confined(call: cst.Call, receiver: Optional[cst.BaseExpression]) -> bool:
    """The sink argument is already wrapped by one of our helpers (idempotence guard)."""
    for node in ([receiver] if receiver is not None else []) + [a.value for a in call.args]:
        if isinstance(node, cst.Call) and isinstance(node.func, cst.Name) \
                and node.func.value in (CONFINE_HELPER, SUBPATH_HELPER):
            return True
    return False


def _count_unconfined(parsed: cstutil.ParsedSource) -> int:
    count = 0
    for call, _ in parsed.calls():
        kind = classify_call(parsed, call)
        if kind is None:
            continue
        recv = call.func.value if kind.receiver and isinstance(call.func, cst.Attribute) else None
        if not _is_confined(call, recv):
            count += 1
    return count


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

class CanonicalRootConfinement(FixOperator):
    id = OPERATOR_ID
    families = ("path-traversal", "file-operation", "symlink", "cookie-file")
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "contract": {
                "type": "string",
                "enum": ["auto", "confine", "leaf-only"],
                "default": "auto",
                "description": "leaf-only reduces attacker operands to a file name first; auto picks it for "
                               "upload '.filename' operands",
            },
            "violation": {
                "type": "string",
                "enum": list(EXCEPTIONS),
                "default": "PermissionError",
                "description": "exception raised when the path escapes the base directory",
            },
        },
        "additionalProperties": False,
    }
    priority = 50

    def describe(self) -> str:
        return ("Confine an attacker-influenced filesystem path to its base directory "
                "(os.path.realpath + os.path.commonpath, reject escapes; leaf-only via os.path.basename)")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col,
                                       lambda c: classify_call(parsed, c) is not None)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        kind = classify_call(parsed, call)
        assert kind is not None
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the path argument cannot be located", self.id)

        receiver_expr: Optional[cst.BaseExpression] = None
        arg_pos: Optional[int] = None
        target: cst.BaseExpression
        if kind.receiver:
            self._check_receiver_descriptor(ctx)
            assert isinstance(call.func, cst.Attribute)
            receiver_expr = call.func.value
            target = receiver_expr
        else:
            arg_pos, target = self._path_argument(ctx, call, kind)
        if _is_confined(call, receiver_expr):
            raise NoSafeFix("the sink argument is already confined by %s" % CONFINE_HELPER, self.id)

        env = StaticEnv(parsed)
        info: Dict[str, Any] = {
            "parsed": parsed, "call": call, "kind": kind, "receiver": receiver_expr, "arg_pos": arg_pos,
            "target": target,
        }
        if kind.special == "send_from_directory":
            directory = self._directory_argument(call)
            self._require_base(env, directory, kind)
            info["base"] = directory
            info["form"] = "send_from_directory"
            info["attackers"] = []
        else:
            if env.is_trusted(target):
                raise NoSafeFix("the path is built only from constants: nothing attacker-controlled to confine", self.id)
            shape = PathAnalyzer(env, call, parsed.encoding).shape_of(target)
            if shape is None:
                raise NoSafeFix("no trustworthy base directory is statically visible for this path "
                                "(it is not joined onto a constant/configured directory)", self.id)
            if not shape.attackers:
                raise NoSafeFix("no attacker-influenced operand is visible in the path expression", self.id)
            self._require_base(env, shape.base, kind)
            info.update(base=shape.base, form=shape.form, attackers=shape.attackers, via_name=shape.via_name)
            if shape.direct:
                info["documented"] = documented_directory(ctx.facts.get("documented_values") or ())
        if cstutil.comments_in(info["base"]):
            raise NoSafeFix("comments inside the base directory expression would be duplicated", self.id)
        return Match(operator=self.id, file=ctx.file, node=call,
                     description="confine %s path (%s) to its base directory" % (kind.name, info["form"]),
                     info=info)

    # -- helpers for match ---------------------------------------------------------------------
    def _check_receiver_descriptor(self, ctx: MatchContext) -> None:
        arg = ctx.descriptor.sink.argument
        if not arg.receiver and (arg.index is not None or arg.keyword is not None):
            raise NoSafeFix("the dangerous argument is not the path the method is called on", self.id)

    def _path_argument(self, ctx: MatchContext, call: cst.Call, kind: Kind) -> Tuple[int, cst.BaseExpression]:
        arg = ctx.descriptor.sink.argument
        if arg.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not a path argument", self.id)
        wanted: Optional[Tuple[int, str]] = None
        if arg.keyword is not None:
            wanted = next((p for p in kind.params if p[1] == arg.keyword), None)
            if wanted is None:
                raise NoSafeFix("the dangerous argument %r is not a path argument of %s" % (arg.keyword, kind.name),
                                self.id)
        elif arg.index is not None:
            wanted = next((p for p in kind.params if p[0] == arg.index), None)
            if wanted is None:
                raise NoSafeFix("the dangerous argument (index %d) is not a path argument of %s"
                                % (arg.index, kind.name), self.id)
        else:
            distinct = {p[0] for p in kind.params}
            if len(distinct) != 1:
                raise NoSafeFix("%s has several path arguments and the finding names none" % kind.name, self.id)
            wanted = kind.params[0]
        index, keyword = wanted
        found = cstutil.get_arg(call, index, None) or None
        if found is None or call.args[found[0]].keyword is not None:
            kws = cstutil.keyword_args(call)
            alt = [kw for kw in (p[1] for p in kind.params if p[0] == index) if kw in kws]
            found = kws[alt[0]] if alt else None
        if found is None:
            raise NoSafeFix("the call has no path argument at the expected position", self.id)
        return found[0], found[1].value

    def _directory_argument(self, call: cst.Call) -> cst.BaseExpression:
        found = cstutil.get_arg(call, 0, None) or cstutil.keyword_args(call).get("directory")
        if found is None:
            raise NoSafeFix("send_from_directory has no directory argument", self.id)
        return found[1].value

    def _require_base(self, env: StaticEnv, base: cst.BaseExpression, kind: Kind) -> None:
        if not env.is_trusted(base):
            raise NoSafeFix("the base directory is not a constant or configured value", self.id)
        why = _meaningless_base(env, base)
        if why:
            raise NoSafeFix("the base directory %s: confining to it protects nothing" % why, self.id)
        if kind.needs_absolute and not env.absolute_hint(base):
            raise NoSafeFix("%s resolves a relative base against the application root: the base directory "
                            "is not statically absolute" % kind.name, self.id)

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        kind: Kind = info["kind"]
        target: cst.BaseExpression = info["target"]
        base: cst.BaseExpression = info["base"]
        attackers: List[cst.BaseExpression] = info["attackers"]
        exception: str = params["violation"]
        notes: List[str] = []

        leaf = self._wants_leaf(params["contract"], attackers)
        if leaf and (kind.special == "send_from_directory" or info.get("via_name")):
            raise NoSafeFix("leaf-only needs the path to be built at the call (not through a variable)", self.id)
        if params["contract"] == "leaf-only" and not attackers:
            raise NoSafeFix("leaf-only has no attacker operand to reduce", self.id)

        base_arg = self._plain(base)
        documented: Optional[Tuple[str, List[str]]] = info.get("documented")
        import_os = None
        if documented is not None:
            # the input names files of one directory under the base: confining to the base would still serve the
            # application's own files there (its source, its configuration)
            try:
                import_os = cstutil.plan_module_import(parsed, "os", call)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            base_arg = cstutil.call_node(cstutil.attribute_node(import_os.local_name, "path", "join"),
                                         [base_arg, cstutil.string_node(documented[0], '"', parsed.encoding)])
            notes.append("the path is confined to %r under the base directory: every documented use of the input "
                         "names a file there (%s)" % (documented[0], ", ".join(repr(v) for v in documented[1][:4])))
        if kind.special == "send_from_directory":
            wrapped = cstutil.call_node(cst.Name(SUBPATH_HELPER), [base_arg, self._plain(target)])
            helpers = [subpath_helper_source(exception)]
            notes.append("send_from_directory: the sub-path is verified to resolve inside the directory")
        else:
            inner = self._leafed(target, attackers) if leaf else self._plain(target)
            wrapped = cstutil.call_node(cst.Name(CONFINE_HELPER), [base_arg, inner])
            helpers = [confine_helper_source(exception)]
            if leaf:
                helpers.append(LEAF_SOURCE)
                notes.append("attacker operands are reduced to their final path component (os.path.basename)")
            notes.append("the call receives the canonical (symlink-resolved, absolute) path")
        notes.append("a path outside the base directory raises %s" % exception)

        if kind.receiver:
            assert isinstance(call.func, cst.Attribute)
            new_call: cst.BaseExpression = call.with_changes(func=call.func.with_changes(value=wrapped))
            module = cstutil.replace_node(parsed.module, call, new_call)
        else:
            pos = info["arg_pos"]
            new_arg = call.args[pos].with_changes(value=wrapped)
            args = list(call.args)
            args[pos] = new_arg
            module = cstutil.replace_node(parsed.module, call, call.with_changes(args=args))
        try:
            for source in helpers:
                module = cstutil.add_module_function(module, source)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        if import_os is not None and import_os.needs_insert:
            module = cstutil.add_module_import(module, "os")
        module = tidy_helpers_at_top(module, (CONFINE_HELPER, SUBPATH_HELPER, LEAF_HELPER))
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _plain(expr: cst.BaseExpression) -> cst.BaseExpression:
        """``expr`` as a call argument (redundant parentheses dropped)."""
        if expr.lpar and isinstance(expr, (cst.Name, cst.Attribute, cst.Call, cst.BinaryOperation, cst.Subscript,
                                           cst.SimpleString, cst.FormattedString, cst.ConcatenatedString)):
            return expr.with_changes(lpar=[], rpar=[])
        return expr

    @staticmethod
    def _wants_leaf(contract: str, attackers: List[cst.BaseExpression]) -> bool:
        if contract == "leaf-only":
            return True
        if contract == "confine":
            return False
        return len(attackers) == 1 and isinstance(attackers[0], cst.Attribute) \
            and attackers[0].attr.value == "filename"

    def _leafed(self, target: cst.BaseExpression, attackers: List[cst.BaseExpression]) -> cst.BaseExpression:
        mapping = {id(a): cstutil.call_node(cst.Name(LEAF_HELPER), [self._plain(a)]) for a in attackers}

        class _Swap(cst.CSTTransformer):
            def on_leave(self, original_node: Any, updated_node: Any) -> Any:
                return mapping.get(id(original_node), updated_node)

        return self._plain(target.visit(_Swap()))  # type: ignore[return-value]

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        if not (cstutil.module_binds(new_parsed.module, CONFINE_HELPER)
                or cstutil.module_binds(new_parsed.module, SUBPATH_HELPER)):
            problems.append("no confinement helper was added")
        before, after = _count_unconfined(ctx.parsed), _count_unconfined(new_parsed)
        if after >= before:
            problems.append("the number of unconfined path sinks did not decrease (%d -> %d)" % (before, after))
        return problems


OPERATOR = CanonicalRootConfinement()
