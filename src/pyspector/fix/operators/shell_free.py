"""Operator ``shell-free-argument-execution`` (family ``command-injection``).

Rewrites a command that is *built as a string and run by a shell* into an argument vector that is run
without one::

    os.system(f"ping -c 1 {host}")                         ->  subprocess.call(["ping", "-c", "1", _reject_leading_dash(host)])
    subprocess.run("ls " + path, shell=True, check=True)   ->  subprocess.run(["ls", _reject_leading_dash(path)], check=True)
    os.popen("cat %s" % name).read()                       ->  subprocess.Popen(["cat", ...], stdout=subprocess.PIPE, universal_newlines=True).stdout.read()

How
    The command expression is decomposed (:func:`pyspector.fix.cstutil.analyze_string_build`: f-string,
    ``+``, ``%``, ``.format``, implicit concatenation), its *constant skeleton* is tokenised the way
    ``/bin/sh`` would (:func:`pyspector.fix.contract.infer_shell_contract`, cross-checked against
    :mod:`shlex`) and every interpolated expression becomes a whole argv element, or an affix of one
    (``"--host=" + host``).  ``shell=True`` is dropped; every other keyword, the call's formatting and
    every comment outside the command expression are preserved.  ``import subprocess`` is added
    idempotently (an existing ``import subprocess [as x]`` is reused).

Parameters (typed, recipe-selectable)
    ``reject_leading_dash`` (bool, default ``True``): every argv element that *starts* with an
    interpolation goes through a tiny module-level helper that raises ``ValueError`` when the value
    starts with ``-`` (option injection, e.g. ``--upload-pack=...``).  Elements after a literal ``--``
    and ``%d`` integers are exempt.

Refuses (:class:`NoSafeFix`) when the skeleton uses shell features that an argv cannot reproduce
(pipes, redirects, ``&&``/``||``/``;``, globs, ``$VAR``, backticks, subshells, ``~``, comments, env
prefixes, builtins), when the program name is interpolated, when the value is handed to another
interpreter (``sh -c``, ``ssh``, ``awk`` programs, ``find -exec``...), when the command is not
statically reconstructible, when the dangerous argument is not the command, when the call uses
``*args``/``**kwargs``/``executable=``/a non-literal ``shell``, or when comments inside the command
expression would be lost.

Behavioural notes (also reported in ``Edit.notes``)
    * ``os.system`` -> a tiny module-level helper ``_run_without_shell(argv)`` that runs the argv
      without a shell and returns exactly what ``os.system`` returns (the wait status, so ``rc != 0``
      checks and printed values are unchanged; ``127 << 8`` when the program does not exist, like
      ``/bin/sh``).  ``preserve_os_system_status=false`` falls back to a plain ``subprocess.call``.
    * For the other calls a missing program raises ``FileNotFoundError`` instead of the shell's
      exit status 127.
    * ``os.popen(...)`` -> ``subprocess.Popen(...).stdout``: reading works the same; ``close()`` no
      longer returns the exit status.
    * An unquoted value containing spaces is now ONE argument (that is the point of the fix).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.contract import (
    ContractRefusal,
    ShellContract,
    Word,
    classify_argument,
    contract_from_expression,
)
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "shell-free-argument-execution"

SUBPROCESS_FUNCS = (
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen",
)
OS_FUNCS = ("os.system", "os.popen")
SUPPORTED_CALLS = SUBPROCESS_FUNCS + OS_FUNCS

HELPER_NAME = "_reject_leading_dash"
HELPER_SOURCE = '''def _reject_leading_dash(value):
    """Return ``str(value)``; refuse values a program would parse as an option."""
    value = str(value)
    if value.startswith("-"):
        raise ValueError("refusing command-line argument that starts with '-'")
    return value
'''

SYSTEM_HELPER_NAME = "_run_without_shell"


def system_helper_source(subprocess_name: str = "subprocess") -> str:
    """Source of the injected ``os.system`` look-alike (``subprocess_name`` is the module-level name the
    ``subprocess`` module is bound to in the patched file)."""
    return (
        "def _run_without_shell(argv):\n"
        '    """Run argv without a shell; return the wait status of the replaced shell call (127 << 8 if the program is missing)."""\n'
        "    import os as _os\n"
        "    try:\n"
        "        code = %s.call(argv)\n"
        "    except OSError:\n"
        "        code = 127\n"
        '    if _os.name == "nt":\n'
        "        return code\n"
        "    return code << 8 if code >= 0 else -code\n"
    ) % subprocess_name


def _risky_calls(parsed: cstutil.ParsedSource) -> int:
    """Number of calls that execute a command string through a shell (used by the postcondition)."""
    count = 0
    for call, _ in parsed.calls():
        name = parsed.imported_name(call.func)
        if name in OS_FUNCS:
            count += 1
        elif name in SUBPROCESS_FUNCS:
            kws = cstutil.keyword_args(call)
            shell = kws.get("shell")
            if shell is not None and isinstance(shell[1].value, cst.Name) and shell[1].value.value == "True":
                count += 1
    return count


class _Contains(cst.CSTVisitor):
    def __init__(self, target: cst.CSTNode) -> None:
        self.target = target
        self.found = False

    def on_visit(self, node: cst.CSTNode) -> bool:
        if node is self.target:
            self.found = True
        return not self.found


class _EnclosingTry(cst.CSTVisitor):
    """The innermost ``try`` whose body holds ``target``."""

    def __init__(self, target: cst.CSTNode) -> None:
        self.target = target
        self.stack: List[cst.Try] = []
        self.found: Optional[cst.Try] = None

    def visit_Try(self, node: cst.Try) -> None:
        self.stack.append(node)

    def leave_Try(self, original_node: cst.Try) -> None:
        self.stack.pop()

    def on_visit(self, node: cst.CSTNode) -> bool:
        if node is self.target:
            for candidate in reversed(self.stack):
                inside = _Contains(self.target)
                candidate.body.visit(inside)
                if inside.found:
                    self.found = candidate
                    break
            return False
        return super().on_visit(node)


def _caught(expr: Optional[cst.BaseExpression]) -> Set[str]:
    if expr is None:
        return {"BaseException"}
    items = [e.value for e in expr.elements] if isinstance(expr, cst.Tuple) else [expr]
    return {cstutil.dotted_name(item) or "" for item in items}


def _error_path(module: cst.Module, call: cst.CSTNode,
                sp_name: Optional[str]) -> List[Tuple[cst.CSTNode, cst.CSTNode]]:
    """The handler of the ``try`` the call runs in that catches the process's errors (``OSError``,
    ``subprocess.SubprocessError``) but not ``ValueError``, with ``ValueError`` added: a refused leading dash then
    answers through the route's own error path instead of a 500 (the observed handler: ``except (OSError,
    subprocess.SubprocessError) as error: return {"error": str(error)}``).  ``[]`` when there is no such handler, or
    one of the try's handlers already catches it."""
    finder = _EnclosingTry(call)
    module.visit(finder)
    node = finder.found
    if node is None:
        return []
    process_errors = {"OSError", "SubprocessError", "subprocess.SubprocessError"}
    if sp_name:
        process_errors.add("%s.SubprocessError" % sp_name)
    if any(_caught(h.type) & {"ValueError", "Exception", "BaseException"} for h in node.handlers):
        return []
    for handler in node.handlers:
        if not _caught(handler.type) & process_errors:
            continue
        kind = handler.type
        if isinstance(kind, cst.Tuple):
            elements = list(kind.elements)
            elements[-1] = elements[-1].with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
            new_type: cst.BaseExpression = kind.with_changes(elements=elements + [cst.Element(cst.Name("ValueError"))])
        else:
            new_type = cst.Tuple(elements=[cst.Element(kind, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                                           cst.Element(cst.Name("ValueError"))])
        return [(handler, handler.with_changes(type=new_type))]
    return []


class ShellFreeOperator(FixOperator):
    id = OPERATOR_ID
    families = ("command-injection",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "reject_leading_dash": {
                "type": "boolean",
                "default": True,
                "description": "refuse interpolated values that start with '-' (option injection)",
            },
            "preserve_os_system_status": {
                "type": "boolean",
                "default": True,
                "description": "rewrite os.system through a helper that returns os.system's wait status "
                               "(127 << 8 for a missing program) instead of subprocess.call",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Run the command as an argument vector without a shell (os.system/os.popen/"
                "subprocess shell=True with a string built from interpolation)")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return parsed.imported_name(call.func) in SUPPORTED_CALLS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None  # the sink is some other call: not this operator's business
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        kind = parsed.imported_name(call.func) or ""

        command, shell_pos = self._command_argument(call, kind)
        self._check_descriptor_argument(ctx, call, command)
        cmd_arg = command[1]
        expr = cmd_arg.value

        classified = classify_argument(expr)
        definitions: List[Tuple[cst.Assign, str, ShellContract]] = []
        if classified.kind == "opaque" and isinstance(expr, cst.Name):
            # a command variable: each of its assignments becomes the argument list
            definitions = self._command_definitions(parsed, call, expr, classified.reason)
        elif classified.kind == "structured":
            raise NoSafeFix("the command is already an argument list (%s)" % classified.reason, self.id)
        elif classified.kind == "constant":
            raise NoSafeFix("the command is a constant string with no interpolation: nothing to fix", self.id)
        elif classified.kind == "unsupported":
            raise NoSafeFix("the command cannot be decomposed safely: %s" % classified.reason, self.id)
        elif classified.kind == "opaque":
            raise NoSafeFix("the command is not statically reconstructible (%s)" % classified.reason, self.id)
        if definitions:
            build_quote, contract = definitions[0][1], definitions[0][2]
        else:
            if cstutil.comments_in(expr):
                raise NoSafeFix("comments inside the command expression would be lost", self.id)
            try:
                build, contract = contract_from_expression(expr, parsed.imported_name)
            except ContractRefusal as exc:
                raise NoSafeFix(exc.reason, self.id)
            build_quote = build.quote

        if kind == "os.popen" and self._close_status_used(parsed, call):
            raise NoSafeFix("the exit status returned by os.popen(...).close() is used", self.id)

        needs_subprocess = kind in OS_FUNCS
        import_plan: Optional[cstutil.ImportPlan] = None
        if needs_subprocess:
            try:
                import_plan = cstutil.plan_module_import(parsed, "subprocess", call)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
        if self._str_shadowed(parsed, call):
            raise NoSafeFix("the builtin 'str' is shadowed at the call site", self.id)

        return Match(
            operator=self.id,
            file=ctx.file,
            node=call,
            description="%s with a built command -> argument vector" % kind,
            info={
                "parsed": parsed,
                "kind": kind,
                "call": call,
                "command_pos": command[0],
                "shell_pos": shell_pos,
                "contract": contract,
                "build_quote": build_quote,
                "definitions": definitions,
                "import_plan": import_plan,
            },
        )

    # ---------------------------------------------------------------------------------------
    @staticmethod
    def _function_of(parsed: cstutil.ParsedSource, node: cst.CSTNode) -> cst.CSTNode:
        cur: Optional[cst.CSTNode] = node
        while cur is not None and not isinstance(cur, cst.FunctionDef):
            cur = parsed.parent_of(cur)
        return cur if cur is not None else parsed.module

    def _command_definitions(self, parsed: cstutil.ParsedSource, call: cst.Call, name_node: cst.Name,
                             reason: str) -> List[Tuple[cst.Assign, str, ShellContract]]:
        """``(assignment, quote, contract)`` of every assignment of the command variable ``name_node`` (one per
        branch: ``command = f"nslookup {domain}"`` / ``command = f"dig {domain}"``), each to become the argument
        list.  Refused unless every assignment of the variable in the function precedes the call and builds a
        command the argv conversion understands, and the variable serves the call only: anything else reading it
        expects the string."""
        name = name_node.value
        refusal = NoSafeFix("the command is not statically reconstructible (%s)" % reason, self.id)
        scope = self._function_of(parsed, call)
        call_line = parsed.span(call).line
        definitions: List[Tuple[cst.Assign, str, ShellContract]] = []
        for binding in cstutil._assignments_at(parsed, call, name):
            target = getattr(binding, "node", None)
            holder = parsed.parent_of(target) if isinstance(target, cst.CSTNode) else None
            assign = parsed.parent_of(holder) if isinstance(holder, cst.AssignTarget) else None
            if not (isinstance(assign, cst.Assign) and len(assign.targets) == 1
                    and self._function_of(parsed, assign) is scope and parsed.span(assign).line < call_line):
                raise refusal
            value = assign.value
            if classify_argument(value).kind != "string-built" or cstutil.comments_in(value):
                raise refusal
            try:
                build, contract = contract_from_expression(value, parsed.imported_name)
            except ContractRefusal as exc:
                raise NoSafeFix(exc.reason, self.id)
            definitions.append((assign, build.quote, contract))
        if not definitions:
            raise refusal
        reads = 0

        class _Reads(cst.CSTVisitor):
            def visit_Name(self, node: cst.Name) -> None:
                nonlocal reads
                parent = parsed.parent_of(node)
                if node.value != name or isinstance(parent, cst.AssignTarget) or (
                        isinstance(parent, cst.Attribute) and parent.attr is node) or (
                        isinstance(parent, cst.Arg) and parent.keyword is node):
                    return
                reads += 1

        scope.visit(_Reads())
        if reads != 1:
            raise NoSafeFix("the command variable %r is used elsewhere: as an argument list it would change that "
                            "code" % name, self.id)
        return definitions

    @staticmethod
    def _close_status_used(parsed: cstutil.ParsedSource, call: cst.Call) -> bool:
        """``os.popen(...).close()`` whose return value (the exit status) is consumed."""
        attr = parsed.parent_of(call)
        if not (isinstance(attr, cst.Attribute) and attr.value is call and attr.attr.value == "close"):
            return False
        closer = parsed.parent_of(attr)
        if not (isinstance(closer, cst.Call) and closer.func is attr):
            return False
        return not isinstance(parsed.parent_of(closer), cst.Expr)

    @staticmethod
    def _str_shadowed(parsed: cstutil.ParsedSource, at: cst.CSTNode) -> bool:
        from libcst.metadata import BuiltinAssignment
        return any(not isinstance(a, BuiltinAssignment) for a in cstutil._assignments_at(parsed, at, "str"))

    def _command_argument(self, call: cst.Call, kind: str) -> Tuple[Tuple[int, cst.Arg], Optional[int]]:
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the shell flag cannot be determined", self.id)
        positional = cstutil.positional_args(call)
        kws = cstutil.keyword_args(call)
        if kind in ("os.system", "os.popen"):
            allowed = {"command"} if kind == "os.system" else {"command", "mode", "buffering"}
            unknown = set(kws) - allowed
            if unknown:
                raise NoSafeFix("unsupported argument(s) %s for %s" % (", ".join(sorted(unknown)), kind), self.id)
            if kind == "os.popen":
                mode_val: Optional[cst.BaseExpression] = None
                if len(positional) > 1:
                    mode_val = positional[1].value
                if "mode" in kws:
                    mode_val = kws["mode"][1].value
                if len(positional) > 2 or "buffering" in kws:
                    raise NoSafeFix("os.popen with a buffering argument", self.id)
                if mode_val is not None and cstutil.literal_value(mode_val) != "r":
                    raise NoSafeFix("os.popen is not opened for reading ('r')", self.id)
                limit = 2
            else:
                limit = 1
            if len(positional) > limit:
                raise NoSafeFix("unexpected extra positional arguments for %s" % kind, self.id)
            found = cstutil.get_arg(call, 0, None) if positional else (
                kws["command"] if "command" in kws else None)
            if found is None:
                raise NoSafeFix("the call has no command argument", self.id)
            if positional and "command" in kws:
                raise NoSafeFix("the command is passed twice", self.id)
            return (found[0], found[1]), None
        # subprocess.*
        if len(positional) > 1:
            raise NoSafeFix("positional arguments after the command: the shell flag cannot be determined", self.id)
        unknown_exec = kws.get("executable")
        if unknown_exec is not None:
            raise NoSafeFix("executable= replaces the shell: the run semantics cannot be reproduced", self.id)
        shell = kws.get("shell")
        if shell is None:
            raise NoSafeFix("shell=True is not set: no shell is involved", self.id)
        value = shell[1].value
        if not (isinstance(value, cst.Name) and value.value == "True"):
            raise NoSafeFix("the shell flag is not the literal True", self.id)
        if positional and "args" in kws:
            raise NoSafeFix("the command is passed twice", self.id)
        found = cstutil.get_arg(call, 0, None) if positional else kws.get("args")
        if found is None:
            raise NoSafeFix("the call has no command argument", self.id)
        return (found[0], found[1]), shell[0]

    def _check_descriptor_argument(self, ctx: MatchContext, call: cst.Call, command: Tuple[int, cst.Arg]) -> None:
        arg_info = ctx.descriptor.sink.argument
        cmd_arg = command[1]
        if arg_info.receiver:
            raise NoSafeFix("the dangerous part is the call receiver, not the command", self.id)
        if arg_info.keyword is not None:
            if cmd_arg.keyword is None or cmd_arg.keyword.value != arg_info.keyword:
                if not (arg_info.keyword in ("command", "args") and cmd_arg.keyword is None):
                    raise NoSafeFix("the dangerous argument %r is not the command argument" % arg_info.keyword, self.id)
        elif arg_info.index is not None and arg_info.index != 0 and cmd_arg.keyword is None:
            raise NoSafeFix("the dangerous argument (index %d) is not the command argument" % arg_info.index, self.id)
        span = ctx.argument_span()
        if span is not None:
            cmd_span = ctx.parsed.span(cmd_arg.value)
            if not cmd_span.overlaps(span) and cmd_span != span:
                raise NoSafeFix("the dangerous argument is not the command expression", self.id)

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        kind: str = info["kind"]
        contract: ShellContract = info["contract"]
        plan: Optional[cstutil.ImportPlan] = info["import_plan"]
        quote: str = info["build_quote"]
        guard = bool(params["reject_leading_dash"])
        sp_name = plan.local_name if plan is not None else None

        definitions: List[Tuple[cst.Assign, str, ShellContract]] = info.get("definitions") or []
        rewrites: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
        cmd_pos: int = info["command_pos"]
        notes: List[str] = []
        argv: cst.BaseExpression
        if definitions:
            used_guard = False
            for assign, definition_quote, definition in definitions:
                elements, guarded = self._elements(parsed, definition, definition_quote, guard)
                used_guard = used_guard or guarded
                rewrites.append((assign.value, cst.List(elements=[cst.Element(value=e) for e in elements])))
            argv = call.args[cmd_pos].value          # the variable, now holding the argument list
            notes.append("the command variable holds an argument list in each of its %d assignment(s)"
                         % len(definitions))
        else:
            elements, used_guard = self._elements(parsed, contract, quote, guard)
            argv = cst.List(elements=[cst.Element(value=e) for e in elements])

        system_helper = False
        if kind == "os.system":
            assert sp_name is not None
            arg = call.args[cmd_pos].with_changes(value=argv, keyword=None, equal=cst.MaybeSentinel.DEFAULT)
            if params["preserve_os_system_status"]:
                new_call: cst.BaseExpression = call.with_changes(func=cst.Name(SYSTEM_HELPER_NAME), args=[arg])
                system_helper = True
                notes.append("os.system -> %s(): no shell; returns os.system's wait status (127 << 8 when the "
                             "program is missing)" % SYSTEM_HELPER_NAME)
            else:
                new_call = call.with_changes(func=cstutil.attribute_node(sp_name, "call"), args=[arg])
                notes.append("os.system -> subprocess.call: returns the exit code instead of the wait status; a "
                             "missing program raises FileNotFoundError instead of the shell's exit status 127")
        elif kind == "os.popen":
            assert sp_name is not None
            eq = cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""), whitespace_after=cst.SimpleWhitespace(""))
            args = [
                cst.Arg(value=argv, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                cst.Arg(keyword=cst.Name("stdout"), equal=eq, value=cstutil.attribute_node(sp_name, "PIPE"),
                        comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                cst.Arg(keyword=cst.Name("universal_newlines"), equal=eq, value=cst.Name("True")),
            ]
            popen = cst.Call(func=cstutil.attribute_node(sp_name, "Popen"), args=args)
            new_call = cst.Attribute(value=popen, attr=cst.Name("stdout"),
                                     lpar=call.lpar, rpar=call.rpar)
            notes.append("os.popen -> subprocess.Popen(...).stdout: close() no longer returns the exit status")
        else:
            shell_pos: int = info["shell_pos"]
            args_list = list(call.args)
            args_list[cmd_pos] = args_list[cmd_pos].with_changes(value=argv)
            args_list = cstutil.remove_arg(args_list, shell_pos)
            new_call = call.with_changes(args=args_list)
        if kind != "os.system":
            notes.append("a missing program raises FileNotFoundError instead of the shell's exit status 127")

        handler = _error_path(parsed.module, call, sp_name) if used_guard else []
        if handler:
            notes.append("a refused leading dash (ValueError) takes the route's own error path for the process")
        module = cstutil.replace_nodes(parsed.module, rewrites + [(call, new_call)] + handler)
        if plan is not None and plan.needs_insert:
            module = cstutil.add_module_import(module, "subprocess")
        if system_helper:
            try:
                module = cstutil.add_module_function(module, system_helper_source(sp_name or "subprocess"))
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
        if used_guard:
            try:
                module = cstutil.add_module_function(module, HELPER_SOURCE)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
            notes.append("option-like values (leading '-') are refused by %s()" % HELPER_NAME)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # ---------------------------------------------------------------------------------------
    def _elements(self, parsed: cstutil.ParsedSource, contract: ShellContract, quote: str,
                  guard: bool) -> Tuple[List[cst.BaseExpression], bool]:
        elements: List[cst.BaseExpression] = []
        used_guard = False
        after_dd = False
        for word in contract.words:
            element, g = self._element(parsed, word, quote, guard and not after_dd)
            used_guard = used_guard or g
            elements.append(element)
            if word.is_literal and word.literal_text == "--":
                after_dd = True
        return elements, used_guard

    def _element(self, parsed: cstutil.ParsedSource, word: Word, quote: str, guard: bool
                 ) -> Tuple[cst.BaseExpression, bool]:
        operands: List[cst.BaseExpression] = []
        used_guard = False
        pending = ""
        first = True
        for seg in word.segments:
            if seg.kind == "lit":
                pending += seg.text
                first = False
                continue
            if pending:
                operands.append(cstutil.string_node(pending, quote, parsed.encoding))
                pending = ""
            part = seg.part
            assert part is not None and part.node is not None
            node = part.node
            if part.conversion == "int":
                value: cst.BaseExpression = cstutil.call_node(
                    cst.Name("str"), [cstutil.call_node(cst.Name("int"), [node])])
            elif guard and first and word.starts_with_expr:
                value = cstutil.call_node(cst.Name(HELPER_NAME), [node])
                used_guard = True
            elif part.conversion == "str" and not cstutil.is_known_str(node, parsed):
                value = cstutil.call_node(cst.Name("str"), [node])
            else:
                value = node
            operands.append(value)
            first = False
        if pending or not operands:
            operands.append(cstutil.string_node(pending, quote, parsed.encoding))
        if len(operands) == 1:
            return operands[0], used_guard
        return cstutil.add_chain(operands), used_guard

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        problems: List[str] = []
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        before = _risky_calls(ctx.parsed)
        after = _risky_calls(new_parsed)
        if after >= before:
            problems.append("the number of shell-executing calls did not decrease (%d -> %d)" % (before, after))
        return problems


OPERATOR = ShellFreeOperator()
