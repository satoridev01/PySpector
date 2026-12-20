"""Operator ``import-allowlist`` (family ``dynamic-import``).

Stops attacker-chosen module names and plugin file names from reaching the import machinery::

    importlib.import_module(name)                      ->  importlib.import_module(_allow_import(name, PLUGINS))
    __import__("plugins." + name)                      ->  __import__("plugins." + _import_segment(name))
    spec_from_file_location("p", join(DIR, n + ".py")) ->  spec_from_file_location("p", join(DIR, _import_segment(n, True) + ".py"))

Sinks
    * module-name importers: ``importlib.import_module``, ``importlib.__import__`` / builtin
      ``__import__``, ``imp.import_module``, ``runpy.run_module``;
    * file-path loaders: ``importlib.util.spec_from_file_location`` (path argument), ``imp.load_source``,
      ``runpy.run_path``, and ``<loader>.exec_module(module)`` - which is tied to the ONE
      ``spec_from_file_location`` call of the same function that produced the module.

How the contract is inferred (never guessed)
    1. an explicit allowlist: the recipe parameter ``allowed`` (module names / plugin names), or
    2. a visible constant: exactly one module-level ``list``/``tuple``/``set``/``frozenset`` of string
       literals whose name says what it is (``PLUGINS``, ``ALLOWED_MODULES``, ``BACKENDS``, ``DRIVERS``...)
       and whose entries all look like module (or plugin file) names, referenced by name from the call,
    3. otherwise, when the attacker value is only a trailing *segment* of a package-qualified name
       (``"plugins." + name``) or a plugin file name followed by a literal ``.py`` below a constant
       directory, the segment must be a plain identifier (module names) / ``[A-Za-z0-9_-]+`` (file names):
       no dots, no separators, so it cannot leave the package or the directory.
    With none of these the operator refuses.

    Full-name allowlists are checked against the whole value; when the allowlist holds *short* names and
    the value is ``"<package>." + name`` the attacker operand alone is checked.  A violation raises
    ``ImportError`` (what the import system itself would raise for a module that does not exist), so code
    that already handles missing plugins keeps working.

Parameters (typed, recipe-selectable)
    ``allowed`` (array of strings, optional)  the allowlist.
    ``mode``    ``auto`` (default: allowlist when known, else segment), ``allowlist`` or ``segment``.

Refuses when the dangerous argument is constant, when the name is not statically visible enough to choose
between an allowlist and a segment guard, when two candidate constants exist, for ``*args``/``**kwargs``,
for ``exec_module`` calls that cannot be tied to exactly one earlier spec call, and for path loaders whose
base directory is not a trustworthy constant (see :mod:`pyspector.fix.operators.path_confine`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.path_confine import PathAnalyzer, StaticEnv, tidy_helpers_at_top
from pyspector.fix import param_policy
from pyspector.fix.registry import validate_params

OPERATOR_ID = "import-allowlist"

ALLOW_HELPER = "_allow_import"
SEGMENT_HELPER = "_import_segment"

ALLOW_SOURCE = '''def _allow_import(name, allowed):
    """Return ``name`` when it is one of ``allowed``; refuse every other import."""
    if isinstance(name, str) and name in allowed:
        return name
    raise ImportError("importing %r is not permitted" % (name,))
'''

SEGMENT_SOURCE = '''def _import_segment(value, filename=False):
    """Return ``value`` when it is one plain module (or plugin file) name segment; refuse anything else."""
    import re

    pattern = r"[A-Za-z0-9_][A-Za-z0-9_-]*" if filename else r"[A-Za-z_][A-Za-z0-9_]*"
    if isinstance(value, str) and re.fullmatch(pattern, value):
        return value
    raise ImportError("refusing the import name %r" % (value,))
'''

_MODULE_NAME_RE = re.compile(r"^\.*[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_PLUGIN_FILE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]*$")
_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*\.[A-Za-z0-9_]*$")
_LITERAL_PIECE_RE = re.compile(r"^[A-Za-z0-9_.]*$")
_HINT_RE = re.compile(r"(PLUGIN|MODULE|ALLOW|REGISTRY|REGISTERED|BACKEND|DRIVER|EXTENSION|PROVIDER|ADAPTER|HANDLER|"
                      r"FORMAT|ENGINE|WHITELIST)", re.I)


@dataclass(frozen=True)
class Kind:
    name: str
    params: Tuple[Tuple[int, str], ...]       # (index, keyword) of the attacker-selected argument
    path_loader: bool = False
    exec_module: bool = False


_NAME_IMPORTERS: Dict[str, Kind] = {
    "importlib.import_module": Kind("import_module", ((0, "name"),)),
    "importlib.__import__": Kind("__import__", ((0, "name"),)),
    "imp.import_module": Kind("import_module", ((0, "name"),)),
    "runpy.run_module": Kind("run_module", ((0, "mod_name"),)),
}
_PATH_LOADERS: Dict[str, Kind] = {
    "importlib.util.spec_from_file_location": Kind("spec_from_file_location", ((1, "location"),), path_loader=True),
    "imp.load_source": Kind("load_source", ((1, "pathname"),), path_loader=True),
    "runpy.run_path": Kind("run_path", ((0, "path_name"),), path_loader=True),
}
_EXEC = Kind("exec_module", ((0, "module"),), exec_module=True)


def classify_call(parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[Kind]:
    func = call.func
    if isinstance(func, cst.Name) and func.value == "__import__" and parsed.is_builtin(func):
        return Kind("__import__", ((0, "name"),))
    qualified = parsed.imported_name(func)
    if qualified in _NAME_IMPORTERS:
        return _NAME_IMPORTERS[qualified]
    if qualified in _PATH_LOADERS:
        return _PATH_LOADERS[qualified]
    if isinstance(func, cst.Attribute) and func.attr.value == "exec_module" and len(call.args) == 1:
        return _EXEC
    return None


def _guards(parsed: cstutil.ParsedSource) -> int:
    return parsed.text.count(ALLOW_HELPER + "(") + parsed.text.count(SEGMENT_HELPER + "(")


def module_collections(env: StaticEnv, module: cst.Module) -> List[Tuple[str, List[str], bool]]:
    """Module-level ``NAME = [..]/(..)/{..}/frozenset([..])`` of string literals bound exactly once:
    ``(name, entries, is_dict)``."""
    found: List[Tuple[str, List[str], bool]] = []
    for stmt in module.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            target: Optional[cst.Name] = None
            value: Optional[cst.BaseExpression] = None
            if isinstance(small, cst.Assign) and len(small.targets) == 1 and isinstance(small.targets[0].target, cst.Name):
                target, value = small.targets[0].target, small.value
            elif isinstance(small, cst.AnnAssign) and isinstance(small.target, cst.Name) and small.value is not None:
                target, value = small.target, small.value
            if target is None or value is None or env.binding_value(target) is None:
                continue
            entries = _collection_entries(value)
            if entries is not None:
                found.append((target.value, entries[0], entries[1]))
    return found


def _collection_entries(value: cst.BaseExpression) -> Optional[Tuple[List[str], bool]]:
    if isinstance(value, cst.Call) and isinstance(value.func, cst.Name) and value.func.value in (
            "frozenset", "set", "tuple", "list") and len(value.args) == 1 and not value.args[0].star \
            and value.args[0].keyword is None:
        return _collection_entries(value.args[0].value)
    if isinstance(value, (cst.List, cst.Tuple, cst.Set)):
        out: List[str] = []
        for el in value.elements:
            if not isinstance(el, cst.Element):
                return None
            lit = cstutil.literal_value(el.value)
            if lit is None:
                return None
            out.append(lit)
        return (out, False) if out else None
    if isinstance(value, cst.Dict):
        keys: List[str] = []
        for el in value.elements:
            if not isinstance(el, cst.DictElement):
                return None
            lit = cstutil.literal_value(el.key)
            if lit is None:
                return None
            keys.append(lit)
        return (keys, True) if keys else None
    return None


def _suffix_follows(parsed: cstutil.ParsedSource, attacker: cst.BaseExpression) -> bool:
    """True when a literal part starting with ``.py`` directly follows ``attacker`` in a string build above it."""
    node: cst.CSTNode = attacker
    for _ in range(6):
        parent = parsed.parent_of(node)
        if parent is None:
            return False
        if isinstance(parent, (cst.BinaryOperation, cst.FormattedString, cst.ConcatenatedString, cst.Call)):
            try:
                build = cstutil.analyze_string_build(parent, parsed.imported_name)  # type: ignore[arg-type]
            except cstutil.StringFormError:
                build = None
            if build is not None:
                for idx, part in enumerate(build.parts):
                    if part.kind == "expr" and part.node is attacker:
                        nxt = build.parts[idx + 1] if idx + 1 < len(build.parts) else None
                        if nxt is not None and nxt.kind == "lit" and nxt.text.startswith(".py"):
                            return True
            elif isinstance(parent, cst.Call):
                return False
        node = parent
    return False


class ImportAllowlist(FixOperator):
    id = OPERATOR_ID
    families = ("dynamic-import",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "allowed": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 200},
                "maxItems": 64,
                "description": "module names (or plugin file names for path loaders) that may be imported",
            },
            "mode": {
                "type": "string",
                "enum": ["auto", "allowlist", "segment"],
                "default": "auto",
                "description": "allowlist when one is known, else identifier-segment guard (auto)",
            },
        },
        "additionalProperties": False,
    }
    priority = 40

    def describe(self) -> str:
        return ("Restrict dynamic imports to an allowlist of module/plugin names (visible constant or recipe "
                "parameter) or to plain identifier segments")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)
        try:
            sink = cstutil.locate_call(parsed, line, col, end_line, end_col,
                                       lambda c: classify_call(parsed, c) is not None)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        kind = classify_call(parsed, sink)
        assert kind is not None
        call = sink
        if kind.exec_module:
            call = self._spec_call_for(parsed, sink)
            kind = classify_call(parsed, call) or kind
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the import argument cannot be located", self.id)
        arg_pos, target = self._argument(ctx, call, kind, via_exec=sink is not call)
        env = StaticEnv(parsed)
        if cstutil.literal_value(target) is not None or env.is_trusted(target):
            raise NoSafeFix("the imported name is a constant: nothing attacker-controlled to restrict", self.id)

        info: Dict[str, Any] = {"parsed": parsed, "call": call, "kind": kind, "arg_pos": arg_pos, "target": target,
                                "env": env}
        if kind.path_loader:
            shape = PathAnalyzer(env, call, parsed.encoding).shape_of(target)
            if shape is None:
                raise NoSafeFix("no trustworthy base directory is statically visible for the plugin path "
                                "(it is not joined onto a constant/configured directory)", self.id)
            attackers = [a for a in self._atomic(env, shape.attackers)]
            if not attackers:
                raise NoSafeFix("no attacker-influenced operand is visible in the plugin path", self.id)
            info.update(attackers=attackers, build=None, via_name=shape.via_name)
            node: cst.CSTNode = attackers[0]
        else:
            build = self._build(target, parsed)
            attackers = [p.node for p in build.parts if p.kind == "expr" and p.node is not None
                         and not env.is_trusted(p.node)] if build is not None else [target]
            if not attackers:
                raise NoSafeFix("no attacker-influenced operand is visible in the module name", self.id)
            info.update(attackers=attackers, build=build, via_name=False)
            node = call
        if kind.path_loader:
            info["collections"] = self._candidates(env, parsed, _PLUGIN_FILE_RE)
        else:
            info["collections"] = self._candidates(env, parsed, _MODULE_NAME_RE)
        return Match(operator=self.id, file=ctx.file, node=node,
                     description="restrict the %s argument to an allowlist/segment" % kind.name, info=info)

    # -- helpers for match ---------------------------------------------------------------------
    @staticmethod
    def _build(expr: cst.BaseExpression, parsed: cstutil.ParsedSource) -> Optional[cstutil.StringBuild]:
        try:
            build = cstutil.analyze_string_build(expr, parsed.imported_name)  # type: ignore[arg-type]
        except cstutil.StringFormError:
            return None
        return build if any(p.kind == "expr" for p in build.parts) else None

    @staticmethod
    def _atomic(env: StaticEnv, attackers: List[cst.BaseExpression]) -> List[cst.BaseExpression]:
        """Descend into string-build attacker operands (``name + ".py"``) to the values inside them."""
        out: List[cst.BaseExpression] = []
        for node in attackers:
            try:
                build = cstutil.analyze_string_build(node, env.parsed.imported_name)  # type: ignore[arg-type]
            except cstutil.StringFormError:
                build = None
            if build is None:
                out.append(node)
            else:
                out.extend(p.node for p in build.parts if p.kind == "expr" and p.node is not None
                           and not env.is_trusted(p.node))
        return out

    def _candidates(self, env: StaticEnv, parsed: cstutil.ParsedSource, shape: "re.Pattern[str]"
                    ) -> List[Tuple[str, List[str]]]:
        found = []
        for name, entries, is_dict in module_collections(env, parsed.module):
            if is_dict or not _HINT_RE.search(name):
                continue
            if all(shape.match(e) for e in entries):
                found.append((name, entries))
        return found

    def _spec_call_for(self, parsed: cstutil.ParsedSource, sink: cst.Call) -> cst.Call:
        """The single ``spec_from_file_location`` call of the sink's function that precedes ``sink``."""
        node: Optional[cst.CSTNode] = parsed.parent_of(sink)
        while node is not None and not isinstance(node, (cst.FunctionDef, cst.Module)):
            node = parsed.parent_of(node)
        assert node is not None
        sink_pos = parsed.span(sink)
        found: List[cst.Call] = []
        for call, span in parsed.calls():
            if (span.line, span.col) >= (sink_pos.line, sink_pos.col):
                continue
            if parsed.imported_name(call.func) not in _PATH_LOADERS:
                continue
            holder: Optional[cst.CSTNode] = parsed.parent_of(call)
            while holder is not None and not isinstance(holder, (cst.FunctionDef, cst.Module)):
                holder = parsed.parent_of(holder)
            if holder is node:
                found.append(call)
        if len(found) != 1:
            raise NoSafeFix("exec_module cannot be tied to exactly one earlier spec_from_file_location call "
                            "(found %d)" % len(found), self.id)
        return found[0]

    def _argument(self, ctx: MatchContext, call: cst.Call, kind: Kind, via_exec: bool
                  ) -> Tuple[int, cst.BaseExpression]:
        if kind.exec_module:
            raise NoSafeFix("exec_module has no path argument of its own", self.id)
        arg = ctx.descriptor.sink.argument
        index, keyword = kind.params[0]
        if not via_exec:
            if arg.receiver:
                raise NoSafeFix("the dangerous part is the call receiver, not the import argument", self.id)
            if arg.keyword is not None and arg.keyword != keyword:
                raise NoSafeFix("the dangerous argument %r is not the import argument of %s" % (arg.keyword, kind.name),
                                self.id)
            if arg.index is not None and arg.index != index and arg.keyword is None:
                raise NoSafeFix("the dangerous argument (index %d) is not the import argument of %s"
                                % (arg.index, kind.name), self.id)
        found = cstutil.get_arg(call, index, None) or cstutil.keyword_args(call).get(keyword)
        if found is None:
            raise NoSafeFix("the call has no import argument at the expected position", self.id)
        return found[0], found[1].value

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        kind: Kind = info["kind"]
        target: cst.BaseExpression = info["target"]
        attackers: List[cst.BaseExpression] = info["attackers"]
        build: Optional[cstutil.StringBuild] = info["build"]
        mode: str = params["mode"]
        shape_re = _PLUGIN_FILE_RE if kind.path_loader else _MODULE_NAME_RE

        allowed_expr, entries, source = self._allowlist(params, info, shape_re)
        notes: List[str] = []
        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
        helpers: List[str] = []
        if mode == "allowlist" and entries is None:
            raise NoSafeFix("no allowlist is visible (no single hinted constant) and none was given", self.id)
        if entries is not None and mode != "segment":
            assert allowed_expr is not None
            wrap_whole = True
            if kind.path_loader:
                wrap_whole = False
            elif build is not None and build.parts and build.parts[0].kind == "lit" and build.parts[0].text:
                prefix = build.parts[0].text
                full = [e.startswith(prefix) for e in entries]
                if all(full):
                    wrap_whole = True
                elif not any(full):
                    wrap_whole = False
                else:
                    raise NoSafeFix("the allowlist mixes full and short module names", self.id)
            if wrap_whole:
                target_node: cst.BaseExpression = target
                pairs.append((target_node, cstutil.call_node(cst.Name(ALLOW_HELPER), [self._plain(target_node),
                                                                                      allowed_expr])))
            else:
                if len(attackers) != 1:
                    raise NoSafeFix("several attacker operands cannot be checked against one allowlist", self.id)
                pairs.append((attackers[0], cstutil.call_node(cst.Name(ALLOW_HELPER),
                                                              [self._plain(attackers[0]), allowed_expr])))
            helpers.append(ALLOW_SOURCE)
            notes.append("imports are restricted to the allowlist (%s); anything else raises ImportError" % source)
        else:
            self._check_segment_contract(info, kind, build, parsed)
            for attacker in attackers:
                args = [cst.Arg(value=self._plain(attacker))]
                if kind.path_loader:
                    args = [args[0].with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))),
                            cst.Arg(value=cst.Name("True"))]
                pairs.append((attacker, cst.Call(func=cst.Name(SEGMENT_HELPER), args=args)))
            helpers.append(SEGMENT_SOURCE)
            notes.append("attacker segments must be plain %s; anything else raises ImportError"
                         % ("file-name tokens ([A-Za-z0-9_-]+)" if kind.path_loader else "identifiers"))
        module = cstutil.replace_nodes(parsed.module, pairs)
        try:
            for src in helpers:
                module = cstutil.add_module_function(module, src)
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        module = tidy_helpers_at_top(module, (ALLOW_HELPER, SEGMENT_HELPER))
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _plain(expr: cst.BaseExpression) -> cst.BaseExpression:
        if expr.lpar and isinstance(expr, (cst.Name, cst.Attribute, cst.Call, cst.BinaryOperation, cst.Subscript,
                                           cst.SimpleString, cst.FormattedString, cst.ConcatenatedString)):
            return expr.with_changes(lpar=[], rpar=[])
        return expr

    def _allowlist(self, params: Dict[str, Any], info: Dict[str, Any], shape_re: "re.Pattern[str]"
                   ) -> Tuple[Optional[cst.BaseExpression], Optional[List[str]], str]:
        given = params.get("allowed")
        if given:
            bad = [e for e in given if not shape_re.match(e)]
            if bad:
                raise NoSafeFix("allowlist entry %r is not a valid %s name" % (
                    bad[0], "plugin file" if info["kind"].path_loader else "module"), self.id)
            for entry in given:
                problem = param_policy.module_problem(entry)
                if problem:
                    raise NoSafeFix("allowlist entry refused: %s" % problem, self.id)
            entries = list(dict.fromkeys(given))
            tup = cst.Tuple(elements=[cst.Element(cstutil.string_node(e, '"', info["parsed"].encoding),
                                                  comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
                                      for e in entries[:-1]]
                            + [cst.Element(cstutil.string_node(entries[-1], '"', info["parsed"].encoding),
                                           comma=cst.Comma() if len(entries) == 1 else cst.MaybeSentinel.DEFAULT)])
            return tup, entries, "recipe parameter"
        candidates: List[Tuple[str, List[str]]] = info["collections"]
        if len(candidates) > 1:
            raise NoSafeFix("several allowlist-looking constants are visible (%s): refusing to choose"
                            % ", ".join(c[0] for c in candidates), self.id)
        if len(candidates) == 1:
            name, entries = candidates[0]
            if not self._visible_global(info, name):
                raise NoSafeFix("the constant %s is shadowed at the call site" % name, self.id)
            return cst.Name(name), entries, "constant %s" % name
        return None, None, ""

    @staticmethod
    def _visible_global(info: Dict[str, Any], name: str) -> bool:
        parsed: cstutil.ParsedSource = info["parsed"]
        try:
            assigns = list(parsed.scope_of(info["call"])[name])
        except Exception:
            return False
        return len(assigns) == 1 and type(getattr(assigns[0], "scope", None)).__name__ == "GlobalScope"

    def _check_segment_contract(self, info: Dict[str, Any], kind: Kind, build: Optional[cstutil.StringBuild],
                                parsed: cstutil.ParsedSource) -> None:
        if kind.path_loader:
            if not all(_suffix_follows(parsed, a) for a in info["attackers"]):
                raise NoSafeFix("no allowlist is visible and the plugin file name is not followed by a literal "
                                "'.py' suffix: the file-name contract is unknown", self.id)
            return
        if build is None or not build.parts or build.parts[0].kind != "lit" or not _PREFIX_RE.match(build.parts[0].text):
            raise NoSafeFix("no allowlist is visible and the module name is not a package-qualified prefix "
                            "plus an attacker segment: the module contract is unknown", self.id)
        if any(p.kind == "lit" and not _LITERAL_PIECE_RE.match(p.text) for p in build.parts):
            raise NoSafeFix("the module name build contains literal text that is not part of a dotted name", self.id)

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        if not (cstutil.module_binds(new_parsed.module, ALLOW_HELPER)
                or cstutil.module_binds(new_parsed.module, SEGMENT_HELPER)):
            problems.append("no import guard helper was added")
        if _guards(new_parsed) <= _guards(ctx.parsed):
            problems.append("the number of guarded import arguments did not increase")
        return problems


OPERATOR = ImportAllowlist()
