"""Operator ``xml-entity-hardening`` (family ``xxe``).

Keeps parsing the document and turns off what lets it read files or fetch URLs: external entities.

    parser.setFeature(feature_external_ges, True)        ->  parser.setFeature(feature_external_ges, False)
    etree.fromstring(data)                               ->  etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False))
    etree.fromstring(data, etree.XMLParser(resolve_entities=True))
                                                         ->  etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False))

``xml.sax`` / ``xml.dom.pulldom`` / ``xml.dom.minidom`` sinks: every ``setFeature(<external-general-entities>,
True)`` of the module becomes ``False`` (the expat default).  lxml sinks (``etree.fromstring`` / ``XML`` /
``parse``, ``objectify.fromstring``): the parser passed to the call - a literal ``XMLParser(...)`` call, or a name
bound once in the module to one - gets ``resolve_entities=False, no_network=True, load_dtd=False``; a call without
a parser gets one built from the same module (``etree.XMLParser``).

Refuses (:class:`NoSafeFix`) ``iterparse`` (its parser options are call keywords of another shape), a parser built
elsewhere (a variable bound several times, a function argument, a parser class of the project), ``*args`` /
``**kwargs`` calls, and a sax-family sink whose module never enables external entities (nothing to harden).

Python 3.9 compatible.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "xml-entity-hardening"
HARDENED = (("resolve_entities", "False"), ("no_network", "True"), ("load_dtd", "False"))
_LXML_CALL = re.compile(r"(?:^|\.)(?:etree|objectify)\.(fromstring|XML|parse|iterparse)$")
_SAX_CALL = re.compile(r"(?:^|\.)(?:pulldom|minidom|sax)\.(?:parse|parseString)$|^(?:parse|parseString)$")
_EXTERNAL_FEATURE = re.compile(r"(?:^|\.)feature_external_ges$|^http://xml\.org/sax/features/external-general-entities$")


def _code(node: cst.CSTNode) -> str:
    return cst.Module(body=[]).code_for_node(node)


def _call_name(call: cst.Call) -> str:
    return re.sub(r"\s+", "", _code(call.func))


def _is_true(node: cst.BaseExpression) -> bool:
    return (isinstance(node, cst.Name) and node.value == "True") or (
        isinstance(node, cst.Integer) and node.value == "1")


def _feature_name(node: cst.BaseExpression) -> str:
    if isinstance(node, cst.SimpleString):
        return node.evaluated_value if isinstance(node.evaluated_value, str) else ""
    return re.sub(r"\s+", "", _code(node))


def _external_switches(module: cst.Module) -> List[cst.Call]:
    """``setFeature(<external general entities>, True)`` calls of the module."""
    found: List[cst.Call] = []

    class Visitor(cst.CSTVisitor):
        def visit_Call(self, node: cst.Call) -> None:
            if (isinstance(node.func, cst.Attribute) and node.func.attr.value == "setFeature" and len(node.args) == 2
                    and _EXTERNAL_FEATURE.search(_feature_name(node.args[0].value)) and _is_true(node.args[1].value)):
                found.append(node)

    module.visit(Visitor())
    return found


def _hardened_parser(call: cst.Call) -> cst.Call:
    """``call`` (an ``XMLParser(...)`` construction) with external entities, network and DTD loading off."""
    args = [a for a in call.args if not (a.keyword is not None and a.keyword.value in dict(HARDENED))]
    if args:
        args[-1] = args[-1].with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
    for index, (name, value) in enumerate(HARDENED):
        last = index == len(HARDENED) - 1
        args.append(cst.Arg(keyword=cst.Name(name), value=cst.Name(value),
                            equal=cst.AssignEqual(whitespace_before=cst.SimpleWhitespace(""),
                                                  whitespace_after=cst.SimpleWhitespace("")),
                            comma=cst.MaybeSentinel.DEFAULT if last else cst.Comma(
                                whitespace_after=cst.SimpleWhitespace(" "))))
    return call.with_changes(args=args)


def _is_parser_call(node: cst.BaseExpression) -> bool:
    return isinstance(node, cst.Call) and _call_name(node).split(".")[-1] == "XMLParser"


class XmlHardenOperator(FixOperator):
    id = OPERATOR_ID
    families = ("xxe",)
    param_schema: Dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
    priority = 20

    def describe(self) -> str:
        return ("Keep parsing the XML but stop resolving external entities: disable the sax "
                "external-general-entities feature, or give lxml a parser with resolve_entities=False, "
                "no_network=True and load_dtd=False")

    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            name = _call_name(call)
            return bool(_LXML_CALL.search(name) or _SAX_CALL.search(name))

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the XML parse call: %s" % exc, self.id)
        if cstutil.has_star_args(call):
            raise NoSafeFix("the parse call uses *args/**kwargs: its parser cannot be determined", self.id)
        name = _call_name(call)
        lxml = _LXML_CALL.search(name)
        if lxml:
            if lxml.group(1) == "iterparse":
                raise NoSafeFix("iterparse takes its parser options as keywords of another shape", self.id)
            # the node reported is the one the edit changes: the parser the call is given (inline, or bound once on an
            # earlier line: "parser = etree.XMLParser(resolve_entities=True, ...)" then "etree.fromstring(data,
            # parser)"), else the parse call that gets a parser; FixEngine refuses an edit that leaves it unchanged
            return Match(operator=self.id, file=ctx.file, node=self._edited_node(parsed, call),
                         description="harden the lxml parser of %s" % name,
                         info={"parsed": parsed, "kind": "lxml", "call": call})
        switches = _external_switches(parsed.module)
        if not switches:
            raise NoSafeFix("the module never enables external entities for this parser: nothing to harden",
                            self.id)
        # the node edited is the parser's configuration (the first switch), not the parse call itself
        return Match(operator=self.id, file=ctx.file, node=switches[0], description="disable external general entities",
                     info={"parsed": parsed, "kind": "sax", "switches": switches})

    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        validate_params(self.id, params)
        parsed: cstutil.ParsedSource = match.info["parsed"]
        module = parsed.module
        notes: List[str] = []
        if match.info["kind"] == "sax":
            pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = []
            for switch in match.info["switches"]:
                args = list(switch.args)
                args[1] = args[1].with_changes(value=cst.Name("False"))
                pairs.append((switch, switch.with_changes(args=args)))
            module = cstutil.replace_nodes(module, pairs)
            notes.append("external general entities disabled in %d setFeature call(s); the documents still parse"
                         % len(pairs))
        else:
            call: cst.Call = match.info["call"]
            module = self._harden_lxml(parsed, call, notes)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    @staticmethod
    def _edited_node(parsed: cstutil.ParsedSource, call: cst.Call) -> cst.CSTNode:
        """The node _harden_lxml changes for ``call``: its inline XMLParser, the XMLParser its parser name is bound
        to once, or the call itself (which gets a parser)."""
        found = cstutil.get_arg(call, 1) or cstutil.get_arg(call, 0, "parser")
        if found is None:
            return call
        value = found[1].value
        if _is_parser_call(value):
            return value
        if isinstance(value, cst.Name):
            bound = [node for node in _assignments(parsed.module, value.value)]
            if len(bound) == 1 and _is_parser_call(bound[0]):
                return bound[0]
        return call

    def _harden_lxml(self, parsed: cstutil.ParsedSource, call: cst.Call, notes: List[str]) -> cst.Module:
        found = cstutil.get_arg(call, 1) or cstutil.get_arg(call, 0, "parser")   # second positional or parser=
        if found is None:
            base = call.func.value if isinstance(call.func, cst.Attribute) else None
            if base is None:
                raise NoSafeFix("the lxml call has no module prefix to build a parser from", self.id)
            parser = _hardened_parser(cst.parse_expression("%s.XMLParser()" % _code(base)))
            args = list(call.args)
            args[-1] = args[-1].with_changes(comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" ")))
            args.append(cst.Arg(value=parser))
            notes.append("the call gets a parser that does not resolve entities, load a DTD or use the network")
            return cstutil.replace_node(parsed.module, call, call.with_changes(args=args))
        index, arg = found
        value = arg.value
        if _is_parser_call(value):
            notes.append("its XMLParser no longer resolves entities, loads a DTD or uses the network")
            return cstutil.replace_node(parsed.module, value, _hardened_parser(value))
        if isinstance(value, cst.Name):
            bound = [node for node in _assignments(parsed.module, value.value)]
            if len(bound) == 1 and _is_parser_call(bound[0]):
                notes.append("the parser %s no longer resolves entities, loads a DTD or uses the network" % value.value)
                return cstutil.replace_node(parsed.module, bound[0], _hardened_parser(bound[0]))
        raise NoSafeFix("the parser is built elsewhere (%s): it cannot be hardened in place" % _code(value), self.id)

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        if _LXML_CALL.search(re.sub(r"\s+", "", ctx.descriptor.sink.call or "")):
            if "resolve_entities=False" not in edit.new_source:
                problems.append("the lxml parse call does not get a parser that refuses entities")
        elif _external_switches(new.module):
            problems.append("a setFeature call still enables external general entities")
        return problems


def _assignments(module: cst.Module, name: str) -> List[cst.BaseExpression]:
    """Values assigned to ``name`` anywhere in the module (simple ``name = value`` statements)."""
    values: List[cst.BaseExpression] = []

    class Visitor(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            if len(node.targets) == 1 and isinstance(node.targets[0].target, cst.Name) and \
                    node.targets[0].target.value == name:
                values.append(node.value)

    module.visit(Visitor())
    return values


OPERATOR = XmlHardenOperator()
