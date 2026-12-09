"""Operator ``xml-entity-hardening``: keep parsing the XML, stop resolving external entities - the sax feature
turned back off, or lxml given a parser that does not resolve entities, load a DTD or use the network."""
from __future__ import annotations

import ast
from typing import Any, Optional

import pytest

from pyspector.fix import registry
from pyspector.fix.operators.base import NoSafeFix, build_context
from test_fix_operator_ssrf_policy import make
from test_fix_support import scratch_dir

OP = "xml-entity-hardening"
HARD = "resolve_entities=False, no_network=True, load_dtd=False"


def fix(source: str, call: str, needle: Optional[str] = None) -> str:
    holder = scratch_dir()
    (holder / "app.py").write_text(source, encoding="utf-8")
    ctx = build_context(holder, make(source, call, needle, family="xxe"))
    op = registry.get(OP)
    match = op.match(ctx)
    assert match is not None
    edit = op.apply(match, registry.validate_params(OP, {}))
    assert op.postconditions(ctx, edit, {}) == []
    ast.parse(edit.new_source)
    return edit.new_source


def refusal(source: str, call: str, needle: Optional[str] = None) -> str:
    with pytest.raises(NoSafeFix) as info:
        fix(source, call, needle)
    return info.value.reason


SAX = '''from xml.dom.pulldom import parseString
from xml.sax import make_parser
from xml.sax.handler import feature_external_ges


def load(data):
    parser = make_parser()
    parser.setFeature(feature_external_ges, True)
    return list(parseString(data, parser=parser))
'''


def test_the_sax_feature_goes_back_to_the_expat_default():
    out = fix(SAX, "parseString", "parseString(data")
    assert "parser.setFeature(feature_external_ges, False)" in out and "True" not in out
    assert out.replace("False", "True") == SAX                               # nothing else changed


def test_the_feature_named_by_its_url_is_disabled_too():
    source = SAX.replace("parser.setFeature(feature_external_ges, True)",
                         "parser.setFeature('http://xml.org/sax/features/external-general-entities', 1)")
    out = fix(source, "parseString", "parseString(data")
    assert "'http://xml.org/sax/features/external-general-entities', False)" in out


def test_an_lxml_parser_passed_to_the_call_is_hardened():
    source = ("from lxml import etree\n\n\ndef load(data):\n"
              "    return etree.fromstring(data, etree.XMLParser(resolve_entities=True, recover=True))\n")
    out = fix(source, "etree.fromstring")
    assert "etree.fromstring(data, etree.XMLParser(recover=True, %s))" % HARD in out


def test_an_lxml_call_without_a_parser_gets_one_from_the_same_module():
    source = "import lxml.etree\n\n\ndef load(data):\n    return lxml.etree.fromstring(data)\n"
    out = fix(source, "lxml.etree.fromstring")
    assert "lxml.etree.fromstring(data, lxml.etree.XMLParser(%s))" % HARD in out


def test_a_parser_bound_once_in_the_module_is_hardened_where_it_is_built():
    source = ("from lxml import etree\n\nPARSER = etree.XMLParser(load_dtd=True)\n\n\ndef load(data):\n"
              "    return etree.parse(data, PARSER)\n")
    out = fix(source, "etree.parse")
    assert "PARSER = etree.XMLParser(%s)" % HARD in out and "etree.parse(data, PARSER)" in out


def test_refusals():
    assert "nothing to harden" in refusal(SAX.replace("    parser.setFeature(feature_external_ges, True)\n", ""),
                                          "parseString", "parseString(data")
    assert "iterparse" in refusal("from lxml import etree\n\n\ndef load(f):\n    return etree.iterparse(f)\n",
                                  "etree.iterparse")
    assert "built elsewhere" in refusal("from lxml import etree\n\n\ndef load(data, parser):\n"
                                        "    return etree.fromstring(data, parser)\n", "etree.fromstring")
