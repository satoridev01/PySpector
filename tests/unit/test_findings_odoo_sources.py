"""The real scanner on Odoo models: the domain of a model's ``_search`` override is attacker-controlled (``odoo-rpc``),
reaches the conditions a local callback receives from ``map_conditions``, and a search of it as superuser is
``ORM_SUDO001`` - causal, with the model and the field the callback compares in the descriptor and the report."""
from __future__ import annotations

import ast
import json
import tempfile
import textwrap
import warnings
from pathlib import Path
from typing import Dict, List

import jsonschema

from pyspector.findings import enrich
from pyspector.findings.model import FindingDescriptor

SCHEMA = json.loads((Path(enrich.__file__).resolve().parent.parent / "schemas" / "finding-v2.schema.json").read_text())

#: An invented addon (``tests/fixtures/apps/odoo/x_rental``): a lease whose current terms (a many2one that bypasses
#: search access) hold a rent only the settings group reads; users without access to leases search them through the
#: lease's ``_search`` override, whose local callback searches the terms of a condition as superuser.
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "odoo" / "x_rental"
LEASE = (FIXTURE / "models" / "lease.py").read_text(encoding="utf-8")
#: the same override searching the terms with the caller's own rights
PATCHED = LEASE.replace("].sudo()._search(", "]._search(")


def scan(files: Dict[str, str]) -> List[FindingDescriptor]:
    from pyspector._rust_core import run_scan
    from pyspector.cli import AstEncoder
    from pyspector.config import get_default_rules

    with tempfile.TemporaryDirectory() as root:
        entries = []
        for rel, text in files.items():
            code = textwrap.dedent(text).lstrip("\n")
            path = Path(root) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                entries.append({"file_path": rel, "content": code,
                                "ast_json": json.dumps(ast.parse(code), cls=AstEncoder)})
        issues = list(run_scan(root, get_default_rules(), {"exclude": []}, entries))
        descriptors = enrich.descriptors_from_issues(issues, root)
        validator = jsonschema.validators.validator_for(SCHEMA)(SCHEMA)
        for issue, d in zip(issues, descriptors):
            assert list(validator.iter_errors(enrich.issue_v2_dict(issue, d))) == []
        return descriptors


def addon(lease: str) -> Dict[str, str]:
    return {
        "x_rental/__init__.py": (FIXTURE / "__init__.py").read_text(encoding="utf-8"),
        "x_rental/__manifest__.py": (FIXTURE / "__manifest__.py").read_text(encoding="utf-8"),
        "x_rental/models/__init__.py": "from . import lease\n",
        "x_rental/models/lease.py": lease,
    }


def superuser_searches(descriptors: List[FindingDescriptor]) -> List[FindingDescriptor]:
    return [d for d in descriptors if d.rule_id == "ORM_SUDO001"]


def line_of(text: str, marker: str) -> int:
    return next(i for i, line in enumerate(text.splitlines(), 1) if marker in line)


def test_the_domain_searched_as_superuser_in_the_callback_is_a_causal_finding():
    [d] = superuser_searches(scan(addon(LEASE)))
    assert d.classification == "causal" and d.family == "orm-injection" and d.verifier == "orm"
    assert d.sink_family == "odoo-sudo-search" and d.cwe == "CWE-863" and d.severity == "High"
    assert d.file_path == "x_rental/models/lease.py" and d.line_number == line_of(LEASE, "# sink: terms")
    assert d.sink.call == "_search" and d.sink.argument.index == 0
    assert d.sink.argument.expression == "Domain('id', 'any!', cond.value)"
    assert d.sink.function == "Lease._search.<locals>.adapt_condition"
    assert d.source is not None and (d.source.kind, d.source.name, d.source.expression) == ("odoo-rpc", "domain",
                                                                                           "domain")
    assert d.source.location.line == line_of(LEASE, "def _search(")
    assert d.entry.framework == "odoo" and d.entry.authentication.required is True
    assert d.entry.odoo is not None and d.entry.odoo.to_dict() == {"model": "x_rental.lease",
                                                                   "field": "current_terms_id", "method": "_search"}
    assert d.request_encoding == "json"
    assert [(i.name, i.location, i.role) for i in d.required_inputs] == [("domain", "json", "tainted")]
    # the flow: the override's domain, handed to the local callback as its conditions, searched as superuser
    kinds = [(step.kind, step.function) for step in d.trace]
    assert kinds[0] == ("source", "Lease._search")
    assert ("call-arg", "Lease._search") in kinds and ("param", "Lease._search.<locals>.adapt_condition") in kinds
    assert kinds[-1] == ("sink", "Lease._search.<locals>.adapt_condition")


def test_the_sub_domain_searched_with_the_callers_rights_is_no_finding():
    assert PATCHED != LEASE and superuser_searches(scan(addon(PATCHED))) == []


def test_a_search_override_of_a_class_that_is_no_odoo_model_is_no_source():
    source = LEASE.replace("from odoo import api, fields, models", "from odoo import api, fields\nfrom shop import models")
    assert source != LEASE and superuser_searches(scan(addon(source))) == []


def test_a_callback_the_override_does_not_define_receives_nothing():
    source = LEASE.replace("domain = domain.map_conditions(adapt_condition)",
                           "domain = domain.map_conditions(self._adapt_condition)")
    assert source != LEASE and superuser_searches(scan(addon(source))) == []


def test_a_search_as_superuser_of_a_value_the_caller_did_not_choose_is_no_finding():
    assert superuser_searches(scan(addon("""
        from odoo import api, models


        class Lease(models.Model):
            _inherit = 'x_rental.lease'

            @api.model
            def _expired(self):
                return self.env['x_rental.lease.terms'].sudo().search_count([('lease_id.name', '=', 'old')])
    """))) == []


def test_the_domain_triggers_no_other_rule():
    # a callback that hands a condition's value to a helper matching it with a regular expression: no search of the
    # domain as superuser, and the domain is no source for any other rule
    files = addon(LEASE)
    files["x_rental/models/terms.py"] = """
        import re

        from odoo import api, models
        from odoo.fields import Domain


        class LeaseTerms(models.Model):
            _inherit = 'x_rental.lease.terms'

            @api.model
            def _parse_reference(self, reference):
                return re.split(r'[,;]\\s*', reference)

            @api.model
            def _search(self, domain, offset=0, limit=None, order=None, **kwargs):
                def split_reference(cond):
                    if cond.field_expr != 'reference':
                        return cond
                    return Domain('reference', 'in', self._parse_reference(cond.value))

                domain = Domain(domain).map_conditions(split_reference)
                return super()._search(domain, offset, limit, order, **kwargs)
    """
    descriptors = scan(files)
    assert [d.rule_id for d in descriptors if d.file_path == "x_rental/models/terms.py"] == []
    assert [d.rule_id for d in descriptors if d.source is not None and d.source.kind == "odoo-rpc"] == ["ORM_SUDO001"]


def test_a_request_value_a_controller_searches_leaves_the_domain_its_own_explanation():
    # a controller searches leases as superuser with a request value in a domain it writes itself: that search is no
    # finding, and the value, reaching the override's domain by name, leaves the finding its own explanation
    files = addon(LEASE)
    files["x_rental/controllers/main.py"] = """
        from odoo import http
        from odoo.http import request


        class Leases(http.Controller):
            @http.route('/x_rental/leases', type='jsonrpc', auth='user')
            def leases(self, name):
                return request.env['x_rental.lease'].sudo()._search([('name', 'ilike', name)])
    """
    [d] = superuser_searches(scan(files))
    assert d.file_path == "x_rental/models/lease.py" and d.line_number == line_of(LEASE, "# sink: terms")
    assert (d.source.kind, d.source.name, d.source.location.line) == ("odoo-rpc", "domain", line_of(LEASE, "def _search("))
    assert [step.function for step in d.trace if step.kind == "source"] == ["Lease._search"]


def test_explain_names_the_domain_and_the_superuser_receiver():
    from pyspector.explain import explain_rule

    info = explain_rule("ORM_SUDO001")
    assert info["detection"] == ["an Odoo model's search domain reaching %s (argument 0) on a .sudo() receiver" % m
                                 for m in ("_search", "search", "search_count")]
    assert (info["classification"], info["family"], info["verifier"]) == ("causal", "orm-injection", "orm")


def test_an_odoo_search_domain_is_driven_only_to_a_search_of_it_as_superuser():
    from pyspector.findings.catalog import classify, finding_classification

    assert finding_classification(classify("ORM_SUDO001"), "odoo-rpc", "odoo").classification == "causal"
    other = finding_classification(classify("REDOS001"), "odoo-rpc", "odoo")
    assert other.classification == "static-only" and other.verifier is None
    assert other.reason == "an Odoo search domain is driven only to a search of it as superuser"
