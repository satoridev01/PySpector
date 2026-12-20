"""The real scanner on calls whose dotted name is only a fragment of a source rule's (``args.get`` of
``request.args.get``, ``get`` of ``request.get``): an alias of what the rule reads is a source, a parameter of the
function or a call's result that does not read the request is not.  The forms are those of an online run's addon
repositories (the code is invented)."""
from __future__ import annotations

from typing import List

from pyspector.findings.model import FindingDescriptor
from tests.unit.test_findings_odoo_sources import scan


def request_sources(found: List[FindingDescriptor]) -> List[str]:
    return [d.source.expression for d in found if d.source is not None and d.source.kind.startswith("http-")]


def test_a_mapping_a_function_receives_as_args_is_no_request_query():
    """An agent's tool gets its arguments as a parameter named ``args``: what it holds is its callers' to say."""
    found = scan({"agent/tools.py": """
        import os


        def tool_run(env, session, args, policy=None):
            command = args.get('command')
            os.system(command)
    """})
    assert request_sources(found) == []


def test_a_call_of_a_function_named_like_the_request_is_no_request_read():
    """``request(LANE, None)`` calls a local function that builds a model's request: a call named like the start of a
    rule's name (``request.get``) reads nothing off a request object."""
    found = scan({"agent/fix.py": """
        import os


        def propose(options, build):
            def request(lane, branch):
                return build(lane, branch)

            for _ in range(options.attempts):
                req = request("llm", None)
                os.system(req)
    """})
    assert request_sources(found) == []


def test_an_alias_of_the_request_query_is_a_request_query():
    found = scan({"app.py": """
        import os

        from flask import Flask, request

        app = Flask(__name__)


        @app.route('/run')
        def run():
            args = request.args
            os.system(args.get('command'))
    """})
    assert [(d.rule_id, d.classification) for d in found] == [("PY103", "causal")]
    assert request_sources(found) == ["request.args"]


def test_a_key_of_a_stored_fields_json_is_no_request_json():
    """``json.loads(self.cover_properties or '{}').get('background-image')``: the dotted name of the call is ``get``,
    a fragment of ``request.get``, but its receiver reads a field of the record, not the request."""
    found = scan({"event/models/event.py": """
        import json
        import os

        from odoo import models


        class Event(models.Model):
            _inherit = 'event.event'

            def _cover(self):
                image = json.loads(self.cover_properties or '{}').get('background-image') or ''
                os.system(image)
    """})
    assert request_sources(found) == []


def test_a_key_of_the_requests_json_read_off_the_call_is_a_request_read():
    """The same call on the request's body (``json.loads(request.httprequest.data)``) or on its JSON
    (``request.get_json_data()``) reads the request."""
    found = scan({"shop/controllers/main.py": """
        import json
        import os

        from odoo import http
        from odoo.http import request


        class Shop(http.Controller):

            @http.route('/shop/run', type='http', auth='public', methods=['POST'], csrf=False)
            def run(self):
                os.system(json.loads(request.httprequest.data).get('command'))

            @http.route('/shop/run_json', type='http', auth='public', methods=['POST'], csrf=False)
            def run_json(self):
                os.system(request.get_json_data().get('command'))
    """})
    sources = request_sources(found)
    assert any("request.httprequest.data" in s for s in sources), sources
    assert any("request.get_json_data()" in s for s in sources), sources
