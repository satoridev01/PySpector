"""The real scanner on Odoo controllers: a method decorated with Odoo's route decorator (``@http.route`` after ``from
odoo import http``, ``@route`` after ``from odoo.http import route``) is an HTTP entry whose arguments are the request's
- the query or form parameters of an ``http`` route, the ``params`` of a JSON-RPC call to a ``jsonrpc`` route, a URL
variable of its path - and its ``**kw`` holds the parameters it does not name; ``request.get_json_data()`` is the
request's JSON body.  The forms are the ones the controllers of the addon repositories of an online run declare."""
from __future__ import annotations

from typing import Dict, List

from pyspector.findings.model import FindingDescriptor
from tests.unit.test_findings_odoo_sources import scan

MANIFEST = '{"name": "Example", "version": "19.0.1.0.0", "depends": ["web"]}\n'


def addon(controller: str) -> Dict[str, str]:
    return {
        "example_addon/__init__.py": "from . import controllers\n",
        "example_addon/__manifest__.py": MANIFEST,
        "example_addon/controllers/__init__.py": "from . import main\n",
        "example_addon/controllers/main.py": controller,
    }


def command_findings(controller: str) -> List[FindingDescriptor]:
    return [d for d in scan(addon(controller)) if d.family == "command-injection" and d.source is not None]


def test_the_kw_of_a_public_http_route_is_its_form_and_names_the_parameter_read():
    found = command_findings("""
        import subprocess

        from odoo import http


        class ExampleController(http.Controller):

            @http.route('/example/run', type='http', auth='public', methods=['POST'], csrf=False)
            def run(self, **kw):
                subprocess.call(kw.get('cmd'), shell=True)
                return "ok"
    """)
    assert len(found) == 1
    d = found[0]
    assert d.entry.framework == "odoo"
    assert (d.source.kind, d.source.name) == ("http-form", "cmd")
    assert d.entry.route.path == "/example/run" and d.entry.route.methods == ["POST"]
    assert d.entry.authentication.required is False
    route = d.entry.odoo_route
    assert (route.route_type, route.auth, route.csrf, route.paths, route.kwarg) == (
        "http", "public", False, ["/example/run"], "kw")


def test_a_route_that_takes_get_reads_the_query_and_a_signed_in_user_calls_it():
    found = command_findings("""
        import subprocess

        from odoo import http


        class ExampleController(http.Controller):

            @http.route('/example/report', type='http', auth='user')
            def report(self, **kwargs):
                subprocess.call("lpr %s" % kwargs['printer'], shell=True)
    """)
    assert len(found) == 1
    d = found[0]
    assert (d.source.kind, d.source.name) == ("http-query", "printer")
    assert d.entry.authentication.required is True
    assert d.entry.odoo_route.auth == "user" and d.entry.odoo_route.csrf is None


def test_the_named_arguments_of_a_jsonrpc_route_are_its_params():
    found = [d for d in scan(addon("""
        from odoo import http


        class ExampleController(http.Controller):

            @http.route('/example/read', type='jsonrpc', auth='user')
            def read(self, path=None, **kwargs):
                return open(path).read()
    """)) if d.source is not None and d.source.name == "path"]
    assert found
    d = found[0]
    assert d.source.kind == "http-json"
    assert d.entry.odoo_route.route_type == "jsonrpc"


def test_a_url_variable_of_the_route_is_a_path_parameter():
    found = command_findings("""
        import subprocess

        from odoo import http


        class ExampleController(http.Controller):

            @http.route(['/example/job', '/example/job/<int:job_id>'], type='http', auth='public')
            def job(self, job_id=None, name=None, **kw):
                subprocess.call("run %s" % name, shell=True)
                subprocess.call("show %s" % job_id, shell=True)
    """)
    kinds = {d.source.name: d.source.kind for d in found}
    assert kinds == {"name": "http-query", "job_id": "http-path"}
    assert found[0].entry.odoo_route.paths == ["/example/job", "/example/job/<int:job_id>"]


def test_route_imported_from_odoo_http_and_the_json_body_odoo_reads():
    found = command_findings("""
        import subprocess

        from odoo.http import request, route
        from odoo import http


        class ExampleController(http.Controller):

            @route('/example/hook', type='http', auth='none', methods=['POST'], csrf=False)
            def hook(self):
                data = request.get_json_data()
                subprocess.call(data['cmd'], shell=True)
                return "ok"
    """)
    assert len(found) == 1
    d = found[0]
    assert (d.source.kind, d.source.name) == ("http-json", "cmd")
    assert d.entry.odoo_route.auth == "none" and d.entry.authentication.required is False


def test_the_same_method_without_the_route_decorator_is_no_entry():
    assert command_findings("""
        import subprocess

        from odoo import http


        class ExampleController(http.Controller):

            def run(self, **kw):
                subprocess.call(kw.get('cmd'), shell=True)
    """) == []


def test_the_json_type_of_odoo_before_19_is_a_json_rpc_route():
    found = [d for d in scan(addon("""
        from odoo import http


        class ExampleController(http.Controller):

            @http.route('/example/read', type='json', auth='user')
            def read(self, path=None):
                return open(path).read()
    """)) if d.source is not None and d.source.name == "path"]
    assert found and found[0].source.kind == "http-json"
    assert found[0].entry.odoo_route.route_type == "json"
