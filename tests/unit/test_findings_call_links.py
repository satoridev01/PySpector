"""The real scanner on calls between functions: taint crosses a call only into the functions the call runs (its own
module's, those it imports, the methods of the class or Odoo model its receiver is), never into another function
that merely shares the name, and a scan says the same thing every time.  An argument reaches the parameter Python
binds it to (by position or by name), a construction reaches ``__init__``, and ``self.attr`` is shared by the classes
an object can be an instance of.  The forms are those of the framework fixtures, of an online run's addon
repositories and of Odoo's own addons (the code is invented)."""
from __future__ import annotations

from typing import Dict, List, Set, Tuple

from pyspector.findings.model import FindingDescriptor
from tests.unit.test_findings_odoo_sources import scan


def sinks(found: List[FindingDescriptor]) -> Set[Tuple[str, int]]:
    """(file, line) of the findings the taint engine explains with a source."""
    return {(d.sink.location.file, d.sink.location.line) for d in found if d.source is not None}


def line_of(files: Dict[str, str], rel: str, marker: str) -> int:
    import textwrap

    lines = textwrap.dedent(files[rel]).lstrip("\n").splitlines()
    return next(i for i, text in enumerate(lines, 1) if marker in text)


ROUTES = """
    import os

    from flask import Flask, request

    from . import runner
    from .helpers import run_echo

    app = Flask(__name__)


    @app.route("/status")
    def status():
        runner.run_echo(request.args["target"])
        return "ok"


    @app.route("/ping")
    def ping():
        run_echo(request.args.get("host", "localhost"))
        return "ok"
"""
RUNNER = """
    import os


    def run_echo(value):
        os.system("echo " + value)  # helper sink
"""
HELPERS = """
    import os


    def run_echo(value):
        os.system("ping " + value)  # imported sink
"""


def test_request_data_passed_inline_reaches_the_function_a_module_alias_or_an_import_names():
    files = {"app/__init__.py": "", "app/routes.py": ROUTES, "app/runner.py": RUNNER, "app/helpers.py": HELPERS}
    found = sinks(scan(files))
    assert ("app/runner.py", line_of(files, "app/runner.py", "# helper sink")) in found
    assert ("app/helpers.py", line_of(files, "app/helpers.py", "# imported sink")) in found


LIBRARY_CALLS = """
    import os
    import subprocess

    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/count")
    def count():
        name = request.args.get("name", "notes")
        subprocess.run("wc -l notes/" + name, shell=True)
        rows = set(request.args.getlist("cell"))
        return os.path.join("notes", name) + "{}".format(len(rows))
"""
SAME_NAMES = """
    import importlib.util
    import os


    def run(path):
        spec = importlib.util.spec_from_file_location("plugin", path)  # run sink
        return spec


    def join(*parts):
        os.system("join " + " ".join(parts))  # join sink


    class Sheet:
        def set(self, ref, value):
            os.system("cell " + str(ref))  # set sink

        def format(self, *args):
            os.system("format " + str(args))  # format sink
"""


def test_a_library_call_or_a_builtin_never_runs_a_project_function_of_the_same_name():
    """``subprocess.run``, ``os.path.join``, ``str.format`` and the builtin ``set`` run nothing of the project's,
    whatever the project names its own functions and methods."""
    files = {"app/__init__.py": "", "app/views.py": LIBRARY_CALLS, "app/tools.py": SAME_NAMES}
    found = sinks(scan(files))
    assert not {f for f in found if f[0] == "app/tools.py"}


CONTROLLER = """
    from odoo import http
    from odoo.http import request


    class PlanPortal(http.Controller):
        @http.route('/plan/request', type='http', auth='public', methods=['POST'], csrf=False)
        def plan_request(self, reason=None, **kw):
            request.env['x.plan.request'].sudo().create({'reason': reason})
            return 'ok'

        @http.route('/plan/check', type='http', auth='public')
        def plan_check(self, record=None, **kw):
            request.env['x.plan.request'].sudo()._check_value(record)
            return 'ok'
"""
PLAN_REQUEST = """
    import os

    from odoo import api, models


    class PlanRequest(models.Model):
        _name = 'x.plan.request'
        _inherit = ['mail.thread']

        @api.model_create_multi
        def create(self, vals_list):
            for vals in vals_list:
                os.system('notify ' + vals.get('reason', ''))  # own create sink
            return super().create(vals_list)

        def _check_value(self, record):
            self._notify(record)

        def _notify(self, record):
            os.system('check ' + record)  # own method sink
"""
NOTE_LINK = """
    import os

    from odoo import api, models


    class NoteLink(models.Model):
        _name = 'x.note.link'

        @api.model_create_multi
        def create(self, vals_list):
            for vals in vals_list:
                os.system('link ' + vals.get('res_model', ''))  # other model create sink
            return super().create(vals_list)

        def _notify(self, record):
            os.system('note ' + record)  # other model method sink
"""
CHECKER = """
    import os


    class Linter:
        def _check_value(self, record):
            os.system('lint ' + record)  # plain class sink
"""
THREAD = """
    import os

    from odoo import models


    class MailThread(models.AbstractModel):
        _name = 'mail.thread'

        def _notify(self, record):
            os.system('mail ' + record)  # mixin sink
"""
BASE = """
    import os

    from odoo import api, models


    class Base(models.AbstractModel):
        _inherit = 'base'

        @api.model_create_multi
        def create(self, vals_list):
            os.system('audit ' + str(vals_list))  # base create sink
            return super().create(vals_list)
"""


def addons() -> Dict[str, str]:
    return {
        "x_plan/__init__.py": "from . import controllers, models\n",
        "x_plan/controllers/__init__.py": "from . import portal\n",
        "x_plan/controllers/portal.py": CONTROLLER,
        "x_plan/models/__init__.py": "from . import plan_request\n",
        "x_plan/models/plan_request.py": PLAN_REQUEST,
        "x_note/__init__.py": "from . import models\n",
        "x_note/models/__init__.py": "from . import note_link\n",
        "x_note/models/note_link.py": NOTE_LINK,
        "x_lint/__init__.py": "from . import linter\n",
        "x_lint/linter.py": CHECKER,
        "x_mail/__init__.py": "from . import models\n",
        "x_mail/models/__init__.py": "from . import thread\n",
        "x_mail/models/thread.py": THREAD,
        "x_audit/__init__.py": "from . import models\n",
        "x_audit/models/__init__.py": "from . import base\n",
        "x_audit/models/base.py": BASE,
    }


def test_an_odoo_call_runs_the_methods_of_the_model_it_names_its_mixins_and_base_only():
    """``request.env['x.plan.request'].sudo().create(...)`` runs that model's ``create`` and ``base``'s (every model
    inherits ``base``), never another model's; ``self._notify(...)`` runs the model's own and its mixin's, never a
    plain class's or another model's method of the same name."""
    files = addons()
    found = sinks(scan(files))

    def at(rel: str, marker: str) -> Tuple[str, int]:
        return rel, line_of(files, rel, marker)

    assert at("x_plan/models/plan_request.py", "# own create sink") in found
    assert at("x_audit/models/base.py", "# base create sink") in found
    assert at("x_plan/models/plan_request.py", "# own method sink") in found
    assert at("x_mail/models/thread.py", "# mixin sink") in found
    assert at("x_note/models/note_link.py", "# other model create sink") not in found
    assert at("x_note/models/note_link.py", "# other model method sink") not in found
    assert at("x_lint/linter.py", "# plain class sink") not in found


VIEWS = """
    import shlex
    import subprocess

    from django.http import HttpResponse
    from django.views import View


    class RunView(View):
        def post(self, request):
            host = self.request.POST.get("host", "localhost")
            subprocess.call("echo " + host, shell=True)  # VULN
            return HttpResponse("ran")


    class SafeRunView(View):
        def post(self, request):
            host = request.POST.get("host", "localhost")
            subprocess.call("echo " + shlex.quote(host), shell=True)  # SAFE
            return HttpResponse("ran safely")
"""
URLS = """
    from django.urls import path

    from . import views

    urlpatterns = [
        path("run/", views.RunView.as_view()),
        path("safe/", views.SafeRunView.as_view()),
    ]
"""


def test_methods_of_the_same_name_in_one_module_are_each_analysed():
    """Two views' ``post`` methods in one module are two functions: neither hides the other."""
    files = {"tools/__init__.py": "", "tools/views.py": VIEWS, "tools/urls.py": URLS}
    found = sinks(scan(files))
    assert ("tools/views.py", line_of(files, "tools/views.py", "# VULN")) in found


MANAGER = """
    import sqlite3

    from flask import Flask, jsonify, request

    app = Flask(__name__)


    class Manager:
        def raw(self, sql):
            conn = sqlite3.connect("entries.db")
            return conn.execute(sql).fetchall()  # manager sink


    class Entry:
        objects = Manager()


    @app.route("/entries/search")
    def search():
        title = request.args.get("title", "")
        return jsonify(Entry.objects.raw("SELECT id FROM entries WHERE title = '%s'" % title))
"""


def test_a_class_attribute_bound_to_an_instance_runs_that_class_methods():
    files = {"app.py": MANAGER}
    found = sinks(scan(files))
    assert ("app.py", line_of(files, "app.py", "# manager sink")) in found


FETCH_CLEAN = """
    def fetch():
        return "localhost"
"""
FETCH_REQUEST = """
    from flask import request


    def fetch():
        return request.args.get("host", "localhost")
"""
CALLER = """
    import os

    from flask import Flask

    from .{module} import fetch

    app = Flask(__name__)


    @app.route("/ping")
    def ping():
        host = fetch()
        os.system("ping " + host)  # caller sink
        return "ok"
"""


def test_the_value_a_call_returns_is_the_called_function_s_every_time():
    """Two modules define ``fetch``, one returning request data: a caller's finding depends on which one it imports,
    and on nothing else (repeated scans agree)."""
    for module, expected in (("clean", False), ("dirty", True)):
        files = {"app/__init__.py": "", "app/clean.py": FETCH_CLEAN, "app/dirty.py": FETCH_REQUEST,
                 "app/views.py": CALLER.replace("{module}", module)}
        sink = ("app/views.py", line_of(files, "app/views.py", "# caller sink"))
        for _ in range(4):
            assert (sink in sinks(scan(files))) is expected, module


NORMALIZE = """
    import os

    from flask import Flask, request

    app = Flask(__name__)


    def normalize(value):
        return value.strip().lower()


    @app.route("/ping")
    def ping():
        host = normalize(request.args.get("host", "localhost"))
        os.system("ping " + host)  # tainted caller sink
        return "ok"


    @app.route("/status")
    def status():
        host = normalize("localhost")
        os.system("ping " + host)  # constant caller sink
        return "ok"
"""


def test_a_function_returning_its_argument_returns_each_caller_its_own():
    """A helper that returns what it is given taints only the callers that give it request data."""
    files = {"app.py": NORMALIZE}
    found = sinks(scan(files))
    assert ("app.py", line_of(files, "app.py", "# tainted caller sink")) in found
    assert ("app.py", line_of(files, "app.py", "# constant caller sink")) not in found


SEARCH_OVERRIDE = """
    from odoo import api, models


    class Base(models.AbstractModel):
        _inherit = 'base'

        @api.model
        def search(self, domain, offset=0, limit=None, order=None):
            return super().search(domain, offset=offset, limit=limit, order=order)
"""
TICKETS = """
    import os

    from odoo import http
    from odoo.http import request


    class TicketCheck(http.Controller):
        @http.route('/ticket/check/<string:token>', type='http', auth='public')
        def check(self, token, **kw):
            tickets = request.env['x.ticket'].sudo().search([('token', '=', token)])
            return 'ok' if tickets else 'missing'


    class ViewNames(http.Controller):
        @http.route('/views/names', type='http', auth='user')
        def names(self, **kw):
            views = request.env['ir.ui.view'].sudo().search([('type', '=', 'qweb')])
            os.system('index ' + str(views))  # other search sink
            return 'ok'
"""


def test_an_override_returning_what_its_caller_passes_taints_no_other_caller():
    """An override of ``search`` on ``base`` runs for every model's search: a route searching with request data does
    not make another route's search of its own domain return request data."""
    files = {"x_guard/__init__.py": "from . import models, controllers\n",
             "x_guard/models/__init__.py": "from . import base\n", "x_guard/models/base.py": SEARCH_OVERRIDE,
             "x_guard/controllers/__init__.py": "from . import main\n", "x_guard/controllers/main.py": TICKETS}
    found = sinks(scan(files))
    assert ("x_guard/controllers/main.py", line_of(files, "x_guard/controllers/main.py", "# other search sink")) not in found


SHAPES = """
    import os

    from odoo import http


    class ShapeController(http.Controller):

        @http.route('/x_shape/render', type='http', auth='public')
        def render(self, name='', **kwargs):
            self._convert(speed=1, svg=name)
            return ''

        def _convert(self, speed, svg):
            os.system('convert ' + svg)  # keyword sink
"""


def test_a_keyword_argument_reaches_the_parameter_of_its_name():
    """``self._convert(speed=1, svg=name)``: the handler's input reaches ``svg``."""
    files = {"x_shape/__init__.py": "from . import controllers\n", "x_shape/controllers/__init__.py": "from . import shape\n",
             "x_shape/controllers/shape.py": SHAPES}
    found = sinks(scan(files))
    assert ("x_shape/controllers/shape.py", line_of(files, "x_shape/controllers/shape.py", "# keyword sink")) in found


VALIDATOR = """
    import requests


    class KeyValidator:
        def __init__(self, host, timeout=5):
            self.keys_url = 'https://' + host + '/keys'
            self.timeout = timeout

        def fetch_keys(self):
            return requests.get(self.keys_url, timeout=self.timeout)  # constructor sink
"""
CHECKS = """
    from odoo import http

    from ..tools.validator import KeyValidator


    class Checks(http.Controller):

        @http.route('/x_check/keys', type='http', auth='public')
        def keys(self, host='', **kwargs):
            validator = KeyValidator(host)
            validator.fetch_keys()
            return ''
"""


def test_a_construction_passes_its_arguments_to_init_and_the_attributes_it_sets():
    """``KeyValidator(host)`` runs ``__init__``, which keeps a URL built from ``host`` in ``self``: the method that
    requests it reads the handler's input."""
    files = {"x_check/__init__.py": "from . import controllers, tools\n",
             "x_check/controllers/__init__.py": "from . import checks\n", "x_check/controllers/checks.py": CHECKS,
             "x_check/tools/__init__.py": "from . import validator\n", "x_check/tools/validator.py": VALIDATOR}
    found = sinks(scan(files))
    assert ("x_check/tools/validator.py", line_of(files, "x_check/tools/validator.py", "# constructor sink")) in found


FEED_ROUTE = """
    from odoo import http
    from odoo.http import request


    class Feed(http.Controller):

        @http.route('/x_feed/push', type='http', auth='public', csrf=False)
        def push(self, summary='', **kwargs):
            request.env['x.item'].sudo().browse(1)._apply_feed({'summary': summary})
            return ''
"""
FEED_ITEM = """
    from odoo import models


    class Item(models.Model):
        _inherit = 'x.item'

        def _apply_feed(self, info):
            self.summary = info['summary']
"""
ITEM = """
    import os

    from odoo import fields, models


    class Item(models.Model):
        _name = 'x.item'

        summary = fields.Char()

        def _publish(self):
            os.system('publish ' + self.summary)  # field sink
"""


def test_a_field_one_addon_sets_is_read_by_the_classes_of_the_same_model_in_another():
    """An addon extending ``x.item`` sets ``self.summary`` from the request; the model's own class, in another addon,
    reads it: one record, whichever class's method runs."""
    files = {"x_feed/__init__.py": "from . import controllers, models\n",
             "x_feed/controllers/__init__.py": "from . import feed\n", "x_feed/controllers/feed.py": FEED_ROUTE,
             "x_feed/models/__init__.py": "from . import item\n", "x_feed/models/item.py": FEED_ITEM,
             "x_item/__init__.py": "from . import models\n", "x_item/models/__init__.py": "from . import item\n",
             "x_item/models/item.py": ITEM}
    found = sinks(scan(files))
    assert ("x_item/models/item.py", line_of(files, "x_item/models/item.py", "# field sink")) in found


BOOKING_ROUTES = """
    from odoo import http
    from odoo.http import request


    class Booking(http.Controller):

        @http.route('/x_book/<string:slug>', type='http', auth='public')
        def page(self, slug, tz='UTC', **kwargs):
            kind = self._get_kind(slug)
            return self._render(kind, tz)

        @http.route('/x_book/move/<string:token>', type='http', auth='public')
        def move(self, token, tz='UTC', **kwargs):
            booking = request.env['x.booking'].sudo().search([('token', '=', token)], limit=1)
            return self._render(booking.kind_id, tz)

        def _get_kind(self, slug):
            Kind = request.env['x.kind'].sudo()
            return Kind.search([('slug', '=', slug)], limit=1)

        def _render(self, kind, tz):
            return kind._slots(tz)
"""
KINDS = """
    import os

    from odoo import fields, models


    class Kind(models.Model):
        _name = 'x.kind'

        slug = fields.Char()

        def _slots(self, tz):
            os.system('cal --tz ' + tz)  # typed parameter sink


    class Booking(models.Model):
        _name = 'x.booking'

        token = fields.Char()
        kind_id = fields.Many2one('x.kind', required=True)


    class Room(models.Model):
        _name = 'x.room'

        def _slots(self, tz):
            os.system('rooms --tz ' + tz)  # other model sink
"""


def test_a_parameter_holds_the_records_every_caller_passes_it():
    """``_render(kind, tz)`` gets records of ``x.kind`` from both its callers (what ``_get_kind`` returns, a booking's
    ``kind_id`` field): ``kind._slots(tz)`` runs that model's method, not another model's of the same name."""
    files = {"x_book/__init__.py": "from . import controllers, models\n",
             "x_book/controllers/__init__.py": "from . import booking\n",
             "x_book/controllers/booking.py": BOOKING_ROUTES,
             "x_book/models/__init__.py": "from . import kinds\n", "x_book/models/kinds.py": KINDS}
    found = sinks(scan(files))
    assert ("x_book/models/kinds.py", line_of(files, "x_book/models/kinds.py", "# typed parameter sink")) in found
    assert ("x_book/models/kinds.py", line_of(files, "x_book/models/kinds.py", "# other model sink")) not in found


SEARCH_WEBSITE = """
    import os

    from odoo import models


    class Website(models.Model):
        _inherit = 'website'

        def _search_terms(self, kind, term):
            os.system('grep ' + term)  # website sink
"""
JOBS = """
    from odoo import http


    class Jobs(http.Controller):

        @http.route('/x_jobs', type='http', auth='public', website=True)
        def jobs(self, search='', **kwargs):
            self.env.website._search_terms('jobs', search)
            return ''
"""


def test_the_current_website_is_a_record_of_the_website_model():
    """``self.env.website`` (Odoo's ``Environment.website``) runs the ``website`` model's methods."""
    files = {"x_jobs/__init__.py": "from . import controllers, models\n",
             "x_jobs/controllers/__init__.py": "from . import jobs\n", "x_jobs/controllers/jobs.py": JOBS,
             "x_jobs/models/__init__.py": "from . import website\n", "x_jobs/models/website.py": SEARCH_WEBSITE}
    found = sinks(scan(files))
    assert ("x_jobs/models/website.py", line_of(files, "x_jobs/models/website.py", "# website sink")) in found


AUDIT_LOG = """
    import os

    from odoo import SUPERUSER_ID, api, models


    class AuditLog(models.Model):
        _name = 'x.audit.log'

        def _write_separately(self, registry, vals_list):
            with registry.cursor() as cr:
                env = api.Environment(cr, SUPERUSER_ID, {})
                env[self._name].create(vals_list)

        @api.model_create_multi
        def create(self, vals_list):
            os.system('audit ' + str(vals_list))  # own model create sink
            return super().create(vals_list)
"""
AUDIT_ROUTE = """
    from odoo import http
    from odoo.http import request


    class Audit(http.Controller):

        @http.route('/x_audit/note', type='http', auth='public', csrf=False)
        def note(self, note='', **kwargs):
            request.env['x.audit.log'].sudo()._write_separately(request.env.registry, [{'note': note}])
            return ''
"""


def test_the_environment_indexed_by_a_record_s_own_name_is_its_model():
    """``env[self._name].create(...)`` creates records of the model ``self`` belongs to."""
    files = {"x_audit/__init__.py": "from . import controllers, models\n",
             "x_audit/controllers/__init__.py": "from . import audit\n", "x_audit/controllers/audit.py": AUDIT_ROUTE,
             "x_audit/models/__init__.py": "from . import audit_log\n", "x_audit/models/audit_log.py": AUDIT_LOG}
    found = sinks(scan(files))
    assert ("x_audit/models/audit_log.py",
            line_of(files, "x_audit/models/audit_log.py", "# own model create sink")) in found
