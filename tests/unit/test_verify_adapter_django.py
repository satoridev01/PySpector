"""Django adapter: detection, static discovery (exact route tables), settings/launch planning,
generated settings override, static-only guarantee."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

from pyspector.verify.adapters import all_adapters, get_adapter
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._django_launch import (
    BUILD_SETTINGS_NAME,
    CSRF_NOTE,
    SETTINGS_NAME,
    render_launcher,
    render_settings_override,
)
from pyspector.verify.adapters._django_urls import regex_to_path
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.adapters.django import ADAPTER

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "django"
FLASK_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "apps" / "flask"


def fixture(tmp_path: Path, name: str, base: Path = FIXTURES) -> Path:
    """Copy a fixture app to a temp dir (scanner exclusions skip tests/fixtures; no run may touch the repo)."""
    dest = tmp_path / name
    shutil.copytree(base / name, dest)
    return dest


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


MANAGE = '''
    import os, sys
    if __name__ == "__main__":
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "proj.settings")
        from django.core.management import execute_from_command_line
        execute_from_command_line(sys.argv)
'''

SETTINGS = '''
    SECRET_KEY = "k"
    DEBUG = True
    INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.auth", "app"]
    MIDDLEWARE = ["django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware"]
    ROOT_URLCONF = "proj.urls"
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}
'''


def project(root: Path, files: Dict[str, str], settings: str = SETTINGS, requirements: str = "Django\n") -> Path:
    """A minimal Django project (manage.py + proj/settings + app package) plus ``files``."""
    root.mkdir(parents=True, exist_ok=True)
    write(root, "requirements.txt", requirements)
    write(root, "manage.py", MANAGE)
    write(root, "proj/__init__.py", "")
    write(root, "proj/settings.py", settings)
    write(root, "app/__init__.py", "")
    for rel, text in files.items():
        write(root, rel, text)
    return root


def discover(root: Path, app_dir: Optional[str] = None) -> AppModel:
    detections = ADAPTER.detect_all(root)
    assert detections, "django project not detected"
    det = detections[0] if app_dir is None else next(d for d in detections if d.app_dir == app_dir)
    return ADAPTER.discover(root, det)


def table(app: AppModel) -> List[Tuple[str, str, str, str]]:
    return [(",".join(r.methods), r.path, r.handler_qualname, r.file or "") for r in app.routes]


def route(app: AppModel, path: str, method: Optional[str] = None) -> RouteSpec:
    for r in app.routes:
        if r.path == path and (method is None or method in r.methods):
            return r
    raise AssertionError("route %s %s not found in %s" % (method, path, table(app)))


def params(r: RouteSpec) -> List[Tuple[str, str, Optional[bool], Optional[str]]]:
    return [(p.name, p.location, p.required, p.type_hint) for p in r.params]


# --------------------------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------------------------

POSITIVE = ["cmd_single_file", "cmd_basic", "cmd_package", "cmd_factory", "safe_app", "side_effect"]


def test_adapter_is_registered():
    assert get_adapter("django") is ADAPTER
    assert get_adapter("drf") is ADAPTER                     # alias of the findings model
    assert ADAPTER in all_adapters()
    assert ADAPTER.name == "django"


@pytest.mark.parametrize("name", POSITIVE)
def test_detects_django_fixtures(tmp_path: Path, name: str):
    det = ADAPTER.detect(fixture(tmp_path, name))
    assert det is not None and det.adapter == "django" and det.app_dir == "."
    assert det.confidence >= 0.8
    assert any("django" in e.lower() for e in det.evidence)


def test_manage_py_raises_confidence_and_drf_is_reported(tmp_path: Path):
    pkg = ADAPTER.detect(fixture(tmp_path, "cmd_package"))
    single = ADAPTER.detect(fixture(tmp_path, "cmd_single_file"))
    assert pkg.confidence > single.confidence
    assert any("manage.py" in e for e in pkg.evidence)
    assert any("djangorestframework" in e for e in pkg.evidence)
    assert not any("manage.py" in e for e in single.evidence)


def test_detection_is_dependency_based_when_no_imports(tmp_path: Path):
    write(tmp_path, "requirements.txt", "django>=4\n")
    write(tmp_path, "README.md", "docs\n")
    det = ADAPTER.detect(tmp_path)
    assert det is not None and det.confidence < 0.5
    assert any("dependencies" in e for e in det.evidence)


def test_drf_only_dependency_counts(tmp_path: Path):
    write(tmp_path, "requirements.txt", "djangorestframework\n")
    assert ADAPTER.detect(tmp_path) is not None


def test_flask_fastapi_aiohttp_projects_are_not_django(tmp_path: Path):
    flask = tmp_path / "flask"
    write(flask, "requirements.txt", "flask\n")
    write(flask, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    fastapi = tmp_path / "fastapi"
    write(fastapi, "requirements.txt", "fastapi\nuvicorn\n")
    write(fastapi, "main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    aio = tmp_path / "aiohttp"
    write(aio, "requirements.txt", "aiohttp\n")
    write(aio, "server.py", "from aiohttp import web\napp = web.Application()\n")
    for root in (flask, fastapi, aio):
        assert ADAPTER.detect(root) is None, root.name
        assert ADAPTER.detect_all(root) == []


def test_flask_fixtures_are_not_django_and_django_fixtures_are_not_flask(tmp_path: Path):
    from pyspector.verify.adapters.detect import detect_framework
    from pyspector.verify.adapters.flask import ADAPTER as FLASK

    for name in ("cmd_basic", "cmd_blueprint", "cmd_factory"):
        assert ADAPTER.detect(fixture(tmp_path / "f", name, FLASK_FIXTURES)) is None
    for name in ("cmd_basic", "cmd_package", "cmd_factory"):
        root = fixture(tmp_path / "d", name)
        assert FLASK.detect(root) is None
        found = detect_framework(root)
        assert found is not None and found[0].name == "django"


def test_django_word_in_comment_string_or_docstring_is_not_detection(tmp_path: Path):
    write(tmp_path, "doc.py", '"""\nimport django\nfrom django.urls import path\n"""\n# import django\nx = "django"\n')
    write(tmp_path, "requirements.txt", "requests\n")
    assert ADAPTER.detect(tmp_path) is None


def test_similarly_named_dependencies_do_not_count(tmp_path: Path):
    write(tmp_path, "requirements.txt", "django-extensions\ndjango-cors-headers\nflask\n")
    write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    assert ADAPTER.detect(tmp_path) is None


def test_multi_app_detection_and_app_dir(tmp_path: Path):
    project(tmp_path / "backend", {"proj/urls.py": "urlpatterns = []\n"})
    write(tmp_path, "frontend/requirements.txt", "flask\n")
    write(tmp_path, "frontend/app.py", "from flask import Flask\napp = Flask(__name__)\n")
    dets = ADAPTER.detect_all(tmp_path)
    assert [d.app_dir for d in dets] == ["backend"]
    app = ADAPTER.discover(tmp_path, dets[0])
    assert app.app_dir == "backend"
    assert app.launch.workdir == "backend"
    assert app.launch.requirements_files == ["backend/requirements.txt"]
    assert set(app.launch.extra_files) >= {"backend/pyspector_settings.py", "backend/pyspector_support/apps.py"}
    assert app.launch.command[:3] == ["python", "manage.py", "runserver"]


def test_test_files_do_not_create_detections_or_routes(tmp_path: Path):
    write(tmp_path, "tests/test_x.py", "from django.test import TestCase\nfrom django.urls import path\nurlpatterns = [path('t/', None)]\n")
    write(tmp_path, "requirements.txt", "requests\n")
    assert ADAPTER.detect(tmp_path) is None


# --------------------------------------------------------------------------------------------
# exact route tables of the fixtures
# --------------------------------------------------------------------------------------------

def test_route_table_single_file(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_single_file"))
    assert table(app) == [("GET", "/health/", "health", "app.py"), ("GET", "/ping/", "ping", "app.py"),
                          ("GET", "/safe/", "safe_ping", "app.py")]
    ping = route(app, "/ping/")
    assert params(ping) == [("host", "query", False, None)]
    assert ping.body_kind == "none" and ping.auth_required is False
    assert app.entrypoint == "app:urlpatterns"
    assert app.health_path == "/health/"
    assert app.databases == []


def test_route_table_cmd_basic(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    assert table(app) == [
        ("GET", "/shop/health/", "health", "shop/views.py"),
        ("GET", "/shop/ping/", "ping", "shop/views.py"),
        ("GET", "/shop/lookup/<path:name>/", "lookup", "shop/views.py"),
        ("POST", "/shop/run/", "run_form", "shop/views.py"),
        ("GET,POST", "/shop/scan/", "run_json", "shop/views.py"),
        ("GET", "/shop/trace/", "trace_header", "shop/views.py"),
        ("GET", "/shop/safe/", "safe_ping", "shop/views.py"),
    ]
    assert app.entrypoint == "mysite.urls:urlpatterns"
    assert params(route(app, "/shop/lookup/<path:name>/")) == [("name", "path", True, "path")]
    run = route(app, "/shop/run/")
    assert params(run) == [("host", "form", True, None), ("count", "form", True, "int")]
    assert run.body_kind == "form"
    scan = route(app, "/shop/scan/")
    assert params(scan) == [("mode", "json", True, None), ("host", "json", True, None)]
    assert scan.body_kind == "json"
    assert scan.extras["choices"] == {"mode": "scan"}                 # the handler's own allowlist guard
    trace = route(app, "/shop/trace/")
    assert params(trace) == [("X-Trace-Target", "header", False, None)]
    assert (run.line, run.end_line) == (27, 31)
    assert run.module == "shop.views"
    assert app.health_path == "/shop/health/"


def test_route_table_package_with_subrouters(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    assert table(app) == [
        ("GET", "/health/", "health", "accounts/views.py"),
        ("GET", "/api/v1/tools/", "ToolViewSet.list", "api/views.py"),
        ("GET", "/api/v1/tools/<pk>/", "ToolViewSet.retrieve", "api/views.py"),
        ("POST", "/api/v1/tools/<pk>/run/", "ToolViewSet.run", "api/views.py"),
        ("GET", "/api/v1/tools/status/", "ToolViewSet.status", "api/views.py"),
        ("GET", "/api/v1/jobs/", "JobViewSet.list", "api/views.py"),
        ("POST", "/api/v1/jobs/", "JobViewSet.create", "api/views.py"),
        ("GET", "/api/v1/jobs/<pk>/", "JobViewSet.retrieve", "api/views.py"),
        ("PUT", "/api/v1/jobs/<pk>/", "JobViewSet.update", "api/views.py"),
        ("PATCH", "/api/v1/jobs/<pk>/", "JobViewSet.partial_update", "api/views.py"),
        ("DELETE", "/api/v1/jobs/<pk>/", "JobViewSet.destroy", "api/views.py"),
        ("GET", "/api/v1/scan/", "ScanView.get", "api/views.py"),
        ("POST", "/api/v1/scan/", "ScanView.post", "api/views.py"),
        ("POST", "/api/v1/scan-safe/", "SafeScan.post", "api/views.py"),
        ("GET", "/api/v1/echo/<path:token>/", "echo_token", "api/views.py"),
        ("POST", "/api/v1/nested/cmd/", "NestedCommand.post", "api/views.py"),
        ("GET", "/accounts/tools/<int:pk>/exec/", "ExecView.get", "accounts/views.py"),
        ("POST", "/accounts/tools/<int:pk>/exec/", "ExecView.post", "accounts/views.py"),
        ("PUT", "/accounts/tools/<int:pk>/exec/", "ExecView.put", "accounts/views.py"),
        ("POST", "/accounts/admin-tool/", "AdminTool.post", "accounts/views.py"),
        ("GET", "/legacy/(?P<code>[a-z]{3})/run/", "legacy_run", "accounts/views.py"),
    ]


def test_package_namespaces_and_via(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    assert route(app, "/accounts/admin-tool/").extras["namespace"] == "acct"          # instance namespace wins over app_name
    assert route(app, "/accounts/admin-tool/").extras["url_name"] == "admin-tool"
    assert route(app, "/api/v1/tools/<pk>/run/").extras["via"] == "router"
    assert route(app, "/api/v1/scan/", "POST").extras["via"] == "as_view"
    assert route(app, "/api/v1/echo/<path:token>/").extras["via"] == "api_view"
    assert route(app, "/legacy/(?P<code>[a-z]{3})/run/").extras["via"] == "re_path"
    assert route(app, "/api/v1/nested/cmd/").extras["urlconf"] == "api/nested.py"


def test_package_inputs_from_serializers_and_forms(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    run = route(app, "/api/v1/tools/<pk>/run/")
    assert params(run) == [
        ("pk", "path", True, "str"), ("host", "json", True, "str"), ("count", "json", True, "int"),
        ("label", "json", False, "str"), ("level", "json", True, "str"), ("contact", "json", True, "str")]
    assert run.body_kind == "json"
    assert run.extras["choices"] == {"level": "fast", "contact": "user@example.com"}   # values that validate
    assert "secret" not in [p.name for p in run.params]                                   # read_only field
    assert run.extras["data_names"] == ["host", "count", "label", "level", "contact"]
    create = route(app, "/api/v1/jobs/", "POST")
    assert params(create) == [("command", "json", True, "str"), ("priority", "json", False, "int")]
    assert [p.name for p in route(app, "/api/v1/jobs/", "GET").params] == []              # hook belongs to create only
    ex = route(app, "/accounts/tools/<int:pk>/exec/", "POST")
    assert params(ex) == [("pk", "path", True, "int"), ("host", "form", True, "str"), ("count", "form", False, "int"),
                          ("mode", "form", True, "str"), ("contact", "form", True, "str")]
    assert ex.extras["implied"] is True and ex.body_kind == "form"
    scan_post = route(app, "/api/v1/scan/", "POST")
    assert params(scan_post) == [("host", "json", False, None)]
    assert params(route(app, "/api/v1/scan/", "GET")) == [("q", "query", False, None)]
    legacy = route(app, "/legacy/(?P<code>[a-z]{3})/run/")
    assert params(legacy) == [("code", "path", True, None), ("target", "query", True, None)]


def test_package_auth_hints(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    admin = route(app, "/accounts/admin-tool/")
    assert admin.auth_required is True and admin.extras["auth_evidence"] == ["LoginRequiredMixin"]
    assert route(app, "/api/v1/scan/", "POST").auth_required is False          # AllowAny
    assert route(app, "/health/").auth_required is False
    assert app.health_path == "/health/"


def test_route_table_factory_with_split_settings_and_helper_module(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert table(app) == [
        ("GET", "/healthz/", "HealthView.get", "tools/views.py"),
        ("POST", "/tools/run/", "RunView.post", "tools/views.py"),
        ("POST", "/tools/safe/", "SafeRunView.post", "tools/views.py"),
        ("GET", "/tools/status/", "StatusView.get", "tools/views.py"),
    ]
    assert route(app, "/tools/run/").extras["namespace"] == "tools"
    assert params(route(app, "/tools/run/")) == [("host", "form", False, None)]
    status = route(app, "/tools/status/")
    assert params(status) == [("target", "query", True, None)]
    helpers = [(h[0], h[1]) for h in status.extras["helpers"]]
    assert ("tools/runner.py", "run_echo") in helpers                         # request value forwarded to a helper
    assert app.health_path == "/healthz/"
    assert app.entrypoint == "config.urls:urlpatterns"


def test_route_table_safe_app(tmp_path: Path):
    app = discover(fixture(tmp_path, "safe_app"))
    assert [(r.path, r.handler) for r in app.routes] == [
        ("/shop/health/", "health"), ("/shop/shlex/", "safe_shlex"), ("/shop/argv/", "safe_argv"),
        ("/shop/allowlist/", "safe_allowlist"), ("/shop/intcast/", "safe_int"), ("/shop/reflect/", "reflect_error"),
        ("/shop/gated/", "header_gated")]
    assert params(route(app, "/shop/intcast/")) == [("count", "query", False, "int")]


# --------------------------------------------------------------------------------------------
# urlconf constructs
# --------------------------------------------------------------------------------------------

def test_regex_to_path_samples():
    assert regex_to_path(r"^users/$") == "users/"
    assert regex_to_path(r"^users/(?P<pk>\d+)/$") == "users/(?P<pk>\\d+)/"
    assert regex_to_path(r"^archive/(?P<y>[0-9]{4})/(?P<m>[0-9]{2})/$") == "archive/(?P<y>[0-9]{4})/(?P<m>[0-9]{2})/"
    assert regex_to_path(r"^a\.b/c-\d{2}/$") == "a.b/c-11/"
    assert regex_to_path(r"^opt/?$") == "opt"                       # optional slash dropped
    assert regex_to_path(r"^x(?:/(?P<tail>.+))?$") == "x"            # optional group dropped
    assert regex_to_path(r"^(?:en|de)/page/$") == "en/page/"          # first alternative
    assert regex_to_path(r"^[a-z]+/[^/]+/$") == "a/a/"
    assert regex_to_path(r"^p/(\d+)/$") == "p/1/"


def test_path_and_re_path_with_converters(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path, re_path
            from app import views
            urlpatterns = [
                path("a/<int:n>/<slug:s>/<uuid:u>/", views.a),
                path("b/<str:t>/", views.a),
                re_path(r"^c/(?P<year>[0-9]{4})/$", views.a),
                re_path(r"^d/(?P<slug>[\\w-]+)/$", views.a),
            ]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef a(request, **kwargs):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == [
        "/a/<int:n>/<slug:s>/<uuid:u>/", "/b/<str:t>/", "/c/(?P<year>[0-9]{4})/", "/d/(?P<slug>[\\w-]+)/"]
    a = app.routes[0]
    assert params(a) == [("n", "path", True, "int"), ("s", "path", True, "slug"), ("u", "path", True, "uuid")]
    assert a.extras["path_converters"] == {"n": "int", "s": "slug", "u": "uuid"}
    year, slug = app.routes[2], app.routes[3]
    assert year.params[0].type_hint == "int" and year.extras["path_converters"]["year"] == "regex:[0-9]{4}"
    assert slug.params[0].type_hint is None and slug.extras["path_converters"]["slug"] == "regex:[\\w-]+"


def test_import_shapes_for_url_helpers(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            import django.urls
            from django.urls import path as p, include as inc
            from django.conf import urls as conf_urls
            from app import views as v
            urlpatterns = [
                p("aliased/", v.f),
                django.urls.path("dotted/", v.f),
                conf_urls.re_path(r"^conf/$", v.f),
                p("inner/", inc("app.urls")),
            ]
        ''',
        "app/urls.py": "from django.urls import path\nfrom . import views\n\nurlpatterns = [path('x/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/aliased/", "/dotted/", "/conf/", "/inner/x/"]


def test_star_import_and_legacy_url_function(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.conf.urls import include, url
            from django.urls import *
            from app.views import f

            urlpatterns = [
                url(r"^old/$", f),
                path("new/", f),
                re_path(r"^legacy/(\\d+)/$", f),
            ]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request, *args):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/old/", "/new/", "/legacy/1/"]


def test_urlpatterns_mutations_and_wrappers(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.conf import settings
            from django.conf.urls.i18n import i18n_patterns
            from django.urls import path
            from rest_framework.urlpatterns import format_suffix_patterns
            from app import views

            urlpatterns = [path("one/", views.f)]
            urlpatterns += [path("two/", views.f)]
            urlpatterns.append(path("three/", views.f))
            urlpatterns.extend([path("four/", views.f), path("five/", views.f)])
            if settings.DEBUG:
                urlpatterns += [path("debug/", views.f)]
            extra = [path("six/", views.f)]
            urlpatterns = urlpatterns + extra
            urlpatterns = i18n_patterns(*urlpatterns) + [path("seven/", views.f)]
            urlpatterns = format_suffix_patterns(urlpatterns)
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == [
        "/one/", "/two/", "/three/", "/four/", "/five/", "/debug/", "/six/", "/seven/"]


def test_nested_include_namespaces_and_prefix_concatenation(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import include, path
            urlpatterns = [
                path("a/", include("app.urls")),
                path("inline/", include([path("x/", __import__("app").views.f)])),
            ]
        ''',
        "app/urls.py": '''
            from django.urls import include, path
            from . import views, other
            app_name = "app"
            urlpatterns = [
                path("", views.f, name="root"),
                path("b/", include((other, "inner"), namespace="ns2")),
                path("c/", include(other.urlpatterns)),
            ]
        ''',
        "app/other.py": '''
            from django.urls import path
            from . import views
            urlpatterns = [path("leaf/<int:pk>/", views.f, name="leaf")]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request, pk=None):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [(r.path, r.extras["namespace"], r.extras["url_name"]) for r in app.routes] == [
        ("/a/", "app", "root"),
        ("/a/b/leaf/<int:pk>/", "app:ns2", "leaf"),
        ("/a/c/leaf/<int:pk>/", "app", "leaf"),
    ]


def test_include_cycles_terminate(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import include, path\nurlpatterns = [path('x/', include('app.urls'))]\n",
        "app/urls.py": '''
            from django.urls import include, path
            from . import views
            urlpatterns = [path("self/", include("app.urls")), path("proj/", include("proj.urls")), path("ok/", views.f)]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/x/ok/"]


def test_external_includes_and_unknown_views_are_skipped(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.contrib import admin
            from django.contrib.auth import views as auth_views
            from django.urls import include, path
            from app import views
            import third_party_app

            urlpatterns = [
                path("admin/", admin.site.urls),
                path("login/", auth_views.LoginView.as_view()),
                path("api-auth/", include("rest_framework.urls")),
                path("thirdparty/", include("thirdparty.urls")),
                path("lam/", lambda request: None),
                path("ok/", views.f),
            ]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    # Django's own login view is routed (the sandbox signs in through it); the rest stays out
    assert [(r.path, ",".join(r.methods)) for r in app.routes if r.path != "/ok/"] == [("/login/", "GET"),
                                                                                       ("/login/", "POST")]
    assert [r.path for r in app.routes if r.path != "/login/"] == ["/ok/"]


def test_the_logins_django_apps_route_from_django_and_simplejwt_are_their_login_routes(tmp_path: Path):
    """run43-30d's Django apps had no login route the sandbox could use while their urls.py routed
    django.contrib.auth's LoginView (two apps), included django.contrib.auth.urls (two) or routed simplejwt's
    TokenObtainPairView (one)."""
    from pyspector.verify.recipes_runtime import discover_auth_endpoints

    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.contrib.auth import views as auth_views
            from django.urls import include, path
            from rest_framework_simplejwt.views import TokenObtainPairView

            urlpatterns = [
                path("login/", auth_views.LoginView.as_view(template_name="users/login.html"), name="login"),
                path("accounts/", include("django.contrib.auth.urls")),
                path("api/token/", TokenObtainPairView.as_view(), name="token_obtain_pair"),
            ]
        ''',
    })
    app = discover(root)
    assert table(app) == [
        ("GET", "/login/", "LoginView.get", ""),
        ("POST", "/login/", "LoginView.post", ""),
        ("GET", "/accounts/login/", "LoginView.get", ""),
        ("POST", "/accounts/login/", "LoginView.post", ""),
        ("POST", "/api/token/", "TokenObtainPairView.post", ""),
    ]
    login, _ = discover_auth_endpoints(app)
    assert login is not None and login.path == "/login/"


def test_non_constant_route_is_noted_not_guessed(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path
            from app import views
            import os
            urlpatterns = [path(os.environ["X"], views.f), path("ok/", views.f)]
        ''',
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/ok/"]
    assert any(n.startswith("non-constant-route") for n in app.notes)


def test_constants_resolved_across_modules_for_prefixes(tmp_path: Path):
    root = project(tmp_path, {
        "proj/consts.py": 'API = "api/"\nVERSION = "v2"\n',
        "proj/urls.py": '''
            from django.urls import include, path
            from .consts import API, VERSION
            urlpatterns = [path(f"{API}{VERSION}/", include("app.urls"))]
        ''',
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('x/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    assert [r.path for r in discover(root).routes] == ["/api/v2/x/"]


def test_legacy_string_view_references(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nurlpatterns = [path('s/', 'app.views.f')]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    assert table(discover(root)) == [("GET", "/s/", "f", "app/views.py")]


def test_view_wrappers_applied_in_the_urlconf(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.contrib.auth.decorators import login_required, permission_required
            from django.views.decorators.cache import cache_page, never_cache
            from django.views.decorators.csrf import csrf_exempt
            from django.views.decorators.http import require_POST
            from django.urls import path
            from app import views

            urlpatterns = [
                path("a/", login_required(views.f)),
                path("b/", csrf_exempt(views.f)),
                path("c/", permission_required("app.x")(views.f)),
                path("d/", cache_page(60)(never_cache(require_POST(views.f)))),
                path("e/", login_required(views.Cls.as_view())),
            ]
        ''',
        "app/views.py": '''
            from django.http import HttpResponse
            from django.views import View

            def f(request):
                return HttpResponse("x")

            class Cls(View):
                def get(self, request):
                    return HttpResponse("x")
        ''',
    })
    app = discover(root)
    assert [(r.path, ",".join(r.methods), r.auth_required) for r in app.routes] == [
        ("/a/", "GET", True), ("/b/", "GET", False), ("/c/", "GET", True), ("/d/", "POST", False), ("/e/", "GET", True)]
    assert route(app, "/c/").extras["auth_evidence"] == ["permission_required"]


def test_class_based_views_generic_and_explicit(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path
            from django.views.generic import RedirectView, TemplateView
            from app import views

            urlpatterns = [
                path("t/", TemplateView.as_view(template_name="t.html")),
                path("r/", RedirectView.as_view(url="/x/")),
                path("v/", views.Plain.as_view(), name="plain"),
                path("f/", views.Child.as_view(extra=1)),
                path("l/", views.Lst.as_view()),
                path("o/", views.OnlyGet.as_view()),
            ]
        ''',
        "app/views.py": '''
            from django.http import HttpResponse
            from django.views import View
            from django.views.generic import ListView

            class Base(View):
                def put(self, request):
                    return HttpResponse("put")

            class Plain(View):
                def get(self, request):
                    return HttpResponse("get")

                def post(self, request):
                    return HttpResponse("post")

            class Child(Base):
                def get(self, request):
                    return HttpResponse("get")

            class Lst(ListView):
                def get_queryset(self):
                    return []

            class OnlyGet(View):
                http_method_names = ["get"]

                def get(self, request):
                    return HttpResponse("get")

                def post(self, request):
                    return HttpResponse("post")
        ''',
    })
    app = discover(root)
    assert table(app) == [
        ("GET", "/t/", "TemplateView.get", ""),
        ("GET", "/r/", "RedirectView.get", ""),
        ("POST", "/r/", "RedirectView.post", ""),
        ("PUT", "/r/", "RedirectView.put", ""),
        ("PATCH", "/r/", "RedirectView.patch", ""),
        ("DELETE", "/r/", "RedirectView.delete", ""),
        ("GET", "/v/", "Plain.get", "app/views.py"),
        ("POST", "/v/", "Plain.post", "app/views.py"),
        ("GET", "/f/", "Child.get", "app/views.py"),
        ("PUT", "/f/", "Base.put", "app/views.py"),           # inherited from a project base class
        ("GET", "/l/", "Lst.get", "app/views.py"),            # implied by ListView, attributed to the project class
        ("GET", "/o/", "OnlyGet.get", "app/views.py"),        # http_method_names filters post out
    ]
    assert route(app, "/v/", "GET").extras["url_name"] == "plain"
    assert route(app, "/l/").extras["implied"] is True and route(app, "/v/", "GET").extras.get("implied") is None


def test_router_variants_actions_and_bindings(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import include, path\nurlpatterns = [path('api/', include('app.urls'))]\n",
        "app/urls.py": '''
            from django.urls import include, path
            from rest_framework import routers
            from . import views

            simple = routers.SimpleRouter(trailing_slash=False)
            simple.register("items", views.ItemViewSet)
            default = routers.DefaultRouter()
            default.register(r"readonly", views.RO)
            default.register(r"mixed", views.Mixed)
            default.register(r"keyed", views.Keyed, basename="keyed")

            urlpatterns = [
                path("s/", include(simple.urls)),
                path("d/", include(default.urls)),
                path("bind/", views.Bound.as_view({"get": "list", "post": "create"})),
            ]
        ''',
        "app/views.py": '''
            from rest_framework import mixins, viewsets
            from rest_framework.decorators import action
            from rest_framework.response import Response

            class ItemViewSet(viewsets.ModelViewSet):
                def get_queryset(self):
                    return []

            class RO(viewsets.ReadOnlyModelViewSet):
                pass

            class Mixed(mixins.ListModelMixin, mixins.CreateModelMixin, viewsets.GenericViewSet):
                pass

            class Keyed(viewsets.ViewSet):
                lookup_field = "slug"

                def retrieve(self, request, slug=None):
                    return Response(slug)

                @action(detail=False, methods=["get", "post"], url_path="by-name", url_name="by_name")
                def named(self, request):
                    return Response("x")

            class Bound(viewsets.ViewSet):
                def list(self, request):
                    return Response("l")

                def create(self, request):
                    return Response("c")
        ''',
    })
    app = discover(root)
    assert [(",".join(r.methods), r.path, r.handler_qualname) for r in app.routes] == [
        ("GET", "/api/s/items", "ItemViewSet.list"),
        ("POST", "/api/s/items", "ItemViewSet.create"),
        ("GET", "/api/s/items/<pk>", "ItemViewSet.retrieve"),
        ("PUT", "/api/s/items/<pk>", "ItemViewSet.update"),
        ("PATCH", "/api/s/items/<pk>", "ItemViewSet.partial_update"),
        ("DELETE", "/api/s/items/<pk>", "ItemViewSet.destroy"),
        ("GET", "/api/d/readonly/", "RO.list"),
        ("GET", "/api/d/readonly/<pk>/", "RO.retrieve"),
        ("GET", "/api/d/mixed/", "Mixed.list"),
        ("POST", "/api/d/mixed/", "Mixed.create"),
        ("GET", "/api/d/keyed/<slug>/", "Keyed.retrieve"),
        ("GET", "/api/d/keyed/by-name/", "Keyed.named"),
        ("POST", "/api/d/keyed/by-name/", "Keyed.named"),
        ("GET", "/api/bind/", "Bound.list"),
        ("POST", "/api/bind/", "Bound.create"),
    ]
    assert route(app, "/api/d/keyed/by-name/", "GET").extras["url_name"] == "by_name"
    assert route(app, "/api/bind/", "POST").extras["via"] == "as_view"
    assert route(app, "/api/s/items", "GET").extras["implied"] is True
    assert route(app, "/api/d/keyed/<slug>/").extras.get("implied") is None


def test_router_registration_with_non_constant_prefix_is_noted(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            import os
            from django.urls import include, path
            from rest_framework.routers import DefaultRouter
            from app import views
            router = DefaultRouter()
            router.register(os.environ["P"], views.V)
            router.register("ok", views.V)
            urlpatterns = [path("", include(router.urls))]
        ''',
        "app/views.py": "from rest_framework import viewsets\n\n\nclass V(viewsets.ViewSet):\n    def list(self, request):\n        return None\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/ok/"]
    assert any(n.startswith("non-constant-router-prefix") for n in app.notes)


# --------------------------------------------------------------------------------------------
# request-input extraction
# --------------------------------------------------------------------------------------------

INPUT_VIEWS = '''
    import json
    from django.http import HttpResponse, HttpResponseNotAllowed, JsonResponse
    from django.views import View
    from django.views.decorators.http import require_http_methods
    from rest_framework.decorators import api_view


    def query(request):
        q = request.GET["q"]
        page = request.GET.get("page", "1")
        n = int(request.GET.get("n"))
        tags = request.GET.getlist("tag")
        return HttpResponse(q + page)


    def body(request):
        name = request.POST["name"]
        opt = request.POST.get("opt")
        up = request.FILES["upload"]
        sid = request.COOKIES.get("sid")
        key = request.headers["X-Api-Key"]
        ua = request.META.get("HTTP_USER_AGENT")
        ip = request.META["REMOTE_ADDR"]
        return HttpResponse(name)


    def jsonbody(request):
        data = json.loads(request.body)
        user = data["user"]
        name = user["name"]
        age = data.get("age", 0)
        deep = data.get("opts", {}).get("deep")
        return JsonResponse({})


    def rawbody(request):
        text = request.body.decode()
        return HttpResponse(text)


    def post_or_get(request):
        if request.method == "POST":
            return HttpResponse(request.POST["x"])
        return HttpResponse("form")


    def guarded(request):
        if request.method != "PUT":
            return HttpResponseNotAllowed(["PUT"])
        return HttpResponse("ok")


    @require_http_methods(["PUT", "DELETE"])
    def decorated(request):
        return HttpResponse("ok")


    @api_view(["POST", "PATCH"])
    def drf_function(request):
        x = request.data["x"]
        y = request.query_params.get("y")
        return HttpResponse("ok")


    class ClassView(View):
        def get(self, request, pk):
            z = self.request.GET.get("z")
            who = self.kwargs["pk"]
            return HttpResponse("ok")


    def forward(request):
        return helper(request, 1)


    def helper(req, n):
        return HttpResponse(req.GET["h"])


    def nothing(request):
        return HttpResponse("static")
'''


def test_input_shapes(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path
            from app import views as v
            urlpatterns = [
                path("query/", v.query), path("body/", v.body), path("json/", v.jsonbody), path("raw/", v.rawbody),
                path("pg/", v.post_or_get), path("guard/", v.guarded), path("deco/", v.decorated),
                path("drf/", v.drf_function), path("cls/<int:pk>/", v.ClassView.as_view()),
                path("fwd/", v.forward), path("none/", v.nothing),
            ]
        ''',
        "app/views.py": INPUT_VIEWS,
    })
    app = discover(root)
    q = route(app, "/query/")
    assert params(q) == [("q", "query", True, None), ("page", "query", False, None), ("n", "query", False, "int"),
                         ("tag", "query", False, None)]
    assert [p.default for p in q.params] == [None, "1", None, None]      # only literal defaults are recorded
    assert q.body_kind == "none" and q.methods == ["GET"]
    b = route(app, "/body/")
    assert params(b) == [("name", "form", True, None), ("opt", "form", False, None), ("upload", "file", True, None),
                         ("sid", "cookie", False, None), ("X-Api-Key", "header", True, None),
                         ("User-Agent", "header", False, None)]
    assert b.body_kind == "multipart" and b.methods == ["GET", "POST"]            # REMOTE_ADDR is not an input
    j = route(app, "/json/")
    assert params(j) == [("user/name", "json", True, None), ("age", "json", False, None),
                         ("opts/deep", "json", False, None)]
    assert j.body_kind == "json"
    r = route(app, "/raw/")
    assert r.body_kind == "raw" and r.params == [] and r.methods == ["GET", "POST"]
    pg = route(app, "/pg/")
    assert pg.methods == ["GET", "POST"] and params(pg) == [("x", "form", True, None)]
    assert route(app, "/guard/").methods == ["PUT"]
    assert route(app, "/deco/").methods == ["PUT", "DELETE"]
    d = route(app, "/drf/")
    assert d.methods == ["POST", "PATCH"] and d.body_kind == "json"
    assert params(d) == [("x", "json", True, None), ("y", "query", False, None)]
    assert d.extras["data_names"] == ["x"]
    c = route(app, "/cls/<int:pk>/")
    assert params(c) == [("pk", "path", True, "int"), ("z", "query", False, None)]
    f = route(app, "/fwd/")
    assert params(f) == [("h", "query", True, None)]                              # through helper(request, 1)
    assert [h[1] for h in f.extras["helpers"]] == ["forward", "helper"]
    n = route(app, "/none/")
    assert n.params == [] and n.body_kind == "none" and n.methods == ["GET"]


FORMS_MODELS = {
    "app/models.py": '''
        from django.db import models

        class Job(models.Model):
            title = models.CharField(max_length=100)
            note = models.TextField(blank=True)
            size = models.IntegerField()
            level = models.CharField(max_length=5, choices=[("lo", "Low"), ("hi", "High")])
            ref = models.ForeignKey("Job", null=True, on_delete=models.CASCADE)
            active = models.BooleanField(default=True)
            created = models.DateTimeField(auto_now_add=True)
            code = models.CharField(max_length=3)
    ''',
    "app/forms.py": '''
        from django import forms
        from .models import Job

        class BaseForm(forms.Form):
            token = forms.CharField()

        class DerivedForm(BaseForm):
            when = forms.DateField()
            site = forms.URLField(required=False)
            tags = forms.MultipleChoiceField(choices=[("a", "A")])
            attach = forms.FileField()

        class JobForm(forms.ModelForm):
            class Meta:
                model = Job
                fields = ["title", "note", "size", "level", "code"]
    ''',
    "app/serializers.py": '''
        from rest_framework import serializers
        from .models import Job

        class Inner(serializers.Serializer):
            street = serializers.CharField()
            zip = serializers.CharField(required=False)

        class OuterSerializer(serializers.Serializer):
            name = serializers.CharField()
            address = Inner()
            others = Inner(many=True, required=False)
            computed = serializers.SerializerMethodField()

        class JobSerializer(serializers.ModelSerializer):
            class Meta:
                model = Job
                fields = "__all__"
                read_only_fields = ["size"]
                extra_kwargs = {"code": {"required": False}}

        class JobExclude(serializers.ModelSerializer):
            class Meta:
                model = Job
                exclude = ["note", "ref", "active", "level", "code"]
    ''',
    "app/views.py": '''
        from django.http import HttpResponse
        from rest_framework.decorators import api_view
        from .forms import DerivedForm, JobForm
        from .serializers import JobExclude, JobSerializer, OuterSerializer

        def derived(request):
            form = DerivedForm(request.POST, request.FILES)
            if form.is_valid():
                return HttpResponse("ok")
            return HttpResponse("bad")

        def model_form(request):
            form = JobForm(data=request.POST)
            return HttpResponse("ok")

        @api_view(["POST"])
        def outer(request):
            OuterSerializer(data=request.data).is_valid()
            return HttpResponse("ok")

        @api_view(["POST"])
        def job(request):
            JobSerializer(data=request.data).is_valid()
            return HttpResponse("ok")

        @api_view(["POST"])
        def job_exclude(request):
            JobExclude(data=request.data).is_valid()
            return HttpResponse("ok")

        def get_form(request):
            form = JobForm(request.GET)
            return HttpResponse("ok")
    ''',
    "proj/urls.py": '''
        from django.urls import path
        from app import views as v
        urlpatterns = [path("derived/", v.derived), path("mf/", v.model_form), path("outer/", v.outer),
                       path("job/", v.job), path("jx/", v.job_exclude), path("gf/", v.get_form)]
    ''',
}


def test_forms_serializers_and_models_provide_inputs(tmp_path: Path):
    app = discover(project(tmp_path, dict(FORMS_MODELS)))
    d = route(app, "/derived/")
    assert params(d) == [("token", "form", True, "str"), ("when", "form", True, "str"), ("site", "form", False, "str"),
                         ("tags", "form", True, "list"), ("attach", "file", True, "file")]
    assert d.extras["choices"] == {"when": "2024-01-01", "site": "https://example.com/", "tags": "a"}
    assert d.body_kind == "multipart"
    mf = route(app, "/mf/")
    assert params(mf) == [("title", "form", True, "str"), ("note", "form", False, "str"), ("size", "form", True, "int"),
                          ("level", "form", True, "str"), ("code", "form", True, "str")]
    assert mf.extras["choices"] == {"level": "lo", "code": "a"}              # first choice; short max_length respected
    outer = route(app, "/outer/")
    assert params(outer) == [("name", "json", True, "str"), ("address/street", "json", True, "str"),
                             ("address/zip", "json", False, "str"), ("others", "json", False, "list")]
    job = route(app, "/job/")
    assert params(job) == [("title", "json", True, "str"), ("note", "json", False, "str"),
                           ("level", "json", True, "str"), ("ref", "json", False, "int"),
                           ("active", "json", False, "bool"), ("code", "json", False, "str")]    # size read-only, created auto
    jx = route(app, "/jx/")
    assert params(jx) == [("title", "json", True, "str"), ("size", "json", True, "int")]
    gf = route(app, "/gf/")
    assert [p.location for p in gf.params] == ["query"] * 5


def test_literal_allowlist_guards_become_sibling_choices(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('x/', views.x)]\n",
        "app/views.py": '''
            from django.http import HttpResponse, HttpResponseBadRequest

            def x(request):
                kind = request.GET.get("kind")
                if kind not in ("scan", "probe"):
                    return HttpResponseBadRequest("no")
                fmt = request.GET.get("fmt", "").lower()
                if fmt != "json":
                    return HttpResponse("bad", status=400)
                mode = request.GET["mode"]
                if mode == "fast":
                    return HttpResponse("fast")
                return HttpResponse("x")
        ''',
    })
    x = route(discover(root), "/x/")
    assert x.extras["choices"] == {"kind": "scan", "fmt": "json", "mode": "fast"}


# --------------------------------------------------------------------------------------------
# authentication hints
# --------------------------------------------------------------------------------------------

AUTH_VIEWS = '''
    from django.contrib.auth.decorators import login_required, login_not_required, permission_required
    from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
    from django.http import HttpResponse
    from django.utils.decorators import method_decorator
    from django.views import View
    from rest_framework import permissions
    from rest_framework.decorators import api_view, permission_classes
    from rest_framework.views import APIView

    def public(request):
        return HttpResponse("p")

    @login_required
    def private(request):
        return HttpResponse("p")

    @permission_required("app.change_x")
    def perm(request):
        return HttpResponse("p")

    def inline_check(request):
        if not request.user.is_authenticated:
            return HttpResponse("no", status=403)
        return HttpResponse("p")

    class Mixed(LoginRequiredMixin, View):
        def get(self, request):
            return HttpResponse("p")

    class Perm(PermissionRequiredMixin, View):
        permission_required = "x"

        def get(self, request):
            return HttpResponse("p")

    @method_decorator(login_required, name="dispatch")
    class Decorated(View):
        def get(self, request):
            return HttpResponse("p")

    class DrfDefault(APIView):
        def get(self, request):
            return HttpResponse("p")

    class DrfOpen(APIView):
        permission_classes = [permissions.AllowAny]

        def get(self, request):
            return HttpResponse("p")

    class DrfAuth(APIView):
        permission_classes = [permissions.IsAuthenticated, permissions.IsAdminUser]

        def get(self, request):
            return HttpResponse("p")

    @api_view(["GET"])
    @permission_classes([permissions.IsAuthenticated])
    def drf_fn(request):
        return HttpResponse("p")

    @api_view(["GET"])
    def drf_default_fn(request):
        return HttpResponse("p")
'''

AUTH_URLS = '''
    from django.urls import path
    from app import views as v
    urlpatterns = [
        path("public/", v.public), path("private/", v.private), path("perm/", v.perm), path("inline/", v.inline_check),
        path("mixed/", v.Mixed.as_view()), path("permm/", v.Perm.as_view()), path("decorated/", v.Decorated.as_view()),
        path("drfdef/", v.DrfDefault.as_view()), path("drfopen/", v.DrfOpen.as_view()), path("drfauth/", v.DrfAuth.as_view()),
        path("drffn/", v.drf_fn), path("drffndef/", v.drf_default_fn),
    ]
'''


def auth_of(app: AppModel) -> Dict[str, Tuple[Optional[bool], List[str]]]:
    return {r.path: (r.auth_required, r.extras["auth_evidence"]) for r in app.routes}


def test_auth_hints(tmp_path: Path):
    app = discover(project(tmp_path, {"proj/urls.py": AUTH_URLS, "app/views.py": AUTH_VIEWS}))
    got = auth_of(app)
    assert got["/public/"] == (False, [])
    assert got["/private/"] == (True, ["login_required"])
    assert got["/perm/"] == (True, ["permission_required"])
    assert got["/inline/"] == (True, ["request.user.is_authenticated check"])
    assert got["/mixed/"] == (True, ["LoginRequiredMixin"])
    assert got["/permm/"] == (True, ["PermissionRequiredMixin"])
    assert got["/decorated/"] == (True, ["login_required"])
    assert got["/drfdef/"] == (False, [])                       # no REST_FRAMEWORK default permissions configured
    assert got["/drfopen/"] == (False, [])
    assert got["/drfauth/"] == (True, ["permission_classes=[IsAuthenticated, IsAdminUser]"])
    assert got["/drffn/"] == (True, ["permission_classes=[IsAuthenticated]"])


def test_drf_default_permission_classes_from_settings(tmp_path: Path):
    settings = textwrap.dedent(SETTINGS) + '''
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
'''
    app = discover(project(tmp_path, {"proj/urls.py": AUTH_URLS, "app/views.py": AUTH_VIEWS}, settings=settings))
    got = auth_of(app)
    assert got["/drfdef/"] == (True, ["REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES"])
    assert got["/drffndef/"] == (True, ["REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES"])
    assert got["/drfopen/"] == (False, [])                      # explicit AllowAny overrides the default
    assert got["/public/"] == (False, [])                       # plain Django views are not DRF views


def test_login_required_middleware_and_custom_auth_middleware(tmp_path: Path):
    settings = SETTINGS.replace(
        '["django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware"]',
        '["django.middleware.common.CommonMiddleware", "django.contrib.auth.middleware.LoginRequiredMiddleware"]')
    app = discover(project(tmp_path / "a", {"proj/urls.py": AUTH_URLS, "app/views.py": AUTH_VIEWS}, settings=settings))
    assert auth_of(app)["/public/"] == (True, ["LoginRequiredMiddleware"])
    custom = SETTINGS.replace('"django.middleware.csrf.CsrfViewMiddleware"', '"app.middleware.JWTAuthMiddleware"')
    app = discover(project(tmp_path / "b", {"proj/urls.py": AUTH_URLS, "app/views.py": AUTH_VIEWS}, settings=custom))
    assert auth_of(app)["/public/"] == (None, ["middleware:app.middleware.JWTAuthMiddleware"])


# --------------------------------------------------------------------------------------------
# settings, databases, python version, health
# --------------------------------------------------------------------------------------------

def test_settings_module_from_environment_hint_and_split_settings(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('base/', views.f)]\n",
        "proj/other_urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('other/', views.f)]\n",
        "proj/settings_dev.py": "from .settings import *\nROOT_URLCONF = 'proj.other_urls'\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
        "Dockerfile": "FROM python:3.11\nENV DJANGO_SETTINGS_MODULE=proj.settings_dev\nCMD [\"python\", \"manage.py\", \"runserver\", \"0.0.0.0:8000\"]\n",
    })
    app = discover(root)
    assert [r.path for r in app.routes] == ["/other/"]               # settings_dev overrides ROOT_URLCONF of the star-imported base
    assert "from .settings import" not in app.launch.extra_files["pyspector_settings.py"]
    assert '_importlib.import_module("proj.settings_dev")' in app.launch.extra_files["pyspector_settings.py"]
    root2 = project(tmp_path / "plain", {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('base/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    assert [r.path for r in discover(root2).routes] == ["/base/"]


def test_settings_package_with_root_urlconf_in_base(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert '_importlib.import_module("config.settings.prod")' in app.launch.extra_files["pyspector_settings.py"]
    assert [r.path for r in app.routes][0] == "/healthz/"          # ROOT_URLCONF lives in config.settings.base


def test_settings_guessed_without_manage_py_and_generated_manage(tmp_path: Path):
    root = tmp_path / "proj"
    write(root, "requirements.txt", "django\n")
    write(root, "site/__init__.py", "")
    write(root, "site/settings.py", SETTINGS.replace("proj.urls", "site.urls"))
    write(root, "site/urls.py", "from django.urls import path\nfrom django.http import HttpResponse\nurlpatterns = [path('h/', lambda r: HttpResponse('x'))]\n")
    app = discover(root)
    assert app.launch.command == ["python", "pyspector_manage.py", "runserver", "--noreload", "0.0.0.0:{port}"]
    assert 'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "pyspector_settings")' in app.launch.extra_files["pyspector_manage.py"]
    assert any("no manage.py" in n for n in app.notes)
    assert '_importlib.import_module("site.settings")' in app.launch.extra_files["pyspector_settings.py"]


def test_root_urlconf_guessed_when_settings_do_not_name_it(tmp_path: Path):
    settings = SETTINGS.replace('ROOT_URLCONF = "proj.urls"\n', "")
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('g/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    }, settings=settings)
    app = discover(root)
    assert [r.path for r in app.routes] == ["/g/"]
    assert any(n.startswith("root-urlconf-guessed") for n in app.notes)


def test_no_settings_found_degrades(tmp_path: Path):
    write(tmp_path, "requirements.txt", "django\n")
    write(tmp_path, "views.py", "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n")
    app = discover(tmp_path)
    assert app.routes == []
    assert "no-routes-discovered" in app.notes and "no-settings-module-found" in app.notes
    assert any(n.startswith("no-launch-target") for n in app.notes)
    app.launch.validate()


def test_databases_sqlite_external_and_none(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    assert [(d.kind, d.external) for d in app.databases] == [("sqlite", False)]
    assert app.needs_external_database is False
    pg = SETTINGS.replace("django.db.backends.sqlite3", "django.db.backends.postgresql")
    app = discover(project(tmp_path / "pg", {"proj/urls.py": "urlpatterns = []\n"}, settings=pg))
    assert [(d.kind, d.external) for d in app.databases] == [("postgres", True)]
    assert app.needs_external_database is True                       # the engine reports needs-external-database
    assert app.launch.setup_commands == []                           # nothing to migrate offline
    assert any(n.startswith("external-database: postgres") for n in app.notes)
    both = SETTINGS.replace('DATABASES = {', 'DATABASES = {"replica": {"ENGINE": "django.db.backends.mysql"}, ')
    app = discover(project(tmp_path / "both", {"proj/urls.py": "urlpatterns = []\n"}, settings=both))
    assert app.needs_external_database is False                      # sqlite is available: the sandbox can run
    nodb = SETTINGS.replace('DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}\n', "")
    app = discover(project(tmp_path / "none", {"proj/urls.py": "urlpatterns = []\n"}, settings=nodb))
    assert app.databases == [] and app.launch.setup_commands == []


def test_python_version_and_requirements(tmp_path: Path):
    root = project(tmp_path, {"proj/urls.py": "urlpatterns = []\n", ".python-version": "3.11.4\n"})
    app = discover(root)
    assert app.python_version == "3.11"
    assert app.launch.python_version == "3.11"
    assert app.launch.requirements_files == ["requirements.txt"] and app.launch.install_commands == []
    root = project(tmp_path / "rt", {"proj/urls.py": "urlpatterns = []\n", "runtime.txt": "python-3.9.18\n"})
    assert discover(root).python_version == "3.9"


def test_requirements_when_django_or_drf_missing_or_only_in_pyproject(tmp_path: Path):
    root = project(tmp_path / "a", {"proj/urls.py": "from rest_framework import routers\nurlpatterns = []\n"},
                   requirements="requests\n")
    app = discover(root)
    assert app.launch.requirements_files == ["requirements.txt"]
    assert app.launch.install_commands == [["pip", "install", "django", "djangorestframework"]]
    root = project(tmp_path / "b", {"proj/urls.py": "urlpatterns = []\n"})
    (root / "requirements.txt").unlink()
    write(root, "pyproject.toml", '[project]\nname = "x"\nversion = "1"\ndependencies = ["requests>=2"]\n')
    app = discover(root)
    assert app.launch.requirements_files == ["pyspector_requirements.txt"]
    text = app.launch.extra_files["pyspector_requirements.txt"]
    assert "requests" in text and "django" in text
    root = project(tmp_path / "c", {"proj/urls.py": "urlpatterns = []\n"})
    (root / "requirements.txt").unlink()
    assert discover(root).launch.install_commands == [["pip", "install", "django"]]


def test_health_path_prefers_declared_unauthenticated_health_routes(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path
            from app import views
            urlpatterns = [path("api/healthz/", views.protected_health), path("status/", views.f), path("ping/", views.f)]
        ''',
        "app/views.py": '''
            from django.contrib.auth.decorators import login_required
            from django.http import HttpResponse

            def f(request):
                return HttpResponse("x")

            @login_required
            def protected_health(request):
                return HttpResponse("x")
        ''',
    })
    assert discover(root).health_path == "/ping/"                    # login-protected health route skipped
    root = project(tmp_path / "none", {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('a/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
    })
    assert discover(root).health_path == "/"


# --------------------------------------------------------------------------------------------
# launch planning and the generated settings override
# --------------------------------------------------------------------------------------------

def test_launch_plan_runserver_with_override_and_migrate(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_basic"))
    launch = app.launch
    launch.validate()
    assert launch.command == ["python", "manage.py", "runserver", "--noreload", "0.0.0.0:{port}"]
    assert launch.env["DJANGO_SETTINGS_MODULE"] == SETTINGS_NAME
    assert launch.setup_commands[0] == ["python", "manage.py", "migrate", "--noinput", "--run-syncdb",
                                        "--settings=" + BUILD_SETTINGS_NAME]
    # then the sandbox's ordinary account, in the schema just created
    assert launch.setup_commands[1][:4] == ["python", "manage.py", "shell", "--settings=" + BUILD_SETTINGS_NAME]
    assert launch.setup_commands[1][4] == "-c" and "create_user" in launch.setup_commands[1][5]
    assert len(launch.setup_commands) == 2
    assert sorted(launch.extra_files) == ["pyspector_build_settings.py", "pyspector_settings.py",
                                          "pyspector_support/__init__.py", "pyspector_support/apps.py"]
    assert launch.requirements_files == ["requirements.txt"] and launch.workdir == "."
    assert launch.health_path == app.health_path == "/shop/health/"
    assert CSRF_NOTE in app.notes
    assert "ONLY to deliver the verification request" in CSRF_NOTE
    assert app.alt_launches == []
    assert not (Path(app.project_root) / "pyspector_settings.py").exists()     # nothing is written to the project


def test_launch_plan_generated_launcher_for_single_file_project(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_single_file"))
    assert app.launch.command == ["python", "pyspector_django_launch.py", "{port}"]
    text = app.launch.extra_files["pyspector_django_launch.py"]
    assert 'MODULE = "app"' in text and "ALLOWED_HOSTS" in text and "runserver" in text
    assert any("ONLY to deliver the verification request" in n for n in app.notes)
    assert app.launch.setup_commands == []
    compile(text, "launcher", "exec")


def test_native_gunicorn_is_an_alternative_launch(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_factory"))
    assert app.launch.command[:3] == ["python", "manage.py", "runserver"]
    assert len(app.alt_launches) == 1
    alt = app.alt_launches[0]
    assert alt.command == ["gunicorn", "config.wsgi:application", "--bind", "0.0.0.0:{port}", "--workers", "2"]
    assert alt.env["DJANGO_SETTINGS_MODULE"] == SETTINGS_NAME
    assert set(alt.extra_files) == set(app.launch.extra_files) and alt.setup_commands == app.launch.setup_commands
    assert any("launch-alternative" in n and "Procfile" in n for n in app.notes)
    alt.validate()


def test_gunicorn_alternative_requires_dependency_and_resolvable_target(tmp_path: Path):
    files = {"proj/urls.py": "urlpatterns = []\n", "proj/wsgi.py": "application = None\n",
             "Procfile": "web: gunicorn proj.wsgi:application -b 127.0.0.1:$PORT --reload\n"}
    app = discover(project(tmp_path / "nodep", dict(files), requirements="django\n"))
    assert app.alt_launches == []                                    # gunicorn is not a dependency
    app = discover(project(tmp_path / "dep", dict(files), requirements="django\ngunicorn\n"))
    assert [a.command for a in app.alt_launches] == [["gunicorn", "proj.wsgi:application", "-b", "0.0.0.0:{port}"]]
    bad = dict(files, Procfile="web: gunicorn missing.wsgi:application\n")
    app = discover(project(tmp_path / "bad", bad, requirements="django\ngunicorn\n"))
    assert app.alt_launches == []                                    # the WSGI module does not exist in the project
    cfg = dict(files, Procfile="web: gunicorn -c gunicorn.conf.py proj.wsgi:application\n")
    app = discover(project(tmp_path / "cfg", cfg, requirements="django\ngunicorn\n"))
    assert app.alt_launches == []                                    # the config file is missing


def test_secret_env_dummies_and_secret_key_default_only_when_env_based(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))                 # SECRET_KEY = os.environ["PACKAGE_SECRET_KEY"]
    assert app.launch.env["PACKAGE_SECRET_KEY"]
    assert "SECRET_KEY = " in app.launch.extra_files["pyspector_settings.py"]
    app = discover(fixture(tmp_path, "cmd_factory"))                 # os.environ.get("APP_SECRET_KEY")
    assert 'if not globals().get("SECRET_KEY")' in app.launch.extra_files["pyspector_settings.py"]
    app = discover(project(tmp_path / "hard", {"proj/urls.py": "urlpatterns = []\n"}))    # hard-coded key
    text = app.launch.extra_files["pyspector_settings.py"]
    assert 'globals().get("SECRET_KEY")' not in text and "dummy-secret-key" not in text


def test_media_root_gets_a_writable_dir(tmp_path: Path):
    settings = textwrap.dedent(SETTINGS) + 'MEDIA_ROOT = "media"\n'
    app = discover(project(tmp_path, {"proj/urls.py": "urlpatterns = []\n"}, settings=settings))
    assert app.launch.writable_dirs == ["media"]
    (tmp_path / "media").mkdir()
    (tmp_path / "media" / "keep.txt").write_text("x")
    assert discover(tmp_path).launch.writable_dirs == []             # populated dirs are never shadowed


def test_override_text_validation():
    with pytest.raises(ValueError):
        render_settings_override("proj.settings; import os", secret_default=False)
    with pytest.raises(ValueError):
        render_launcher("not a module")
    text = render_settings_override("a.b", secret_default=True)
    compile(text, "override", "exec")


def run_python(cwd: Path, code: str, env: Optional[Dict[str, str]] = None) -> str:
    full_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(cwd), "TMPDIR": str(cwd / "tmp")}
    full_env.update(env or {})
    (cwd / "tmp").mkdir(exist_ok=True)
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(cwd), env=full_env, capture_output=True, text=True,
                          timeout=60)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def materialise(app: AppModel, dest: Path) -> None:
    for rel, text in app.launch.extra_files.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


OVERRIDE_PROBE = '''
import json, pyspector_settings as s
print(json.dumps({"hosts": s.ALLOWED_HOSTS, "debug": s.DEBUG, "mw": s.MIDDLEWARE, "apps": s.INSTALLED_APPS,
                  "db": {k: v["NAME"] for k, v in s.DATABASES.items()}, "secret": getattr(s, "SECRET_KEY", None),
                  "caches": getattr(s, "CACHES", None), "email": s.EMAIL_BACKEND,
                  "static": getattr(s, "STATICFILES_STORAGE", None), "storages": getattr(s, "STORAGES", None),
                  "ssl": s.SECURE_SSL_REDIRECT}, sort_keys=True))
'''


def test_generated_override_changes_only_what_is_needed(tmp_path: Path):
    settings = '''
        import os
        SECRET_KEY = os.environ.get("MY_SECRET")
        DEBUG = True
        ALLOWED_HOSTS = ["example.org"]
        SECURE_SSL_REDIRECT = True
        INSTALLED_APPS = ["app"]
        MIDDLEWARE = ["django.middleware.security.SecurityMiddleware", "django.middleware.csrf.CsrfViewMiddleware",
                      "django.middleware.common.CommonMiddleware"]
        ROOT_URLCONF = "proj.urls"
        DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/var/lib/app.db"},
                     "audit": {"ENGINE": "django.db.backends.postgresql", "NAME": "audit"}}
        CACHES = {"default": {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": "redis://x"},
                  "local": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
        EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
        STATICFILES_STORAGE = "whitenoise.storage.CompressedManifestStaticFilesStorage"
        STORAGES = {"default": {"BACKEND": "x.Storage"},
                    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.ManifestStaticFilesStorage"}}
        lower_case_name = "kept?"
    '''
    root = project(tmp_path / "src", {"proj/urls.py": "urlpatterns = []\n"}, settings=settings)
    app = discover(root)
    work = tmp_path / "work"
    shutil.copytree(root, work)
    materialise(app, work)
    got = json.loads(run_python(work, OVERRIDE_PROBE))
    assert got["hosts"] == ["*"] and got["debug"] is False and got["ssl"] is False
    assert got["mw"] == ["django.middleware.security.SecurityMiddleware", "django.middleware.common.CommonMiddleware"]
    assert got["apps"] == ["app", "pyspector_support.apps.PyspectorSupportConfig"]
    live = work / "tmp" / "pyspector-django-db" / "default.sqlite3"
    assert Path(got["db"]["default"]).resolve() == live.resolve()     # sqlite aliases move under the temp directory
    assert got["db"]["audit"] == "audit"                              # non-sqlite aliases are left alone
    assert got["secret"].startswith("pyspector-verification-dummy")   # env-based and unset -> default
    assert got["caches"]["default"]["BACKEND"].endswith("LocMemCache")
    assert got["caches"]["local"]["BACKEND"].endswith("LocMemCache")
    assert got["email"].endswith("locmem.EmailBackend")
    assert got["static"].endswith("storage.StaticFilesStorage") and "Manifest" not in got["static"]
    assert got["storages"] == {"default": {"BACKEND": "x.Storage"},
                               "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}}
    # a real value from the environment is never replaced
    got = json.loads(run_python(work, OVERRIDE_PROBE, env={"MY_SECRET": "real-value"}))
    assert got["secret"] == "real-value"


def test_override_copies_the_build_time_seed_database(tmp_path: Path):
    root = project(tmp_path / "src", {"proj/urls.py": "urlpatterns = []\n"})
    app = discover(root)
    work = tmp_path / "work"
    shutil.copytree(root, work)
    materialise(app, work)
    seed = work / "pyspector_seed"
    seed.mkdir()
    (seed / "default.sqlite3").write_bytes(b"SEEDED-SCHEMA")
    got = json.loads(run_python(work, OVERRIDE_PROBE))
    live = Path(got["db"]["default"])
    assert live.read_bytes() == b"SEEDED-SCHEMA" and live.parent == work / "tmp" / "pyspector-django-db"
    live.write_bytes(b"changed-at-runtime")
    run_python(work, OVERRIDE_PROBE)
    assert live.read_bytes() == b"changed-at-runtime"                 # an existing live database is never overwritten


def test_build_settings_target_the_seed_directory_and_supply_env_dummies(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))                  # settings import needs PACKAGE_SECRET_KEY
    work = tmp_path / "work"
    shutil.copytree(tmp_path / "cmd_package", work)
    materialise(app, work)
    out = run_python(work, "import pyspector_build_settings as b; print(b.DATABASES['default']['NAME']); "
                           "print(b.ALLOWED_HOSTS)")                   # no env var given: the build settings supply it
    name, hosts = out.strip().splitlines()
    assert name == str(work / "pyspector_seed" / "default.sqlite3") and hosts == "['*']"
    assert (work / "pyspector_seed").is_dir()


def test_mailers_keep_mail_in_memory_without_the_email_backend_django_refuses_beside_them(tmp_path: Path):
    # as an online run's Django 6.1 project configures mail
    settings = SETTINGS + (
        '    MAILERS = {"default": {"BACKEND": "django.core.mail.backends.smtp.EmailBackend",\n'
        '                           "OPTIONS": {"host": "localhost", "port": None, "use_tls": True}}}\n')
    root = project(tmp_path / "src", {"proj/urls.py": "urlpatterns = []\n"}, settings=settings)
    app = discover(root)
    work = tmp_path / "work"
    shutil.copytree(root, work)
    materialise(app, work)
    out = run_python(work, "import json, pyspector_settings as s; "
                           "print(json.dumps([s.MAILERS, hasattr(s, 'EMAIL_BACKEND')]))")
    mailers, has_email_backend = json.loads(out)
    assert mailers == {"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}}
    assert has_email_backend is False


def test_build_settings_migrate_a_server_database_into_the_seed_directory(tmp_path: Path):
    # settings choosing PostgreSQL from the app's environment, as an online run's projects declare it
    settings = SETTINGS.replace(
        'DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "db.sqlite3"}}',
        'import os\n    DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", '
        '"NAME": os.environ.get("POSTGRES_DB", ""), "HOST": os.environ.get("POSTGRES_HOST", "")}, '
        '"files": {"ENGINE": "django.db.backends.sqlite3", "NAME": "files.sqlite3"}}')
    root = project(tmp_path / "src", {"proj/urls.py": "urlpatterns = []\n"}, settings=settings)
    app = discover(root)
    work = tmp_path / "work"
    shutil.copytree(root, work)
    materialise(app, work)
    out = run_python(work, "import json, pyspector_build_settings as b; print(json.dumps(b.DATABASES))",
                     env={"POSTGRES_DB": "rowset", "POSTGRES_HOST": "db"})
    databases = json.loads(out)
    seed = work / "pyspector_seed"
    assert databases["default"] == {"ENGINE": "django.db.backends.sqlite3", "NAME": str(seed / "default.sqlite3")}
    assert databases["files"]["NAME"] == str(seed / "files.sqlite3")


def test_launch_spec_runs_in_the_local_sandbox_with_csrf_disabled(tmp_path: Path, monkeypatch):
    """The generated settings override + build-time migrate + runserver work in the real local sandbox, and a
    POST without CSRF token reaches the view even for ``@csrf_protect`` (the project enables CsrfViewMiddleware)."""
    from pyspector.verify.models import RequestSpec
    from pyspector.verify.sandbox import LocalSandbox

    monkeypatch.setenv("PYSPECTOR_DISPOSABLE", "1")
    root = fixture(tmp_path, "cmd_basic")
    with (root / "shop" / "views.py").open("a", encoding="utf-8") as fh:
        fh.write("\n\nfrom django.views.decorators.csrf import csrf_protect\n\n\n@csrf_protect\ndef protected(request):\n"
                 "    return HttpResponse('protected-ok')\n")
    with (root / "shop" / "urls.py").open("a", encoding="utf-8") as fh:
        fh.write("urlpatterns.append(path('protected/', views.protected))\n")
    app = discover(root)
    assert any("csrf-protect-decorator" in n for n in app.notes)
    work = tmp_path / "work"
    work.mkdir()
    prepared = LocalSandbox(install_deps=False, work_root=str(work)).prepare(root, app.launch)
    try:
        running = prepared.start()
        try:
            ok = running.request(RequestSpec(path="/shop/ping/", query={"host": ["localhost"]}))
            post = running.request(RequestSpec(method="POST", path="/shop/run/", form={"host": ["a"], "count": ["2"]},
                                               headers={"Content-Type": "application/x-www-form-urlencoded"}))
            guarded = running.request(RequestSpec(method="POST", path="/shop/protected/", form={"x": ["1"]},
                                                  headers={"Content-Type": "application/x-www-form-urlencoded"}))
            missing = running.request(RequestSpec(path="/shop/nope/"))
        finally:
            running.stop()
    finally:
        prepared.cleanup()
    assert (ok.status, ok.body) == (200, b"pinged")
    assert (post.status, post.body) == (200, b"ran")                  # no CSRF token needed
    assert (guarded.status, guarded.body) == (200, b"protected-ok")   # @csrf_protect neutralised too
    assert missing.status == 404 and b"DEBUG = True" not in missing.body     # DEBUG forced off, no debug page
    assert not (root / "pyspector_settings.py").exists()


# --------------------------------------------------------------------------------------------
# static-only guarantee and robustness
# --------------------------------------------------------------------------------------------

def test_discovery_never_executes_repository_code(tmp_path: Path):
    root = fixture(tmp_path, "side_effect")
    marker = root / "executed.marker"
    assert not marker.exists()
    # control: the fixture really has the side effect when executed
    subprocess.run([sys.executable, "-c", "import runpy; runpy.run_path('manage.py')"], cwd=str(root), check=True,
                   env={**os.environ, "PYTHONPATH": ""})
    assert marker.exists()
    marker.unlink()
    app = discover(root)
    assert [r.path for r in app.routes] == ["/"]
    assert not marker.exists(), "discovery executed repository code"
    for name in ("proj.settings", "proj.urls", "web.views", "manage"):
        assert name not in sys.modules


def test_hostile_project_files_are_only_parsed(tmp_path: Path):
    proof = tmp_path / "PWNED"
    root = tmp_path / "hostile"
    payload = 'open(%r, "w").write("x")\n' % str(proof)
    write(root, "requirements.txt", "django\n-r more.txt\n")
    write(root, "more.txt", "requests\n")
    write(root, "setup.py", 'from setuptools import setup\n' + payload + 'setup(name="x", install_requires=["django"])\n')
    write(root, "gunicorn.conf.py", payload + 'bind = "0.0.0.0:1"\n')
    write(root, "sitecustomize.py", payload)
    write(root, "conftest.py", payload)
    write(root, "evil.py", payload)
    write(root, "manage.py", payload + MANAGE.replace("proj.settings", "hostile_settings"))
    write(root, "hostile_settings.py", payload + SETTINGS.replace("proj.urls", "hostile_urls"))
    write(root, "hostile_urls.py", payload + "import evil\nfrom django.urls import path\nimport hostile_views\n"
                                              "urlpatterns = [path('x/', hostile_views.v)]\n")
    write(root, "hostile_views.py", payload + "from django.http import HttpResponse\n\n\ndef v(request):\n    return HttpResponse('x')\n")
    write(root, "Makefile", "run:\n\tpython manage.py runserver\n\ttouch %s\n" % proof)
    app = discover(root)
    assert [r.path for r in app.routes] == ["/x/"]
    assert not proof.exists()


def test_syntax_errors_and_odd_files_do_not_break_discovery(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('ok/', views.f)]\n",
        "app/views.py": "from django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
        "app/broken.py": "def (:\n",
        "app/binary.py": "\x00\x01\x02 not python",
    })
    (root / "app" / "latin.py").write_bytes("# caf\xe9\nx = 1\n".encode("latin-1"))
    assert [r.path for r in discover(root).routes] == ["/ok/"]
    # broken urlconf: no routes, still a launch plan
    root = project(tmp_path / "b", {"proj/urls.py": "from django.urls import path\nurlpatterns = [path(\n"})
    app = discover(root)
    assert app.routes == [] and app.launch.command


def test_import_cycles_and_reexports_terminate(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app.exports import f\nurlpatterns = [path('x/', f)]\n",
        "app/exports.py": "from app.views import f\nfrom app.views import *\n",
        "app/views.py": "from app.exports import f as g\nfrom django.http import HttpResponse\n\n\ndef f(request):\n    return HttpResponse('x')\n",
        "app/a.py": "from app.b import *\n",
        "app/b.py": "from app.a import *\n",
    })
    assert table(discover(root)) == [("GET", "/x/", "f", "app/views.py")]


def test_discovery_is_deterministic(tmp_path: Path):
    root = fixture(tmp_path, "cmd_package")
    first = discover(root).to_dict()
    second = discover(root).to_dict()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_deeply_nested_expressions_degrade_instead_of_crashing(tmp_path: Path):
    nested = "[" * 400 + "]" * 400
    root = project(tmp_path, {"proj/urls.py": "urlpatterns = %s\n" % nested})
    app = discover(root)
    assert app.routes == [] and app.launch.command


def test_app_model_round_trips_to_plain_data(tmp_path: Path):
    app = discover(fixture(tmp_path, "cmd_package"))
    data = app.to_dict()
    json.dumps(data)                                                   # JSON-serialisable
    assert data["framework"] == "django" and len(data["routes"]) == len(app.routes)


def test_authentication_classes_alone_do_not_make_a_view_private(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from django.urls import path
            from app import views as v
            urlpatterns = [path("a/", v.OnlyAuthn.as_view()), path("b/", v.Both.as_view())]
        ''',
        "app/views.py": '''
            from rest_framework import authentication, permissions
            from rest_framework.response import Response
            from rest_framework.views import APIView

            class OnlyAuthn(APIView):
                authentication_classes = [authentication.TokenAuthentication]

                def get(self, request):
                    return Response("x")

            class Both(APIView):
                authentication_classes = [authentication.TokenAuthentication]
                permission_classes = [permissions.IsAuthenticated]

                def get(self, request):
                    return Response("x")
        ''',
    })
    got = auth_of(discover(root))
    assert got["/a/"] == (False, ["authentication_classes=[TokenAuthentication]"])
    assert got["/b/"] == (True, ["permission_classes=[IsAuthenticated]",
                                 "authentication_classes=[TokenAuthentication]"])


def test_odd_constructs_never_raise(tmp_path: Path):
    root = project(tmp_path, {
        "proj/urls.py": '''
            from typing import Generic, TypeVar
            from django.urls import include, path, re_path
            from rest_framework.routers import DefaultRouter
            from app import views
            from app.missing import nothing

            router = DefaultRouter()
            router.register("lonely")
            router.register(views.NotAString, views.V)
            args = []
            urlpatterns = [
                path(), path("a/"), path("b/", include()), re_path(), path("c/", 5), path(*args), path("d/", views.missing),
                *undefined, path("e/", views.V.as_view), path("f/", nothing), path(views.Weird, views.f),
                path("g/", include([])), path("h/", include(("x",))), path("i/", include(router.urls)),
                path("j/", views.G.as_view()), path("k/", views.f, kwargs=object()), path("l/", (lambda: 1)()),
                [path("nested/", views.f)],
            ] + [x for x in range(3)]
        ''',
        "app/views.py": '''
            from typing import Generic, TypeVar
            from django.http import HttpResponse
            from django.views import View
            T = TypeVar("T")
            Weird = None

            def f(*args, **kwargs):
                return HttpResponse("x")

            class V(View):
                get = None

            class G(Generic[T], View):
                def get(*args):
                    return HttpResponse("x")

                def post(self):
                    return HttpResponse("x")

            class NotAString:
                pass
        ''',
    })
    app = discover(root)
    assert table(app) == [("GET", "/j/", "G.get", "app/views.py"), ("POST", "/j/", "G.post", "app/views.py"),
                          ("GET", "/k/", "f", "app/views.py"), ("GET", "/nested/", "f", "app/views.py")]
    assert any(n.startswith("non-constant-route") for n in app.notes)          # what is not understood is noted
    json.dumps(app.to_dict())
    app.launch.validate()


def test_project_in_a_subdirectory_with_requirements_at_the_repository_root(tmp_path: Path):
    shutil.copytree(FIXTURES / "cmd_basic", tmp_path / "server")
    (tmp_path / "server" / "requirements.txt").rename(tmp_path / "requirements.txt")
    write(tmp_path, "README.md", "docs\n")
    detections = ADAPTER.detect_all(tmp_path)
    assert detections[0].app_dir == "server" and detections[0].confidence >= 0.9
    app = ADAPTER.discover(tmp_path, detections[0])
    assert app.app_dir == "server" and app.launch.workdir == "server"
    assert app.launch.requirements_files == ["requirements.txt"]
    assert app.launch.command == ["python", "manage.py", "runserver", "--noreload", "0.0.0.0:{port}"]
    assert sorted(app.launch.extra_files) == [
        "server/pyspector_build_settings.py", "server/pyspector_settings.py",
        "server/pyspector_support/__init__.py", "server/pyspector_support/apps.py"]
    assert [r.file for r in app.routes][1] == "server/shop/views.py"
    assert app.routes[1].module == "shop.views"
    assert '_importlib.import_module("mysite.settings")' in app.launch.extra_files["server/pyspector_settings.py"]
    app.launch.validate()
