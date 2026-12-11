"""The repository-level benchmark: bundled fixture applications with labels, shapes and a train/holdout split.

Purpose
    The experiment harness (:mod:`pyspector.evolve.experiment`) measures recipes on *repositories*.  This
    module owns the repository set: which bundled fixture applications (``tests/fixtures/apps/<framework>/
    <name>``) take part, what is expected of each (positive or negative, how many static candidates, verified
    exploits and proven fixes), the structural *shape* of each repository, and the partition of the set into
    ``train`` (recipes may be derived from these) and ``holdout`` (recipes are only ever measured on these).

    The committed manifest is ``corpus/regressions/benchmark.json`` at the repository root (not packaged).
    It is *generated* from the catalog in this module (:func:`build_benchmark`, ``python -m
    pyspector.evolve.benchmark --write``) so the data and the code that explains it cannot drift; a unit
    test regenerates it and compares.

Invariants
    * **The split is by repository**, using :func:`pyspector.evolve.regressions.partition_of` (a salted hash of
      the repository id), never by finding or by hand.  The salt (``seed``) is chosen by :func:`choose_seed`
      from *structural* criteria only (every framework and every recipe-addressable shape appears on the
      train side at least twice, the holdout has enough positive and negative repositories) and never from
      measured outcomes, so the split cannot be tuned towards a result.
    * Positive AND negative repositories are first class: a negative repository (safe variant, unreachable
      sink, sanitised flow ...) expects zero verified exploits and zero proven fixes; anything the harness
      verifies there is a false-positive publication.
    * The manifest embeds a :class:`~pyspector.evolve.regressions.RegressionManifest` (one case per
      repository, schema-validated, vocabulary tokens only) so the train/holdout/leakage tooling of
      :mod:`pyspector.evolve.regressions` applies unchanged; ``derived_from`` lives there.
    * The manifest is data about **public fixtures**: fixture names and expectations are not private run
      data.  It never contains payloads, canaries, responses or anything produced by a run.
    * The benchmark is manifest driven: an entry whose adapter or family verifier is not registered (yet)
      is skipped *and the skip is recorded* (:meth:`Benchmark.runnable`), never silently dropped.
    * Fixtures are copied to a fresh temporary directory for every run (:meth:`Benchmark.materialize`) and
      a fixed, documented normalisation is applied (``ping`` -> ``echo``: every sandbox has ``echo``), so
      all configurations see byte-identical checkouts.

Python 3.9 compatible.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from pyspector.evolve import operator_ids as ids
from pyspector.evolve import regressions

BENCHMARK_SCHEMA_VERSION = 1
BENCHMARK_KIND = "repository-benchmark"
BENCHMARK_FILE = "benchmark.json"
FRAMEWORKS = ("flask", "fastapi", "django", "aiohttp")
LABELS = ("positive", "negative")
PARTITIONS = ("train", "holdout")
#: Design intent of a repository (metadata only - never consulted when measuring): ``exploit`` - the native
#: strategies have no way to reach the sink (a transport they do not model); ``fix`` - the native operators
#: refuse under their automatic parameters; ``""`` - the native pipeline already handles it (a *control* the
#: recipes must not regress).
LIFT_KINDS = ("", "exploit", "fix")
#: The fixture revision recorded in the regression manifest (fixtures are versioned with the repository).
FIXTURE_REVISION = "fixture-v1"
DEFAULT_ATTEMPT_BUDGET = 2
DEFAULT_FIX_BUDGET = 2
DEFAULT_HOLDOUT_PERCENT = 40

_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+){0,7}$")
_SHAPE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_FIXTURE_RE = re.compile(r"^(flask|fastapi|django|aiohttp)/[a-z0-9][a-z0-9_]{0,47}$")

#: Commands of the fixtures that are not present in every sandbox are replaced by ones that are.
_COMMAND_SWAPS = (
    ('"ping -c 1 " +', '"echo " +'),
    ('"ping -c 1 "', '"echo "'),
    ('["ping", "-c", "1", host]', '["echo", host]'),
)

__all__ = [
    "BenchmarkError", "Expected", "RepoSpec", "Benchmark", "SkippedRepo", "CATALOG", "build_benchmark",
    "choose_seed", "split_problems", "LIFT_KINDS", "facts_of_files", "generated_files", "GENERATED_SHAPES", "default_benchmark_path", "fixtures_root", "load_benchmark", "save_benchmark",
    "validate_document", "adapter_registered", "verifier_registered", "main",
]


class BenchmarkError(ValueError):
    """The benchmark manifest or catalog is invalid."""


# --------------------------------------------------------------------------------------------
# data model
# --------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Expected:
    """What the benchmark expects of one repository (counts over the repository's findings of ``family``).

    ``static_candidates`` - findings the scanner is expected to emit (recall denominator);
    ``verified`` - how many of them a deterministic, causal proof can verify (0 for negative repositories);
    ``fix_proven`` - how many of the verified ones have a fix that passes the whole proof sandwich."""

    static_candidates: int = 0
    verified: int = 0
    fix_proven: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {"static_candidates": self.static_candidates, "verified": self.verified, "fix_proven": self.fix_proven}


@dataclass
class RepoSpec:
    """One benchmark repository (a bundled fixture application)."""

    id: str
    fixture: str                     # "<framework>/<name>" below tests/fixtures/apps
    framework: str
    family: str                      # primary vulnerability class (a recipe class)
    shape: str                       # structural shape token (independent-repository-shape accounting)
    label: str                       # positive | negative
    expected: Expected
    entry_shape: Optional[str] = None
    flow_shape: Optional[str] = None
    source_kind: Optional[str] = None
    lift: str = ""                   # design intent, see LIFT_KINDS
    partition: str = "train"
    repository_token: str = ""
    notes: str = ""

    @property
    def positive(self) -> bool:
        return self.label == "positive"

    @property
    def group(self) -> str:
        """Recipe-addressable group: the class and the way the attacker value enters (a recipe is derived from
        and applies to such a group; independent evidence needs several repositories of one group)."""
        return "%s/%s" % (self.family, self.source_kind or "-")

    @property
    def adapter(self) -> str:
        return self.framework

    @property
    def verifier(self) -> str:
        return family_verifier(self.family)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id, "fixture": self.fixture, "framework": self.framework, "family": self.family,
            "shape": self.shape, "label": self.label, "expected": self.expected.to_dict(),
            "partition": self.partition, "repository_token": self.repository_token,
        }
        for name in ("entry_shape", "flow_shape", "source_kind"):
            value = getattr(self, name)
            if value is not None:
                out[name] = value
        if self.lift:
            out["lift"] = self.lift
        if self.notes:
            out["notes"] = self.notes
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RepoSpec":
        exp = data.get("expected") if isinstance(data.get("expected"), Mapping) else {}
        return cls(
            id=str(data.get("id", "")), fixture=str(data.get("fixture", "")), framework=str(data.get("framework", "")),
            family=str(data.get("family", "")), shape=str(data.get("shape", "")), label=str(data.get("label", "")),
            expected=Expected(int(exp.get("static_candidates", 0)), int(exp.get("verified", 0)),
                              int(exp.get("fix_proven", 0))),
            entry_shape=data.get("entry_shape"), flow_shape=data.get("flow_shape"), source_kind=data.get("source_kind"),
            lift=str(data.get("lift", "")), partition=str(data.get("partition", "train")), repository_token=str(data.get("repository_token", "")),
            notes=str(data.get("notes", "")))


@dataclass(frozen=True)
class SkippedRepo:
    """A manifest entry that cannot run in this build (recorded, never silent)."""

    repo_id: str
    reason: str

    def to_dict(self) -> Dict[str, str]:
        return {"repo_id": self.repo_id, "reason": self.reason}


def family_verifier(family: str) -> str:
    """The verifier id the rule catalog assigns to ``family`` (the module name under ``verify/families``)."""
    from pyspector.findings.catalog import FAMILY_VERIFIERS

    return FAMILY_VERIFIERS.get(family, family)


def adapter_registered(framework: str) -> bool:
    try:
        from pyspector.verify.adapters import get_adapter

        return get_adapter(framework) is not None
    except Exception:  # noqa: BLE001
        return False


def verifier_registered(family: str) -> bool:
    try:
        from pyspector.verify.families.base import all_verifiers

        return any(family in v.families or v.id == family_verifier(family) for v in all_verifiers())
    except Exception:  # noqa: BLE001
        return False


# --------------------------------------------------------------------------------------------
# locations
# --------------------------------------------------------------------------------------------

def repository_root() -> Optional[Path]:
    """The source checkout root (the directory holding ``corpus/regressions`` and ``tests/fixtures``), or
    ``None`` when running from an installed/frozen build."""
    override = os.environ.get("PYSPECTOR_REPO_ROOT")
    if override:       # a non-editable install (CI release gates) names its checkout explicitly
        candidate = Path(override).resolve()
        if (candidate / "corpus" / "regressions").is_dir() and (candidate / "tests" / "fixtures" / "apps").is_dir():
            return candidate
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "corpus" / "regressions").is_dir() and (parent / "tests" / "fixtures" / "apps").is_dir():
            return parent
    return None


def default_benchmark_path() -> Path:
    root = repository_root()
    base = root if root is not None else Path(__file__).resolve().parents[3]
    return base / "corpus" / "regressions" / BENCHMARK_FILE


def fixtures_root() -> Path:
    root = repository_root()
    base = root if root is not None else Path(__file__).resolve().parents[3]
    return base / "tests" / "fixtures" / "apps"


# --------------------------------------------------------------------------------------------
# generated shape repositories
# --------------------------------------------------------------------------------------------
#
# The bundled fixture applications are written to exercise adapters, verifiers and fix operators; the native
# planner already reaches nearly all of their routes on the first attempt, so they cannot show what a recipe
# adds.  The benchmark therefore also contains small, *generated* applications whose request value travels in
# a transport the native planner has no strategy for: **base64-encoded parameters** (decoded by the handler
# before they reach the sink - webhook payloads, job tokens, opaque ids).  Only the ``encode-as-base64``
# exploit operator can reach them, and they come in every supported framework, in several layouts (single
# file, package/factory) and with a safe counterpart (the decoded value is shell-quoted) so a recipe that
# "succeeds" there is a false positive.  Generation is deterministic (fixed text, no randomness) and
# materialised into a temporary directory exactly like a bundled fixture.

GENERATED_PREFIX = "gen_"


def _doc(text: str) -> str:
    return '"""Benchmark shape fixture: %s"""\n' % text


def _flask_files(layout: str, transport: str, safe: bool) -> Dict[str, str]:
    sink = 'os.system("echo job " + shlex.quote(job))' if safe else 'os.system("echo job " + job)'
    imports = "import base64\nimport os\n" + ("import shlex\n" if safe else "") + "\n"
    if transport == "json":
        read = '    data = request.get_json()\n    token = data["job"]\n    job = base64.b64decode(token).decode("utf-8")\n'
        methods = ', methods=["POST"]'
    else:
        read = '    token = request.args.get("job", "")\n    job = base64.b64decode(token).decode("utf-8")\n'
        methods = ""
    if layout == "single":
        text = (_doc("the request value is base64-encoded before it reaches the shell (%s)" % transport) + imports +
                "from flask import Flask, jsonify, request\n\napp = Flask(__name__)\n\n\n"
                '@app.route("/run"%s)\ndef run():\n%s    %s\n    return jsonify(ok=True)\n' % (methods, read, sink))
        return {"app.py": text, "requirements.txt": "flask\n"}
    if layout == "blueprint":
        text = (_doc("blueprint registered in the same module (%s)" % transport) + imports +
                "from flask import Blueprint, Flask, jsonify, request\n\nbp = Blueprint(\"jobs\", __name__, url_prefix=\"/jobs\")\n\n\n"
                '@bp.route("/run"%s)\ndef run():\n%s    %s\n    return jsonify(ok=True)\n\n\n'
                "app = Flask(__name__)\napp.register_blueprint(bp)\n" % (methods, read, sink))
        return {"app.py": text, "requirements.txt": "flask\n"}
    return {
        "wsgi.py": "from shop import create_app\n\napp = create_app()\n",
        "requirements.txt": "flask\n",
        "shop/__init__.py": _doc("application factory with a blueprint (base64 transport)") +
        "from flask import Flask\n\n\ndef create_app():\n    app = Flask(__name__)\n    app.config[\"SECRET_KEY\"] = \"dev\"\n\n"
        "    from .routes import bp\n\n    app.register_blueprint(bp)\n    return app\n",
        "shop/routes.py": imports + "from flask import Blueprint, jsonify, request\n\nbp = Blueprint(\"routes\", __name__)\n\n\n"
        '@bp.route("/healthz")\ndef healthz():\n    return "ok"\n\n\n'
        '@bp.route("/jobs/run"%s)\ndef run():\n%s    %s\n    return jsonify(ok=True)\n' % (methods, read, sink),
    }


def _fastapi_files(layout: str, transport: str, safe: bool) -> Dict[str, str]:
    sink = 'os.system("echo job " + shlex.quote(job))' if safe else 'os.system("echo job " + job)'
    imports = "import base64\nimport os\n" + ("import shlex\n" if safe else "") + "\n"
    if transport == "json":
        model = "\n\nclass Job(BaseModel):\n    job: str\n"
        sig = '@router.post("/run")\ndef run(body: Job):\n    job = base64.b64decode(body.job).decode("utf-8")\n'
        extra = "from pydantic import BaseModel\n"
    else:
        model = ""
        sig = '@router.get("/run")\ndef run(job: str):\n    job = base64.b64decode(job).decode("utf-8")\n'
        extra = ""
    if layout == "single":
        body = sig.replace("@router.", "@app.")
        text = (_doc("the request value is base64-encoded before it reaches the shell (%s)" % transport) + imports +
                "from fastapi import FastAPI\n" + extra + "\napp = FastAPI()\n" + model + "\n\n" + body +
                "    %s\n    return {\"ok\": True}\n" % sink)
        return {"main.py": text, "requirements.txt": "fastapi\nuvicorn\n"}
    if layout == "router":
        text = (_doc("router included in the same module (%s)" % transport) + imports +
                "from fastapi import APIRouter, FastAPI\n" + extra + "\nrouter = APIRouter(prefix=\"/svc\")\n" + model + "\n\n" + sig +
                "    %s\n    return {\"ok\": True}\n\n\napp = FastAPI()\napp.include_router(router, prefix=\"/v2\")\n" % sink)
        return {"main.py": text, "requirements.txt": "fastapi\nuvicorn\n"}
    return {
        "Procfile": "web: uvicorn --factory service.factory:create_app --host 0.0.0.0 --port $PORT\n",
        "requirements.txt": "fastapi\nuvicorn\n",
        "service/__init__.py": "",
        "service/factory.py": _doc("application factory (base64 transport)") +
        "from fastapi import FastAPI\n\nfrom .routes import register_routes\n\n\ndef create_app() -> FastAPI:\n"
        "    application = FastAPI()\n    register_routes(application)\n    return application\n",
        "service/routes.py": imports + "from fastapi import APIRouter, FastAPI\n" + extra + model +
        "\n\ndef register_routes(app: FastAPI) -> None:\n    router = APIRouter(prefix=\"/svc\")\n\n" +
        "\n".join("    " + line if line else line for line in (sig + "    %s\n    return {\"ok\": True}\n" % sink).splitlines()) +
        "\n\n    app.include_router(router, prefix=\"/v2\")\n",
    }


def _aiohttp_files(layout: str, transport: str, safe: bool) -> Dict[str, str]:
    sink = 'os.system("echo job " + shlex.quote(job))' if safe else 'os.system("echo job " + job)'
    imports = "import base64\nimport os\n" + ("import shlex\n" if safe else "") + "\n"
    if transport == "json":
        route = ('@routes.post("/run")\nasync def run(request):\n    payload = await request.json()\n'
                 '    job = base64.b64decode(payload["job"]).decode("utf-8")\n')
    else:
        route = ('@routes.get("/run")\nasync def run(request):\n'
                 '    job = base64.b64decode(request.query.get("job", "")).decode("utf-8")\n')
    tail = '    %s\n    return web.json_response({"ok": True})\n' % sink
    if layout == "single":
        text = (_doc("the request value is base64-encoded before it reaches the shell (%s)" % transport) + imports +
                "from aiohttp import web\n\nroutes = web.RouteTableDef()\n\n\n" + route + tail +
                "\n\napp = web.Application()\napp.add_routes(routes)\n\n\nif __name__ == \"__main__\":\n"
                "    web.run_app(app, port=8080)\n")
        return {"app.py": text, "requirements.txt": "aiohttp\n"}
    if layout == "subapp":
        text = (_doc("sub-application mounted in the same module (%s)" % transport) + imports +
                "from aiohttp import web\n\nroutes = web.RouteTableDef()\n\n\n" + route + tail +
                "\n\napi = web.Application()\napi.add_routes(routes)\napp = web.Application()\napp.add_subapp(\"/api/\", api)\n\n\n"
                "if __name__ == \"__main__\":\n    web.run_app(app, port=8080)\n")
        return {"app.py": text, "requirements.txt": "aiohttp\n"}
    return {
        "main.py": "from aiohttp import web\n\nfrom shop import create_app\n\nif __name__ == \"__main__\":\n"
                   "    web.run_app(create_app(), port=8082)\n",
        "requirements.txt": "aiohttp\n",
        "shop/__init__.py": "from .app import create_app\n\n__all__ = [\"create_app\"]\n",
        "shop/app.py": _doc("application factory (base64 transport)") +
        "from aiohttp import web\n\nfrom .views import routes\n\n\ndef create_app() -> web.Application:\n"
        "    app = web.Application()\n    app.add_routes(routes)\n    return app\n",
        "shop/views.py": imports + "from aiohttp import web\n\nroutes = web.RouteTableDef()\n\n\n" + route + tail,
    }


def _django_files(layout: str, transport: str, safe: bool) -> Dict[str, str]:
    sink = 'os.system("echo job " + shlex.quote(job))' if safe else 'os.system("echo job " + job)'
    imports = "import base64\nimport os\n" + ("import shlex\n" if safe else "")
    view = ('def run(request):\n    token = request.GET.get("job", "")\n    job = base64.b64decode(token).decode("utf-8")\n'
            '    %s\n    return HttpResponse("ran")\n' % sink)
    if layout == "single":
        text = (_doc("the request value is base64-encoded before it reaches the shell") + imports + "import sys\n\n"
                "from django.conf import settings\n\nsettings.configure(\n    DEBUG=False,\n"
                "    SECRET_KEY=\"fixture-single-file-key\",\n    ROOT_URLCONF=__name__,\n    ALLOWED_HOSTS=[],\n"
                "    MIDDLEWARE=[\"django.middleware.common.CommonMiddleware\"],\n)\n\n"
                "from django.http import HttpResponse  # noqa: E402\nfrom django.urls import path  # noqa: E402\n\n\n"
                "def health(request):\n    return HttpResponse(\"ok\")\n\n\n" + view +
                "\n\nurlpatterns = [\n    path(\"health/\", health),\n    path(\"run/\", run),\n]\n\n"
                "if __name__ == \"__main__\":\n    from django.core.management import execute_from_command_line\n\n"
                "    execute_from_command_line(sys.argv)\n")
        return {"app.py": text, "requirements.txt": "Django>=4.2\n"}
    return {
        "requirements.txt": "Django>=4.2\n",
        "manage.py": "#!/usr/bin/env python\nimport os\nimport sys\n\n\ndef main():\n"
                     "    os.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")\n"
                     "    from django.core.management import execute_from_command_line\n\n"
                     "    execute_from_command_line(sys.argv)\n\n\nif __name__ == \"__main__\":\n    main()\n",
        "mysite/__init__.py": "",
        "mysite/settings.py": "import os\nfrom pathlib import Path\n\nBASE_DIR = Path(__file__).resolve().parent.parent\n\n"
        "SECRET_KEY = os.environ.get(\"DJANGO_SECRET_KEY\", \"fixture-insecure-key\")\nDEBUG = True\nALLOWED_HOSTS = []\n\n"
        "INSTALLED_APPS = [\n    \"django.contrib.contenttypes\",\n    \"django.contrib.auth\",\n    \"shop\",\n]\n\n"
        "MIDDLEWARE = [\n    \"django.middleware.security.SecurityMiddleware\",\n    \"django.middleware.common.CommonMiddleware\",\n]\n\n"
        "ROOT_URLCONF = \"mysite.urls\"\nWSGI_APPLICATION = \"mysite.wsgi.application\"\n\n"
        "DATABASES = {\n    \"default\": {\n        \"ENGINE\": \"django.db.backends.sqlite3\",\n"
        "        \"NAME\": BASE_DIR / \"db.sqlite3\",\n    }\n}\n\nUSE_TZ = True\nDEFAULT_AUTO_FIELD = \"django.db.models.AutoField\"\n",
        "mysite/urls.py": "from django.urls import include, path\n\nurlpatterns = [\n    path(\"shop/\", include(\"shop.urls\")),\n]\n",
        "mysite/wsgi.py": "import os\n\nfrom django.core.wsgi import get_wsgi_application\n\n"
                          "os.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")\napplication = get_wsgi_application()\n",
        "shop/__init__.py": "",
        "shop/urls.py": "from django.urls import path\n\nfrom . import views\n\nurlpatterns = [\n"
                        "    path(\"health/\", views.health, name=\"health\"),\n    path(\"run/\", views.run, name=\"run\"),\n]\n",
        "shop/views.py": imports + "\nfrom django.http import HttpResponse\n\n\ndef health(request):\n"
                         "    return HttpResponse(\"ok\")\n\n\n" + view,
    }


def _data_app(framework: str, kind: str, safe: bool) -> Dict[str, str]:
    """Single-file application of the ``eval`` / ``attr`` fix-shape repositories (one vulnerable handler)."""
    if kind == "eval":
        what = "the request value is evaluated with eval() and shown (no fallback, no numeric wrapper)"
        guard = "    if not n.isdigit():\n        n = \"0\"\n" if safe else ""
        if framework == "flask":
            body = ('from flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route("/health")\ndef health():\n'
                    '    return "ok"\n\n\n@app.route("/value")\ndef value():\n    n = request.args["n"]\n' + guard +
                    '    return "value: %s" % (eval(n),)\n')
            return {"app.py": _doc(what) + body, "requirements.txt": "flask\n"}
        if framework == "fastapi":
            body = ('from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get("/health")\ndef health():\n    return {"ok": True}\n\n\n'
                    '@app.get("/value")\ndef value(n: str):\n' + guard + '    return {"value": str(eval(n))}\n')
            return {"main.py": _doc(what) + body, "requirements.txt": "fastapi\nuvicorn\n"}
        if framework == "aiohttp":
            body = ('from aiohttp import web\n\nroutes = web.RouteTableDef()\n\n\n@routes.get("/health")\nasync def health(request):\n'
                    '    return web.Response(text="ok")\n\n\n@routes.get("/value")\nasync def value(request):\n'
                    '    n = request.query["n"]\n' + guard + '    return web.Response(text="value: %s" % (eval(n),))\n\n\n'
                    'app = web.Application()\napp.add_routes(routes)\n\n\nif __name__ == "__main__":\n    web.run_app(app, port=8080)\n')
            return {"app.py": _doc(what) + body, "requirements.txt": "aiohttp\n"}
        body = ('def health(request):\n    return HttpResponse("ok")\n\n\ndef value(request):\n    n = request.GET["n"]\n' + guard +
                '    return HttpResponse("value: %s" % (eval(n),))\n')
        return {"app.py": _doc(what) + _django_single(body, (("health/", "health"), ("value/", "value"))),
                "requirements.txt": "Django>=4.2\n"}
    what = "the request chooses which attribute of a namespace built from request data is read"
    allow = ('ALLOWED = ("title", "body")\n\n\n' if safe else "")
    pick = ("    if field not in ALLOWED:\n        field = \"title\"\n" if safe else "")
    ns = {"flask": "ns = SimpleNamespace(**{k: v for k, v in request.args.items()})",
          "fastapi": "ns = SimpleNamespace(**dict(request.query_params))",
          "aiohttp": "ns = SimpleNamespace(**dict(request.query))",
          "django": "ns = SimpleNamespace(**{k: v for k, v in request.GET.items()})"}[framework]
    if framework == "flask":
        body = ('from types import SimpleNamespace\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n' + allow +
                '\n@app.route("/health")\ndef health():\n    return "ok"\n\n\n@app.route("/lookup")\ndef lookup():\n    ' + ns +
                '\n    field = request.args.get("field", "title")\n' + pick + '    return "value: %s" % getattr(ns, field, "n/a")\n')
        return {"app.py": _doc(what) + body, "requirements.txt": "flask\n"}
    if framework == "fastapi":
        body = ('from types import SimpleNamespace\n\nfrom fastapi import FastAPI, Request\n\napp = FastAPI()\n' + allow +
                '\n@app.get("/health")\ndef health():\n    return {"ok": True}\n\n\n@app.get("/lookup")\ndef lookup(request: Request, field: str = "title"):\n    ' + ns +
                '\n' + pick + '    return {"value": str(getattr(ns, field, "n/a"))}\n')
        return {"main.py": _doc(what) + body, "requirements.txt": "fastapi\nuvicorn\n"}
    if framework == "aiohttp":
        body = ('from types import SimpleNamespace\n\nfrom aiohttp import web\n\nroutes = web.RouteTableDef()\n' + allow +
                '\n@routes.get("/health")\nasync def health(request):\n    return web.Response(text="ok")\n\n\n@routes.get("/lookup")\n'
                'async def lookup(request):\n    ' + ns + '\n    field = request.query.get("field", "title")\n' + pick +
                '    return web.Response(text="value: %s" % getattr(ns, field, "n/a"))\n\n\napp = web.Application()\n'
                'app.add_routes(routes)\n\n\nif __name__ == "__main__":\n    web.run_app(app, port=8080)\n')
        return {"app.py": _doc(what) + body, "requirements.txt": "aiohttp\n"}
    body = ('def health(request):\n    return HttpResponse("ok")\n\n\ndef lookup(request):\n    ' + ns +
            '\n    field = request.GET.get("field", "title")\n' + pick + '    return HttpResponse("value: %s" % getattr(ns, field, "n/a"))\n')
    return {"app.py": _doc(what) + _django_single(body, (("health/", "health"), ("lookup/", "lookup")),
                                                     "from types import SimpleNamespace\n", allow),
            "requirements.txt": "Django>=4.2\n"}


def _django_single(views: str, routes: Sequence[Tuple[str, str]], imports: str = "", top: str = "") -> str:
    """A single-file Django project around ``views`` (settings block, ``urlpatterns`` for ``routes``)."""
    return (imports + "import sys\n\nfrom django.conf import settings\n\nsettings.configure(\n    DEBUG=False,\n"
            "    SECRET_KEY=\"fixture-single-file-key\",\n    ROOT_URLCONF=__name__,\n    ALLOWED_HOSTS=[],\n"
            "    MIDDLEWARE=[\"django.middleware.common.CommonMiddleware\"],\n)\n\n"
            "from django.http import HttpResponse  # noqa: E402\nfrom django.urls import path  # noqa: E402\n\n" +
            (top + "\n" if top else "") + views + "\n\nurlpatterns = [\n" +
            "".join("    path(\"%s\", %s),\n" % (p, v) for p, v in routes) + "]\n\n"
            "if __name__ == \"__main__\":\n    from django.core.management import execute_from_command_line\n\n"
            "    execute_from_command_line(sys.argv)\n")


_FRAMEWORK_GENERATORS = {"flask": _flask_files, "fastapi": _fastapi_files, "aiohttp": _aiohttp_files, "django": _django_files}

#: ``name -> (kind, layout, transport, safe)`` of every generated repository (the directory name is
#: ``gen_<name>``).  ``b64`` repositories decode a base64 request value before a shell sink (exploit-recipe
#: shapes), ``eval`` repositories evaluate a request value that no usage evidence classifies as data and ``attr``
#: repositories read an attribute of a namespace chosen by the request (fix-recipe shapes: the native operators
#: refuse them under their automatic parameters).
GENERATED_SHAPES: Dict[str, Tuple[str, str, str, bool]] = {
    "b64_query": ("b64", "single", "query", False),
    "b64_package": ("b64", "package", "query", False),
    "b64_nested": ("b64", "nested", "query", False),
    "b64_json": ("b64", "single", "json", False),
    "b64_query_safe": ("b64", "single", "query", True),
    "b64_package_safe": ("b64", "package", "query", True),
    "eval_data": ("eval", "single", "query", False),
    "eval_checked": ("eval", "single", "query", True),
    "attr_ns": ("attr", "single", "query", False),
    "attr_ns_safe": ("attr", "single", "query", True),
}


def generated_files(fixture: str) -> Optional[Dict[str, str]]:
    """The files of a generated repository (``<framework>/gen_<shape>``), or ``None`` when ``fixture`` is not one."""
    framework, _, name = fixture.partition("/")
    if not name.startswith(GENERATED_PREFIX) or framework not in _FRAMEWORK_GENERATORS:
        return None
    shape = GENERATED_SHAPES.get(name[len(GENERATED_PREFIX):])
    if shape is None:
        return None
    kind, layout, transport, safe = shape
    if kind in ("eval", "attr"):
        return _data_app(framework, kind, safe)
    if layout == "nested":
        layout = {"flask": "blueprint", "fastapi": "router", "aiohttp": "subapp"}.get(framework, "")
        if not layout:
            return None
    if framework == "django" and transport == "json":
        return None
    return _FRAMEWORK_GENERATORS[framework](layout, transport, safe)


def facts_of_files(files: Mapping[str, str]) -> Dict[str, Any]:
    """Structural facts of a repository from its source text (only vocabulary-like booleans/tokens)."""
    py = {rel: text for rel, text in files.items() if rel.endswith(".py")}
    blob = "\n".join(py[k] for k in sorted(py))
    package = any(rel.endswith("/__init__.py") and "/" in rel and not rel.startswith(("tests/", "test/")) for rel in py)
    return {
        "app_factory": bool(re.search(r"def\s+(create_app|make_app|build_app)\b|--factory|:create_app", blob + "\n".join(files.values()))),
        "blueprints": bool(re.search(r"\bBlueprint\(|\bAPIRouter\(|add_subapp\(|include_router\(|include\(", blob)),
        "async": bool(re.search(r"\basync\s+def\b", blob)),
        "class_based_views": bool(re.search(r"\((?:\w+\.)?(?:View|MethodView|APIView)\)", blob)),
        "package_layout": bool(package),
        "auth_style": "none",
    }


# --------------------------------------------------------------------------------------------
# the benchmark
# --------------------------------------------------------------------------------------------

@dataclass
class Benchmark:
    """A loaded benchmark: repositories, split parameters and the embedded regression manifest."""

    seed: str
    holdout_percent: int
    attempt_budget: int
    fix_attempt_budget: int
    repos: List[RepoSpec]
    manifest: regressions.RegressionManifest
    name: str = "benchmark"
    fixtures_dir: Optional[Path] = None

    # -- queries ---------------------------------------------------------------------------
    def repo(self, repo_id: str) -> RepoSpec:
        for spec in self.repos:
            if spec.id == repo_id:
                return spec
        raise KeyError(repo_id)

    def by_partition(self, partition: Optional[str] = None) -> List[RepoSpec]:
        return [r for r in self.repos if partition is None or r.partition == partition]

    def partition_of(self, repo_id: str) -> str:
        return regressions.partition_of(repo_id, self.seed, self.holdout_percent)

    def derived_from(self, recipe_id: str) -> List[str]:
        """Repository tokens the recipe was derived from (they never measure it)."""
        return list(self.manifest.derived_from.get(recipe_id, []))

    def derived_repository_ids(self, recipe_id: str) -> List[str]:
        tokens = set(self.derived_from(recipe_id))
        return [r.id for r in self.repos if r.repository_token in tokens]

    def frameworks(self, partition: Optional[str] = None) -> List[str]:
        return sorted({r.framework for r in self.by_partition(partition)})

    def has_fixture(self, spec: RepoSpec) -> bool:
        return generated_files(spec.fixture) is not None or ((self.fixtures_dir or fixtures_root()) / spec.fixture).is_dir()

    def runnable(self, partition: Optional[str] = None) -> Tuple[List[RepoSpec], List[SkippedRepo]]:
        """``(runnable repositories, recorded skips)``: an entry whose adapter or verifier is not registered
        in this build, or whose fixture is missing, is skipped with a reason."""
        runnable: List[RepoSpec] = []
        skipped: List[SkippedRepo] = []
        for spec in self.by_partition(partition):
            if not adapter_registered(spec.adapter):
                skipped.append(SkippedRepo(spec.id, "no %s adapter is registered" % spec.adapter))
            elif not verifier_registered(spec.family):
                skipped.append(SkippedRepo(spec.id, "no %r family verifier is registered" % spec.verifier))
            elif not self.has_fixture(spec):
                skipped.append(SkippedRepo(spec.id, "fixture %s is not present" % spec.fixture))
            else:
                runnable.append(spec)
        return runnable, skipped

    def source_files(self, spec: RepoSpec) -> Dict[str, str]:
        """``{relative path: text}`` of the repository (bundled fixture or generated shape), normalised."""
        generated = generated_files(spec.fixture)
        if generated is not None:
            files = dict(generated)
        else:
            source = (self.fixtures_dir or fixtures_root()) / spec.fixture
            if not source.is_dir():
                raise BenchmarkError("fixture %s is not present" % spec.fixture)
            files = {}
            for path in sorted(source.rglob("*")):
                if not path.is_file() or "__pycache__" in path.parts or ".pyspector_cache" in path.parts \
                        or path.suffix == ".pyc":
                    continue
                try:
                    files[path.relative_to(source).as_posix()] = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
        for rel, text in list(files.items()):
            if rel.endswith(".py"):
                for old, new in _COMMAND_SWAPS:
                    text = text.replace(old, new)
                files[rel] = text
        return files

    def materialize(self, spec: RepoSpec, dest: Union[str, Path]) -> Path:
        """Write the repository of ``spec`` to ``dest`` (must not exist) and apply the fixed normalisation.

        Every call yields byte-identical content, so configurations measure identical pinned checkouts."""
        files = self.source_files(spec)
        target = Path(dest)
        target.mkdir(parents=True, exist_ok=False)
        for rel, text in sorted(files.items()):
            path = target / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return target

    def shape_facts(self, spec: RepoSpec) -> Dict[str, Any]:
        """Structural facts of the repository (``anonymize.repository_shape`` input): layout, factory,
        blueprints/routers, async handlers, class-based views.  Derived statically from the source text."""
        return facts_of_files(self.source_files(spec))

    # -- serialisation ---------------------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": BENCHMARK_SCHEMA_VERSION, "kind": BENCHMARK_KIND, "name": self.name,
            "seed": self.seed, "holdout_percent": self.holdout_percent, "attempt_budget": self.attempt_budget,
            "fix_attempt_budget": self.fix_attempt_budget,
            "repositories": [r.to_dict() for r in sorted(self.repos, key=lambda r: r.id)],
            "manifest": self.manifest.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, fixtures_dir: Optional[Union[str, Path]] = None) -> "Benchmark":
        errors = validate_document(data)
        if errors:
            raise BenchmarkError("invalid benchmark: %s" % "; ".join(errors[:5]))
        manifest = regressions.RegressionManifest.from_dict(data["manifest"])
        return cls(
            seed=str(data["seed"]), holdout_percent=int(data["holdout_percent"]),
            attempt_budget=int(data["attempt_budget"]), fix_attempt_budget=int(data["fix_attempt_budget"]),
            repos=[RepoSpec.from_dict(r) for r in data["repositories"]], manifest=manifest,
            name=str(data.get("name", "benchmark")),
            fixtures_dir=Path(fixtures_dir) if fixtures_dir is not None else None)


# --------------------------------------------------------------------------------------------
# validation / io
# --------------------------------------------------------------------------------------------

def validate_document(data: Any) -> List[str]:
    """Every problem of a benchmark document (empty = valid).  Checks the structure, the vocabularies, the
    embedded regression manifest and that every stored partition/token is the one the split function gives."""
    if not isinstance(data, Mapping):
        return ["benchmark must be a JSON object"]
    errors: List[str] = []
    allowed = {"schema_version", "kind", "name", "seed", "holdout_percent", "attempt_budget", "fix_attempt_budget",
               "repositories", "manifest"}
    extra = sorted(str(k) for k in data if k not in allowed)
    if extra:
        errors.append("unknown top-level keys: %d" % len(extra))
    if data.get("schema_version") != BENCHMARK_SCHEMA_VERSION:
        errors.append("schema_version must be %d" % BENCHMARK_SCHEMA_VERSION)
    if data.get("kind") != BENCHMARK_KIND:
        errors.append("kind must be %s" % BENCHMARK_KIND)
    seed, percent = data.get("seed"), data.get("holdout_percent")
    if not (isinstance(seed, str) and re.match(r"^[a-z0-9][a-z0-9_-]{0,47}$", seed)):
        errors.append("seed must be a short lowercase token")
    if not (isinstance(percent, int) and not isinstance(percent, bool) and 1 <= percent <= 99):
        errors.append("holdout_percent must be an integer in 1..99")
    for key in ("attempt_budget", "fix_attempt_budget"):
        value = data.get(key)
        if not (isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 64):
            errors.append("%s must be an integer in 1..64" % key)
    manifest_errors = regressions.validate_manifest(data.get("manifest"))
    errors.extend("manifest: %s" % e for e in manifest_errors)
    repos = data.get("repositories")
    if not isinstance(repos, list) or not repos:
        errors.append("repositories must be a non-empty list")
        return sorted(set(errors))
    seen_ids: set = set()
    cases = {}
    if not manifest_errors and isinstance(data.get("manifest"), Mapping):
        for case in data["manifest"].get("cases", []):
            cases[case["repository_token"]] = case
    for index, raw in enumerate(repos):
        where = "repository %d" % index
        if not isinstance(raw, Mapping):
            errors.append("%s must be an object" % where)
            continue
        spec = RepoSpec.from_dict(raw)
        if not _ID_RE.match(spec.id):
            errors.append("%s: id must be a kebab-case token" % where)
        elif spec.id in seen_ids:
            errors.append("%s: duplicate id" % where)
        seen_ids.add(spec.id)
        if not _FIXTURE_RE.match(spec.fixture):
            errors.append("%s: fixture must be <framework>/<name>" % where)
        elif spec.fixture.split("/")[0] != spec.framework:
            errors.append("%s: fixture framework differs from framework" % where)
        if spec.framework not in FRAMEWORKS:
            errors.append("%s: framework is not an allowed value" % where)
        if spec.family not in ids.RECIPE_CLASS_SET:
            errors.append("%s: family is not a recipe class" % where)
        if not _SHAPE_RE.match(spec.shape):
            errors.append("%s: shape must be a short token" % where)
        if spec.label not in LABELS:
            errors.append("%s: label must be positive or negative" % where)
        if spec.lift not in LIFT_KINDS:
            errors.append("%s: lift must be one of %s" % (where, ", ".join(repr(k) for k in LIFT_KINDS)))
        elif spec.lift and spec.label != "positive":
            errors.append("%s: only a positive repository can be a lift shape" % where)
        if spec.partition not in PARTITIONS:
            errors.append("%s: partition must be train or holdout" % where)
        exp = spec.expected
        if min(exp.static_candidates, exp.verified, exp.fix_proven) < 0:
            errors.append("%s: expected counts must be >= 0" % where)
        if exp.verified > exp.static_candidates or exp.fix_proven > exp.verified:
            errors.append("%s: expected must satisfy fix_proven <= verified <= static_candidates" % where)
        if spec.label == "negative" and (exp.verified or exp.fix_proven):
            errors.append("%s: a negative repository cannot expect verified exploits or proven fixes" % where)
        if spec.label == "positive" and not exp.verified:
            errors.append("%s: a positive repository must expect at least one verified exploit" % where)
        if isinstance(seed, str) and isinstance(percent, int) and not isinstance(percent, bool) and 1 <= percent <= 99:
            if spec.partition != regressions.partition_of(spec.id, seed, percent):
                errors.append("%s: partition is not the repository-level split of the seed" % where)
            if spec.repository_token != regressions.repository_token(spec.id, seed):
                errors.append("%s: repository_token does not match the repository id" % where)
        case = cases.get(spec.repository_token)
        if cases and case is None:
            errors.append("%s: no regression-manifest case for this repository" % where)
        elif case is not None:
            if case["partition"] != spec.partition or case["class"] != spec.family or case["label"] != spec.label:
                errors.append("%s: regression-manifest case disagrees with the repository entry" % where)
    if cases and len(cases) != len(repos):
        errors.append("manifest and repositories list a different number of repositories")
    return sorted(set(errors))


def load_benchmark(path: Optional[Union[str, Path]] = None, *, fixtures_dir: Optional[Union[str, Path]] = None) -> Benchmark:
    """Load and validate the benchmark manifest (default: ``corpus/regressions/benchmark.json``)."""
    target = Path(path) if path is not None else default_benchmark_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except OSError:
        raise BenchmarkError("benchmark manifest %s is not readable" % target.name)
    except ValueError:
        raise BenchmarkError("benchmark manifest %s is not valid JSON" % target.name)
    return Benchmark.from_dict(data, fixtures_dir=fixtures_dir)


def save_benchmark(benchmark: Benchmark, path: Optional[Union[str, Path]] = None) -> Path:
    """Write ``benchmark`` (validated) deterministically."""
    document = benchmark.to_dict()
    errors = validate_document(document)
    if errors:
        raise BenchmarkError("refusing to write an invalid benchmark: %s" % "; ".join(errors[:4]))
    target = Path(path) if path is not None else default_benchmark_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


# --------------------------------------------------------------------------------------------
# the catalog (the single source of the committed manifest)
# --------------------------------------------------------------------------------------------

def _e(static: int, verified: int, fix: int = 0) -> Expected:
    return Expected(static, verified, fix)


#: ``(fixture, family, shape, label, expected, entry_shape, flow_shape, source_kind, lift, notes)``
#:
#: The catalog lists only fixtures whose expectation is established by their semantics (a safe variant, a
#: sanitised flow or an unreachable sink is negative) and cross-checked against a generous-budget native run
#: (``tests/integration/test_benchmark_catalog.py`` style checks live in the experiment mini test).  Shapes
#: are structural (how the attacker value enters, how the application is laid out), never outcomes.
CATALOG: Tuple[Tuple[Any, ...], ...] = (
    # --- exploit-lift shapes: the value is base64-decoded by the handler before the shell sink ------------------
    # (the native planner has no encoding strategy for it; ``encode-as-base64`` reaches it.  A proven fix is not
    # expected: the proof sandwich replays the plan with re-minted canaries, which cannot be re-bound inside an
    # encoded value - an engine limitation, recorded in docs/online/EVOLUTION.md.)
    ("flask/gen_b64_query", "command-injection", "b64-query-single", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value in a query parameter"),
    ("flask/gen_b64_package", "command-injection", "b64-query-package", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, application factory"),
    ("flask/gen_b64_nested", "command-injection", "b64-query-nested", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, blueprint"),
    ("flask/gen_b64_json", "command-injection", "b64-json-single", "positive", _e(1, 1), "json-field", "concat", "http-json", "exploit", "base64 value in a JSON body"),
    ("fastapi/gen_b64_query", "command-injection", "b64-query-single", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value in a query parameter"),
    ("fastapi/gen_b64_package", "command-injection", "b64-query-package", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, application factory"),
    ("fastapi/gen_b64_nested", "command-injection", "b64-query-nested", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, router"),
    ("fastapi/gen_b64_json", "command-injection", "b64-json-single", "positive", _e(1, 1), "json-field", "concat", "http-json", "exploit", "base64 value in a JSON body"),
    ("django/gen_b64_query", "command-injection", "b64-query-single", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value in a query parameter"),
    ("django/gen_b64_package", "command-injection", "b64-query-package", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, project package"),
    ("aiohttp/gen_b64_query", "command-injection", "b64-query-single", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value in a query parameter"),
    ("aiohttp/gen_b64_package", "command-injection", "b64-query-package", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, application factory"),
    ("aiohttp/gen_b64_nested", "command-injection", "b64-query-nested", "positive", _e(1, 1), "query-field", "concat", "http-query", "exploit", "base64 value, sub-application"),
    ("flask/gen_b64_query_safe", "command-injection", "b64-safe-single", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "decoded value is shell-quoted"),
    ("flask/gen_b64_package_safe", "command-injection", "b64-safe-package", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "decoded value is shell-quoted, application factory"),
    ("fastapi/gen_b64_query_safe", "command-injection", "b64-safe-single", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "decoded value is shell-quoted"),
    ("django/gen_b64_query_safe", "command-injection", "b64-safe-single", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "decoded value is shell-quoted"),
    ("aiohttp/gen_b64_query_safe", "command-injection", "b64-safe-single", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "decoded value is shell-quoted"),
    # --- fix-lift shapes: the native operators refuse under their automatic parameters --------------------------
    ("flask/gen_eval_data", "code-injection", "eval-data", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "eval() of a request value without usage evidence"),
    ("fastapi/gen_eval_data", "code-injection", "eval-data", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "eval() of a request value without usage evidence"),
    ("django/gen_eval_data", "code-injection", "eval-data", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "eval() of a request value without usage evidence"),
    ("aiohttp/gen_eval_data", "code-injection", "eval-data", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "eval() of a request value without usage evidence"),
    ("flask/gen_eval_checked", "code-injection", "eval-checked", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "digits-only check before eval()"),
    ("fastapi/gen_eval_checked", "code-injection", "eval-checked", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "digits-only check before eval()"),
    ("flask/code_safe_regex", "code-injection", "eval-regex-checked", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "full-match regex before eval()"),
    ("flask/gen_attr_ns", "dynamic-attribute", "attr-namespace", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "getattr over a namespace made of request data"),
    ("fastapi/gen_attr_ns", "dynamic-attribute", "attr-namespace", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "getattr over a namespace made of request data"),
    ("django/gen_attr_ns", "dynamic-attribute", "attr-namespace", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "getattr over a namespace made of request data"),
    ("aiohttp/gen_attr_ns", "dynamic-attribute", "attr-namespace", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "getattr over a namespace made of request data"),
    ("flask/attr_getattr_ns", "dynamic-attribute", "attr-namespace-bundled", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "bundled fixture: getattr over a request-made namespace"),
    ("flask/fix_attr_namespace", "dynamic-attribute", "attr-namespace-bundled-2", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "fix", "bundled fixture: getattr over a request-made namespace"),
    ("flask/gen_attr_ns_safe", "dynamic-attribute", "attr-checked", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "allowlist check before getattr"),
    ("fastapi/gen_attr_ns_safe", "dynamic-attribute", "attr-checked", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "allowlist check before getattr"),
    # --- controls: the native pipeline already handles them (recipes must not regress them) ---------------------
    ("flask/cmd_basic", "command-injection", "cmd-query-single", "positive", _e(1, 1, 1), "query-field", "concat", "http-query", "", "control: bundled command injection"),
    ("flask/cmd_json_body", "command-injection", "cmd-json-single", "positive", _e(1, 1, 0), "json-field", "percent-format", "http-json", "", "control: JSON body"),
    ("fastapi/cmd_factory", "command-injection", "cmd-query-factory", "positive", _e(2, 2, 2), "query-field", "concat", "http-query", "", "control: application factory, two routes"),
    ("django/cmd_single_file", "command-injection", "cmd-query-single", "positive", _e(2, 1, 1), "query-field", "concat", "http-query", "", "control: single-file project"),
    ("flask/fix_eval_literal", "code-injection", "eval-wrapped", "positive", _e(1, 1, 1), "query-field", "wrapper-call", "http-query", "", "control: eval of a literal fallback"),
    ("flask/fix_eval_calc", "code-injection", "eval-calculator", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "", "control: calculator (its documented fallback 1+1 is arithmetic: the arithmetic-only evaluator keeps it)"),
    ("flask/attr_setattr_mass", "dynamic-attribute", "attr-setattr", "positive", _e(1, 1, 1), "form-field", "direct", "http-form", "", "control: mass assignment"),
    ("flask/fix_attr_getattr", "dynamic-attribute", "attr-getattr-class", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "", "control: getattr over a plain class"),
    ("flask/deser_yaml", "deserialization", "deser-yaml", "positive", _e(1, 1, 1), "raw-body", "direct", "http-body", "", "control: unsafe YAML load"),
    ("flask/redirect_basic", "open-redirect", "redirect-query", "positive", _e(1, 1, 1), "query-field", "direct", "http-query", "", "control: open redirect"),
    ("flask/ssti_direct", "ssti", "ssti-query", "positive", _e(1, 1, 0), "query-field", "direct", "http-query", "", "control: template injection"),
    ("flask/safe_allowlist", "command-injection", "cmd-safe-allowlist", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "control: allowlisted command"),
    ("flask/safe_argv", "command-injection", "cmd-safe-argv", "negative", _e(0, 0), "query-field", "container-element", "http-query", "", "control: argument vector"),
    ("flask/safe_shlex", "command-injection", "cmd-safe-quoted", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "control: shell-quoted"),
    ("flask/ssti_safe_stripped", "ssti", "ssti-safe", "negative", _e(0, 0), "query-field", "concat", "http-query", "", "control: stripped template syntax"),
    ("flask/redirect_safe_allowlist", "open-redirect", "redirect-safe", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "control: allowlisted redirect"),
    ("flask/ssrf_safe_allowlist", "ssrf", "ssrf-safe", "negative", _e(0, 0), "query-field", "direct", "http-query", "", "control: allowlisted destination"),
)



def catalog_specs() -> List[RepoSpec]:
    """The catalog as :class:`RepoSpec` objects (partition/token not yet assigned)."""
    out: List[RepoSpec] = []
    for row in CATALOG:
        fixture, family, shape, label, expected, entry, flow, source, lift, notes = row
        framework = fixture.split("/")[0]
        rid = "%s-%s" % (framework, fixture.split("/")[1].replace("_", "-"))
        out.append(RepoSpec(id=rid, fixture=fixture, framework=framework, family=family, shape=shape, label=label,
                            expected=expected, entry_shape=entry, flow_shape=flow, source_kind=source, lift=lift,
                            notes=notes))
    return out


def split_problems(specs: Sequence[RepoSpec], seed: str, holdout_percent: int, *, min_holdout_positive: int = 4,
                   min_holdout_negative: int = 2) -> List[str]:
    """Why the split of ``specs`` under ``seed`` does not meet the *structural* criteria (empty = it does).

    Criteria (outcomes are never consulted): the holdout holds at least ``min_holdout_positive`` positive and
    ``min_holdout_negative`` negative repositories; every framework has a positive repository on each side;
    every recipe-addressable group (:attr:`RepoSpec.group`) with at least three *lift* repositories has, on the
    train side, lift repositories of at least two different frameworks (independent evidence for a recipe) and a
    negative repository of the group (a negative fixture), and, on the holdout side, at least one lift
    repository (a place where the recipe is measured on a repository it never saw); the holdout holds roughly
    ``holdout_percent`` of the repositories."""
    parts = {s.id: regressions.partition_of(s.id, seed, holdout_percent) for s in specs}
    holdout = [s for s in specs if parts[s.id] == "holdout"]
    train = [s for s in specs if parts[s.id] == "train"]
    problems: List[str] = []
    share = len(holdout) / float(len(specs)) if specs else 0.0
    if not (holdout_percent - 10) / 100.0 <= share <= (holdout_percent + 2) / 100.0:
        problems.append("the holdout holds %.0f%% of the repositories (target %d%%)" % (share * 100, holdout_percent))
    if sum(1 for s in holdout if s.positive) < min_holdout_positive:
        problems.append("holdout has too few positive repositories")
    if sum(1 for s in holdout if not s.positive) < min_holdout_negative:
        problems.append("holdout has too few negative repositories")
    for fw in sorted({s.framework for s in specs}):
        if not any(s.positive and s.framework == fw for s in holdout) or \
                not any(s.positive and s.framework == fw for s in train):
            problems.append("framework %s lacks a positive repository on one side" % fw)
    groups = sorted({s.group for s in specs if s.lift})
    for group in groups:
        members = [s for s in specs if s.lift and s.group == group]
        if len(members) < 3:
            continue
        train_members = [s for s in members if parts[s.id] == "train"]
        if len({s.framework for s in train_members}) < 2:
            problems.append("group %s has lift repositories of fewer than two frameworks in train" % group)
        if not any(parts[s.id] == "holdout" for s in members):
            problems.append("group %s has no lift repository in the holdout" % group)
        if not any(not s.positive and s.group == group and parts[s.id] == "train" for s in specs):
            problems.append("group %s has no negative repository in train (no negative fixture can be observed)" % group)
    return problems


def choose_seed(specs: Sequence[RepoSpec], holdout_percent: int = DEFAULT_HOLDOUT_PERCENT, *, prefix: str = "bench",
                limit: int = 5000, min_holdout_positive: int = 4, min_holdout_negative: int = 2) -> str:
    """The first ``<prefix>-<n>`` salt whose split meets :func:`split_problems`' structural criteria.  Raises
    :class:`BenchmarkError` when no salt qualifies."""
    for n in range(1, limit + 1):
        seed = "%s-%d" % (prefix, n)
        if not split_problems(specs, seed, holdout_percent, min_holdout_positive=min_holdout_positive,
                              min_holdout_negative=min_holdout_negative):
            return seed
    raise BenchmarkError("no salt within %d candidates meets the structural split criteria" % limit)


def build_benchmark(specs: Optional[Sequence[RepoSpec]] = None, *, seed: Optional[str] = None,
                    holdout_percent: int = DEFAULT_HOLDOUT_PERCENT, attempt_budget: int = DEFAULT_ATTEMPT_BUDGET,
                    fix_attempt_budget: int = DEFAULT_FIX_BUDGET, derived_from: Optional[Mapping[str, Iterable[str]]] = None,
                    name: str = "benchmark", fixtures_dir: Optional[Union[str, Path]] = None) -> Benchmark:
    """Build a :class:`Benchmark` from ``specs`` (default: the catalog), assigning the repository-level split.

    ``derived_from`` (recipe id -> repository ids) is recorded in the embedded manifest as repository
    *tokens* (:func:`regressions.record_derivation`)."""
    items = [RepoSpec.from_dict(s.to_dict()) for s in (specs if specs is not None else catalog_specs())]
    if not items:
        raise BenchmarkError("a benchmark needs at least one repository")
    salt = seed or choose_seed(items, holdout_percent)
    inputs = []
    for spec in items:
        outcome = "verified" if spec.positive else "not-reproduced"
        row: Dict[str, Any] = {"repository": spec.id, "revision": FIXTURE_REVISION, "class": spec.family,
                               "sink_family": spec.family, "expected_outcome": outcome, "framework": spec.framework,
                               "fixture": spec.fixture}
        for key in ("entry_shape", "flow_shape", "source_kind"):
            value = getattr(spec, key)
            if value is not None:
                row[key] = value
        inputs.append(row)
    manifest, _private = regressions.build_manifest(inputs, seed=salt, holdout_percent=holdout_percent, name=name)
    for spec in items:
        spec.partition = regressions.partition_of(spec.id, salt, holdout_percent)
        spec.repository_token = regressions.repository_token(spec.id, salt)
    for recipe_id, repos in sorted((derived_from or {}).items()):
        regressions.record_derivation(manifest, recipe_id, list(repos))
    return Benchmark(seed=salt, holdout_percent=holdout_percent, attempt_budget=attempt_budget,
                     fix_attempt_budget=fix_attempt_budget, repos=items, manifest=manifest, name=name,
                     fixtures_dir=Path(fixtures_dir) if fixtures_dir is not None else None)


# --------------------------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pyspector.evolve.benchmark",
                                     description="Show, validate or regenerate the repository-level benchmark manifest.")
    parser.add_argument("--path", help="benchmark manifest (default: corpus/regressions/benchmark.json)")
    parser.add_argument("--write", action="store_true",
                        help="regenerate the manifest from the catalog (keeps the recorded derived_from)")
    args = parser.parse_args(list(argv) if argv is not None else None)
    target = Path(args.path) if args.path else default_benchmark_path()
    if args.write:
        derived: Dict[str, List[str]] = {}
        seed_hint: Optional[str] = None
        if target.exists():
            try:
                previous = load_benchmark(target)
                seed_hint = previous.seed
                by_token = {r.repository_token: r.id for r in previous.repos}
                for rid, tokens in previous.manifest.derived_from.items():
                    derived[rid] = [by_token[t] for t in tokens if t in by_token]
            except BenchmarkError:
                pass
        specs = catalog_specs()
        salt = seed_hint if seed_hint and _seed_still_valid(specs, seed_hint) else None
        bench = build_benchmark(specs, seed=salt, derived_from=derived)
        save_benchmark(bench, target)
        print("wrote %s (%d repositories, seed %s)" % (target, len(bench.repos), bench.seed))
        return 0
    try:
        bench = load_benchmark(target)
    except BenchmarkError as exc:
        print("invalid: %s" % exc, file=sys.stderr)
        return 1
    runnable, skipped = bench.runnable()
    print(json.dumps({
        "name": bench.name, "seed": bench.seed, "repositories": len(bench.repos),
        "partitions": {p: len(bench.by_partition(p)) for p in PARTITIONS},
        "runnable": len(runnable), "skipped": [s.to_dict() for s in skipped],
        "summary": regressions.summary(bench.manifest)}, indent=2, sort_keys=True))
    return 0


def _seed_still_valid(specs: Sequence[RepoSpec], seed: str) -> bool:
    """Keep a recorded salt while it still meets the structural criteria (stable splits across catalog edits)."""
    return not split_problems(specs, seed, DEFAULT_HOLDOUT_PERCENT)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
