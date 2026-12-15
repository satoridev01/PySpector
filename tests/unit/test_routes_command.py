"""``pyspector routes``: a project's HTTP entry points as the verifier sees them (static), as a table, JSON or an
OpenAPI 3.1 document."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

from click.testing import CliRunner

from pyspector.routes import collect, openapi_document, openapi_path

APP = '''
from flask import Flask, request
from flask_login import login_required

app = Flask(__name__)


@app.route("/items/<int:item_id>")
def item(item_id):
    return str(item_id) + request.args.get("fields", "")


@app.route("/items", methods=["POST"])
@login_required
def create():
    return request.form["name"]
'''


def project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("flask\nflask-login\n")
    (tmp_path / "app.py").write_text(textwrap.dedent(APP))
    return tmp_path


def test_framework_route_syntax_becomes_openapi_templating():
    assert openapi_path("/items/<int:item_id>") == "/items/{item_id}"
    assert openapi_path("/files/{name:path}") == "/files/{name}"
    assert openapi_path(r"^articles/(?P<year>[0-9]{4})/$") == "/articles/{year}/"
    assert openapi_path("users/<slug>/") == "/users/{slug}/"


def test_the_routes_of_a_flask_application_with_their_inputs_and_authentication(tmp_path):
    routes = collect(project(tmp_path))
    by_path = {(r["path"], tuple(r["methods"])): r for r in routes}
    read = by_path[("/items/<int:item_id>", ("GET",))]
    assert read["handler"] == "item" and read["file"] == "app.py" and read["auth"] != "required"
    assert {"name": "fields", "location": "query"}.items() <= next(
        i for i in read["inputs"] if i["name"] == "fields").items()
    create = by_path[("/items", ("POST",))]
    assert create["auth"] == "required" and any(i["location"] == "form" for i in create["inputs"])


def test_an_openapi_document_of_the_routes(tmp_path):
    document = openapi_document(collect(project(tmp_path)), title="shop")
    assert document["openapi"] == "3.1.0" and document["info"]["title"] == "shop"
    read = document["paths"]["/items/{item_id}"]["get"]
    names = {(p["name"], p["in"]) for p in read["parameters"]}
    assert ("item_id", "path") in names and ("fields", "query") in names
    create = document["paths"]["/items"]["post"]
    assert "application/x-www-form-urlencoded" in create["requestBody"]["content"]
    assert create["x-pyspector-auth"] == "required" and read["x-pyspector-auth"] != "required"
    assert "security" not in create and "components" not in document       # no scheme PySpector cannot know
    assert create["x-pyspector-handler"].startswith("app.py:")


def test_the_command_prints_a_table_json_or_openapi(tmp_path):
    from pyspector.cli import cli

    root = project(tmp_path)
    runner = CliRunner()
    table = runner.invoke(cli, ["routes", str(root)])
    assert table.exit_code == 0, table.output
    assert "/items/<int:item_id>" in table.output and "2 route(s)" in table.output
    as_json = runner.invoke(cli, ["routes", str(root), "--json"])
    assert len(json.loads(as_json.output)["routes"]) == 2
    out = tmp_path / "openapi.json"
    spec = runner.invoke(cli, ["routes", str(root), "--openapi", "-o", str(out)])
    assert spec.exit_code == 0 and json.loads(out.read_text())["openapi"] == "3.1.0"
    assert runner.invoke(cli, ["routes", str(root), "--json", "--openapi"]).exit_code != 0


def test_a_project_without_a_web_application_has_no_routes(tmp_path):
    (tmp_path / "tool.py").write_text("print('hello')\n")
    from pyspector.routes import render_table

    assert collect(tmp_path) == [] and render_table([]) == "No HTTP routes found.\n"


def test_the_tools_of_an_mcp_server_are_listed_as_entry_points(tmp_path):
    from pyspector.routes import render_table

    (tmp_path / "requirements.txt").write_text("mcp\n")
    (tmp_path / "server.py").write_text(textwrap.dedent('''
        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("notes")


        @mcp.tool()
        def count_lines(name: str, limit: int = 10) -> str:
            return name


        if __name__ == "__main__":
            mcp.run()
    '''))
    (tool,) = collect(tmp_path)
    assert (tool["framework"], tool["methods"], tool["path"], tool["handler"]) == (
        "mcp", ["TOOL"], "count_lines", "count_lines")
    assert tool["server"] == "notes" and tool["transport"] == "stdio"
    assert [(i["name"], i["required"], i["type"]) for i in tool["inputs"]] == [("name", True, "str"),
                                                                             ("limit", False, "int")]
    row = next(line for line in render_table([tool]).splitlines() if line.startswith("TOOL"))
    assert row.split()[:2] == ["TOOL", "count_lines"]
    assert openapi_document([tool], title="notes")["paths"] == {}         # a tool is no HTTP operation
