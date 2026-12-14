"""``pyspector routes`` and ``pyspector explain``: what the verifier would attack, and what a rule or a finding
means (additive commands of the satori fork).

Python 3.9 compatible.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import click


@click.command(help="List the HTTP entry points of a project as the verifier sees them: method, path, "
                    "authentication, the inputs each handler reads and where it is defined.  Static: nothing of "
                    "the project runs.")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path), default=".")
@click.option("--json", "as_json", is_flag=True, help="Print the routes as JSON.")
@click.option("--openapi", is_flag=True, help="Print an OpenAPI 3.1 document of the routes.")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Write to this file instead of standard output.")
def routes_command(path: Path, as_json: bool, openapi: bool, output: Optional[Path]) -> None:
    from pyspector import routes as R

    if as_json and openapi:
        raise click.UsageError("--json and --openapi are exclusive.")
    found = R.collect(path)
    if openapi:
        text = json.dumps(R.openapi_document(found, title=Path(path).resolve().name), indent=2) + "\n"
    elif as_json:
        text = json.dumps({"routes": found}, indent=2) + "\n"
    else:
        text = R.render_table(found)
    if output is not None:
        Path(output).write_text(text, encoding="utf-8")
    else:
        click.echo(text, nl=False)


@click.command(help="Explain a rule (what it detects, whether a request can exploit it and how PySpector proves "
                    "and fixes it), or a finding by its finding id or a unique prefix of its fingerprint: found by "
                    "scanning PATH again (default: the current directory) or in a JSON report given with --report.")
@click.argument("ref", required=False)
@click.argument("path", required=False, type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--report", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="A JSON report of `pyspector scan -f json`: explain one of its findings.")
@click.option("--json", "as_json", is_flag=True, help="Print the explanation as JSON.")
@click.option("--list", "list_rules", is_flag=True, help="List every rule id.")
def explain_command(ref: Optional[str], path: Optional[Path], report: Optional[Path], as_json: bool,
                    list_rules: bool) -> None:
    from pyspector import explain as E

    if list_rules:
        click.echo(E.list_rules(), nl=False)
        return
    if not ref:
        raise click.UsageError("give a rule id (pyspector explain PY101) or a finding with --report.")
    try:
        click.echo(E.explain(ref, report=report, as_json=as_json, path=path or Path(".")), nl=False)
    except E.ExplainError as exc:
        raise click.ClickException(str(exc))
