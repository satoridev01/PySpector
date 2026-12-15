"""The real scanner on MCP servers: the arguments of a tool function are attacker-controlled sources (``mcp``), and a
finding in a tool is causal with its MCP entry (server, tool) in the descriptor and the report."""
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


def command(descriptors: List[FindingDescriptor]) -> List[FindingDescriptor]:
    """The command-injection findings whose source is an MCP tool's argument."""
    return [d for d in descriptors if d.family == "command-injection" and d.source is not None
            and d.source.kind == "mcp"]


def test_a_fastmcp_tool_argument_reaching_a_shell_is_a_causal_finding():
    [d] = command(scan({"server.py": """
        import subprocess

        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("notes")


        @mcp.tool()
        def ping(host: str, count: int = 1) -> str:
            return subprocess.run("ping -c %d %s" % (count, host), shell=True, capture_output=True).stdout
    """}))
    assert d.classification == "causal" and d.verifier == "command"
    assert d.source is not None and (d.source.kind, d.source.name) == ("mcp", "host")
    assert d.entry.framework == "mcp" and d.entry.route is not None and d.entry.route.path == "ping"
    assert d.entry.mcp is not None and d.entry.mcp.to_dict() == {"server": "mcp", "name": "notes", "tool": "ping",
                                                                 "api": "fastmcp"}
    assert d.request_encoding == "json"
    assert [(i.name, i.location, i.role) for i in d.required_inputs] == [("host", "json", "tainted"),
                                                                        ("count", "json", "sibling")]


def test_the_tool_name_the_decorator_gives_is_the_entry():
    [d] = command(scan({"server.py": """
        import os

        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("notes")


        @mcp.tool(name="archive_note")
        def archive(name: str) -> str:
            os.system("tar czf /tmp/notes.tgz " + name)
            return "ok"
    """}))
    assert d.entry.mcp.tool == "archive_note" and d.source.name == "name"


def test_a_number_argument_is_no_source():
    assert command(scan({"server.py": """
        import os

        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("notes")


        @mcp.tool()
        def wait(seconds: int) -> str:
            os.system("sleep %d" % seconds)
            return "ok"
    """})) == []


def test_a_tool_decorator_of_something_else_is_no_source():
    assert command(scan({"agent.py": """
        import os

        from helpers.registry import Registry

        registry = Registry("notes")


        @registry.tool()
        def run(cmd: str) -> str:
            os.system(cmd)
            return "ok"
    """})) == []


def test_the_low_level_handler_reads_the_argument_it_names():
    [d] = command(scan({"server.py": """
        import subprocess

        from mcp.server.lowlevel import Server

        server = Server("notes")


        @server.call_tool()
        async def call_tool(name: str, arguments: dict) -> list:
            if name == "run":
                command = arguments.get("command")
                return [subprocess.run(command, shell=True, capture_output=True).stdout]
            return []
    """}))
    assert d.classification == "causal"
    assert d.source is not None and (d.source.kind, d.source.name) == ("mcp", "command")
    assert d.entry.mcp is not None and (d.entry.mcp.server, d.entry.mcp.tool, d.entry.mcp.api) == (
        "server", None, "lowlevel")


def test_a_tool_registered_on_a_server_of_another_module_is_a_source():
    found = command(scan({
        "app/__init__.py": "",
        "app/server.py": """
            from mcp.server.fastmcp import FastMCP

            mcp = FastMCP("notes")
        """,
        "app/tools.py": """
            import os

            from app.server import mcp


            @mcp.tool()
            def remove(name: str) -> str:
                os.system("rm -f /tmp/notes/" + name)
                return "ok"
        """,
    }))
    assert [(d.file_path, d.source.kind, d.entry.mcp.server, d.entry.mcp.tool) for d in found] == [
        ("app/tools.py", "mcp", "mcp", "remove")]
