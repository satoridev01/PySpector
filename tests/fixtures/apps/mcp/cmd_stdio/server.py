"""A notes MCP server that speaks only stdio (FastMCP's default) whose tool passes its argument to a shell."""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def count_lines(name: str) -> str:
    """Count the lines of a note."""
    return subprocess.run("wc -l notes/" + name, shell=True, capture_output=True, text=True).stdout  # sink: wc


if __name__ == "__main__":
    mcp.run()
