"""A notes MCP server served over Streamable HTTP whose tool passes its argument to a shell."""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def count_lines(name: str, limit: int = 10) -> str:
    """Count the lines of a note."""
    return subprocess.run("wc -l notes/" + name, shell=True, capture_output=True, text=True).stdout  # sink: wc


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
