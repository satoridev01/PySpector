"""
Shared AST → JSON encoder for PySpector.

Single source of truth for the JSON schema consumed by the Rust core.
Imported by both ast_cache.py and cli.py to eliminate encoder drift.

Every node that has source positions carries ``lineno``/``col_offset`` and, since schema version 4
of the AST cache, ``end_lineno``/``end_col_offset`` (UTF-8 byte offset, exactly as Python's ``ast``
reports them). The Rust core uses the spans to extract the exact source text of calls, arguments
and decorators for driveable findings. Nodes without positions (operators, ``arguments``,
``Module``) simply omit the end fields; the core then treats them as unknown (``-1``).
"""
from __future__ import annotations

import ast
import io
import json
import tokenize
import warnings
from typing import Any, Dict, List, Optional, Tuple, Union


class AstEncoder(json.JSONEncoder):
    """Serialize ast.AST nodes to the JSON schema expected by the Rust core.

    ``expr_context`` nodes (``Load`` / ``Store`` / ``Del``, the ``ctx`` field of Name,
    Attribute, Subscript, ...) are deliberately not emitted: nothing in the Rust core or in the
    rule files reads them, and they added one extra JSON object per identifier (~24% of the
    payload and ~20% of the encoding time on a large corpus).
    """

    def default(self, node: Any) -> Any:
        if isinstance(node, ast.AST):
            out: Dict[str, Any] = {
                "node_type": node.__class__.__name__,
                "lineno": getattr(node, "lineno", -1),
                "col_offset": getattr(node, "col_offset", -1),
            }
            end_lineno = getattr(node, "end_lineno", None)
            end_col = getattr(node, "end_col_offset", None)
            if end_lineno is not None and end_col is not None:
                out["end_lineno"] = end_lineno
                out["end_col_offset"] = end_col
            child_nodes: Dict[str, Any] = {}
            simple_fields: Dict[str, Any] = {}
            for fname, value in ast.iter_fields(node):
                if type(value) is list:
                    if value and all(isinstance(n, ast.AST) for n in value):
                        child_nodes[fname] = value
                    else:
                        simple_fields[fname] = str(value) if value else []
                elif isinstance(value, ast.AST):
                    if isinstance(value, ast.expr_context):
                        continue
                    child_nodes[fname] = [value]
                else:
                    if isinstance(value, bytes):
                        simple_fields[fname] = value.decode("utf-8", errors="replace")
                    elif isinstance(value, int) and value.bit_length() > 14000:
                        simple_fields[fname] = 0
                    elif isinstance(value, (int, float, str, bool)) or value is None:
                        simple_fields[fname] = value
                    else:
                        simple_fields[fname] = str(value)
            out["children"] = child_nodes
            out["fields"] = simple_fields
            return out
        if isinstance(node, bytes):
            return node.decode("utf-8", errors="replace")
        if hasattr(node, "__dict__"):
            return str(node)
        return super().default(node)


def encode_node(node: ast.AST) -> str:
    """Serialize a single AST node to JSON."""
    return json.dumps(node, cls=AstEncoder)


# ── Parsing source written for a newer Python ────────────────────────────────

#: what a parser before Python 3.14 says of PEP 758's ``except A, B:``
UNPARENTHESIZED_EXCEPT = "multiple exception types must be parenthesized"
_OPEN = ("(", "[", "{")
_CLOSE = (")", "]", "}")


def parenthesize_except_lists(source: str) -> str:
    """``source`` with each ``except A, B:`` written ``except (A, B):`` - the same handler (PEP 758, Python 3.14
    drops the parentheses when there is no ``as``) for a parser that still requires them.  Only the parentheses are
    added, so every line keeps its number; ``source`` comes back unchanged when it does not tokenize."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError):
        return source
    inserts: List[Tuple[Tuple[int, int], str]] = []
    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        i += 1
        if tok.type != tokenize.NAME or tok.string != "except":
            continue
        depth, first, last, comma, alias = 0, None, None, False, False
        while i < n:
            t = tokens[i]
            if t.type == tokenize.NEWLINE or (depth == 0 and t.type == tokenize.OP and t.string == ":"):
                break
            if t.type not in (tokenize.NL, tokenize.COMMENT):
                if t.type == tokenize.OP and t.string in _OPEN:
                    depth += 1
                elif t.type == tokenize.OP and t.string in _CLOSE:
                    depth -= 1
                elif depth == 0 and t.type == tokenize.OP and t.string == ",":
                    comma = True
                elif depth == 0 and t.type == tokenize.NAME and t.string == "as":
                    alias = True
                first = first or t
                last = t
            i += 1
        ends_clause = i < n and tokens[i].type == tokenize.OP and tokens[i].string == ":"
        if comma and not alias and ends_clause and first is not None and last is not None and first.string != "*":
            inserts.append((first.start, "("))
            inserts.append((last.end, ")"))
    if not inserts:
        return source
    lines = io.StringIO(source).readlines()
    for (row, col), text in sorted(inserts, reverse=True):
        lines[row - 1] = lines[row - 1][:col] + text + lines[row - 1][col:]
    return "".join(lines)


#: Python 3.9's parser names no reason for PEP 758's unparenthesized ``except`` list: it reports its generic error
#: on the line of the ``except`` (the message above comes from Python 3.10 on).
GENERIC_SYNTAX_ERROR = "invalid syntax"


def _may_be_unparenthesized_except(exc: SyntaxError, source: str) -> bool:
    if exc.msg == UNPARENTHESIZED_EXCEPT:
        return True
    if exc.msg != GENERIC_SYNTAX_ERROR or not exc.lineno:
        return False
    lines = source.splitlines()
    return 0 < exc.lineno <= len(lines) and lines[exc.lineno - 1].lstrip().startswith("except")


def parse_source(source: Any, filename: str = "<unknown>", **kwargs: Any) -> ast.Module:
    """:func:`ast.parse`, which also reads a file written for Python 3.14 whose only syntax this interpreter lacks
    is PEP 758's unparenthesized ``except`` list (10318 files of run43-30d's repositories could not be parsed for
    it): it is parsed as the equivalent ``except (A, B):``.  Any other syntax error is raised as it is."""
    try:
        return ast.parse(source, filename=filename, **kwargs)
    except SyntaxError as exc:
        if not isinstance(source, str) or not _may_be_unparenthesized_except(exc, source):
            raise
        fixed = parenthesize_except_lists(source)
        if fixed == source:
            raise
        return ast.parse(fixed, filename=filename, **kwargs)


# ── Parse + encode as one unit of work ───────────────────────────────────────

# What went wrong with one file: (kind, message, line number). `kind` is one of
# "warning", "syntax", "unicode" or "error". Plain strings and ints, so it is cheap to send
# back from a worker process and the caller can render it exactly like a raised exception.
Problem = Tuple[str, str, Optional[int]]


def describe_problem(exc: BaseException) -> Problem:
    """Reduce an exception raised while reading/parsing a file to a `Problem`."""
    if isinstance(exc, SyntaxWarning):
        return ("warning", getattr(exc, "msg", None) or str(exc), getattr(exc, "lineno", None))
    if isinstance(exc, SyntaxError):
        return ("syntax", exc.msg, exc.lineno)
    if isinstance(exc, UnicodeDecodeError):
        return ("unicode", exc.reason, None)
    return ("error", str(exc), None)


def parse_and_encode(path: str, content: str, warnings_as_errors: bool = False) -> str:
    """``ast.parse`` + JSON encoding, the CPU-bound work done for every file without a cache hit.

    With *warnings_as_errors*, a SyntaxWarning makes the parse fail (the file is then reported
    and left out of the scan); otherwise SyntaxWarnings are ignored.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("error" if warnings_as_errors else "ignore", category=SyntaxWarning)
        # Python < 3.12 reports an invalid escape sequence as a DeprecationWarning (a SyntaxWarning since 3.12):
        # treat it the same way so the result does not depend on the interpreter version
        warnings.filterwarnings("error" if warnings_as_errors else "ignore", message="invalid escape sequence",
                                category=DeprecationWarning)
        tree = parse_source(content, filename=path)
    return json.dumps(tree, cls=AstEncoder)


def parse_and_encode_task(task: Tuple[str, str, bool]) -> Union[str, Problem]:
    """Worker entry point: returns the AST JSON, or a `Problem`. Never raises, so one bad file
    cannot abort a whole batch (or a worker process)."""
    path, content, warnings_as_errors = task
    try:
        return parse_and_encode(path, content, warnings_as_errors)
    except Exception as e:  # every failure is reported per file, never raised
        return describe_problem(e)
