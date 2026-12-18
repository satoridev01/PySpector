from __future__ import annotations
import click
import time
import json
import subprocess
import tempfile
import sys
import threading
from contextlib import nullcontext
from dataclasses import dataclass
from importlib.metadata import version as _pkg_version, PackageNotFoundError
from pathlib import Path
from typing import Optional, Dict, Any, List, cast

from .ast_cache import IncrementalAstCache, get_cache, private_cache
from ._ast_encode import AstEncoder  # noqa: F401  (tests import it from here)
from ._ast_encode import Problem, describe_problem, parse_and_encode_task
from ._parallel import parallel_map
from .config import load_config, get_default_rules, apply_detection_recipes
from .reporting import Reporter
from .triage import run_triage_tui
from .stats import StatsCollector
from .messages import handle_msg_flag
import requests
from urllib.parse import urlparse

# Import the Rust core from its new location
try:
    from pyspector._rust_core import run_scan
except ImportError:
    click.echo(click.style("Error: PySpector's core engine module not found.", fg="red"))
    exit(1)

import random

def get_startup_note():
    """Fetches a tech joke or returns a fallback if offline."""
    fallbacks = [
        "💡 'To err is human, to complain is even more human.'",
        "💡 There are 10 types of people: those who understand binary and those who don't.",
        "💡 A SQL query walks into a bar, walks up to two tables, and asks... 'Can I join you?'",
        "💡 Cybersecurity is the only industry where the 'bad guys' have a better R&D budget.",
        "💡 Hardware: The parts of a computer system that can be kicked."
    ]
    try:
        url = "https://v2.jokeapi.dev/joke/Programming?safe-mode&type=single"
        response = requests.get(url, timeout=1.5)
        if response.status_code == 200:
            return f"💡 {response.json()['joke']}"
    except Exception:
        pass
    return random.choice(fallbacks)

def _dbg(debug: bool, msg: str = "", **style_kwargs) -> None:
    """Emit *msg* via click.echo only when --debug is enabled.

    Used to gate progress/info chatter so the default output stays focused on
    findings, warnings and errors. Errors and findings should call click.echo
    directly, not this helper.
    """
    if not debug:
        return
    if style_kwargs:
        click.echo(click.style(msg, **style_kwargs))
    else:
        click.echo(msg)


def _write_stdout(text: str) -> None:
    """Write text to stdout without going through Click's Windows console shim."""
    stream = getattr(sys, "__stdout__", None) or sys.stdout
    stream.write(text)
    stream.flush()


_BANNER = r"""
  o__ __o                   o__ __o                                         o
 <|     v\                 /v     v\                                       <|>
 / \     <\               />       <\                                      < >
 \o/     o/   o      o   _\o____        \o_ __o      o__  __o       __o__   |        o__ __o    \o__ __o
  |__  _<|/  <|>    <|>       \_\__o__   |    v\    /v      |>     />  \    o__/_   /v     v\    |     |>
  |          < >    < >             \   / \    <\  />      //    o/         |      />       <\  / \   < >
 <o>          \o    o/    \         /   \o/     /  \o    o/     <|          |      \         /  \o/
  |            v\  /v      o       o     |     o    v\  /v __o   \\         o       o       o    |
 / \            <\/>       <\__ __/>    / \ __/>     <\/> __/>    _\o__</   <\__    <\__ __/>   / \
                 /                      \o/
                o                        |
             __/>                       / \
"""


_SEV_COLOR: Dict[str, str] = {
    "CRITICAL": "bright_red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "blue",
}


def _get_version() -> str:
    try:
        return _pkg_version("pyspector")
    except PackageNotFoundError:
        return "unknown"


def _print_banner() -> None:
    """Print the name banner, version, credits and the startup joke.

    Shown at the start of every scan. The verbose ``[*]`` progress lines that
    follow are gated by --debug.
    """
    click.echo(click.style(_BANNER))
    click.echo(f"Version: {_get_version()}")
    click.echo("Made with <3 by github.com/ParzivalHack\n")
    # the first "{" on stdout must be the JSON report's (the spector report contract): a note never carries one
    note = str(get_startup_note()).replace("{", "(").replace("}", ")")
    click.echo(click.style(f"{note}\n", fg="bright_black", italic=True))


def _below_root(file_path: Path, root: Optional[Path]) -> str:
    """POSIX path of *file_path* below *root* with a leading slash (``/pkg/x.py``); the full path when
    *file_path* is not under *root*.  Exclusions are matched against this so a directory ABOVE the
    scanned project (``/work/build/proj``, ``/srv/fixtures/proj``) can never exclude the project."""
    if root is not None:
        base = root if root.is_dir() else root.parent
        try:
            return "/" + str(file_path.relative_to(base)).replace("\\", "/")
        except ValueError:
            pass
    return str(file_path).replace("\\", "/")


def should_skip_file(file_path: Path, root: Optional[Path] = None) -> bool:
    """Determine if a file should be skipped during AST parsing."""
    path_str = _below_root(file_path, root)
    skip_patterns = [
        '/tests/fixtures/',
        '/test/fixtures/',
        '/testdata/',
        '/_fixtures/',
        '/fixtures/',
    ]
    for pattern in skip_patterns:
        if pattern in path_str.replace('\\', '/'):
            return True
    filename = file_path.name
    if filename.startswith('test_') or filename.endswith('_test.py'):
        if '/tests/' in path_str.replace('\\', '/') or '/test/' in path_str.replace('\\', '/'):
            return True
    return False


def _is_path_excluded(file_path: Path, root: Path, patterns: List[str]) -> bool:
    """Return True if *file_path* matches any of the *patterns* (fnmatch-style).

    Patterns are matched against the path relative to *root*, against the
    absolute path, and against each individual path component. This lets
    bare names like ".venv" or "node_modules" prune whole subtrees regardless
    of depth.
    """
    import fnmatch
    try:
        rel = file_path.relative_to(root)
    except ValueError:
        rel = file_path
    rel_str = str(rel).replace("\\", "/")
    if rel is file_path:                      # not under root: match the path as given
        abs_str = str(file_path).replace("\\", "/")
        parts = set(file_path.parts)
    else:                                     # under root: never look at directories above the root
        abs_str = "/" + rel_str
        parts = set(rel.parts)
    for pat in patterns:
        if fnmatch.fnmatch(rel_str, pat) or fnmatch.fnmatch(abs_str, pat):
            return True
        if pat in parts:
            return True
    return False


def _resolves_outside_root(file_path: Path, root: Path) -> bool:
    """Return True if *file_path* resolves to a location outside *root*.

    A symbolic link inside the scanned tree can point anywhere on the
    filesystem. Following one makes the scanner read a file the caller never
    asked for and report its absolute path, and with -f sarif the matched
    source line, back to whoever reads the report. Everything that leaves the
    tree is skipped.
    """
    try:
        real_root = root.resolve()
        real_path = file_path.resolve()
    except (OSError, RuntimeError):
        # Broken link, a symlink loop, or a permission error on a path
        # component. Nothing readable here, so treat it as out of scope.
        return True
    return real_path != real_root and real_root not in real_path.parents


@dataclass
class _AstRecord:
    """One Python file on its way through get_python_file_asts."""
    py_file: Path
    display_path: Any
    content: Optional[str] = None
    ast_json: Optional[str] = None
    skipped: bool = False
    problem: Optional[Problem] = None


def _report_ast_problem(problem: Problem, display_path: Any) -> None:
    """Print the user-facing message for a file that could not be read or parsed."""
    kind, msg, lineno = problem
    if kind == "warning":
        text = f"SyntaxWarning: there is a syntax warning in {display_path} - {msg} (line {lineno})"
        color = "yellow"
    elif kind == "syntax":
        text = f"SyntaxError: Could not parse {display_path} - {msg} (line {lineno})"
        color = "red"
    elif kind == "unicode":
        text = f"Warning: Could not read {display_path} - Invalid UTF-8 encoding ({msg})"
        color = "yellow"
    else:
        text = f"Warning: Could not read {display_path} - {msg}"
        color = "yellow"
    click.echo(click.style(text, fg=color))


def _encode_asts(
    records: List[_AstRecord],
    warnings_as_errors: bool,
    parallel: bool,
    on_note: Any,
) -> List[Any]:
    """Parse and encode *records* without a cache: the AST JSON, or a Problem, for each."""
    tasks = [(str(r.py_file), r.content or "", warnings_as_errors) for r in records]
    results = None
    if parallel:
        results = parallel_map(
            parse_and_encode_task, tasks, costs=[len(t[1]) for t in tasks], on_note=on_note
        )
    if results is None:
        results = [parse_and_encode_task(t) for t in tasks]
    return results


def get_python_file_asts(
    path: Path,
    enable_syntax_warnings: bool = False,
    _stats_meta: Optional[Dict[str, int]] = None,
    debug: bool = False,
    exclude: Optional[List[str]] = None,
    cache: Optional[IncrementalAstCache] = None,
    parallel: bool = False,
) -> List[Dict[str, Any]]:
    """
    Recursively finds Python files and returns their content and AST.

    Args:
        path: File or directory to scan.
        parallel: When True, files whose AST is not already cached are parsed
            and encoded in worker processes (only when there is enough work to
            pay for starting them; see ``_parallel.parallel_map``). Off by
            default so embedding hosts (e.g. the API server) never spawn
            processes; the CLI turns it on.
        enable_syntax_warnings: When True, SyntaxWarning is treated as an
            error and the offending file is excluded from results.
        _stats_meta: Optional dict that will be populated with
            ``{'skipped': N, 'errors': N}`` for use by StatsCollector.
            Defaults to None (no tracking).  Backward-compatible: callers
            that do not pass this argument are unaffected.
        cache: Optional incremental AST cache. When supplied (and syntax
            warnings are not being promoted to errors), the cached AST JSON
            is reused instead of re-running ast.parse + json.dumps. The cache
            suppresses SyntaxWarning internally, so it is bypassed whenever
            ``enable_syntax_warnings`` is True to preserve that diagnostic.
    """
    if _stats_meta is not None:
        _stats_meta['skipped'] = 0
        _stats_meta['errors']  = 0

    exclude_patterns = list(exclude or [])
    root = path if path.is_dir() else path.parent
    if path.is_dir():
        files_to_scan = []
        for p in path.glob("**/*.py"):
            if _is_path_excluded(p, root, exclude_patterns):
                continue
            if _resolves_outside_root(p, root):
                _dbg(
                    debug,
                    f"Info: Skipped {p} (link resolves outside the scanned directory)",
                    fg="blue",
                )
                continue
            files_to_scan.append(p)
    else:
        files_to_scan = [path]

    # Phase 1: read every source file, in file order. Skipped files and read errors are kept as
    # records too, so that all the messages below come out in file order.
    records: List[_AstRecord] = []
    for py_file in files_to_scan:
        if not py_file.is_file():
            continue
        display_path = py_file.relative_to(path) if path.is_dir() else py_file.name
        if should_skip_file(py_file, path):
            records.append(_AstRecord(py_file, display_path, skipped=True))
            continue
        try:
            # utf-8-sig: a leading byte order mark is no part of the source, as Python reads it (12126 files
            # of run43-30d's repositories could not be parsed for one)
            content = py_file.read_text(encoding="utf-8-sig")
        except Exception as e:
            records.append(_AstRecord(py_file, display_path, problem=describe_problem(e)))
            continue
        records.append(_AstRecord(py_file, display_path, content=content))

    # Phase 2: get the AST JSON for every file that was read (cache hits are cheap; the rest is
    # the expensive part and is spread over worker processes when `parallel` is set).
    pending = [r for r in records if r.content is not None]
    if pending:
        def on_note(msg: str) -> None:
            _dbg(debug, msg, fg="blue")

        outcomes: List[Any]
        if cache is not None and not enable_syntax_warnings:
            outcomes = cache.get_ast_json_batch(
                [(r.py_file, r.content or "") for r in pending],
                parallel=parallel,
                on_note=on_note,
            )
        else:
            outcomes = _encode_asts(pending, enable_syntax_warnings, parallel, on_note)
        for record, outcome in zip(pending, outcomes):
            if isinstance(outcome, str):
                record.ast_json = outcome
            else:
                record.problem = outcome

    # Phase 3: report, and collect the results, in file order.
    results: List[Dict[str, Any]] = []
    for record in records:
        if record.skipped:
            _dbg(
                debug,
                f"Info: Skipped {record.display_path} (test file or fixture)",
                fg="blue",
            )
            if _stats_meta is not None:
                _stats_meta['skipped'] += 1
        elif record.problem is not None:
            _report_ast_problem(record.problem, record.display_path)
            if _stats_meta is not None:
                _stats_meta['errors'] += 1
        else:
            results.append(
                {
                    "file_path": str(record.py_file.resolve()),
                    "content": record.content,
                    "ast_json": record.ast_json,
                }
            )

    return results


def _scan_to_issues(
    scan_path:      Path,
    config_path:    Optional[Path],
    severity_level: str,
    ai_scan:        bool,
    syntax_warnings: bool = False,
    debug:          bool  = False,
    cache:          Optional[IncrementalAstCache] = None,
) -> List:
    """Run a scan and return the filtered issue list. Used by watch mode."""
    config         = load_config(config_path)
    rules_toml_str = get_default_rules(ai_scan)

    if cache is None:
        cache = get_cache(scan_path)

    baseline_path = (
        scan_path / ".pyspector_baseline.json"
        if scan_path.is_dir()
        else scan_path.parent / ".pyspector_baseline.json"
    )
    ignored_fingerprints: set = set()
    if baseline_path.exists():
        try:
            with baseline_path.open("r") as f:
                ignored_fingerprints = set(
                    json.load(f).get("ignored_fingerprints", [])
                )
        except json.JSONDecodeError:
            pass

    python_files_data = get_python_file_asts(
        scan_path,
        enable_syntax_warnings=syntax_warnings,
        debug=debug,
        exclude=list(config.get("exclude", [])),
        cache=cache,
        parallel=True,
    )

    raw_issues = run_scan(
        str(scan_path.resolve()), rules_toml_str, config, python_files_data,
        verbose=debug,
    )

    severity_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_sev = severity_map[severity_level.upper()]

    return [
        issue for issue in raw_issues
        if severity_map[str(issue.severity).split(".")[-1].upper()] >= min_sev
        and issue.get_fingerprint() not in ignored_fingerprints
    ]


def _fmt_watch_issue(issue, tag: str, tag_color: str) -> str:
    """Format one issue as a compact single-line string for watch-mode diffs."""
    sev = str(issue.severity).split(".")[-1].upper()
    return (
        click.style(f"  {tag:<10}", fg=tag_color, bold=True)
        + "  "
        + click.style(f"[{sev}]", fg=_SEV_COLOR.get(sev, "white"))
        + f"  {issue.rule_id}"
        + f"  {issue.file_path}:{issue.line_number}"
        + f"  `{issue.code.strip()[:60]}`"
    )


# --- Main CLI Logic ---

@click.group()
@click.version_option(version=_get_version(), prog_name="pyspector")
@click.option('--ai', 'ai_scan', is_flag=True, default=False,
              help="Enable the specialized ruleset for AI/LLM vulnerability scanning.")
@click.option('-s', '--severity', 'severity_level',
              type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
              default='LOW', show_default=True,
              help="Minimum severity level to report.")
@click.option('-f', '--format', 'report_format',
              type=click.Choice(['console', 'json', 'sarif', 'html']),
              default='console', show_default=True,
              help="Output format: console, json, sarif, or html.")
@click.option('-c', '--config', 'config_path',
              type=click.Path(path_type=Path),
              help="Path to a pyspector.toml configuration file.")
@click.option('-o', '--output', 'output_file',
              type=click.Path(path_type=Path),
              help="Path to write the report to (default: stdout).")
@click.option('-u', '--url', 'repo_url', type=str,
              help="URL of a public GitHub or GitLab repository to clone and scan.")
@click.option('--supply-chain', is_flag=True, default=False,
              help="Check project dependencies against the OSV database for known CVEs.")
@click.option('--stats', 'show_stats', is_flag=True, default=False,
              help="Print a performance and findings statistics table after the scan.")
@click.option('--debug', is_flag=True, default=False,
              help="Show all informational/progress messages.")
@click.option('--wizard', is_flag=True, default=False,
              help="Launch interactive guided scan mode — ideal for first-time users.")
@click.option('--msg', 'show_msg', type=bool, default=None,
              help="Enable or disable the rotating contact message shown below the "
                   "banner (--msg=True / --msg=False). The setting persists across "
                   "future runs until changed again, so it only needs to be set once.")
@click.pass_context
def cli(
    ctx: click.Context,
    ai_scan: bool,
    severity_level: str,
    report_format: str,
    config_path: Optional[Path],
    output_file: Optional[Path],
    repo_url: Optional[str],
    supply_chain: bool,
    show_stats: bool,
    debug: bool,
    wizard: bool,
    show_msg: Optional[bool],
):
    """
    PySpector: A high-performance, security-focused static analysis tool
    for Python, powered by Rust.
    """
    ctx.ensure_object(dict)
    ctx.default_map = {
        'scan': {
            'ai_scan':        ai_scan,
            'severity_level': severity_level,
            'report_format':  report_format,
            'config_path':    config_path,
            'output_file':    output_file,
            'repo_url':       repo_url,
            'supply_chain':   supply_chain,
            'show_stats':     show_stats,
            'debug':          debug,
            'wizard':         wizard,
            'show_msg':       show_msg,
        },
        'watch': {
            'ai_scan':        ai_scan,
            'severity_level': severity_level,
            'config_path':    config_path,
            'debug':          debug,
            'show_msg':       show_msg,
        },
    }


def run_wizard():
    click.echo("\n🧙 PySpector Scan Wizard\n")

    mode = click.prompt(
        "What do you want to scan?",
        type=click.Choice(["local", "repo"]),
        default="local"
    )

    scan_path = None
    repo_url = None

    if mode == "local":
        scan_path = Path(click.prompt("Path to file or directory", type=str))
    else:
        repo_url = click.prompt("GitHub/GitLab repository URL", type=str)

    ai_scan = click.confirm("Enable AI / LLM vulnerability scanning?", default=False)

    severity_level = click.prompt(
        "Minimum severity level",
        type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
        default="LOW"
    )

    report_format = click.prompt(
        "Report format",
        type=click.Choice(["console", "json", "sarif", "html"]),
        default="console"
    )

    supply_chain = click.confirm("Check dependencies for CVE vulnerabilities?", default=False)
    syntax_warnings = click.confirm("Treat Python SyntaxWarnings as errors?", default=False)
    show_stats = click.confirm("Show scan performance statistics at the end?", default=False)
    debug = click.confirm("Show verbose debug output?", default=False)

    output_file = None
    if report_format != "console":
        output_file = Path(
            click.prompt("Output file path", type=str)
        )

    click.echo("\n[*] Wizard completed. Starting scan...\n")

    return {
        "scan_path":       scan_path,
        "repo_url":        repo_url,
        "ai_scan":         ai_scan,
        "severity_level":  severity_level,
        "report_format":   report_format,
        "output_file":     output_file,
        "supply_chain_scan": supply_chain,
        "syntax_warnings": syntax_warnings,
        "show_stats":      show_stats,
        "debug":           debug,
    }


# --- Verification / fixing options (pyspector scan --verify [--fix]) ---

_VERIFY_MODES = ("strict", "lenient")
_VERIFY_ONLY_OPTIONS = (
    ("runtime", "--runtime"), ("local", "--local"), ("verify_timeout", "--verify-timeout"),
    ("max_attempts", "--max-attempts"), ("allow_incomplete", "--allow-incomplete"),
    ("events_file", "--events-file"), ("docker_cpus", "--docker-cpus"),
    ("docker_memory", "--docker-memory"), ("pids_limit", "--pids-limit"),
    ("ai_exploit", "--ai-exploit"), ("ai_model", "--ai-model"), ("ai_rescue_model", "--ai-rescue-model"),
    ("ai_fix", "--ai-fix"), ("verify_candidate_hard_timeout", "--verify-candidate-hard-timeout"),
)
#: Exit code when the verification infrastructure itself failed (the report is still emitted).
EXIT_VERIFY_INFRASTRUCTURE = 3
#: Exit codes of ``--fail-on`` (JSSpector's): 1 when a reported finding is at or above the threshold, and 3 - the
#: same code as above, not a security result either - when the analysis is incomplete.
EXIT_FINDINGS = 1
EXIT_INCOMPLETE = EXIT_VERIFY_INFRASTRUCTURE
_SEVERITY_RANK: Dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


class _MemoryType(click.ParamType):
    """A memory size for ``--docker-memory``: ``512m``, ``2g``, ``1024`` (MB); converted to whole MB."""

    name = "size"

    _UNITS = {"k": 1.0 / 1024, "m": 1.0, "g": 1024.0, "": 1.0}

    def convert(self, value, param, ctx):
        if isinstance(value, int) and not isinstance(value, bool):
            text = str(value)
        else:
            text = str(value).strip().lower()
        if text.endswith("b"):
            text = text[:-1]
        unit = text[-1] if text and text[-1] in "kmg" else ""
        number = text[:-1] if unit else text
        try:
            amount = float(number)
        except ValueError:
            self.fail("%r is not a memory size (examples: 512m, 2g, 1024)" % (value,), param, ctx)
        megabytes = int(round(amount * self._UNITS[unit]))
        if amount <= 0 or megabytes < 1:
            self.fail("memory must be at least 1 MB, got %r" % (value,), param, ctx)
        return megabytes


class _ScanCommand(click.Command):
    """``scan`` with ``--verify`` taking an *optional* mode.

    Click would swallow the next word as the option's value (``scan --verify ./app`` would read
    ``./app`` as the mode).  Here a bare ``--verify`` (not followed by ``strict``/``lenient``) is rewritten to
    ``--verify strict`` before parsing, so the PATH argument is never consumed."""

    def parse_args(self, ctx, args):
        args = list(args)
        rewritten: List[str] = []
        for index, arg in enumerate(args):
            if arg == "--":
                rewritten.extend(args[index:])
                break
            rewritten.append(arg)
            if arg == "--verify":
                following = args[index + 1] if index + 1 < len(args) else None
                if following is None or following.lower() not in _VERIFY_MODES:
                    rewritten.append("strict")
        return super().parse_args(ctx, rewritten)


@dataclass
class _VerifyConfig:
    """Resolved verify/fix/recipe settings of one scan."""

    verify_options: Optional[Any] = None     # pyspector.verify.options.VerifyOptions (None: no verification)
    fix: bool = False
    use_recipes: bool = True
    corpus_dir: Optional[Path] = None
    events_file: Optional[Path] = None
    fix_ai: Optional[Any] = None             # pyspector.fix.ai_fix.FixAdvisor (None: deterministic fixes only)

    @property
    def enabled(self) -> bool:
        return self.verify_options is not None


def _build_verify_config(
    verify_mode: Optional[str], fix: bool, runtime: Optional[str], local: bool,
    verify_timeout: Optional[float], max_attempts: Optional[int], use_recipes: bool,
    corpus_dir: Optional[Path], allow_incomplete: bool, events_file: Optional[Path],
    docker_cpus: Optional[float], docker_memory: Optional[int], pids_limit: Optional[int],
    ai_exploit: bool = False, ai_model: Optional[str] = None, ai_rescue_model: Optional[str] = None,
    ai_fix: bool = False, fail_on: Optional[str] = None, verify_candidate_hard_timeout: Optional[float] = None,
) -> _VerifyConfig:
    """Validate the option combination and build the verification options (raises ``click.UsageError``)."""
    if fix and not verify_mode:
        raise click.UsageError(
            "--fix requires --verify: a fix is only proposed for findings whose exploit was verified "
            "(use `--verify --fix`)."
        )
    if corpus_dir is not None and not use_recipes:
        raise click.UsageError("--corpus cannot be combined with --no-recipes.")
    if local and runtime not in (None, "local"):
        raise click.UsageError("--local conflicts with --runtime %s." % runtime)
    if not verify_mode:
        given = {
            "runtime": runtime, "local": local or None, "verify_timeout": verify_timeout,
            "max_attempts": max_attempts, "allow_incomplete": (allow_incomplete and not fail_on) or None,
            "events_file": events_file, "docker_cpus": docker_cpus, "docker_memory": docker_memory,
            "pids_limit": pids_limit, "ai_exploit": ai_exploit or None, "ai_model": ai_model,
            "ai_rescue_model": ai_rescue_model, "ai_fix": ai_fix or None,
            "verify_candidate_hard_timeout": verify_candidate_hard_timeout,
        }
        for key, flag in _VERIFY_ONLY_OPTIONS:
            if given.get(key) is not None:
                if key == "allow_incomplete":       # with --fail-on it also accepts files that cannot be parsed
                    raise click.UsageError("--allow-incomplete only applies together with --verify or --fail-on.")
                raise click.UsageError("%s only applies together with --verify." % flag)
        return _VerifyConfig(fix=False, use_recipes=use_recipes, corpus_dir=corpus_dir)
    from .verify.options import VerifyOptions, VerifyOptionsError

    if ai_rescue_model and not ai_exploit:
        raise click.UsageError("--ai-rescue-model only applies together with --ai-exploit.")
    if ai_model and not (ai_exploit or ai_fix):
        raise click.UsageError("--ai-model only applies together with --ai-exploit or --ai-fix.")
    if ai_fix and not fix:
        raise click.UsageError("--ai-fix only applies together with --fix.")
    fix_ai = None
    if ai_fix:
        from .fix.ai_fix import ClaudeFixAdvisor

        fix_ai = ClaudeFixAdvisor(model=ai_model)
        if not fix_ai.cli.available():
            raise click.UsageError("--ai-fix needs the claude CLI (Claude Code) on PATH.")
    advisor = None
    if ai_exploit:
        from .verify.ai_exploit import ClaudeExploitAdvisor

        advisor = ClaudeExploitAdvisor(model=ai_model, rescue_model=ai_rescue_model)
        if not advisor.cli.available():
            raise click.UsageError("--ai-exploit needs the claude CLI (Claude Code) on PATH.")
    try:
        options = VerifyOptions.from_cli(
            mode=verify_mode, runtime=("local" if local else runtime), verify_timeout=verify_timeout,
            verify_candidate_hard_timeout=verify_candidate_hard_timeout,
            max_attempts=max_attempts, allow_incomplete=True if allow_incomplete else None,
            docker_cpus=docker_cpus, docker_memory=docker_memory, pids_limit=pids_limit,
            exploit_ai=advisor,
        )
    except VerifyOptionsError as exc:
        raise click.UsageError("Invalid verification option: %s" % exc)
    return _VerifyConfig(verify_options=options, fix=fix, use_recipes=use_recipes,
                         corpus_dir=corpus_dir, events_file=events_file, fix_ai=fix_ai)


@click.command(
    cls=_ScanCommand,
    help=(
        "Scan a file, directory, or remote Git repository for vulnerabilities.\n\n"
        "PATH: local file or directory to scan. Omit PATH and use --url to scan a remote repo."
    )
)
@click.argument(
    'path',
    type=click.Path(
        exists=True, file_okay=True, dir_okay=True,
        readable=True, path_type=Path
    ),
    required=False,
    metavar='[PATH]',
)
@click.option('-u', '--url', 'repo_url', type=str,
              help="URL of a public GitHub or GitLab repository to clone and scan.")
@click.option('-c', '--config', 'config_path',
              type=click.Path(exists=True, path_type=Path),
              help="Path to a pyspector.toml config file (overrides defaults).")
@click.option('-o', '--output', 'output_file',
              type=click.Path(path_type=Path),
              help="Path to write the report to (default: print to stdout).")
@click.option('-f', '--format', 'report_format',
              type=click.Choice(['console', 'json', 'sarif', 'html']),
              default='console',
              show_default=True,
              help="Output format: console, json, sarif, or html.")
@click.option('-s', '--severity', 'severity_level',
              type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
              default='LOW',
              show_default=True,
              help="Minimum severity level to report.")
@click.option('--ai', 'ai_scan', is_flag=True, default=False,
              help="Enable the specialized ruleset for AI/LLM vulnerability scanning.")
@click.option('--supply-chain', is_flag=True, default=False,
              help="Check project dependencies against the OSV database for known CVEs.")
@click.option('--syntax-warnings', is_flag=True, default=False,
              help="Treat Python SyntaxWarnings as errors and exclude affected files.")
@click.option('--wizard', is_flag=True,
              help="Launch interactive guided scan mode — ideal for first-time users.")
@click.option('--stats', 'show_stats', is_flag=True, default=False,
              help=(
                  "Print a detailed performance and findings statistics table "
                  "at the end of the scan (LoC/sec, memory, engine breakdown, "
                  "top rules, top files, vulnerability density, and more)."
              ))
@click.option('--debug', is_flag=True, default=False,
              help="Show all informational/progress messages and the banner. "
                   "Without this flag only findings, warnings and errors are printed.")
@click.option('--msg', 'show_msg', type=bool, default=None,
              help="Enable or disable the rotating contact message shown below the "
                   "banner (--msg=True / --msg=False). The setting persists across "
                   "future runs until changed again, so it only needs to be set once.")
@click.option('--json', 'json_only', is_flag=True, default=False,
              help="Write only the JSON report to stdout (as -f json, without the banner or messages), for "
                   "tools that read the output.")
@click.option('--verify', 'verify_mode', is_flag=False, flag_value='strict', default=None,
              type=click.Choice(list(_VERIFY_MODES), case_sensitive=False), metavar='[strict|lenient]',
              help="Verify findings by exploiting them in an isolated sandbox. Bare --verify means "
                   "'strict' (only a complete causal proof is 'verified'); 'lenient' tolerates a failing "
                   "legitimate control. Adds exploitation/poc fields to the JSON report.")
@click.option('--fix', 'fix', is_flag=True, default=False,
              help="Propose deterministic fixes (unified diffs) for verified findings and prove them "
                   "with the exploit and the project's tests. Requires --verify. Never edits your files.")
@click.option('--runtime', 'runtime', type=click.Choice(['auto', 'docker', 'local']), default=None,
              help="Verification sandbox: docker (isolated), local (host processes; only in a disposable "
                   "environment: PYSPECTOR_DISPOSABLE=1 or inside a container) or auto (docker when "
                   "available). Default: auto. Requires --verify.")
@click.option('--local', 'local', is_flag=True, default=False,
              help="Alias for --runtime local (needs PYSPECTOR_DISPOSABLE=1 or a container).")
@click.option('--verify-timeout', 'verify_timeout', type=click.FloatRange(min=0, min_open=True), default=None,
              metavar='SECONDS', help="Wall-clock budget of the exploit phase per finding, from when its app is "
                                      "ready (default 120). The first attempt that reaches the planned sink without "
                                      "completing the proof extends it once, to twice this after that attempt.")
@click.option('--verify-candidate-hard-timeout', 'verify_candidate_hard_timeout',
              type=click.FloatRange(min=0, min_open=True), default=None, metavar='SECONDS',
              help="Ceiling for a finding whose attempts never reached the planned sink: no exploit plan or AI lane "
                   "starts later than this after its app is ready (default 180; every verified exploit reached its "
                   "sink within about a minute). A finding stopped by a time budget is reported skipped, not "
                   "not-reproduced.")
@click.option('--max-attempts', 'max_attempts', type=click.IntRange(min=1), default=None,
              help="Exploit plans tried per finding (recipe-guided and native; default 4).")
@click.option('--recipes/--no-recipes', 'use_recipes', default=True,
              help="Use stable detection/exploit/fix recipes from the corpus (default) or disable them.")
@click.option('--corpus', 'corpus_dir',
              type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path), default=None,
              help="Recipe corpus directory to use instead of the packaged one.")
@click.option('--allow-incomplete', 'allow_incomplete', is_flag=True, default=False,
              help="Keep verifying when a planned sink cannot be instrumented. With --fail-on, files that could "
                   "not be read or parsed do not make the scan exit with code 3.")
@click.option('--fail-on', 'fail_on', default=None, metavar='SEVERITY',
              type=click.Choice(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], case_sensitive=False),
              help="Exit with code 1 when a reported finding (after --severity and the baseline) is at or above "
                   "SEVERITY (LOW, MEDIUM, HIGH or CRITICAL), and with code 3 when the analysis is incomplete: a "
                   "file could not be read or parsed (see --allow-incomplete), or the clone, the scan engine, the "
                   "report or the verification infrastructure failed. Without it, findings do not change the exit "
                   "code.")
@click.option('--events-file', 'events_file', type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Append structured JSONL timing/attribution events of the verification to this file "
                   "(PYSPECTOR_VERIFY_PROGRESS=1 streams them to stderr).")
@click.option('--docker-cpus', 'docker_cpus', type=click.FloatRange(min=0, min_open=True), default=None,
              help="CPU limit of the Docker sandbox (default 1).")
@click.option('--docker-memory', 'docker_memory', type=_MemoryType(), default=None, metavar='SIZE',
              help="Memory limit of the Docker sandbox, e.g. 1g or 512m (default 1g).")
@click.option('--pids-limit', 'pids_limit', type=click.IntRange(min=1), default=None,
              help="Process limit of the Docker sandbox (default 256).")
@click.option('--ai-exploit', 'ai_exploit', is_flag=True, default=False,
              help="When native and recipe plans do not reproduce a finding, ask a model (claude CLI) for a "
                   "bounded alternative request shape, and after positive evidence for one rescue; every "
                   "suggestion is validated and must pass the same proof. Sends finding context and source "
                   "excerpts to the model.")
@click.option('--ai-fix', 'ai_fix', is_flag=True, default=False,
              help="When no deterministic codemod is proven for a verified finding, ask a model (claude CLI) "
                   "for the source change: up to 3 candidates, then a recovery with two independently "
                   "directed candidates and a synthesis. Every candidate must pass the same six-step proof. "
                   "Sends the vulnerable file to the model. Requires --fix.")
@click.option('--ai-model', 'ai_model', type=str, default=None,
              help="Model of the AI exploit alternative lane and of the AI fix lane (default "
                   "claude-sonnet-5-5).")
@click.option('--ai-rescue-model', 'ai_rescue_model', type=str, default=None,
              help="Model of the rescue lane (default claude-opus-5-5).")
def run_scan_command(
    path:             Optional[Path],
    repo_url:         Optional[str],
    config_path:      Optional[Path],
    output_file:      Optional[Path],
    report_format:    str,
    severity_level:   str,
    ai_scan:          bool,
    supply_chain:     bool,
    syntax_warnings:  bool,
    wizard:           bool,
    show_stats:       bool,
    debug:            bool,
    show_msg:         Optional[bool],
    json_only:        bool,
    verify_mode:      Optional[str],
    fix:              bool,
    runtime:          Optional[str],
    local:            bool,
    verify_timeout:   Optional[float],
    verify_candidate_hard_timeout: Optional[float],
    max_attempts:     Optional[int],
    use_recipes:      bool,
    corpus_dir:       Optional[Path],
    allow_incomplete: bool,
    events_file:      Optional[Path],
    docker_cpus:      Optional[float],
    docker_memory:    Optional[int],
    pids_limit:       Optional[int],
    ai_exploit:       bool = False,
    ai_model:         Optional[str] = None,
    ai_rescue_model:  Optional[str] = None,
    ai_fix:           bool = False,
    fail_on:          Optional[str] = None,
):
    """The main scan command with stats support."""

    verify_cfg = _build_verify_config(
        verify_mode.lower() if verify_mode else None, fix, runtime, local, verify_timeout, max_attempts,
        use_recipes, corpus_dir, allow_incomplete, events_file, docker_cpus, docker_memory, pids_limit,
        ai_exploit, ai_model, ai_rescue_model, ai_fix, fail_on=fail_on,
        verify_candidate_hard_timeout=verify_candidate_hard_timeout,
    )
    # with --fail-on, 1 means findings only: a repository that cannot be cloned is not a security result either
    clone_failed = EXIT_INCOMPLETE if fail_on else 1
    exit_code = 0


    if json_only:
        report_format = "json"               # stdout carries the report alone: the reader parses all of it
    else:
        _print_banner()
        handle_msg_flag(show_msg)

    # --- Wizard Mode ---
    if wizard:
        params = run_wizard()

        if params["repo_url"]:
            try:
                _parsed   = urlparse(params["repo_url"])
                _hostname = _parsed.hostname or ""
            except Exception:
                _hostname = ""

            if _hostname not in ("github.com", "gitlab.com"):
                raise click.BadParameter(
                    "URL must be a public GitHub or GitLab repository."
                )
            with tempfile.TemporaryDirectory() as temp_dir:
                _dbg(params["debug"], f"[*] Cloning '{params['repo_url']}' into temporary directory...")
                subprocess.run(
                    ['git', 'clone', '--depth', '1', params["repo_url"], temp_dir],
                    check=True, capture_output=True, text=True,
                )
                _execute_scan(
                    Path(temp_dir),
                    config_path,
                    params["output_file"],
                    params["report_format"],
                    params["severity_level"],
                    params["ai_scan"],
                    supply_chain_scan=params["supply_chain_scan"],
                    syntax_warnings=params["syntax_warnings"],
                    show_stats=params["show_stats"],
                    debug=params["debug"],
                    trusted_tree=False,
                )
        else:
            _execute_scan(
                params["scan_path"],
                config_path,
                params["output_file"],
                params["report_format"],
                params["severity_level"],
                params["ai_scan"],
                supply_chain_scan=params["supply_chain_scan"],
                syntax_warnings=params["syntax_warnings"],
                show_stats=params["show_stats"],
                debug=params["debug"],
            )
        return

    if not path and not repo_url:
        raise click.UsageError("You must provide either a PATH or a --url to scan.")
    if path and repo_url:
        raise click.UsageError("You cannot provide both a PATH and a --url.")

    if repo_url:
        try:
            _parsed   = urlparse(repo_url)
            _hostname = _parsed.hostname or ""
        except Exception:
            _hostname = ""

        if _hostname not in ("github.com", "gitlab.com"):
            raise click.BadParameter(
                "URL must be a public GitHub or GitLab repository."
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            _dbg(debug, f"[*] Cloning '{repo_url}' into temporary directory...")
            try:
                subprocess.run(
                    ['git', 'clone', '--depth', '1', repo_url, temp_dir],
                    check=True, capture_output=True, text=True,
                )
                exit_code = _execute_scan(
                    Path(temp_dir), config_path, output_file,
                    report_format, severity_level, ai_scan,
                    supply_chain,
                    syntax_warnings, show_stats, debug,
                    verify_cfg=verify_cfg, fail_on=fail_on, allow_incomplete=allow_incomplete,
                    trusted_tree=False,
                ) or 0
            except subprocess.CalledProcessError as e:
                click.echo(
                    click.style(
                        f"Error: Failed to clone repository.\n{e.stderr}", fg="red"
                    )
                )
                sys.exit(clone_failed)
            except FileNotFoundError:
                click.echo(
                    click.style(
                        "Error: 'git' command not found. "
                        "Please ensure Git is installed and in your PATH.",
                        fg="red",
                    )
                )
                sys.exit(clone_failed)
    else:
        exit_code = _execute_scan(
            path, config_path, output_file,
            report_format, severity_level, ai_scan,
            supply_chain,
            syntax_warnings, show_stats, debug,
            verify_cfg=verify_cfg, fail_on=fail_on, allow_incomplete=allow_incomplete,
        ) or 0

    if exit_code:
        sys.exit(exit_code)


def _execute_scan(
    scan_path:        Path,
    config_path:      Optional[Path],
    output_file:      Optional[Path],
    report_format:    str,
    severity_level:   str,
    ai_scan:          bool,
    supply_chain_scan: bool   = False,
    syntax_warnings:   bool   = False,
    show_stats:        bool   = False,
    debug:             bool   = False,
    verify_cfg:        Optional[_VerifyConfig] = None,
    fail_on:           Optional[str] = None,
    allow_incomplete:  bool   = False,
    trusted_tree:      bool   = True,
) -> Optional[int]:
    """
    Core scan orchestrator.  Returns a process exit code (0, or ``EXIT_VERIFY_INFRASTRUCTURE`` when the
    verification infrastructure failed; the report is emitted either way) or ``None`` after an error
    that was already reported.  With *fail_on* (``--fail-on``) the code also gates on the findings: see
    ``_fail_on_exit_code``; an error that stopped the scan then returns ``EXIT_INCOMPLETE`` instead of ``None``.

    ``trusted_tree=False`` scans a tree PySpector does not own (a ``--url`` clone): its
    ``.pyspector_baseline.json`` is not read, since it could list the tree's own findings, and the AST cache is
    private (``ast_cache.private_cache``), never in the tree.  Those are the two things a tree can set: the
    configuration comes only from ``--config``, and PySpector has no inline-ignore comments.

    When *show_stats* is True a StatsCollector is attached to the run.
    It samples resource usage in a background thread, records per-phase
    metrics, and prints the ASCII stats table after the normal report.
    """

    # ── Stats initialisation ──────────────────────────────────────────────
    stats: Optional[StatsCollector] = None
    if show_stats:
        stats = StatsCollector()
        stats.start()

    start_time = time.time()

    verify_cfg      = verify_cfg or _VerifyConfig()
    config          = load_config(config_path)
    rules_toml_str  = get_default_rules(ai_scan)
    # Stable detection recipes extend the ruleset (an empty corpus leaves the rules byte-identical).
    rules_toml_str, _recipe_fragment = apply_detection_recipes(
        rules_toml_str, verify_cfg.use_recipes, verify_cfg.corpus_dir,
    )
    if _recipe_fragment:
        _dbg(debug, f"[*] Detection recipes: {len(_recipe_fragment.entries)} ruleset entries compiled.")

    # Let the stats collector parse the rule TOML to build its detection map
    if stats:
        stats.record_rules(rules_toml_str)

    _dbg(debug, f"[*] Starting PySpector scan on '{scan_path}'...")

    # ── AST Cache ─────────────────────────────────────────────────────────
    cache_scope = nullcontext(get_cache(scan_path)) if trusted_tree else private_cache()

    # ── Load Baseline ─────────────────────────────────────────────────────
    baseline_path = (
        scan_path / ".pyspector_baseline.json"
        if scan_path.is_dir()
        else scan_path.parent / ".pyspector_baseline.json"
    )
    ignored_fingerprints: set = set()
    if not trusted_tree:
        if baseline_path.exists():
            _dbg(debug, f"[*] Not loading '{baseline_path.name}': a cloned repository's baseline is not trusted.")
    elif baseline_path.exists():
        try:
            with baseline_path.open('r') as f:
                baseline_data = json.load(f)
                ignored_fingerprints = set(
                    baseline_data.get("ignored_fingerprints", [])
                )
                _dbg(
                    debug,
                    f"[*] Loaded baseline from '{baseline_path}', "
                    f"ignoring {len(ignored_fingerprints)} known issues.",
                )
        except json.JSONDecodeError:
            click.echo(
                click.style(
                    f"Warning: Could not parse baseline file '{baseline_path}'.",
                    fg="yellow",
                )
            )

    # ── AST Generation ────────────────────────────────────────────────────
    t_parse = time.time()
    ast_stats_meta: Dict[str, int] = {}
    with cache_scope as cache:
        python_files_data = get_python_file_asts(
            scan_path,
            enable_syntax_warnings=syntax_warnings,
            _stats_meta=ast_stats_meta,
            debug=debug,
            exclude=list(config.get("exclude", [])),
            cache=cache,
            parallel=True,
        )
    _dbg(debug, f"[*] Successfully parsed {len(python_files_data)} Python files in {time.time()-t_parse:.2f}s")

    if stats:
        stats.record_files(
            python_files_data,
            skipped=ast_stats_meta.get('skipped', 0),
            errors=ast_stats_meta.get('errors',  0),
        )

    # ── Supply Chain Scanning ─────────────────────────────────────────────
    if supply_chain_scan:
        try:
            from pyspector._rust_core import scan_supply_chain
            _dbg(debug, "\n[*] Scanning dependencies for known vulnerabilities...")
            dep_vulns = scan_supply_chain(str(scan_path.resolve()), verbose=debug)

            if dep_vulns:
                click.echo(f"\n{'='*60}")
                click.echo(f"  SUPPLY CHAIN VULNERABILITIES ({len(dep_vulns)} found)")
                click.echo(f"{'='*60}")

                for vuln in dep_vulns:
                    sev_color = {
                        'CRITICAL': 'bright_red',
                        'HIGH':     'red',
                        'MEDIUM':   'yellow',
                        'LOW':      'blue',
                        'UNKNOWN':  'white',
                    }.get(vuln['severity'], 'white')

                    click.echo(
                        f"\n[{click.style(vuln['severity'], fg=sev_color)}] "
                        f"{vuln['dependency']} @ {vuln['version']}"
                    )
                    click.echo(f"    Vulnerability: {vuln['vulnerability_id']}")
                    click.echo(f"    File: {vuln['file']}")
                    click.echo(f"    Summary: {vuln['summary'][:100]}...")
                    if vuln.get('fixed_version'):
                        click.echo(f"    Fixed in: {vuln['fixed_version']}")
                click.echo()
            else:
                _dbg(debug, "[+] No known vulnerabilities found in dependencies")
        except ImportError:
            click.echo(
                click.style(
                    "Error: Supply chain scanner not available. Reinstall PySpector.",
                    fg="red",
                )
            )
        except Exception as e:
            click.echo(click.style(f"Error during supply chain scan: {e}", fg="red"))

    # ── Run Scan (Rust core) ───────────────────────────────────────────────
    t_rust = time.time()
    try:
        raw_issues = run_scan(
            str(scan_path.resolve()), rules_toml_str, config, python_files_data,
            verbose=debug,
        )
        _dbg(debug, f"[*] Rust core scan: {time.time()-t_rust:.2f}s")
    except ValueError as e:
        click.echo(
            click.style(
                f"Configuration error: {e}\n"
                "Invalid configuration detected. "
                "Please verify your settings and retry.",
                fg="red",
            )
        )
        if stats:
            stats.stop()
        return EXIT_INCOMPLETE if fail_on else None
    except RuntimeError as e:
        click.echo(
            click.style(
                f"Runtime error during execution: {e}\n"
                "The scan engine encountered an operational error. "
                "Please retry or open an Issue if the problem persists.",
                fg="red",
            )
        )
        if stats:
            stats.stop()
        return EXIT_INCOMPLETE if fail_on else None
    except Exception as e:
        click.echo(
            click.style(
                f"A critical Exception was raised during the scan process: {e}",
                fg="red",
            )
        )
        if stats:
            stats.stop()
        return EXIT_INCOMPLETE if fail_on else None

    # Record raw issues before any filtering
    if stats:
        stats.record_raw_issues(raw_issues)

    # ── Filter by Severity and Baseline ───────────────────────────────────
    severity_map = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
    min_severity_val = severity_map[severity_level.upper()]

    # Separate the two filter passes so we can count each independently
    severity_passed = [
        issue for issue in raw_issues
        if severity_map[str(issue.severity).split('.')[-1].upper()] >= min_severity_val
    ]
    final_issues = [
        issue for issue in severity_passed
        if issue.get_fingerprint() not in ignored_fingerprints
    ]

    _severity_filtered = len(raw_issues) - len(severity_passed)
    _baseline_ignored  = len(severity_passed) - len(final_issues)

    if stats:
        stats.record_final_issues(
            final_issues,
            severity_filtered=_severity_filtered,
            baseline_ignored=_baseline_ignored,
        )

    # ── Descriptors, verification, fixing ──────────────────────────────────
    scan_root = scan_path.resolve() if scan_path.is_dir() else scan_path.resolve().parent
    exit_code = 0
    descriptors = None
    pipeline_result = None
    if report_format == "json" or verify_cfg.enabled:
        try:
            from .findings.enrich import descriptors_from_issues
            descriptors = descriptors_from_issues(final_issues, str(scan_root))
        except Exception as e:  # never fail a scan because enrichment failed: v1 fields only
            click.echo(click.style(f"Warning: could not build finding descriptors: {e}", fg="yellow"), err=True)
    if verify_cfg.enabled and descriptors is not None:
        pipeline_result, exit_code = _run_verification(
            scan_path, final_issues, descriptors, verify_cfg, debug,
        )
    elif verify_cfg.enabled:
        click.echo(click.style("Verification skipped: finding descriptors are unavailable.", fg="red"), err=True)
        exit_code = EXIT_VERIFY_INFRASTRUCTURE

    # ── Generate Report ────────────────────────────────────────────────────
    reporter = Reporter(
        final_issues, report_format,
        scan_root=scan_root,
        descriptors=descriptors,
        verification=pipeline_result.verification if pipeline_result else None,
        fixes=pipeline_result.fixes if pipeline_result else None,
        meta=pipeline_result.meta if pipeline_result else None,
    )
    output   = reporter.generate()

    if output_file:
        try:
            output_file.write_text(output, encoding='utf-8')
            _dbg(debug, f"\n[+] Report saved to '{output_file}'")
        except IOError as e:
            click.echo(click.style(f"Error writing to output file: {e}", fg="red"))
            if fail_on:
                exit_code = exit_code or EXIT_INCOMPLETE     # no report to act on: not a security result
    else:
        _write_stdout(output)

    end_time = time.time()
    _dbg(
        debug,
        f"\n[*] Scan finished in {end_time - start_time:.2f} seconds. "
        f"Found {len(final_issues)} issues.",
    )
    if len(raw_issues) > len(final_issues):
        _dbg(
            debug,
            f"[*] Ignored {len(raw_issues) - len(final_issues)} issues "
            f"based on severity level or baseline.",
        )

    # ── Stats Table ────────────────────────────────────────────────────────
    if stats:
        stats.stop()
        click.echo("\n")
        click.echo(stats.render_table())

    if fail_on:
        exit_code = _fail_on_exit_code(
            exit_code, final_issues, fail_on, ast_stats_meta.get('errors', 0), allow_incomplete,
        )
    sys.stdout.flush()
    sys.stderr.flush()
    return exit_code


def _fail_on_exit_code(exit_code: int, issues: List, fail_on: str, unreadable: int, allow_incomplete: bool) -> int:
    """The exit code of ``scan --fail-on`` (JSSpector's semantics): ``EXIT_INCOMPLETE`` when the analysis is
    incomplete - ``exit_code`` already says so (the verification infrastructure failed), or *unreadable* files
    could not be read or parsed and --allow-incomplete was not given - else ``EXIT_FINDINGS`` when a reported
    finding is at or above *fail_on*, else 0."""
    if exit_code:
        return exit_code
    if unreadable and not allow_incomplete:
        click.echo(click.style(
            f"Error: analysis incomplete: {unreadable} file{'s' if unreadable != 1 else ''} could not be read or "
            "parsed (named above); pass --allow-incomplete to accept that.", fg="red"), err=True)
        return EXIT_INCOMPLETE
    threshold = _SEVERITY_RANK[fail_on.upper()]
    failing = sum(1 for issue in issues
                  if _SEVERITY_RANK[str(issue.severity).split('.')[-1].upper()] >= threshold)
    if failing:
        click.echo(f"[!] --fail-on {fail_on}: {failing} finding{'s' if failing != 1 else ''} at or above "
                   f"{fail_on}.", err=True)
        return EXIT_FINDINGS
    return 0


def _run_verification(scan_path: Path, issues: List, descriptors: List, verify_cfg: _VerifyConfig,
                      debug: bool):
    """Run the verify/fix pipeline.  Returns ``(PipelineResult | None, exit_code)``.

    Messages go to stderr (stdout carries only the report); infrastructure trouble is reported clearly
    and yields ``EXIT_VERIFY_INFRASTRUCTURE`` while the report is still produced."""
    from .verify.pipeline import PipelineOptions, run_pipeline

    options = PipelineOptions(
        verify=True, fix=verify_cfg.fix, verify_options=verify_cfg.verify_options,
        use_recipes=verify_cfg.use_recipes,
        corpus_dir=str(verify_cfg.corpus_dir) if verify_cfg.corpus_dir else None,
        events_file=str(verify_cfg.events_file) if verify_cfg.events_file else None,
        fix_ai=verify_cfg.fix_ai,
    )
    t0 = time.time()
    try:
        result = run_pipeline(scan_path, issues, options, descriptors=descriptors)
    except Exception as e:
        click.echo(click.style(
            f"Error: the verification pipeline failed: {type(e).__name__}: {e}. "
            "The report contains the scan findings without verification.", fg="red"), err=True)
        return None, EXIT_VERIFY_INFRASTRUCTURE
    summary = result.meta.get("summary", {})
    outcomes = ", ".join(f"{count} {name}" for name, count in (summary.get("outcomes") or {}).items())
    line = f"[*] Verification ({result.meta.get('mode')}, runtime {result.meta.get('runtime')}): "
    line += f"{summary.get('verified', 0)} of {summary.get('total', 0)} findings verified"
    if outcomes:
        line += f" ({outcomes})"
    if verify_cfg.fix:
        line += f"; fixes proven: {summary.get('fixes_proven', 0)} of {len(result.fixes)} attempted"
    click.echo(f"{line} in {time.time() - t0:.1f}s.", err=True)
    for message in result.infrastructure_errors:
        click.echo(click.style(f"Error: {message}", fg="red"), err=True)
    return result, (EXIT_VERIFY_INFRASTRUCTURE if result.infrastructure_errors else 0)


@click.command(
    help="Start the interactive TUI to review and baseline findings."
)
@click.argument(
    'report_file',
    type=click.Path(exists=True, readable=True, path_type=Path),
)
def triage_command(report_file: Path):
    """The TUI command for baselining."""
    if not report_file.name.endswith('.json'):
        click.echo(
            click.style(
                "Error: Triage mode only supports JSON report files "
                "generated by PySpector.",
                fg="red",
            )
        )
        return

    try:
        with report_file.open('r', encoding='utf-8') as f:
            issues_data = json.load(f)

        baseline_path = report_file.parent / ".pyspector_baseline.json"
        run_triage_tui(issues_data.get("issues", []), baseline_path)

    except (json.JSONDecodeError, IOError) as e:
        click.echo(click.style(f"Error reading report file: {e}", fg="red"))



@click.command(
    help=(
        "Watch a directory or file and re-scan on every .py change.\n\n"
        "Runs a full initial scan on startup, then re-scans whenever a\n"
        ".py file is created, modified, or deleted. Only new and resolved\n"
        "findings are printed after each re-scan."
    )
)
@click.argument(
    "path",
    type=click.Path(
        exists=True, file_okay=True, dir_okay=True,
        readable=True, path_type=Path,
    ),
)
@click.option(
    "-s", "--severity", "severity_level",
    type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
    default="LOW", show_default=True,
    help="Minimum severity level to report.",
)
@click.option(
    "--ai", "ai_scan", is_flag=True, default=False,
    help="Enable specialized scanning for AI/LLM vulnerabilities.",
)
@click.option(
    "-c", "--config", "config_path",
    type=click.Path(exists=True, path_type=Path),
    help="Path to a pyspector.toml config file.",
)
@click.option(
    "--debounce", default=1.0, show_default=True, metavar="SECONDS",
    help="Wait this many seconds after the last change before re-scanning.",
)
@click.option(
    "--debug", is_flag=True, default=False,
    help="Show verbose progress output.",
)
@click.option(
    "--msg", "show_msg", type=bool, default=None,
    help="Enable or disable the rotating contact message shown below the "
         "banner (--msg=True / --msg=False). The setting persists across "
         "future runs until changed again, so it only needs to be set once.",
)
def watch_command(
    path:           Path,
    severity_level: str,
    ai_scan:        bool,
    config_path:    Optional[Path],
    debounce:       float,
    debug:          bool,
    show_msg:       Optional[bool],
) -> None:
    """Continuous watch mode: re-scan on every .py file change."""
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
    except ImportError:
        click.echo(
            "Error: 'watchdog' is required for watch mode.\n"
            "Install it with:  pip install 'watchdog>=3.0'"
        )
        sys.exit(1)

    _print_banner()
    handle_msg_flag(show_msg)
    click.echo(f"[*] Watch mode  —  " + click.style(str(path), bold=True))
    click.echo(
        f"    Severity : {severity_level}"
        f"  |  AI rules : {'on' if ai_scan else 'off'}"
        f"  |  Debounce : {debounce}s"
        f"  |  Ctrl+C to stop\n"
    )

    _DIVIDER      = "─" * 62
    _BOLD_DIVIDER = "─" * 62

    # ── Shared mutable state (accessed from background timer threads) ─────
    cache   = get_cache(path)
    # Use containers so nested functions can mutate without `nonlocal`
    _state:   Dict[str, Any] = {"prev_fps": {}}  # fingerprint -> issue
    _changed: set             = set()
    _lock                     = threading.Lock()
    _pending: List            = [None]            # [Optional[threading.Timer]]

    # ── Initial full scan ─────────────────────────────────────────────────
    click.echo("[~] Running initial scan...")
    try:
        initial = _scan_to_issues(
            path, config_path, severity_level, ai_scan, debug=debug, cache=cache
        )
    except Exception as exc:
        click.echo(f"[!] Initial scan failed: {exc}")
        initial = []

    _state["prev_fps"] = {iss.get_fingerprint(): iss for iss in initial}

    if initial:
        click.echo(f"\n[!] Initial scan: {len(initial)} issue(s) found:")
        click.echo(Reporter(initial, "console").generate())
    else:
        click.echo("[+] Initial scan: clean — no issues found.")

    click.echo("\n[*] Watching for changes...\n")

    # ── Re-scan + diff ────────────────────────────────────────────────────
    def _do_rescan() -> None:
        with _lock:
            changed_snapshot = set(_changed)
            _changed.clear()
            _pending[0] = None

        ts = time.strftime("%H:%M:%S")
        if changed_snapshot:
            names = sorted(Path(p).name for p in changed_snapshot)
            label = ", ".join(names[:3]) + (
                f" (+{len(names) - 3} more)" if len(names) > 3 else ""
            )
        else:
            label = "re-scan"

        click.echo(_BOLD_DIVIDER)
        click.echo(f"[{ts}] " + click.style(label, bold=True))
        click.echo(_BOLD_DIVIDER)

        try:
            new_issues = _scan_to_issues(
                path, config_path, severity_level, ai_scan, debug=debug, cache=cache
            )
        except Exception as exc:
            click.echo(f"  [!] Scan error: {exc}")
            click.echo(_DIVIDER + "\n")
            return

        new_fps  = {iss.get_fingerprint(): iss for iss in new_issues}
        prev_fps = _state["prev_fps"]

        appeared = [iss for fp, iss in new_fps.items()  if fp not in prev_fps]
        resolved = [iss for fp, iss in prev_fps.items() if fp not in new_fps]

        if not appeared and not resolved:
            click.echo("  No change in findings.")
        else:
            for iss in appeared:
                click.echo(_fmt_watch_issue(iss, "NEW", "red"))
            for iss in resolved:
                click.echo(_fmt_watch_issue(iss, "RESOLVED", "green"))

        n_new = len(appeared)
        n_res = len(resolved)
        total = len(new_issues)
        click.echo(_DIVIDER)
        click.echo(
            f"  {click.style(f'Active: {total}', bold=True)}"
            f"  ·  +{n_new} new"
            f"  ·  -{n_res} resolved\n"
        )

        _state["prev_fps"] = new_fps

    # ── Debounce scheduler ────────────────────────────────────────────────
    def _schedule(file_path: str) -> None:
        with _lock:
            _changed.add(file_path)
            if _pending[0] is not None:
                _pending[0].cancel()
            t = threading.Timer(debounce, _do_rescan)
            _pending[0] = t
            t.start()

    # ── Watchdog handler: only cares about .py files ──────────────────────
    class _PyHandler(FileSystemEventHandler):
        def _dispatch(self, event) -> None:
            if event.is_directory:
                return
            for attr in ("src_path", "dest_path"):
                p = getattr(event, attr, "")
                if p and p.endswith(".py"):
                    _schedule(p)
                    return

        def on_modified(self, event) -> None: self._dispatch(event)
        def on_created(self,  event) -> None: self._dispatch(event)
        def on_deleted(self,  event) -> None: self._dispatch(event)
        def on_moved(self,    event) -> None: self._dispatch(event)

    watch_root = str(path if path.is_dir() else path.parent)
    observer   = Observer()
    observer.schedule(_PyHandler(), path=watch_root, recursive=True)
    observer.start()

    try:
        while observer.is_alive():
            observer.join(timeout=1.0)
    except KeyboardInterrupt:
        pass
    finally:
        with _lock:
            if _pending[0] is not None:
                _pending[0].cancel()
        observer.stop()
        observer.join()
        click.echo("\n[*] Watch mode stopped.")


# Add commands to the CLI group
cli.add_command(run_scan_command, name="scan")
cli.add_command(triage_command,   name="triage")
cli.add_command(watch_command,    name="watch")

# --- online controller and recipe tooling (additive registrations) ---
from .online.cli import online_command  # noqa: E402
from .evolve.cli import recipes  # noqa: E402

cli.add_command(online_command,    name="online")
cli.add_command(recipes,           name="recipes")

# --- the attack surface and the meaning of rules and findings (additive registrations) ---
from .inspect_cli import explain_command, routes_command  # noqa: E402

cli.add_command(routes_command,    name="routes")
cli.add_command(explain_command,   name="explain")

# --- evolution measured on real findings (additive registration) ---
from .evolve.evolve_cli import evolve  # noqa: E402

cli.add_command(evolve,            name="evolve")
