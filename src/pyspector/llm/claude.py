"""Locked-down ``claude -p`` client.

Every call runs the Claude Code CLI in print mode with no tools, no MCP servers, no settings, no slash
commands and no session persistence, from an empty temporary working directory; the prompt goes on
stdin and the model's reply is returned as text or decoded as one JSON value.  Nothing here executes
anything the model returns.

Credentials: ``LLM_API_KEY`` / ``LLM_BASE_URL`` (any Anthropic-compatible endpoint) are mapped to the
CLI's ``ANTHROPIC_*`` variables; without them the inherited ``ANTHROPIC_API_KEY`` /
``ANTHROPIC_AUTH_TOKEN`` / ``ANTHROPIC_BASE_URL`` are removed so the operator's Claude login is used (a
stale key in the environment would otherwise take precedence).  Keys are never logged.

Failure handling: a usage limit pauses every caller of the process until its reset time (callers skip,
they do not wait); an HTTP 402 (no budget/credit) disables model calls for the rest of the process.
Any other failure raises :class:`LLMError` and the caller falls back to its deterministic result.  An error is
``transient`` when it says nothing about the request - the call timed out, a usage limit (``retry_at``: its reset),
the API answered 5xx, the CLI process ended without a reply - so a caller that can wait may ask again later.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional

DEFAULT_MODEL = "claude-sonnet-5-5"
RESCUE_MODEL = "claude-opus-5-5"

_LOCKDOWN = ["--output-format", "json", "--tools", "", "--allowedTools", "", "--permission-mode", "dontAsk",
             "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
             "--no-session-persistence"]
_STRIPPED_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL")
_USAGE_LIMIT_RE = re.compile(r"(usage limit|rate limit|limit reached|hit your limit|out of extra usage)", re.I)
_RESET_RE = re.compile(r"resets?\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?", re.I)
_BUDGET_RE = re.compile(r"(API Error: 402|\"budget_exhausted\"|api_error_status\"?:\s*402)")
_API_ERROR_RE = re.compile(r"API Error: (\d{3})\b")
MAX_PROMPT_CHARS = 400_000

#: The only inherited variables (as in JSSpector's peer reviewer): Claude's own login (HOME / CLAUDE_CONFIG_DIR,
#: the macOS account names its credential lookup needs), locale, temp dirs and proxies.  Every operational
#: credential (GitHub, Satori, Docker, clouds, registries) stays out of the model process.
SAFE_ENV_NAMES = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "TERM", "NO_PROXY",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN", "LLM_API_KEY", "LLM_BASE_URL",
})


class LLMError(Exception):
    """A model call failed; the caller keeps its deterministic result.  ``transient``: the failure says nothing about
    the request (see the module docstring), the same call may succeed later - not before ``retry_at`` (epoch seconds)
    when it is set."""

    def __init__(self, message: str = "", *, transient: bool = False, retry_at: Optional[float] = None) -> None:
        super().__init__(message)
        self.transient = transient
        self.retry_at = retry_at


class LLMUnavailable(LLMError):
    """Model calls are switched off for now (CLI missing, usage limit, budget exhausted)."""


@dataclass
class LLMReply:
    value: Any                       # decoded JSON value of the reply
    model: str
    duration_s: float
    cost_usd: Optional[float] = None
    session_id: Optional[str] = None


@dataclass
class _Gate:
    """Process-wide switch shared by every client."""

    paused_until: float = 0.0
    budget_exhausted: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def check(self) -> None:
        with self.lock:
            if self.budget_exhausted:
                raise LLMUnavailable("the AI budget is exhausted")
            if time.time() < self.paused_until:
                raise LLMUnavailable("the model usage limit is reached until %s"
                                     % datetime.fromtimestamp(self.paused_until, timezone.utc).isoformat(),
                                     transient=True, retry_at=self.paused_until)

    def pause(self, until: float) -> None:
        with self.lock:
            self.paused_until = max(self.paused_until, until)

    def exhaust(self) -> None:
        with self.lock:
            self.budget_exhausted = True


GATE = _Gate()


def reset_gate() -> None:
    """Tests only: re-enable model calls."""
    GATE.paused_until = 0.0
    GATE.budget_exhausted = False


def usage_limit_reset(text: str, now: Optional[datetime] = None) -> Optional[float]:
    """Epoch seconds when a usage limit named in ``text`` resets (+1 min; 5 h when no time is given),
    or ``None`` when ``text`` is not a usage-limit message."""
    if not _USAGE_LIMIT_RE.search(text or ""):
        return None
    now = now or datetime.now(timezone.utc).astimezone()
    match = _RESET_RE.search(text)
    if not match:
        return (now + timedelta(hours=5)).timestamp()
    hour, minute, ampm = int(match.group(1)), int(match.group(2) or 0), (match.group(3) or "").lower()
    if ampm == "pm" and hour < 12:
        hour += 12
    elif ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return (now + timedelta(hours=5)).timestamp()
    reset = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if reset <= now:
        reset += timedelta(days=1)
    return (reset + timedelta(minutes=1)).timestamp()


def decode_json_reply(text: str) -> Any:
    """The first JSON value of a model reply (code fences and surrounding prose are ignored)."""
    body = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", body, re.S)
    if fence:
        body = fence.group(1).strip()
    decoder = json.JSONDecoder()
    for i, ch in enumerate(body):
        if ch in "{[":
            try:
                value, _end = decoder.raw_decode(body[i:])
                return value
            except ValueError:
                continue
    raise LLMError("the reply holds no JSON value")


def child_environment(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The CLI's environment: only :data:`SAFE_ENV_NAMES`, with ``LLM_*`` mapped to ``ANTHROPIC_*`` (an inherited
    ``ANTHROPIC_*`` is never passed: a stale key would take precedence over the operator's login)."""
    source = dict(os.environ if env is None else env)
    key, base = source.get("LLM_API_KEY"), source.get("LLM_BASE_URL")
    out = {k: v for k, v in source.items()
           if k in SAFE_ENV_NAMES and k not in _STRIPPED_ENV and not k.startswith("LLM_")}
    if key:
        out["ANTHROPIC_API_KEY"] = key
        out["ANTHROPIC_AUTH_TOKEN"] = key
    if base:
        out["ANTHROPIC_BASE_URL"] = base
    return out


Runner = Callable[[List[str], str, Dict[str, str], str, float], "subprocess.CompletedProcess[str]"]


def _run(argv: List[str], prompt: str, env: Dict[str, str], cwd: str, timeout_s: float
         ) -> "subprocess.CompletedProcess[str]":
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, cwd=cwd, text=True, start_new_session=True, shell=False)
    try:
        out, err = proc.communicate(prompt, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.communicate()
        raise LLMError("the model call timed out after %ds" % timeout_s, transient=True)
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


class ClaudeCLI:
    """``claude -p`` with the lockdown flags.  ``runner`` is injectable for tests."""

    def __init__(self, binary: str = "claude", *, env: Optional[Mapping[str, str]] = None,
                 runner: Optional[Runner] = None) -> None:
        self.binary = binary
        self._env = env
        self._runner = runner or _run

    def available(self) -> bool:
        return self._runner is not _run or shutil.which(self.binary) is not None

    def ask_json(self, prompt: str, *, model: str = DEFAULT_MODEL, timeout_s: float = 90.0,
                 system: Optional[str] = None) -> LLMReply:
        """The reply decoded as one JSON value."""
        reply = self.ask_text(prompt, model=model, timeout_s=timeout_s, system=system)
        reply.value = decode_json_reply(reply.value)
        return reply

    def ask_text(self, prompt: str, *, model: str = DEFAULT_MODEL, timeout_s: float = 90.0,
                 system: Optional[str] = None) -> LLMReply:
        """The reply as text (``LLMReply.value`` is a ``str``)."""
        envelope, reply = self._invoke(prompt, model, timeout_s, system, [])
        reply.value = str(envelope.get("result") or "")
        return reply

    def ask_structured(self, prompt: str, schema: Mapping[str, Any], *, model: str = DEFAULT_MODEL,
                       effort: Optional[str] = None, timeout_s: float = 600.0,
                       system: Optional[str] = None) -> LLMReply:
        """The reply validated by the CLI against ``schema`` (``--json-schema``), in restricted mode with no
        permission prompts.  ``LLMReply.value`` is the structured object (the CLI's ``structured_output``)."""
        extra = ["--json-schema", json.dumps(dict(schema), separators=(",", ":")), "--restricted",
                 "--permission-prompts", "none"]
        if effort:
            extra = ["--effort", effort] + extra
        envelope, reply = self._invoke(prompt, model, timeout_s, system, extra)
        if envelope.get("subagent_stats") and (envelope["subagent_stats"] or {}).get("spawned") not in (None, 0):
            raise LLMError("the reviewer spawned subagents")
        value = envelope.get("structured_output")
        if value is None:
            value = decode_json_reply(str(envelope.get("result") or ""))
        reply.value = value
        return reply

    def _invoke(self, prompt: str, model: str, timeout_s: float, system: Optional[str],
                extra: List[str]) -> "tuple[Dict[str, Any], LLMReply]":
        GATE.check()
        if not self.available():
            raise LLMUnavailable("the claude CLI is not installed")
        if len(prompt) > MAX_PROMPT_CHARS:
            raise LLMError("the prompt is larger than %d characters" % MAX_PROMPT_CHARS)
        argv = [self.binary, "-p", "--model", model] + list(_LOCKDOWN) + list(extra)
        if system:
            argv += ["--system-prompt", system]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="pyspector-llm-") as cwd:
            try:
                res = self._runner(argv, prompt, child_environment(self._env), cwd, timeout_s)
            except OSError as exc:
                raise LLMError("the claude CLI could not run: %s" % exc)
        duration = time.monotonic() - started
        text = (res.stdout or "") + "\n" + (res.stderr or "")
        if _BUDGET_RE.search(text):
            GATE.exhaust()
            raise LLMUnavailable("the AI budget is exhausted")
        try:
            envelope = json.loads(res.stdout or "")
        except ValueError:
            envelope = None
        if not isinstance(envelope, dict) or envelope.get("is_error") or res.returncode != 0:
            detail = str(envelope.get("result") if isinstance(envelope, dict) else (res.stderr or res.stdout))[:300]
            reset = usage_limit_reset(detail if isinstance(envelope, dict) else text)
            if reset is not None:
                GATE.pause(reset)
                raise LLMUnavailable("the model usage limit is reached", transient=True, retry_at=reset)
            if isinstance(envelope, dict) and envelope.get("api_error_status") == 402:
                GATE.exhaust()
                raise LLMUnavailable("the AI budget is exhausted")
            status = envelope.get("api_error_status") if isinstance(envelope, dict) else None
            if not isinstance(status, int) or isinstance(status, bool):
                found = _API_ERROR_RE.search(text)
                status = int(found.group(1)) if found else None
            # an API 5xx, or a CLI process that ended without any reply (it crashed or was killed)
            transient = (status is not None and 500 <= status <= 599) or (
                status is None and not isinstance(envelope, dict) and res.returncode != 0)
            raise LLMError("the model call failed: %s" % detail.strip(), transient=transient)
        cost = envelope.get("total_cost_usd")
        return envelope, LLMReply(value=None, model=model, duration_s=round(duration, 3),
                                  cost_usd=float(cost) if isinstance(cost, (int, float)) else None,
                                  session_id=envelope.get("session_id"))
