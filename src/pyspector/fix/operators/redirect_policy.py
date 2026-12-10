"""Operator ``redirect-destination-policy`` (family ``open-redirect``).

Lets a redirect target through only when it stays on the site (or on a listed host); anything else
becomes a safe default location instead of an off-site ``Location``::

    return redirect(target)
        ->  return redirect(_safe_redirect_target(target, own_host=request.host))
    return HttpResponseRedirect(request.GET.get("next"))
        ->  return HttpResponseRedirect(_safe_redirect_target(request.GET.get("next"),
                                                                 own_host=request.get_host()))
    raise web.HTTPFound(location=target)  ->  raise web.HTTPFound(location=_safe_redirect_target(target, ...))
    return RedirectResponse(target)       ->  return RedirectResponse(_safe_redirect_target(target, ...))

Policy (what passes unchanged)
    * a same-site *reference*: relative path, ``/path``, ``?query``, ``#fragment`` (no scheme, no host);
    * an ``http``/``https`` URL whose host (``host`` or ``host:port``) is the request's own host
      (``same_origin``, default on, when the framework request object is visible at the call site) or is
      on the allowlist (a visible module constant such as ``ALLOWED_REDIRECT_HOSTS``, or the recipe
      parameter ``allowed_hosts``; ``.suffix`` entries match subdomains).
    Everything else - ``//evil.com``, ``///evil.com``, ``/\\evil.com``, ``\\\\evil.com``, ``http:evil.com``,
    ``javascript:``/``data:`` schemes, ``user@host`` credentials, control characters (tab/CR/LF that
    browsers strip or that split headers), leading/trailing spaces, ``None`` - is replaced by the
    *fallback* location.  Flask/Starlette/aiohttp use a stdlib helper; Django uses the framework's own
    ``url_has_allowed_host_and_scheme`` (``is_safe_url`` on Django < 3.0) behind the same control-character
    and backslash pre-check.

Fallback
    The recipe parameter ``fallback`` (a same-site path), else the default the code itself already uses for
    a missing value (``request.args.get("next", "/home")`` or ``... or "/home"``), else ``"/"``.

Refuses (:class:`NoSafeFix`) when the call has ``*args``/``**kwargs``; the dangerous argument is not the
redirect target; the target is a constant; the destination host is fixed by a literal (only a path is
tainted); the target is ``scheme://`` + attacker host (``"https://" + host``) and no allowlist is visible
or supplied (every legitimate use is off-site: the contract cannot be inferred); an allowlist constant that
is not a literal set of host names; ``allowed_hosts`` with a ``.suffix`` entry under Django (its check
compares hosts exactly); an unusable ``fallback``; the call is already guarded; or a helper with the same
name but different code exists.

Behavioural notes (also reported in ``Edit.notes``)
    * The HTTP status and every other argument of the redirect are unchanged; only the target is replaced.
    * A missing/non-string target now redirects to the fallback instead of failing inside the framework.
    * Same-origin comparison trusts the framework's host (``request.host``/``get_host()``); Django has
      already validated it against ``ALLOWED_HOSTS``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst
from libcst.metadata import ImportAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.operators.ssrf_policy import (
    HOST_ENTRY_RE,
    AllowlistInfo,
    call_from_template,
    check_descriptor_argument,
    enclosing_function,
    find_allowlist,
    module_quote,
    render_hosts,
    resolve_assigned_value,
    top_level_index,
    url_position,
)
from pyspector.fix import param_policy
from pyspector.fix.registry import validate_params

OPERATOR_ID = "redirect-destination-policy"
HELPER_NAME = "_safe_redirect_target"
DEFAULT_FALLBACK = "/"

HELPER_SOURCE = r'''def _safe_redirect_target(target, fallback="/", allowed_hosts=(), own_host=None):
    """Return ``target`` when it is a same-site reference or an http(s) URL on an allowed host, else ``fallback``."""
    from urllib.parse import urlsplit

    if not isinstance(target, str) or not target:
        return fallback
    if any(ord(ch) < 32 or ord(ch) == 127 or ch == "\\" for ch in target) or target != target.strip(" "):
        return fallback
    try:
        parts = urlsplit(target)
        parts.port
    except ValueError:
        return fallback
    if not parts.netloc:
        if parts.scheme or target.startswith("//"):
            return fallback
        return target
    if parts.scheme.lower() not in ("", "http", "https") or "@" in parts.netloc:
        return fallback
    host = (parts.hostname or "").rstrip(".")
    netloc = parts.netloc.lower()
    if own_host and netloc == str(own_host).lower():
        return target
    for entry in allowed_hosts:
        entry = str(entry).lower()
        if entry in (host, netloc) or (entry.startswith(".") and host.endswith(entry)):
            return target
    return fallback
'''

DJANGO_HELPER_SOURCE = r'''def _safe_redirect_target(target, fallback="/", allowed_hosts=(), own_host=None):
    """Return ``target`` when Django considers it safe for this host, else ``fallback``."""
    try:
        from django.utils.http import url_has_allowed_host_and_scheme as host_and_scheme_allowed
    except ImportError:  # Django < 3.0
        from django.utils.http import is_safe_url as host_and_scheme_allowed

    if not isinstance(target, str) or not target:
        return fallback
    if any(ord(ch) < 32 or ord(ch) == 127 or ch == "\\" for ch in target):
        return fallback
    if target.startswith("//") and target.lstrip("/") == "":
        return fallback
    hosts = set(allowed_hosts)
    if own_host:
        hosts.add(own_host)
    if host_and_scheme_allowed(target, allowed_hosts=hosts):
        return target
    return fallback
'''


@dataclass(frozen=True)
class RedirectSpec:
    framework: str         # flask | django | aiohttp | starlette
    index: int
    keyword: str


def _build_table() -> Dict[str, RedirectSpec]:
    table: Dict[str, RedirectSpec] = {}
    for name in ("flask.redirect", "flask.helpers.redirect", "werkzeug.utils.redirect", "werkzeug.redirect"):
        table[name] = RedirectSpec("flask", 0, "location")
    for module in ("django.http", "django.http.response"):
        table[module + ".HttpResponseRedirect"] = RedirectSpec("django", 0, "redirect_to")
        table[module + ".HttpResponsePermanentRedirect"] = RedirectSpec("django", 0, "redirect_to")
    table["django.shortcuts.redirect"] = RedirectSpec("django", 0, "to")
    for module in ("aiohttp.web", "aiohttp.web_exceptions"):
        for cls in ("HTTPMultipleChoices", "HTTPMovedPermanently", "HTTPFound", "HTTPSeeOther",
                    "HTTPUseProxy", "HTTPTemporaryRedirect", "HTTPPermanentRedirect"):
            table["%s.%s" % (module, cls)] = RedirectSpec("aiohttp", 0, "location")
    for module in ("starlette.responses", "fastapi.responses"):
        table[module + ".RedirectResponse"] = RedirectSpec("starlette", 0, "url")
    return table


SINKS: Dict[str, RedirectSpec] = _build_table()


def safe_relative_path(value: str) -> bool:
    """A same-site absolute path usable as a fallback location (``/x``, never ``//x`` or ``/\\x``)."""
    return (value.startswith("/") and not value.startswith("//") and "\\" not in value
            and all(32 <= ord(ch) != 127 for ch in value) and len(value) <= 2048)


def _find_target(call: cst.Call, spec: RedirectSpec) -> Optional[Tuple[int, cst.Arg]]:
    by_kw = cstutil.get_arg(call, 0, spec.keyword)
    by_pos = cstutil.get_arg(call, spec.index, None)
    if by_kw is not None and by_pos is not None:
        return None
    return by_kw or by_pos


def _is_guarded(arg: cst.Arg) -> bool:
    value = arg.value
    return isinstance(value, cst.Call) and isinstance(value.func, cst.Name) and value.func.value == HELPER_NAME


def _unguarded_calls(parsed: cstutil.ParsedSource) -> int:
    count = 0
    for call, _ in parsed.calls():
        spec = SINKS.get(parsed.imported_name(call.func) or "")
        if spec is None:
            continue
        found = _find_target(call, spec)
        if found is None or not _is_guarded(found[1]):
            count += 1
    return count


def _param_names(function: cst.FunctionDef) -> List[str]:
    params = function.params
    names = [p.name.value for p in params.posonly_params] + [p.name.value for p in params.params] \
        + [p.name.value for p in params.kwonly_params]
    return names


def _flask_request_expr(parsed: cstutil.ParsedSource, call: cst.Call) -> Optional[str]:
    """``request`` (or an alias) when ``flask.request`` is imported at module level and not shadowed."""
    for stmt in parsed.module.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for small in stmt.body:
            if isinstance(small, cst.ImportFrom) and small.module is not None and not small.relative \
                    and cstutil.dotted_name(small.module) == "flask" \
                    and not isinstance(small.names, cst.ImportStar):
                for alias in small.names:
                    if cstutil.dotted_name(alias.name) == "request":
                        local = cstutil.dotted_name(alias.asname.name) if alias.asname else "request"  # type: ignore[arg-type]
                        if local and _bound_only_to_import(parsed, call, local):
                            return local
            elif isinstance(small, cst.Import):
                for alias in small.names:
                    if cstutil.dotted_name(alias.name) == "flask" and alias.asname is None \
                            and _bound_only_to_import(parsed, call, "flask"):
                        return "flask.request"
    return None


def _bound_only_to_import(parsed: cstutil.ParsedSource, call: cst.Call, name: str) -> bool:
    found = cstutil._assignments_at(parsed, call, name)
    return bool(found) and all(isinstance(a, ImportAssignment) for a in found)


def own_host_expression(parsed: cstutil.ParsedSource, call: cst.Call, framework: str) -> Optional[str]:
    """Source text yielding the request's own ``host[:port]`` at the call site, or ``None``."""
    if framework == "flask":
        req = _flask_request_expr(parsed, call)
        return None if req is None else req + ".host"
    function = enclosing_function(parsed, call)
    if function is None:
        return None
    names = _param_names(function)
    if framework == "django":
        if "request" in names:
            return "request.get_host()"
        owner = parsed.parent_of(parsed.parent_of(function)) if parsed.parent_of(function) is not None else None
        if names[:1] == ["self"] and isinstance(owner, cst.ClassDef):
            for base in owner.bases:
                tail = (cstutil.dotted_name(base.value) or "").rsplit(".", 1)[-1]
                if tail.endswith("View"):
                    return "self.request.get_host()"
        return None
    if framework == "aiohttp":
        return "request.host" if "request" in names else None
    if framework == "starlette":
        return "request.url.netloc" if "request" in names else None
    return None


def derive_fallback(parsed: cstutil.ParsedSource, expr: cst.BaseExpression) -> Optional[str]:
    """The default the code already uses for a missing target: ``x.get(key, "/d")`` or ``x or "/d"``."""
    value = resolve_assigned_value(parsed, expr)
    candidate: Optional[cst.BaseExpression] = None
    if isinstance(value, cst.Call) and isinstance(value.func, cst.Attribute) and value.func.attr.value == "get":
        positional = cstutil.positional_args(value)
        if len(positional) == 2 and not cstutil.has_star_args(value):
            candidate = positional[1].value
        elif "default" in cstutil.keyword_args(value):
            candidate = cstutil.keyword_args(value)["default"][1].value
    elif isinstance(value, cst.BooleanOperation) and isinstance(value.operator, cst.Or):
        candidate = value.right
    if candidate is None:
        return None
    text = cstutil.literal_value(candidate)
    return text if text is not None and safe_relative_path(text) else None


class RedirectPolicyOperator(FixOperator):
    id = OPERATOR_ID
    families = ("open-redirect",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "allowed_hosts": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 253},
                              "maxItems": 64, "default": [],
                              "description": "hosts (host, host:port or .suffix) a redirect may point at"},
            "same_origin": {"type": "boolean", "default": True,
                            "description": "also allow absolute URLs on the request's own host"},
            "fallback": {"type": "string", "minLength": 1, "maxLength": 2048,
                         "description": "same-site path used for a refused target (default: the code's own "
                                        "default, else '/')"},
        },
        "additionalProperties": False,
    }
    priority = 20

    def describe(self) -> str:
        return ("Allow only same-site references, the request's own host and allowlisted hosts as a redirect "
                "target; fall back to a safe default location otherwise")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        if ctx.descriptor.family != "open-redirect":
            return None
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            return (parsed.imported_name(call.func) or "") in SINKS

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                raise NoSafeFix("the redirect call is not a supported framework redirect "
                                "(flask/werkzeug redirect, Django HttpResponseRedirect/redirect, aiohttp "
                                "HTTPFound-family, Starlette RedirectResponse)", self.id)
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)
        qname = parsed.imported_name(call.func) or ""
        spec = SINKS[qname]
        if cstutil.has_star_args(call):
            raise NoSafeFix("the call uses *args/**kwargs: the redirect target cannot be identified", self.id)
        found = _find_target(call, spec)
        if found is None:
            if cstutil.get_arg(call, 0, spec.keyword) and cstutil.get_arg(call, spec.index, None):
                raise NoSafeFix("the redirect target is passed twice", self.id)
            raise NoSafeFix("the call has no redirect target argument", self.id)
        check_descriptor_argument(ctx, found, spec.index, spec.keyword, self.id)
        pos, arg = found
        if _is_guarded(arg):
            raise NoSafeFix("the redirect target is already passed through %s()" % HELPER_NAME, self.id)

        resolved = resolve_assigned_value(parsed, arg.value)
        position = url_position(parsed, resolved)
        if position == "constant":
            raise NoSafeFix("the redirect target is a constant string: nothing attacker-controlled", self.id)
        if position == "fixed":
            raise NoSafeFix("the redirect host is fixed by a literal; only the path is variable, so the "
                            "request cannot be sent off-site through this slot", self.id)
        allow = find_allowlist(parsed, allow_leading_dot=spec.framework != "django")
        if allow is not None and allow.hosts is not None and enclosing_function(parsed, call) is None:
            at = top_level_index(parsed, call)
            if at is not None and allow.index > at:
                allow = AllowlistInfo(name=allow.name, problem="the allowlist constant is defined after the "
                                                               "call that would use it")
        return Match(
            operator=self.id, file=ctx.file, node=call,
            description="%s with an attacker-controlled target -> same-site/allowlist policy" % qname,
            info={"parsed": parsed, "call": call, "spec": spec, "url_pos": pos, "position": position,
                  "allowlist": allow, "own_host": own_host_expression(parsed, call, spec.framework),
                  "fallback": derive_fallback(parsed, arg.value), "quote": module_quote(parsed),
                  "encoding": parsed.encoding},
        )

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        spec: RedirectSpec = info["spec"]
        quote: str = info["quote"]
        encoding: str = info["encoding"]
        allow: Optional[AllowlistInfo] = info["allowlist"]

        explicit = list(params["allowed_hosts"])
        for host in explicit:
            if not HOST_ENTRY_RE.match(host):
                raise NoSafeFix("allowed_hosts entry %r is not a bare host name" % host, self.id)
            problem = param_policy.host_problem(host, allow_private=True)
            if problem:
                raise NoSafeFix("allowed_hosts entry refused: %s" % problem, self.id)
            if host.startswith(".") and spec.framework == "django":
                raise NoSafeFix("Django's redirect check compares hosts exactly: a '.suffix' entry is not "
                                "supported", self.id)
        kwargs: List[Tuple[str, str]] = []
        notes: List[str] = []

        fallback = params.get("fallback")
        if fallback is not None:
            if not safe_relative_path(fallback):
                raise NoSafeFix("fallback %r is not a same-site path" % fallback, self.id)
        else:
            fallback = info["fallback"] or DEFAULT_FALLBACK
        if fallback != DEFAULT_FALLBACK:
            kwargs.append(("fallback", cstutil.py_string_literal(fallback, quote, encoding)))

        have_allowlist = False
        if explicit:
            kwargs.append(("allowed_hosts", render_hosts([h.lower() for h in explicit], quote, encoding)))
            notes.append("allowlist: %d host(s) from the recipe" % len(explicit))
            have_allowlist = True
        elif allow is not None:
            if allow.problem or allow.name is None:
                raise NoSafeFix(allow.problem or "the host allowlist cannot be derived", self.id)
            kwargs.append(("allowed_hosts", allow.name))
            notes.append("allowlist: the module constant %s" % allow.name)
            have_allowlist = True
        if info["position"] == "authority" and not have_allowlist:
            raise NoSafeFix("the target is a literal scheme plus an attacker-chosen host: every legitimate use "
                            "is off-site and no host allowlist is visible or supplied, so the contract "
                            "cannot be inferred", self.id)

        own_host = info["own_host"] if params["same_origin"] else None
        if own_host:
            kwargs.append(("own_host", own_host))
            notes.append("same-origin absolute URLs are allowed (%s)" % own_host)
        elif params["same_origin"]:
            notes.append("the request object is not visible here: only relative targets and the allowlist pass")
        notes.append("a refused target redirects to %s instead (status and arguments unchanged)" % fallback)

        template = "%s(__arg__%s)" % (HELPER_NAME, "".join(", %s=%s" % kv for kv in kwargs))
        args = list(call.args)
        pos: int = info["url_pos"]
        args[pos] = args[pos].with_changes(value=call_from_template(template, args[pos].value))
        new_call = call.with_changes(args=args)
        module = cstutil.replace_node(parsed.module, call, new_call)
        helper = DJANGO_HELPER_SOURCE if spec.framework == "django" else HELPER_SOURCE
        try:
            module = cstutil.add_module_function(module, helper.replace("\n", parsed.module.default_newline))
        except cstutil.ImportConflict as exc:
            raise NoSafeFix(str(exc), self.id)
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    # ---------------------------------------------------------------------------------------
    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            new_parsed = cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        problems: List[str] = []
        before = _unguarded_calls(ctx.parsed)
        after = _unguarded_calls(new_parsed)
        if after >= before:
            problems.append("the number of unguarded redirect calls did not decrease (%d -> %d)" % (before, after))
        if not cstutil.module_binds(new_parsed.module, HELPER_NAME):
            problems.append("the policy helper %s is not defined in the module" % HELPER_NAME)
        return problems


OPERATOR = RedirectPolicyOperator()
