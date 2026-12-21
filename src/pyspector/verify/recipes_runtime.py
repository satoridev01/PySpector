"""Exploit-recipe runtime: the :class:`RecipeBook` protocol the engine consumes and the compiled,
allowlisted exploit operators that turn recipe hints into request variants.

Purpose
    Recipes (data under ``pyspector/corpus/exploit-recipes``) never execute code: they *select and
    parameterise* the operators defined here.  :func:`apply_hint` validates the operator ids against
    :data:`ALLOWED_OPERATORS`, runs them in order on a :class:`RequestRecipe` (a neutral description of
    *how* to build the request: route, request variant, value encoding, sibling values, setup requests,
    payload/oracle family) and the family verifier materialises plans from that recipe through
    :func:`materialize_request` (which delegates the framework specifics to the adapter).

Invariants
    * Only the ids in :data:`ALLOWED_OPERATORS` can run; an unknown id raises
      :class:`UnknownOperatorError` before anything is applied.
    * An operator that cannot apply (no auth endpoint, route cannot take a body ...) raises
      :class:`OperatorRefused`; the engine rejects the whole hint and falls back to the native
      strategies.  Operators never guess destructively and never touch the network.
    * Operators only read project files statically (``ast``), through :func:`_safe_read`, which refuses
      paths that leave the project root.
    * Operator application is deterministic: same recipe, same context, same result.
    * The ``mint-session`` operator invents no credentials beyond a fixed throw-away user that exists
      only inside the verification sandbox; it refuses cleanly when no authentication endpoint can be
      discovered statically.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import base64
import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # typing.Protocol exists on 3.8+
    from typing import Protocol, runtime_checkable
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore[assignment,misc]

    def runtime_checkable(cls):  # type: ignore[no-redef]
        return cls

from pyspector._ast_encode import parse_source
from pyspector.findings.model import FindingDescriptor, InputSpec
from pyspector.verify.models import AttemptRecord, RequestSpec
from pyspector.verify.planning import StrategyHint

if TYPE_CHECKING:  # pragma: no cover
    from pyspector.verify.adapters.base import AppModel, FrameworkAdapter, RouteSpec


class UnknownOperatorError(ValueError):
    """A recipe named an operator id that is not on the allowlist."""


class OperatorRefused(Exception):
    """An allowlisted operator is not applicable here (the reason is the message)."""


# --------------------------------------------------------------------------------------------
# RecipeBook protocol
# --------------------------------------------------------------------------------------------

@dataclass
class RecipeOutcome:
    """What happened with the recipe hints of one finding (fed back through ``record_outcome``)."""

    finding_id: str
    family: str
    framework: Optional[str]
    outcome: str                                   # VerificationResult.outcome
    recipe_ids: List[str] = field(default_factory=list)          # every recipe consulted
    winning_recipe_id: Optional[str] = None                      # the recipe whose plan verified
    hint_roles: Dict[str, str] = field(default_factory=dict)     # recipe id -> accelerated|fallback|rejected
    rejected: Dict[str, str] = field(default_factory=dict)       # recipe id -> reason
    attempts: List[AttemptRecord] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id, "family": self.family, "framework": self.framework,
            "outcome": self.outcome, "recipe_ids": list(self.recipe_ids),
            "winning_recipe_id": self.winning_recipe_id, "hint_roles": dict(self.hint_roles),
            "rejected": dict(self.rejected), "attempts": [a.to_dict() for a in self.attempts],
            "duration_s": self.duration_s,
        }


@runtime_checkable
class RecipeBook(Protocol):
    """What the engine needs from the exploit-recipe corpus."""

    def exploit_hints(self, descriptor: FindingDescriptor, framework: Optional[str]) -> List[StrategyHint]:
        """Hints (with recipe id and maturity) applicable to ``descriptor`` on ``framework``."""

    def record_outcome(self, outcome: RecipeOutcome) -> None:
        """Receive the result of using (or not) the hints for one finding."""


class ListRecipeBook:
    """Minimal in-memory :class:`RecipeBook`: serves a fixed list of hints (optionally filtered per
    family) and remembers the outcomes it was told about.  Used by tests and as a reference."""

    def __init__(self, hints: Sequence[StrategyHint] = (), *,
                 families: Optional[Sequence[str]] = None) -> None:
        self._hints = list(hints)
        self._families = list(families) if families is not None else None
        self.outcomes: List[RecipeOutcome] = []
        self.queries: List[Tuple[str, Optional[str]]] = []

    def exploit_hints(self, descriptor: FindingDescriptor, framework: Optional[str]) -> List[StrategyHint]:
        self.queries.append((descriptor.finding_id, framework))
        if self._families is not None and descriptor.family not in self._families:
            return []
        return [copy.deepcopy(h) for h in self._hints]

    def record_outcome(self, outcome: RecipeOutcome) -> None:
        self.outcomes.append(outcome)


# --------------------------------------------------------------------------------------------
# request recipe + context
# --------------------------------------------------------------------------------------------

@dataclass
class RequestRecipe:
    """How the request for a finding is to be built (output of the operators)."""

    variant: Optional[str] = None                # forced native variant (query|form|json|path|header|...)
    preferred_variants: List[str] = field(default_factory=list)   # ordering preference from the hint
    value_encoding: str = "none"                 # none | base64
    siblings: Dict[str, str] = field(default_factory=dict)        # forced values of sibling inputs
    payload_family: Optional[str] = None         # family-specific payload preference
    oracle_family: Optional[str] = None
    route: Optional["RouteSpec"] = None          # overrides the resolved route
    setup: List[RequestSpec] = field(default_factory=list)        # requests executed before the exploit
    operators: List[str] = field(default_factory=list)            # operators applied, in order
    recipe_ids: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    #: the structure the attacker value is sent in when the handler reads structured data (a list of objects, an
    #: object): JSON with :data:`ENTRY_PLACEHOLDER` once, where the value goes (see :func:`place_entry_shape`)
    entry_shape: Optional[Any] = None


@dataclass
class OperatorContext:
    descriptor: FindingDescriptor
    app: "AppModel"
    route: "RouteSpec"
    adapter: "FrameworkAdapter"
    project_root: Optional[Path] = None


Operator = Callable[[RequestRecipe, OperatorContext, Dict[str, Any]], None]
OPERATORS: Dict[str, Operator] = {}
OPERATOR_SUMMARIES: Dict[str, str] = {}

_BODILESS_METHODS = {"GET", "HEAD", "OPTIONS"}
_FAMILY_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")


def _operator(op_id: str, summary: str) -> Callable[[Operator], Operator]:
    def register(fn: Operator) -> Operator:
        OPERATORS[op_id] = fn
        OPERATOR_SUMMARIES[op_id] = summary
        return fn
    return register


def _route_methods(route: "RouteSpec") -> List[str]:
    return [m.upper() for m in (route.methods or [])]


def _body_capable(route: "RouteSpec") -> bool:
    methods = _route_methods(route)
    return not methods or any(m not in _BODILESS_METHODS for m in methods)


def _norm_path(path: str) -> str:
    text = re.sub(r"<[^>]*>|\{[^}]*\}|\(\?P<[^>]*>[^)]*\)", "<p>", path or "")
    text = re.sub(r"/+", "/", text)
    return text.rstrip("/") or "/"


# --------------------------------------------------------------------------------------------
# operators
# --------------------------------------------------------------------------------------------

@_operator("use-native-route", "keep the route the adapter resolved (explicit no-op)")
def _use_native_route(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.route = ctx.route
    recipe.notes.append("route: native")


@_operator("resolve-route-from-entry", "re-resolve the route from the finding's recorded entry (handler/path)")
def _resolve_route_from_entry(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    entry = ctx.descriptor.entry.route
    if entry is None:
        raise OperatorRefused("the finding records no route entry")
    routes = list(ctx.app.routes)
    found = None
    if entry.handler_qualname:
        found = next((r for r in routes if r.handler_qualname == entry.handler_qualname
                      and (not entry.module or not r.module or r.module == entry.module)), None)
    if found is None and entry.handler:
        matches = [r for r in routes if r.handler == entry.handler
                   and (not entry.module or not r.module or r.module == entry.module)]
        if entry.path:
            narrowed = [r for r in matches if _norm_path(r.path) == _norm_path(entry.path)]
            matches = narrowed or matches
        found = matches[0] if matches else None
    if found is None and entry.path:
        wanted = {m.upper() for m in entry.methods}
        for r in routes:
            if _norm_path(r.path) == _norm_path(entry.path) and (
                    not wanted or not r.methods or wanted & set(_route_methods(r))):
                found = r
                break
    if found is None:
        raise OperatorRefused("no discovered route matches the finding's entry")
    recipe.route = found
    recipe.notes.append("route: resolved from entry (%s %s)" % (",".join(_route_methods(found)), found.path))


_TYPE_VALUES = {
    "int": "1", "integer": "1", "float": "1.5", "number": "1", "bool": "true", "boolean": "true",
    "str": "pyspector", "string": "pyspector",
}


def benign_input_value(spec: InputSpec) -> str:
    """A type-appropriate harmless value for an input the handler requires."""
    if spec.default not in (None, ""):
        return str(spec.default)
    hint = (spec.type_hint or "").lower()
    for key, value in _TYPE_VALUES.items():
        if key in hint:
            return value
    name = spec.name.lower()
    if "email" in name:
        return SANDBOX_EMAIL
    if "pass" in name or name in ("pwd", "secret"):
        return SANDBOX_PASSWORD
    if name.endswith("id") or name in ("page", "limit", "offset", "count", "n", "size", "port"):
        return "1"
    if "url" in name or "uri" in name or name in ("next", "redirect", "callback"):
        return "http://example.com/"
    return "pyspector"


@_operator("infer-required-siblings-from-schema", "fill other required inputs with benign type-appropriate values")
def _infer_siblings(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    tainted = {i.name for i in ctx.descriptor.required_inputs if i.role == "tainted"}
    if ctx.descriptor.source is not None and ctx.descriptor.source.name:
        tainted.add(ctx.descriptor.source.name)
    route = recipe.route or ctx.route
    specs: List[InputSpec] = list(route.params) + [
        i for i in ctx.descriptor.required_inputs if all(i.name != p.name for p in route.params)]
    added = 0
    for spec in specs:
        if spec.name in tainted or spec.role == "tainted" or spec.location == "path":
            continue
        if spec.required is False and spec.default in (None, ""):
            continue
        recipe.siblings.setdefault(spec.name, benign_input_value(spec))
        added += 1
    recipe.notes.append("siblings: %d inferred from schema" % added)


def _safe_read(root: Optional[Path], rel: Optional[str], limit: int = 2 * 1024 * 1024) -> Optional[str]:
    """Read ``rel`` below ``root`` as text; ``None`` when missing or when it escapes ``root``."""
    if root is None or not rel:
        return None
    try:
        base = Path(root).resolve()
        target = (base / rel).resolve()
        target.relative_to(base)
        with open(target, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def _input_name_of(node: ast.AST) -> Optional[str]:
    """``request.args.get('mode')`` / ``request.args['mode']`` / ``request.form.get("x", d)`` -> the name."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getlist", "pop"):
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value
    if isinstance(node, ast.Subscript):
        sl = node.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return sl.value
    return None


def _terminates(body: Sequence[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, (ast.Return, ast.Raise)):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
            if name in ("abort", "exit", "HttpResponseBadRequest", "HttpResponseForbidden"):
                return True
    return False


def static_guard_values(source: str, line: Optional[int], tainted: Optional[str] = None) -> Dict[str, str]:
    """Literal values that input guards in the handler around ``line`` require.

    Recognised guards (all static): ``if inp != 'lit': <return/raise/abort>`` (input must equal ``lit``),
    ``if inp == 'lit': ...`` / ``if inp in ('a', 'b'): ...`` (satisfied by ``lit`` / the first member).
    ``inp`` is a direct read (``request.args.get('x')``, ``request.form['x']``) or a local assigned
    from one.  The tainted input itself is never returned.
    """
    try:
        tree = parse_source(source)
    except (SyntaxError, ValueError):
        return {}
    func: Optional[ast.AST] = None
    if line:
        best = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = getattr(node, "end_lineno", node.lineno)
                if node.lineno <= line <= end and (best is None or node.lineno >= best.lineno):
                    best = node
        func = best
    scope = func if func is not None else tree
    local_inputs: Dict[str, str] = {}
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = _input_name_of(node.value)
            if name:
                local_inputs[node.targets[0].id] = name

    def resolve(node: ast.AST) -> Optional[str]:
        direct = _input_name_of(node)
        if direct:
            return direct
        if isinstance(node, ast.Name):
            return local_inputs.get(node.id)
        return None

    def literal_strs(node: ast.AST) -> List[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return []

    out: Dict[str, str] = {}
    for node in ast.walk(scope):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare) or len(node.test.ops) != 1:
            continue
        cmp_ = node.test
        left_name = resolve(cmp_.left)
        right = cmp_.comparators[0]
        op = cmp_.ops[0]
        if left_name is None or left_name == tainted:
            continue
        lits = literal_strs(right)
        if not lits:
            continue
        if isinstance(op, ast.NotEq) and _terminates(node.body):
            out.setdefault(left_name, lits[0])
        elif isinstance(op, (ast.Eq, ast.In)) and not _terminates(node.body):
            out.setdefault(left_name, lits[0])
        elif isinstance(op, ast.NotIn) and _terminates(node.body):
            out.setdefault(left_name, lits[0])
    return out


@_operator("infer-fixed-guard-values", "satisfy literal equality/membership guards on other inputs found in the handler")
def _infer_guards(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    route = recipe.route or ctx.route
    source = _safe_read(ctx.project_root, route.file)
    if source is None:
        raise OperatorRefused("handler source is not readable")
    tainted = ctx.descriptor.source.name if ctx.descriptor.source is not None else None
    values = static_guard_values(source, route.line, tainted)
    if not values:
        raise OperatorRefused("no literal input guards found in the handler")
    for name, value in values.items():
        recipe.siblings[name] = value
    recipe.notes.append("guards: %s" % ", ".join(sorted(values)))


@_operator("move-entry-to-query", "carry the attacker value in the query string")
def _move_query(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.variant = "query"


@_operator("move-entry-to-body", "carry the attacker value in the request body (encoding follows the route)")
def _move_body(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    route = recipe.route or ctx.route
    if not _body_capable(route):
        raise OperatorRefused("route accepts only bodiless methods")
    kind = (route.body_kind or "").lower()
    recipe.variant = {"json": "json", "multipart": "multipart"}.get(kind, "form")


@_operator("move-entry-to-path", "carry the attacker value in a path parameter")
def _move_path(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    route = recipe.route or ctx.route
    if not re.search(r"<[^>]+>|\{[^}]+\}|\(\?P<", route.path or ""):
        raise OperatorRefused("route has no path parameter")
    recipe.variant = "path"


@_operator("move-entry-to-header", "carry the attacker value in a request header")
def _move_header(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.variant = "header"


def _encode_as(kind: str) -> Operator:
    def apply(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
        if not _body_capable(recipe.route or ctx.route):
            raise OperatorRefused("route accepts only bodiless methods")
        recipe.variant = kind
    return apply


for _kind in ("json", "form", "multipart"):
    _operator("encode-as-" + _kind, "send the request body as " + _kind)(_encode_as(_kind))


@_operator("encode-as-base64", "base64-encode the attacker value before placing it in the request")
def _encode_base64(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.value_encoding = "base64"


def _family_param(params: Dict[str, Any], what: str) -> str:
    family = params.get("family")
    if not isinstance(family, str) or not _FAMILY_RE.match(family):
        raise OperatorRefused("%s requires a 'family' parameter (lowercase letters, digits, '-')" % what)
    return family


@_operator("select-payload-family", "prefer one payload family of the verifier (parameter: family)")
def _select_payload_family(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.payload_family = _family_param(params, "select-payload-family")


@_operator("select-oracle-family", "prefer one oracle family of the verifier (parameter: family)")
def _select_oracle_family(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    recipe.oracle_family = _family_param(params, "select-oracle-family")


_REGISTER_RE = re.compile(r"(regist|sign-?up|users?/?$|accounts?/?$)", re.I)
_PLACEHOLDER_RE = re.compile(r"<[^>]+>|\{[^}]+\}|\(\?P<")
#: Fixed throw-away identity, valid only inside the verification sandbox.
SANDBOX_USERNAME = "pyspector"
SANDBOX_EMAIL = "pyspector@example.com"
#: Its password shares nothing with the username or the email: Django's default ``UserAttributeSimilarityValidator``
#: refused ``Pyspector-Pass-1`` (0.72 similar to ``pyspector``, the limit is 0.7: "The password is too similar to
#: the first name", Django sign-ups that re-rendered their form), and apps refused a password containing the
#: username or the email (three repositories).
#: Lower and upper case, digits and the same symbol as before (a ``.env`` holds it unquoted, a URL as it is); 16
#: characters as before (a setting's minimum length up to it still takes it, ``start_remedies``).
SANDBOX_PASSWORD = "Marlin-Vesper-20"


#: Last path segments of a registration route, of an explicit login, of a token or session endpoint, and of
#: account routes that are neither (``/auth/logout``, ``/auth/refresh``, ``/password/reset`` ...).
_REGISTER_LAST = re.compile(r"regist|sign-?up", re.I)
_LOGIN_LAST = re.compile(r"^(?:log-?in|sign-?in)$|log-?in|sign-?in", re.I)
_TOKEN_LAST = re.compile(r"^(?:authenticate|auth|token|tokens|session|sessions|jwt|access-token|access_token)$", re.I)
_NOT_LOGIN = re.compile(r"log-?out|sign-?out|refresh|reset|forgot|verif|confirm|revoke|password|me$|^code$", re.I)
#: A login word as a path segment of its own (or joined to another by ``-``, ``_``, ``.``), never inside another word:
#: run43-30d signed in through ``/author/new/``, ``/api/book/authors/``, ``/v1/agent/reauth``, ``/api/drive/oauth/start``
#: and OAuth callbacks for their "auth" - none of them a login, none of them ever signed in.
_LOGIN_SEGMENT = re.compile(
    r"(?:^|[/_.-])(?:log-?in|sign-?in|authenticat(?:e|ion)|auth|tokens?|sessions?)(?=$|[/_.-])", re.I)


def _auth_role(path: str) -> Tuple[Optional[str], int]:
    """``(role, rank)`` of a POST route without parameters: ``register`` or ``login`` judged by its last segment
    (``/auth/register`` registers even under ``/auth``), else by the whole path; a higher rank is a clearer name."""
    segments = [s for s in (path or "").strip("/").split("/") if s]
    last = segments[-1] if segments else ""
    if _REGISTER_LAST.search(last):
        return "register", 3
    if _NOT_LOGIN.search(last):
        return None, 0
    if _LOGIN_LAST.search(last):
        return "login", 3
    if _TOKEN_LAST.match(last):
        return "login", 2
    if re.fullmatch(r"users?|accounts?", last, re.I):
        return "register", 1
    if _REGISTER_RE.search(path or "") and not _LOGIN_SEGMENT.search(path or ""):
        return "register", 1
    if _LOGIN_SEGMENT.search(path or "") and not _REGISTER_LAST.search(path or ""):
        return "login", 1
    return None, 0


def discover_auth_endpoints(app: "AppModel") -> Tuple[Optional["RouteSpec"], Optional["RouteSpec"]]:
    """``(login_route, register_route)`` among the discovered POST routes without path parameters: the most clearly
    named of each (``/auth/login`` over ``/auth/token`` over ``/session``), registration judged by the last path
    segment so ``/auth/register`` is never taken for the login."""
    best: Dict[str, Tuple[int, int, Any]] = {}
    for order, route in enumerate(app.routes):
        if "POST" not in _route_methods(route) or _PLACEHOLDER_RE.search(route.path or ""):
            continue
        role, rank = _auth_role(route.path or "")
        if role is None:
            continue
        if role not in best or (rank, -order) > (best[role][0], -best[role][1]):
            best[role] = (rank, order, route)
    login = best["login"][2] if "login" in best else None
    register = best["register"][2] if "register" in best else None
    return login, register


def _account_value(spec: InputSpec) -> str:
    """The value of a field a registration or login route requires under a name of its own (``contrasena``,
    ``loginName``, ``userId``): a typed value for numbers and flags, else the sandbox password, the same for every
    such field, so registration and login agree on the account whichever field holds the secret."""
    match = re.search(r"\b(int|integer|float|number|bool|boolean)\b", (spec.type_hint or "").lower())
    return _TYPE_VALUES[match.group(1)] if match else SANDBOX_PASSWORD


_CREDENTIAL_NAMES = ("username", "user", "login", "name", "uname", "handle")


def _credential_value(name: str) -> Optional[str]:
    """The sandbox account's value for a field named like a credential (its last path segment), else ``None``."""
    low = name.rsplit("/", 1)[-1].lower()
    if "pass" in low:
        return SANDBOX_PASSWORD
    if "email" in low:
        return SANDBOX_EMAIL
    if low in _CREDENTIAL_NAMES:
        return SANDBOX_USERNAME
    return None


def _template_credentials(template: Dict[str, Any], declared: Sequence[InputSpec]) -> Dict[str, Any]:
    """The benign body a route's model declares (FastAPI's ``body_template``: valid for every field - an enum or
    ``Literal`` member, a flag, a number within its bounds, nested objects) carrying the sandbox account: text fields
    named like credentials get the account's password, email and user name, and each other required text field that
    holds the generic benign value gets the account value (the same on registration and login); a value the model
    constrains stays.  Sign-ups of run43-30d's apps answered 422/400 when every required field got the password: a
    ``role`` the model limits to ``['designer', ...]``, a ``sector`` choice, ``must_reset_password: bool``."""
    from pyspector.verify.adapters.common import benign_value

    body = copy.deepcopy(template)
    for spec in declared:
        parts = [p for p in spec.name.split("/") if p]
        if not parts:
            continue
        holder: Any = body
        for part in parts[:-1]:
            holder = holder.get(part) if isinstance(holder, dict) else None
        if not isinstance(holder, dict):
            continue                                       # a path the template does not hold as an object
        key = parts[-1]
        present = key in holder
        current = holder.get(key)
        if present and not isinstance(current, str):
            continue                                       # a flag, a number, a list, an object: the model's value
        credential = _credential_value(key)
        if credential is not None:
            if present or not re.search(r"\b(bool|boolean|int|integer|float|number|list|object)\b",
                                        (spec.type_hint or "").lower()):
                holder[key] = credential
        elif present and spec.required and current == benign_value(key, spec.type_hint):
            holder[key] = _account_value(spec)
    return body


def _credentials_request(route: "RouteSpec", *, registering: bool) -> RequestSpec:
    declared = [p for p in route.params if p.location in ("json", "form", "body", "query")]
    template = (getattr(route, "extras", None) or {}).get("body_template")
    if isinstance(template, dict):
        return RequestSpec(method="POST", path=route.path, json=_template_credentials(template, declared),
                           encoding="json")
    names = [p.name for p in declared]
    fields: Dict[str, str] = {}
    for name in names:
        low = name.lower()
        if "pass" in low:
            fields[name] = SANDBOX_PASSWORD
        elif "email" in low:
            fields[name] = SANDBOX_EMAIL
        elif low in ("username", "user", "login", "name", "uname", "handle"):
            fields[name] = SANDBOX_USERNAME
    for spec in declared:
        # the other fields the route requires: left out, the app refuses the request as incomplete (FastAPI's 422
        # "Field required" on contrasena, correo, loginName, userId, nombre in the runs)
        if spec.required and spec.name not in fields and "/" not in spec.name:
            fields[spec.name] = _account_value(spec)
    # a declared body model (FastAPI's Pydantic body) lists every field the route reads: the guesses below are for
    # routes whose fields do not show, and a model that forbids extra inputs refuses them (422 "extra_forbidden" on
    # username for a user_id/password login in the runs)
    declared_model = isinstance((getattr(route, "extras", None) or {}).get("body_template"), dict)
    if not declared_model and not any("pass" in n.lower() for n in fields):
        fields["password"] = SANDBOX_PASSWORD
    if not declared_model and not any(
            n.lower() in ("username", "user", "login", "name", "uname", "handle", "email") or "email" in n.lower()
            for n in fields):
        fields["username"] = SANDBOX_USERNAME
    if registering and not any("email" in n.lower() for n in fields) and any(
            "email" in p.name.lower() for p in route.params):
        fields["email"] = SANDBOX_EMAIL
    if registering and not names:
        # nothing known about the form (Django's UserCreationForm lives in forms.py): the conventional fields of
        # registration forms; a form ignores the ones it does not declare
        fields.update({"email": SANDBOX_EMAIL, "password1": SANDBOX_PASSWORD, "password2": SANDBOX_PASSWORD})
    if (route.body_kind or "").lower() == "json":
        return RequestSpec(method="POST", path=route.path, json=dict(fields), encoding="json")
    return RequestSpec(method="POST", path=route.path, form={k: [v] for k, v in fields.items()}, encoding="form")


@_operator("mint-session-from-discovered-auth-endpoints",
           "register (when possible) and log in a sandbox-only user via discovered auth endpoints")
def _mint_session(recipe: RequestRecipe, ctx: OperatorContext, params: Dict[str, Any]) -> None:
    try:
        own = [s for s in ctx.adapter.setup_requests(ctx.app, ctx.route, ctx.descriptor) or []
               if _auth_role(s.path)[0] == "login"]
    except Exception:  # noqa: BLE001 - an adapter that cannot say signs nobody in
        own = []
    if own:
        # the adapter signs the attacker in itself (an Odoo route's user through /web/session/authenticate): a login
        # guessed from route names (an online run took /x/sessions/list for one) would only add a stray request
        raise OperatorRefused("the framework adapter signs the attacker in itself (%s)" % own[-1].path)
    login, register = discover_auth_endpoints(ctx.app)
    if login is None:
        raise OperatorRefused("no authentication endpoint is discoverable")
    if register is not None:
        recipe.setup.append(_credentials_request(register, registering=True))
    recipe.setup.append(_credentials_request(login, registering=False))
    recipe.notes.append("session: login via %s" % login.path)


#: The allowlist: the only operator ids a recipe may name.
ALLOWED_OPERATORS: Tuple[str, ...] = tuple(sorted(OPERATORS))


def validate_operators(ids: Iterable[str]) -> List[str]:
    """Return ``ids`` as a list or raise :class:`UnknownOperatorError` naming the offenders."""
    out = [str(i) for i in ids]
    unknown = [i for i in out if i not in OPERATORS]
    if unknown:
        raise UnknownOperatorError("operators are not on the allowlist: %s" % ", ".join(sorted(set(unknown))))
    return out


def apply_hint(hint: StrategyHint, ctx: OperatorContext) -> RequestRecipe:
    """Run ``hint``'s operators on a fresh :class:`RequestRecipe`.

    Raises :class:`UnknownOperatorError` (before applying anything) or :class:`OperatorRefused`
    (an operator cannot apply here).
    """
    ops = validate_operators(hint.operators)
    recipe = RequestRecipe(preferred_variants=list(hint.variants), recipe_ids=[hint.recipe_id])
    if hint.payload_family:
        recipe.payload_family = _family_param({"family": hint.payload_family}, "payload_family")
    if hint.oracle_family:
        recipe.oracle_family = _family_param({"family": hint.oracle_family}, "oracle_family")
    for op_id in ops:
        OPERATORS[op_id](recipe, ctx, dict(hint.params.get(op_id) or {}))
        recipe.operators.append(op_id)
    return recipe


# --------------------------------------------------------------------------------------------
# request materialisation
# --------------------------------------------------------------------------------------------

def encode_value(value: str, encoding: str) -> str:
    """Apply the recipe's value encoding (``none`` | ``base64``)."""
    if encoding == "base64":
        return base64.b64encode(value.encode("utf-8")).decode("ascii")
    return value


def _coerce_like(existing: Any, value: str) -> Any:
    if isinstance(existing, bool):
        return value.lower() in ("1", "true", "yes", "on")
    if isinstance(existing, int) and re.fullmatch(r"-?\d+", value):
        return int(value)
    if isinstance(existing, float):
        try:
            return float(value)
        except ValueError:
            return value
    return value


def set_input(req: RequestSpec, name: str, value: str, *, location: Optional[str] = None, add: bool = False) -> bool:
    """Set the input ``name`` of ``req`` to ``value`` wherever it already exists (restricted to
    ``location`` when given).  With ``add`` an absent input is added where the request carries its
    data (query/form/json).  Returns whether anything was set."""
    done = False
    locations = [location] if location else ["query", "form", "json", "header", "cookie"]
    # a JSON-RPC call (an Odoo ``jsonrpc`` route) carries the inputs in its ``params``, not beside them
    body = req.json
    if isinstance(body, dict) and body.get("jsonrpc") and isinstance(body.get("params"), dict):
        body = body["params"]
    for loc in locations:
        if loc == "query" and name in req.query:
            req.query[name] = [value]
            done = True
        elif loc == "form" and req.form is not None and name in req.form:
            req.form[name] = [value]
            done = True
        elif loc == "json" and isinstance(body, dict) and name in body:
            body[name] = _coerce_like(body[name], value)
            done = True
        elif loc == "header":
            for key in list(req.headers):
                if key.lower() == name.lower():
                    req.headers[key] = value
                    done = True
        elif loc == "cookie" and name in req.cookies:
            req.cookies[name] = value
            done = True
    if not done and add:
        if req.encoding == "json" and isinstance(body, dict):
            body[name] = value
        elif req.form is not None:
            req.form[name] = [value]
        else:
            req.query[name] = [value]
        done = True
    return done


def set_data_input(req: RequestSpec, name: str, value: str) -> bool:
    """Set the input ``name`` where the request carries its data (JSON, form, query), never a header or cookie of the
    same name, which is the framework's own: Odoo's session cookie is ``session_id`` too, and a chat session's id set
    there signed the attacker out ("Odoo Session Expired")."""
    return any([set_input(req, name, value, location=where) for where in ("json", "form", "query")])


#: where the attacker value goes in an entry shape (``RequestRecipe.entry_shape``)
ENTRY_PLACEHOLDER = "{{PAYLOAD}}"


def _with_value(shape: Any, value: str) -> Any:
    if isinstance(shape, dict):
        return {k: _with_value(v, value) for k, v in shape.items()}
    if isinstance(shape, list):
        return [_with_value(v, value) for v in shape]
    # the value, or the value with the benign text a guard of the handler checks around it
    return shape.replace(ENTRY_PLACEHOLDER, value) if isinstance(shape, str) else shape


def place_entry_shape(req: RequestSpec, value: str, shape: Any) -> bool:
    """Replace the attacker value in the JSON body of ``req`` (a top-level field, or a field of a JSON-RPC call's
    ``params``) with ``shape``, the value at its placeholder.  ``False`` when the body holds no such value."""
    def visit(node: Any) -> bool:
        if isinstance(node, dict):
            for key, item in node.items():
                if isinstance(item, str) and item == value:
                    node[key] = _with_value(shape, value)
                    return True
            return any(visit(item) for item in node.values() if isinstance(item, (dict, list)))
        if isinstance(node, list):
            return any(visit(item) for item in node if isinstance(item, (dict, list)))
        return False

    return isinstance(req.json, (dict, list)) and visit(req.json)


def materialize_request(ctx: Any, recipe: RequestRecipe, value: str, variant: str) -> RequestSpec:
    """Build the request for ``value`` carried by ``variant`` honouring ``recipe``.

    ``ctx`` is a :class:`~pyspector.verify.families.base.PlanContext` (any object with ``adapter``,
    ``app``, ``route`` and ``descriptor``).  The adapter does the framework specific work; sibling
    overrides from the recipe are then applied to inputs the adapter already filled (or added where the
    request carries its data when the adapter did not know about them).
    """
    route = recipe.route or ctx.route
    encoded = encode_value(value, recipe.value_encoding)
    req = ctx.adapter.build_request(ctx.app, route, ctx.descriptor, encoded, variant)
    req = copy.deepcopy(req)
    tainted = ctx.descriptor.source.name if ctx.descriptor.source is not None else None
    for name, sibling_value in recipe.siblings.items():
        if name == tainted:
            continue
        set_input(req, name, sibling_value, add=True)
    if recipe.entry_shape is not None and not place_entry_shape(req, encoded, recipe.entry_shape):
        raise ValueError("an entry shape needs the attacker value in a JSON body")
    return req
