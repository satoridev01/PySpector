"""Static handler analysis for the FastAPI/Starlette adapter.

For one route handler this module works out, **without importing or running anything**:

* typed parameters (FastAPI semantics): ``Query/Path/Header/Cookie/Body/Form/File`` markers (as default
  values and inside ``Annotated[...]``), plain defaults, scalar vs complex annotations, ``Optional``/
  ``Union``/``Literal``/``Enum``, path parameters, ``UploadFile``, model-typed query/form parameters;
* request bodies: Pydantic/dataclass models (fields, required/optional, aliases, nested models, lists)
  turned into a *benign JSON template* (required fields only, constraint aware), several body parameters
  / ``Body(embed=True)`` (keyed by parameter name) and a lone scalar body;
* dependencies: ``Depends(...)``/``Security(...)`` callables (functions, classes, instances of project
  classes, module-level security scheme objects) are expanded - their own parameters are request inputs
  too - and classified as authentication when they involve a security scheme (``OAuth2PasswordBearer``,
  ``HTTPBearer`` ... unless ``auto_error=False``), raise 401/403, or have an authentication-like name;
* ``Request`` object reads (``await request.json()``, ``request.query_params.get('x')``,
  ``await request.form()``, ``request.headers[...]``, ``request.cookies``, ``request.path_params``,
  ``await request.body()``), through aliases and through helper functions the request is passed to;
* literals that a sibling must equal to pass the handler's own validation (``if kind != "scan": raise``).

Invariants: pure static analysis over :mod:`ast` (the project object only resolves names to definitions);
every construct that cannot be understood degrades to "not discovered" - nothing raises; results are
deterministic.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import dataclasses
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._fastapi_model import (
    PARAM_MARKERS,
    REQUEST_SYMBOLS,
    SECURITY_SYMBOLS,
    SPECIAL_SYMBOLS,
    ClassData,
    DepRef,
    HandlerInfo,
    ModuleScan,
    all_args,
    args_with_defaults,
    framework_symbol,
    is_ellipsis,
    source_text,
)

UNKNOWN = C.UNKNOWN

_SCALARS = {
    "str": "str", "int": "int", "float": "float", "bool": "bool", "bytes": "bytes", "Decimal": "decimal",
    "UUID": "uuid", "datetime": "datetime", "date": "date", "time": "time", "timedelta": "float", "Path": "str",
    "PurePath": "str", "EmailStr": "email", "NameEmail": "email", "HttpUrl": "url", "AnyUrl": "url",
    "AnyHttpUrl": "url", "Url": "url", "SecretStr": "str", "SecretBytes": "bytes", "PositiveInt": "int",
    "NegativeInt": "int", "NonNegativeInt": "int", "NonPositiveInt": "int", "PositiveFloat": "float",
    "NegativeFloat": "float", "NonNegativeFloat": "float", "StrictStr": "str", "StrictInt": "int",
    "StrictFloat": "float", "StrictBool": "bool", "IPvAnyAddress": "ip", "IPv4Address": "ip", "IPv6Address": "ip",
    "FilePath": "str", "DirectoryPath": "str", "Json": "str", "constr": "str", "conint": "int",
    "confloat": "float", "condecimal": "decimal",
}
_LIST_NAMES = frozenset({"List", "list", "Sequence", "MutableSequence", "Set", "set", "FrozenSet", "frozenset",
                         "Tuple", "tuple", "Iterable", "Collection", "Deque", "deque", "AbstractSet", "MutableSet"})
_DICT_NAMES = frozenset({"Dict", "dict", "Mapping", "MutableMapping", "OrderedDict", "DefaultDict", "defaultdict",
                         "Counter", "TypedDict"})
_ENUM_BASES = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"})
_MARKER_LOCATION = {"Query": "query", "Path": "path", "Header": "header", "Cookie": "cookie", "Body": "json",
                    "Form": "form", "File": "file"}
_CONSTRAINT_KEYS = ("ge", "gt", "le", "lt", "min_length", "max_length", "min_items", "max_items")
_NEG_STATUS = (401, 403)
_STATUS_NAMES = ("HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN")
_AUTH_DEP_NAME = re.compile(
    r"(current_user|current_active|authenticate|authoriz|(^|_)auth(_|$)|api_?key|jwt|login_required|get_token|"
    r"verify_(token|api|key|jwt|auth|user|access)|require_|requires_|permission|(^|_)admin|credential|superuser|"
    r"oauth|bearer|token_header|get_user$|check_(auth|token|permission|api))", re.I)
_AUTH_DECORATOR_WORD = re.compile(r"(login|auth|jwt|token|admin|permission|role|apikey|api_key|oauth|scope|user)", re.I)
_AUTH_GUARD_WORD = re.compile(r"(required|require|requires|protected|needed|only|accepted|restrict|verify|"
                              r"authenticated|authorized|check)", re.I)
_AUTH_EXCLUDE = re.compile(r"(optional|exempt|cache|limit|csrf|route|expose|rate)", re.I)
_IDENTITY_NAMES = frozenset({"current_user", "credentials", "token", "api_key", "apikey", "access_token"})
_IDENTITY_STRINGS = frozenset({"authorization", "x-api-key", "x-auth-token", "token", "api_key", "apikey", "x-token"})
_WRAPPERS = ("lower", "upper", "strip", "int", "str", "float")


def is_auth_decorator(dotted: str) -> bool:
    """Does a (non-routing) decorator name look like an authentication/authorisation guard?"""
    last = dotted.split(".")[-1]
    if _AUTH_EXCLUDE.search(last):
        return False
    if last in ("requires", "login_required", "jwt_required", "protected", "authenticated", "auth_required",
                "token_required", "admin_required", "roles_required", "permission_required", "require_auth",
                "requires_auth", "requires_scope"):
        return True
    return bool(_AUTH_DECORATOR_WORD.search(last) and _AUTH_GUARD_WORD.search(last))


# --------------------------------------------------------------------------------------------
# type model
# --------------------------------------------------------------------------------------------

@dataclass
class FieldInfo:
    name: str                                   # wire name (alias applied)
    pyname: str
    type: "TypeInfo"
    required: bool = True
    default: Optional[str] = None
    constraints: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelInfo:
    name: str
    file: str
    fields: List[FieldInfo] = field(default_factory=list)


@dataclass
class TypeInfo:
    kind: str = "unknown"       # scalar|enum|literal|list|dict|model|file|request|special|any|none|unknown
    hint: Optional[str] = None  # scalar flavour (str/int/float/bool/uuid/date/...)
    inner: Optional["TypeInfo"] = None
    model: Optional[ModelInfo] = None
    values: List[Any] = field(default_factory=list)
    optional: bool = False
    name: str = ""


@dataclass
class Marker:
    kind: str                   # Query|Path|Header|Cookie|Body|Form|File|Depends|Security
    call: ast.Call
    mod: ModuleScan


@dataclass
class _BodyParam:
    name: str
    type: TypeInfo
    embed: bool
    required: bool
    alias: Optional[str]
    constraints: Dict[str, Any]


@dataclass
class ResolvedDep:
    kind: str                   # security | oauth2-form | func | class | instance | unknown
    mod: ModuleScan
    data: Any
    text: str
    optional: bool = False


@dataclass
class _State:
    path_names: Set[str]
    body_params: List[_BodyParam] = field(default_factory=list)
    pending: List[Tuple[DepRef, int]] = field(default_factory=list)
    seen_deps: Set[Tuple[str, str]] = field(default_factory=set)
    name_map: Dict[str, str] = field(default_factory=dict)             # python param -> input name
    model_params: Dict[str, TypeInfo] = field(default_factory=dict)    # python param -> model type
    json_aliases: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    dep_funcs: List[Tuple[ModuleScan, C.FuncInfo, Set[str]]] = field(default_factory=list)


#: Methods of a Pydantic model a handler calls on it (``req.model_dump()``): no field of the request.
_MODEL_METHODS = frozenset({"dict", "json", "copy", "model_dump", "model_dump_json", "model_copy", "model_validate",
                            "model_fields_set", "model_fields", "model_config", "parse_obj", "schema"})


def _read_model(t: "TypeInfo", func: Any, param: str, rel: str) -> "TypeInfo":
    """``t`` (a class the index cannot see: another package of a monorepo, ``schemas.LoginRequest``) as the request
    model FastAPI makes of it, when the handler reads fields of ``param`` (``data.login``, ``data.password``): its
    JSON body with those fields.  FastAPI refuses a form body for a model (422 "Input should be a valid dictionary
    or object" on the sign-in routes of five repositories of run43-30d, sent as a form for want of the model).  A
    parameter read only for ``.value`` is an enum; one whose fields are not read stays as it was."""
    called = {id(n.func) for n in ast.walk(func) if isinstance(n, ast.Call)}       # req.model_dump(): a method
    fields: List[str] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == param \
                and isinstance(node.ctx, ast.Load) and id(node) not in called and not node.attr.startswith("_") \
                and node.attr not in _MODEL_METHODS and node.attr not in fields:
            fields.append(node.attr)
    if not fields or fields == ["value"]:
        return t
    model = ModelInfo(name=t.name, file=rel, fields=[FieldInfo(name=f, pyname=f, type=TypeInfo("scalar", hint="str"))
                                                     for f in fields])
    return TypeInfo("model", model=model, name=t.name)


def _is_annotated(node: Any) -> bool:
    """``Annotated[...]`` (``typing.Annotated`` / ``typing_extensions.Annotated``)."""
    return isinstance(node, ast.Subscript) and (C.dotted_name(node.value) or "").split(".")[-1] == "Annotated"


def benign_text(value: Any) -> str:
    """Text form of a JSON benign value for non-JSON locations."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return benign_text(value[0]) if value else "sample"
    if isinstance(value, dict):
        return json.dumps(value)
    return str(value)


class HandlerAnalyzer:
    """Analyse handlers of one :class:`FastAPIProject` (the project resolves names to definitions)."""

    MAX_DEP_DEPTH = 4
    MAX_REACHABLE = 40

    def __init__(self, proj: Any) -> None:
        self.proj = proj
        self._cache: Dict[Tuple[Any, ...], HandlerInfo] = {}
        self._model_cache: Dict[Tuple[str, str], ModelInfo] = {}
        self._model_stack: List[Tuple[str, str]] = []

    # ------------------------------------------------------------------------------------
    # types
    # ------------------------------------------------------------------------------------
    def type_of(self, mod: ModuleScan, scope: str, node: Optional[ast.AST], depth: int = 0) -> TypeInfo:
        """The :class:`TypeInfo` of an annotation expression."""
        if node is None or depth > 8:
            return TypeInfo("unknown")
        if isinstance(node, ast.Constant):
            if node.value is None:
                return TypeInfo("none")
            if isinstance(node.value, str) and 0 < len(node.value) < 200:
                try:
                    parsed = ast.parse(node.value.strip(), mode="eval").body
                except (SyntaxError, ValueError):
                    return TypeInfo("unknown")
                return self.type_of(mod, scope, parsed, depth + 1)
            return TypeInfo("unknown")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            members = [self.type_of(mod, scope, node.left, depth + 1), self.type_of(mod, scope, node.right, depth + 1)]
            return self._union(members)
        if isinstance(node, ast.Subscript):
            return self._subscript_type(mod, scope, node, depth)
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self._named_type(mod, scope, node, depth)
        return TypeInfo("unknown")

    @staticmethod
    def _union(members: Sequence[TypeInfo]) -> TypeInfo:
        non_none = [m for m in members if m.kind != "none"]
        if not non_none:
            return TypeInfo("none")
        chosen = dataclasses.replace(non_none[0])
        chosen.optional = chosen.optional or len(non_none) < len(members)
        return chosen

    def _subscript_type(self, mod: ModuleScan, scope: str, node: ast.Subscript, depth: int) -> TypeInfo:
        base = C.dotted_name(node.value) or ""
        last = base.split(".")[-1]
        sl = C.subscript_slice(node)
        elts = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
        if last == "Annotated" and elts:
            return self.type_of(mod, scope, elts[0], depth + 1)
        if last == "Optional" and elts:
            inner = dataclasses.replace(self.type_of(mod, scope, elts[0], depth + 1))
            inner.optional = True
            return inner
        if last == "Union":
            return self._union([self.type_of(mod, scope, e, depth + 1) for e in elts])
        if last == "Literal":
            values = [e.value for e in elts if isinstance(e, ast.Constant) and e.value is not None]
            if not values:
                return TypeInfo("unknown")
            hint = "int" if isinstance(values[0], int) and not isinstance(values[0], bool) else "str"
            return TypeInfo("literal", hint=hint, values=values, name="Literal")
        if last in _LIST_NAMES:
            inner_t = self.type_of(mod, scope, elts[0], depth + 1) if elts else TypeInfo("any")
            return TypeInfo("list", inner=inner_t, name=last)
        if last in _DICT_NAMES:
            return TypeInfo("dict", name=last)
        if last in ("ClassVar", "Final", "Type", "Required", "NotRequired") and elts:
            return self.type_of(mod, scope, elts[0], depth + 1)
        return self.type_of(mod, scope, node.value, depth + 1)      # ``Page[Item]``: the generic class itself

    def _named_type(self, mod: ModuleScan, scope: str, node: ast.AST, depth: int) -> TypeInfo:
        dotted = C.dotted_name(node) or ""
        last = dotted.split(".")[-1]
        sym = framework_symbol(mod, scope, node)
        if sym in REQUEST_SYMBOLS:
            return TypeInfo("request", name=sym or "")
        if sym == "UploadFile":
            return TypeInfo("file", hint="file", name="UploadFile")
        if sym in SPECIAL_SYMBOLS:
            return TypeInfo("special", name=sym or "")
        for cmod, kind, data in self.proj.resolve_symbols(mod, scope, node):
            if kind == "class":
                return self._class_type(cmod, data, depth)
            if kind == "value" and depth < 6 and isinstance(data, (ast.Subscript, ast.Name, ast.Attribute, ast.BinOp)):
                return self.type_of(cmod, "", data, depth + 1)
        if dotted in ("typing.Any", "Any", "object", "typing.Optional"):
            return TypeInfo("any", name=last)
        if last == "UploadFile":
            return TypeInfo("file", hint="file", name="UploadFile")
        if last in _SCALARS:
            return TypeInfo("scalar", hint=_SCALARS[last], name=last)
        if last in _LIST_NAMES:
            return TypeInfo("list", inner=TypeInfo("any"), name=last)
        if last in _DICT_NAMES:
            return TypeInfo("dict", name=last)
        if last in ("Any", "object"):
            return TypeInfo("any", name=last)
        if last == "NoneType":
            return TypeInfo("none")
        if last in ("Request", "HTTPConnection"):
            return TypeInfo("request", name=last)
        if last in SPECIAL_SYMBOLS:
            return TypeInfo("special", name=last)
        return TypeInfo("scalar", hint="str", name=last or "?")       # unknown external type: send text

    def _class_type(self, cmod: ModuleScan, cd: ClassData, depth: int) -> TypeInfo:
        enum_values = self._enum_values(cmod, cd, 0)
        if enum_values is not None:
            hint = "int" if enum_values and isinstance(enum_values[0], int) and not isinstance(enum_values[0], bool) else "str"
            return TypeInfo("enum", hint=hint, values=enum_values, name=cd.qualname)
        return TypeInfo("model", model=self.model_info(cmod, cd, depth), name=cd.qualname)

    def _enum_values(self, cmod: ModuleScan, cd: ClassData, depth: int) -> Optional[List[Any]]:
        """Member values of an Enum class (``None`` when ``cd`` is not an enum)."""
        is_enum = any(b.split(".")[-1] in _ENUM_BASES for b in cd.bases)
        inherited: List[Any] = []
        if not is_enum and depth < 3:
            for base in cd.node.bases:
                for bmod, kind, data in self.proj.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        sub = self._enum_values(bmod, data, depth + 1)
                        if sub is not None:
                            is_enum = True
                            inherited = sub
        if not is_enum:
            return None
        values: List[Any] = []
        for stmt in cd.node.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
                    and not stmt.targets[0].id.startswith("_") and isinstance(stmt.value, ast.Constant) \
                    and isinstance(stmt.value.value, (str, int)) and not isinstance(stmt.value.value, bool):
                values.append(stmt.value.value)
        return values or inherited

    # -- models -----------------------------------------------------------------------------
    def model_info(self, cmod: ModuleScan, cd: ClassData, depth: int = 0) -> ModelInfo:
        """Fields of a Pydantic model / dataclass / TypedDict (own fields override inherited ones)."""
        key = (cmod.rel, cd.qualname)
        if key in self._model_cache:
            return self._model_cache[key]
        model = ModelInfo(name=cd.qualname, file=cmod.rel)
        if key in self._model_stack or depth > 5:
            return model                                    # recursive reference: no fields
        self._model_stack.append(key)
        try:
            fields: Dict[str, FieldInfo] = {}
            for base in cd.node.bases:
                for bmod, kind, data in self.proj.resolve_symbols(cmod, "", base):
                    if kind == "class" and data is not cd:
                        for f in self.model_info(bmod, data, depth + 1).fields:
                            fields[f.pyname] = f
            for stmt in cd.node.body:
                if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
                    continue
                pyname = stmt.target.id
                if pyname.startswith("_") or pyname in ("model_config", "Config"):
                    continue
                ann_last = (C.dotted_name(stmt.annotation.value) if isinstance(stmt.annotation, ast.Subscript)
                            else C.dotted_name(stmt.annotation)) or ""
                if ann_last.split(".")[-1] == "ClassVar":
                    continue
                fields[pyname] = self._field(cmod, cd, stmt, pyname, depth)
            model.fields = list(fields.values())
        finally:
            self._model_stack.pop()
        self._model_cache[key] = model
        return model

    def _field(self, cmod: ModuleScan, cd: ClassData, stmt: ast.AnnAssign, pyname: str, depth: int) -> FieldInfo:
        t = self.type_of(cmod, cd.qualname, stmt.annotation, depth + 1)
        ev = self.proj.consts.evaluator(cmod.path)
        required = True
        default: Optional[str] = None
        alias: Optional[str] = None
        constraints: Dict[str, Any] = {}
        value = stmt.value
        if value is not None and not is_ellipsis(value):
            if isinstance(value, ast.Call) and (C.dotted_name(value.func) or "").split(".")[-1] in ("Field", "field"):
                dnode = C.call_arg(value, 0, "default")
                factory = C.call_arg(value, None, "default_factory")
                if factory is not None or (dnode is not None and not is_ellipsis(dnode)):
                    required = False
                    if dnode is not None:
                        dv = ev.eval(dnode)
                        default = "" if dv is UNKNOWN or dv is None else str(dv)
                for key in ("alias", "validation_alias"):
                    anode = C.call_arg(value, None, key)
                    if anode is not None and isinstance(ev.eval(anode), str):
                        alias = ev.eval(anode)
                        break
                for key in _CONSTRAINT_KEYS:
                    cnode = C.call_arg(value, None, key)
                    if cnode is not None:
                        cv = ev.eval(cnode)
                        if isinstance(cv, (int, float)) and not isinstance(cv, bool):
                            constraints[key] = cv
            else:
                required = False
                dv = ev.eval(value)
                default = "" if dv is UNKNOWN or dv is None else str(dv)
        return FieldInfo(name=alias or pyname, pyname=pyname, type=t, required=required, default=default,
                         constraints=constraints)

    # -- benign values ----------------------------------------------------------------------
    def scalar_json(self, hint: Optional[str], name: str, cons: Dict[str, Any]) -> Any:
        """A harmless value of a scalar flavour that respects numeric / length constraints."""
        h = hint or "str"
        if h in ("int", "float"):
            val: Any = 1 if h == "int" else 1.5
            if "ge" in cons and val < cons["ge"]:
                val = cons["ge"]
            if "gt" in cons and val <= cons["gt"]:
                val = cons["gt"] + 1
            if "le" in cons and val > cons["le"]:
                val = cons["le"]
            if "lt" in cons and val >= cons["lt"]:
                val = cons["lt"] - 1
            return int(val) if h == "int" else float(val)
        if h == "bool":
            return C.benign_json_value(name, "bool")
        if h == "uuid":
            return C.benign_json_value(name, "uuid")
        fixed = {"date": "2024-01-01", "datetime": "2024-01-01T00:00:00", "time": "12:00:00",
                 "email": "user@example.com", "url": "https://example.com/", "ip": "127.0.0.1",
                 "bytes": "sample", "decimal": 1.5}
        if h in fixed:
            return fixed[h]
        text = str(C.benign_value(name, "str"))
        minimum = cons.get("min_length")
        if isinstance(minimum, int) and len(text) < minimum:
            text = text + "a" * (minimum - len(text))
        maximum = cons.get("max_length")
        if isinstance(maximum, int) and 0 <= maximum < len(text):
            text = text[:maximum]
        return text

    def benign_json(self, t: TypeInfo, name: str, cons: Dict[str, Any], depth: int = 0) -> Any:
        """A harmless JSON value for a field of type ``t`` (required nested fields only)."""
        if t.kind in ("enum", "literal"):
            return t.values[0] if t.values else "sample"
        if t.kind == "scalar":
            return self.scalar_json(t.hint, name, cons)
        if t.kind == "list":
            inner = t.inner
            if depth > 4 or inner is None or inner.kind in ("unknown", "any", "none"):
                return ["sample"] if inner is None or inner.kind != "any" else []
            return [self.benign_json(inner, name, {}, depth + 1)]
        if t.kind == "dict":
            return {}
        if t.kind == "model" and t.model is not None:
            return self.model_template(t.model, depth + 1)
        if t.kind == "any":
            return "sample"
        if t.kind == "file":
            return "sample"
        return C.benign_json_value(name, None)

    def model_template(self, model: ModelInfo, depth: int = 0) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if depth > 5:
            return out
        for f in model.fields:
            if f.required:
                out[f.name] = self.benign_json(f.type, f.name, f.constraints, depth + 1)
        return out

    # ------------------------------------------------------------------------------------
    # markers and parameters
    # ------------------------------------------------------------------------------------
    @staticmethod
    def marker(mod: ModuleScan, scope: str, node: Optional[ast.AST]) -> Optional[Marker]:
        """``Query(...)``/``Depends(...)``... when ``node`` is such a call imported from fastapi."""
        if isinstance(node, ast.Call):
            sym = framework_symbol(mod, scope, node.func)
            if sym in PARAM_MARKERS:
                return Marker(kind=str(sym), call=node, mod=mod)
        return None

    def _marker_default(self, m: Marker) -> Tuple[bool, Optional[ast.expr]]:
        """``(has a default, default expression)`` of a Query/Header/... marker call."""
        node = C.call_arg(m.call, 0, "default")
        if node is None or is_ellipsis(node):
            return False, None
        return True, node

    def _constraints(self, mod: ModuleScan, call: Optional[ast.Call]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if call is None:
            return out
        ev = self.proj.consts.evaluator(mod.path)
        for key in _CONSTRAINT_KEYS:
            node = C.call_arg(call, None, key)
            if node is not None:
                v = ev.eval(node)
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    out[key] = v
        return out

    @staticmethod
    def _kw_value(mod: ModuleScan, call: Optional[ast.Call], key: str, proj: Any) -> Any:
        if call is None:
            return UNKNOWN
        node = C.call_arg(call, None, key)
        return proj.consts.evaluator(mod.path).eval(node) if node is not None else UNKNOWN

    def _hint(self, t: TypeInfo) -> str:
        if t.kind == "scalar":
            return t.hint or "str"
        if t.kind in ("enum", "literal"):
            return t.hint or "str"
        if t.kind == "list":
            return "list"
        if t.kind in ("dict", "model"):
            return "object"
        if t.kind == "file":
            return "file"
        return "str"

    def _text_choice(self, t: TypeInfo, name: str, cons: Dict[str, Any]) -> Optional[str]:
        """A benign text for ``name`` when the generic name/type heuristic would not be valid for ``t``."""
        value = self.benign_json(t, name, cons)
        text = benign_text(value)
        generic = C.benign_value(name, self._hint(t))
        return text if text != generic else None

    def _signature(self, mod: ModuleScan, fi: C.FuncInfo, st: _State, info: HandlerInfo, *, skip_first: bool,
                   depth: int) -> Set[str]:
        """Classify the parameters of ``fi`` (a handler or a dependency).  Returns the names of
        parameters that hold the ``Request`` object."""
        req_names: Set[str] = set()
        scope = fi.qualname
        params = args_with_defaults(fi.node)
        if skip_first and params:
            params = params[1:]
        for arg, default in params:
            name = arg.arg
            t_node: Optional[ast.expr] = arg.annotation
            marker: Optional[Marker] = None
            plain_default: Optional[ast.expr] = None
            # the annotation, and the module and scope its names belong to: an alias such as
            # ``CurrentUser = Annotated[User, Depends(get_user)]`` (here or imported) is read where it is defined
            t_mod, t_scope = mod, scope
            if isinstance(t_node, (ast.Name, ast.Attribute)):
                for amod, kind, data in self.proj.resolve_symbols(mod, scope, t_node):
                    if kind == "value" and _is_annotated(data):
                        t_node, t_mod, t_scope = data, amod, ""
                        break
            if _is_annotated(t_node):
                sl = C.subscript_slice(t_node)
                elts = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
                t_node = elts[0] if elts else None
                for meta in elts[1:]:
                    marker = marker or self.marker(t_mod, t_scope, meta)
            if default is not None:
                dm = self.marker(mod, scope, default)
                if dm is not None:
                    marker = dm
                else:
                    plain_default = default
            t = self.type_of(t_mod, t_scope, t_node, 0)
            if marker is None and t.kind == "scalar" and t.name not in _SCALARS and t.name[:1].isupper():
                t = _read_model(t, fi.node, name, mod.rel)
            if marker is not None and marker.kind in ("Depends", "Security"):
                dep_mod, dep_scope = (mod, scope) if default is not None and dm is not None else (t_mod, t_scope)
                st.pending.append((DepRef(mod=dep_mod, scope=dep_scope, node=marker.call, origin="parameter",
                                          annotation=t_node), depth + 1))
                continue
            if t.kind == "request":
                req_names.add(name)
                continue
            if t.kind == "special":
                continue
            self._classify_param(mod, scope, name, t, marker, plain_default, st, info)
        return req_names

    def _classify_param(self, mod: ModuleScan, scope: str, name: str, t: TypeInfo, marker: Optional[Marker],
                        plain_default: Optional[ast.expr], st: _State, info: HandlerInfo) -> None:
        ev = self.proj.consts.evaluator(mod.path)
        if marker is not None:
            loc = _MARKER_LOCATION.get(marker.kind, "query")
            has_default, default_node = self._marker_default(marker)
            if plain_default is not None:
                has_default, default_node = True, plain_default
        else:
            if name in st.path_names:
                loc = "path"
            elif t.kind == "file" or (t.kind == "list" and t.inner is not None and t.inner.kind == "file"):
                loc = "file"
            elif t.kind in ("model", "dict", "list"):
                loc = "json"
            else:
                loc = "query"
            has_default = plain_default is not None
            default_node = plain_default
        if marker is None and loc == "path":
            has_default = False
        required = not has_default
        if loc == "path":
            required = True
        default: Optional[str] = None
        if default_node is not None:
            dv = ev.eval(default_node)
            default = "" if dv is UNKNOWN or dv is None else str(dv)
        cons = self._constraints(mod, marker.call if marker is not None else None)
        alias_v = self._kw_value(mod, marker.call, "alias", self.proj) if marker is not None else UNKNOWN
        alias = alias_v if isinstance(alias_v, str) else None
        if marker is not None and marker.kind == "File" and t.kind != "file" and t.kind != "list":
            t = TypeInfo("file", hint="file", name=t.name or "bytes")
        if loc == "json":
            embed = bool(self._kw_value(mod, marker.call, "embed", self.proj) is True) if marker is not None else False
            st.body_params.append(_BodyParam(name=name, type=t, embed=embed, required=required, alias=alias,
                                             constraints=cons))
            if t.kind == "model":
                st.model_params[name] = t
            return
        # model-typed Query/Header/Cookie/Form parameter: its fields are the inputs
        if t.kind == "model" and t.model is not None and marker is not None and loc in ("query", "header", "cookie", "form"):
            for f in t.model.fields:
                fwire = f.name if loc != "header" else f.name.replace("_", "-")
                self._add_input(info, st, loc, fwire, f.type, f.required, f.default, f.constraints, f.pyname, None)
            if loc == "form":
                info.uses_form = True
            return
        wire = alias
        if wire is None:
            wire = name.replace("_", "-") if loc == "header" and self._kw_value(
                mod, marker.call if marker else None, "convert_underscores", self.proj) is not False else name
        self._add_input(info, st, loc, wire, t, required, default, cons, name, name)

    def _add_input(self, info: HandlerInfo, st: _State, loc: str, wire: str, t: TypeInfo, required: bool,
                   default: Optional[str], cons: Dict[str, Any], pyname: str, map_name: Optional[str]) -> None:
        hint = self._hint(t)
        info.inputs.append(InputSpec(name=wire, location=loc, required=required, type_hint=hint, role="sibling",
                                     default=default))
        if wire != pyname:
            info.aliases["%s:%s" % (loc, pyname)] = wire
        if map_name is not None:
            st.name_map[map_name] = wire
        if loc == "path":
            if t.kind in ("enum", "literal"):
                info.restricted_path[wire] = [str(v) for v in t.values]
                info.path_types[wire] = "any(%s)" % ",".join(str(v) for v in t.values[:6])
            elif t.kind == "scalar" and hint in ("int", "float", "uuid", "bool", "date", "datetime"):
                info.path_types[wire] = hint
            return
        if loc == "file":
            info.uses_files = True
            return
        if loc == "form":
            info.uses_form = True
        if t.kind in ("enum", "literal") and t.values:
            info.choices[wire] = str(t.values[0])
            return
        choice = self._text_choice(t, wire, cons)
        if choice is not None:
            info.choices[wire] = choice

    # ------------------------------------------------------------------------------------
    # dependencies
    # ------------------------------------------------------------------------------------
    def _auto_error_false(self, mod: ModuleScan, call: ast.Call) -> bool:
        node = C.call_arg(call, None, "auto_error")
        return node is not None and self.proj.consts.evaluator(mod.path).eval(node) is False

    def resolve_dep(self, ref: DepRef) -> List[ResolvedDep]:
        """What a ``Depends(...)``/``Security(...)`` reference points at."""
        node = ref.node
        mod, scope = ref.mod, ref.scope
        text = source_text(mod, node)
        target: Optional[ast.AST]
        if isinstance(node, ast.Call) and framework_symbol(mod, scope, node.func) in ("Depends", "Security"):
            target = C.call_arg(node, 0, "dependency")
            if target is None:
                target = ref.annotation
        else:
            target = node
        if target is None:
            return []
        return self._resolve_callable(mod, scope, target, text, 0)

    def _resolve_callable(self, mod: ModuleScan, scope: str, target: ast.AST, text: str, depth: int) -> List[ResolvedDep]:
        if depth > 4:
            return []
        if isinstance(target, ast.Subscript):
            base = (C.dotted_name(target.value) or "").split(".")[-1]
            sl = C.subscript_slice(target)
            elts = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
            if base in ("Annotated", "Optional") and elts:
                return self._resolve_callable(mod, scope, elts[0], text, depth + 1)
            return self._resolve_callable(mod, scope, target.value, text, depth + 1)
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            try:
                return self._resolve_callable(mod, scope, ast.parse(target.value.strip(), mode="eval").body, text, depth + 1)
            except (SyntaxError, ValueError):
                return []
        if isinstance(target, ast.Call):
            sym = framework_symbol(mod, scope, target.func)
            if sym in SECURITY_SYMBOLS:
                return [ResolvedDep("security", mod, target, text, optional=self._auto_error_false(mod, target))]
            for cmod, kind, data in self.proj.resolve_symbols(mod, scope, target.func):
                if kind == "class":
                    return [ResolvedDep("instance", cmod, data, text)]
            return [ResolvedDep("unknown", mod, None, text)]
        sym = framework_symbol(mod, scope, target)
        if sym in ("OAuth2PasswordRequestForm", "OAuth2PasswordRequestFormStrict"):
            return [ResolvedDep("oauth2-form", mod, sym, text)]
        out: List[ResolvedDep] = []
        for tmod, kind, data in self.proj.resolve_symbols(mod, scope, target):
            if kind == "func":
                out.append(ResolvedDep("func", tmod, data, text))
            elif kind == "class":
                out.append(ResolvedDep("class", tmod, data, text))
            elif kind == "value" and isinstance(data, ast.Call):
                out.extend(self._resolve_callable(tmod, "", data, text, depth + 1))
        return out

    def _raises_unauthorized(self, mod: ModuleScan, fi: C.FuncInfo) -> bool:
        """Does the function reject requests with 401/403 (``raise HTTPException(status_code=401)``)?"""
        for n in ast.walk(fi.node):
            if isinstance(n, ast.Call):
                last = (C.dotted_name(n.func) or "").split(".")[-1]
                if last in ("HTTPException", "JSONResponse", "Response", "PlainTextResponse", "abort"):
                    status = C.call_arg(n, 0 if last in ("HTTPException", "abort") else None, "status_code")
                    if isinstance(status, ast.Constant) and status.value in _NEG_STATUS:
                        return True
                    if status is not None and (C.dotted_name(status) or "").split(".")[-1] in _STATUS_NAMES:
                        return True
        return False

    def body_auth_evidence(self, mod: ModuleScan, fi: C.FuncInfo) -> Optional[str]:
        """Evidence that a function body rejects unauthenticated requests: a 401/403 denial combined with
        an identity lookup (Authorization header, token, current user, ``request.user``)."""
        denies = self._raises_unauthorized(mod, fi)
        if not denies:
            return None
        for n in ast.walk(fi.node):
            if isinstance(n, ast.Attribute):
                d = C.dotted_name(n) or ""
                if d.startswith(("request.user", "current_user", "request.session")) or d.endswith(".credentials"):
                    return "body-check:%s" % fi.qualname
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.lower() in _IDENTITY_STRINGS:
                return "body-check:%s" % fi.qualname
            elif isinstance(n, ast.Name) and n.id in _IDENTITY_NAMES:
                return "body-check:%s" % fi.qualname
            elif isinstance(n, ast.arg) and n.arg in _IDENTITY_NAMES:
                return "body-check:%s" % fi.qualname
        return None

    def _expand_dependencies(self, st: _State, info: HandlerInfo) -> None:
        while st.pending:
            ref, depth = st.pending.pop(0)
            for rd in self.resolve_dep(ref):
                info.dependency_texts.append(rd.text)
                if rd.kind == "security":
                    (info.auth_optional if rd.optional else info.auth_evidence).append(rd.text)
                    continue
                if rd.kind == "oauth2-form":
                    for fname in ("username", "password"):
                        info.inputs.append(InputSpec(name=fname, location="form", required=True, type_hint="str"))
                    info.uses_form = True
                    continue
                if rd.kind not in ("func", "class", "instance") or depth > self.MAX_DEP_DEPTH:
                    continue
                if rd.kind == "func":
                    fi = rd.data
                    key = (rd.mod.rel, fi.qualname)
                    if key in st.seen_deps:
                        continue
                    st.seen_deps.add(key)
                    req = self._signature(rd.mod, fi, st, info, skip_first=bool(fi.class_name), depth=depth)
                    st.dep_funcs.append((rd.mod, fi, req))
                    evidence = rd.text
                    if _AUTH_DEP_NAME.search(fi.name) or self.body_auth_evidence(rd.mod, fi) or self._raises_unauthorized(rd.mod, fi):
                        info.auth_evidence.append(evidence)
                else:
                    self._expand_class_dep(rd, st, info, depth)

    def _expand_class_dep(self, rd: ResolvedDep, st: _State, info: HandlerInfo, depth: int) -> None:
        cd: ClassData = rd.data
        key = (rd.mod.rel, cd.qualname)
        if key in st.seen_deps:
            return
        st.seen_deps.add(key)
        method = "__init__" if rd.kind == "class" else "__call__"
        fi = rd.mod.funcs.get(cd.qualname + "." + method)
        if fi is None:
            for base in cd.node.bases:                                   # inherited __init__/__call__
                for bmod, kind, data in self.proj.resolve_symbols(rd.mod, "", base):
                    if kind == "class" and data is not cd:
                        fi = bmod.funcs.get(data.qualname + "." + method)
                        if fi is not None:
                            break
                if fi is not None:
                    break
        if fi is not None:
            req = self._signature(rd.mod, fi, st, info, skip_first=True, depth=depth)
            st.dep_funcs.append((rd.mod, fi, req))
            if self.body_auth_evidence(rd.mod, fi) or self._raises_unauthorized(rd.mod, fi):
                info.auth_evidence.append(rd.text)
        elif rd.kind == "class":
            model = self.model_info(rd.mod, cd)
            for f in model.fields:                                       # pydantic model used as a dependency
                self._add_input(info, st, "query", f.name, f.type, f.required, f.default, f.constraints, f.pyname, None)
        if _AUTH_DEP_NAME.search(cd.node.name):
            info.auth_evidence.append(rd.text)

    # ------------------------------------------------------------------------------------
    # request-object reads
    # ------------------------------------------------------------------------------------
    _REQ_ATTRS = {"query_params": "query", "path_params": "path", "headers": "header", "cookies": "cookie"}

    @staticmethod
    def _unwrap_await(expr: ast.AST) -> ast.AST:
        while isinstance(expr, ast.Await):
            expr = expr.value
        return expr

    def _classify(self, expr: ast.AST, req: Set[str], aliases: Dict[str, Tuple[str, str]],
                  ev: C.SafeEval) -> Optional[Tuple[str, str]]:
        """``(location, json prefix)`` of an expression evaluating to a request container."""
        expr = self._unwrap_await(expr)
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
            return self._classify(expr.values[0], req, aliases, ev)
        if isinstance(expr, (ast.Attribute, ast.Name)):
            d = C.dotted_name(expr)
            if d:
                parts = d.split(".")
                if len(parts) == 2 and parts[0] in req and parts[1] in self._REQ_ATTRS:
                    return (self._REQ_ATTRS[parts[1]], "")
                if len(parts) == 1 and parts[0] in aliases:
                    return aliases[parts[0]]
            return None
        if isinstance(expr, ast.Call):
            fd = C.dotted_name(expr.func) or ""
            parts = fd.split(".")
            if len(parts) == 2 and parts[0] in req:
                if parts[1] == "json":
                    return ("json", "")
                if parts[1] == "form":
                    return ("form", "")
            if isinstance(expr.func, ast.Attribute):
                if expr.func.attr in ("to_dict", "copy", "_dict", "items"):
                    return self._classify(expr.func.value, req, aliases, ev)
                if expr.func.attr == "get" and expr.args:
                    base = self._classify(expr.func.value, req, aliases, ev)
                    key = ev.eval_str(expr.args[0])
                    if base and base[0] == "json" and key is not None:
                        return ("json", base[1] + key + "/")
            if fd in ("dict", "MultiDict") and expr.args:
                return self._classify(expr.args[0], req, aliases, ev)
            if fd in ("json.loads", "loads", "orjson.loads", "ujson.loads") and expr.args:
                arg = self._unwrap_await(expr.args[0])
                d2 = (C.dotted_name(arg.func) if isinstance(arg, ast.Call) else C.dotted_name(arg)) or ""
                p2 = d2.split(".")
                if len(p2) == 2 and p2[0] in req and p2[1] in ("body", "stream"):
                    return ("json", "")
            return None
        if isinstance(expr, ast.Subscript):
            base = self._classify(expr.value, req, aliases, ev)
            key = ev.eval_str(C.subscript_slice(expr))
            if base and base[0] == "json" and key is not None:
                return ("json", base[1] + key + "/")
            return None
        return None

    def _extract_reads(self, mod: ModuleScan, fi: C.FuncInfo, req: Set[str], seed: Dict[str, Tuple[str, str]],
                       info: HandlerInfo, accessed: List[Tuple[ast.AST, str]]) -> None:
        ev = self.proj.consts.evaluator(mod.path)
        parents = C.parent_map(fi.node)
        aliases: Dict[str, Tuple[str, str]] = dict(seed)
        # whole-body usage
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and isinstance(node.func.value, ast.Name) and node.func.value.id in req:
                attr = node.func.attr
                if attr == "json":
                    info.uses_json = True
                elif attr == "form":
                    info.uses_form = True
                elif attr in ("body", "stream"):
                    info.uses_raw_body = True
        # aliases: ``data = await request.json()``, ``async with request.form() as form``
        assigns: List[Tuple[str, ast.AST]] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assigns.append((node.targets[0].id, node.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                assigns.append((node.target.id, node.value))
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigns.append((node.target.id, node.value))
            elif isinstance(node, (ast.AsyncWith, ast.With)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        assigns.append((item.optional_vars.id, item.context_expr))
        for _ in range(3):
            changed = False
            for name, value in assigns:
                if name in aliases:
                    continue
                cls = self._classify(value, req, aliases, ev)
                if cls is not None:
                    aliases[name] = cls
                    changed = True
            if not changed:
                break

        def hint_for(node: ast.AST) -> Optional[str]:
            parent = parents.get(id(node))
            if isinstance(parent, ast.Call) and node in parent.args:
                fn = (C.dotted_name(parent.func) or "").split(".")[-1]
                if fn in ("int", "float", "bool"):
                    return fn
                if fn == "UUID":
                    return "uuid"
            return None

        def add(loc: str, name: str, required: bool, hint: Optional[str], default: Optional[str], node: ast.AST) -> None:
            if not name:
                return
            accessed.append((node, name))
            info.inputs.append(InputSpec(name=name, location=loc, required=required, type_hint=hint,
                                         role="sibling", default=default))

        for node in ast.walk(fi.node):
            if isinstance(node, ast.Subscript) and isinstance(getattr(node, "ctx", None), ast.Load):
                base = self._classify(node.value, req, aliases, ev)
                key = ev.eval_str(C.subscript_slice(node))
                if base and key is not None:
                    add(base[0], (base[1] + key) if base[0] == "json" else key, True, hint_for(node), None, node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in ("get", "getlist", "pop", "getone") \
                    and (node.args or any(k.arg == "key" for k in node.keywords)):
                base = self._classify(node.func.value, req, aliases, ev)
                if not base:
                    continue
                key_node = node.args[0] if node.args else next(k.value for k in node.keywords if k.arg == "key")
                key = ev.eval_str(key_node)
                if key is None:
                    continue
                default_node = node.args[1] if len(node.args) > 1 else next(
                    (k.value for k in node.keywords if k.arg == "default"), None)
                default: Optional[str] = None
                if default_node is not None:
                    dv = ev.eval(default_node)
                    default = "" if dv is UNKNOWN or dv is None else str(dv)
                    if isinstance(dv, (dict, list)):
                        default = json.dumps(dv)
                hint = hint_for(node)
                name = (base[1] + key) if base[0] == "json" else key
                add(base[0], name, False, hint if hint in ("int", "float", "bool", "uuid") else None, default, node)

    # ------------------------------------------------------------------------------------
    # helper functions the handler calls
    # ------------------------------------------------------------------------------------
    def _called(self, mod: ModuleScan, fi: C.FuncInfo, req: Set[str]
                ) -> List[Tuple[ModuleScan, C.FuncInfo, Set[str]]]:
        """Project functions called from ``fi`` with the request-object parameter names they receive."""
        out: List[Tuple[ModuleScan, C.FuncInfo, Set[str]]] = []
        seen: Set[Tuple[str, str]] = set()
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Call):
                continue
            targets: List[Tuple[ModuleScan, str, Any]] = []
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in ("self", "cls") \
                    and fi.class_name:
                target = mod.funcs.get(fi.qualname.rsplit(".", 1)[0] + "." + func.attr)
                if target is not None:
                    targets.append((mod, "func", target))
            elif isinstance(func, (ast.Name, ast.Attribute)):
                targets = self.proj.resolve_symbols(mod, fi.qualname, func)
            for tmod, kind, data in targets:
                if kind != "func":
                    continue
                key = (tmod.rel, data.qualname)
                if key in seen or data.node is fi.node:
                    continue
                seen.add(key)
                arg_names = [a.arg for a in all_args(data.node)]
                if data.class_name and arg_names and arg_names[0] in ("self", "cls"):
                    arg_names = arg_names[1:]
                passed: Set[str] = set()
                for i, arg in enumerate(node.args):
                    if isinstance(arg, ast.Name) and arg.id in req and i < len(arg_names):
                        passed.add(arg_names[i])
                for kw in node.keywords:
                    if kw.arg and isinstance(kw.value, ast.Name) and kw.value.id in req:
                        passed.add(kw.arg)
                out.append((tmod, data, passed))
        return out

    # ------------------------------------------------------------------------------------
    # literal choices
    # ------------------------------------------------------------------------------------
    @staticmethod
    def _denies(stmts: Sequence[ast.stmt]) -> bool:
        for st_ in stmts[:2]:
            if isinstance(st_, ast.Raise):
                return True
            if isinstance(st_, ast.Return):
                val = st_.value
                if isinstance(val, ast.Tuple) and val.elts and isinstance(val.elts[-1], ast.Constant) \
                        and isinstance(val.elts[-1].value, int) and val.elts[-1].value >= 400:
                    return True
                if isinstance(val, ast.Call):
                    for k in val.keywords:
                        if k.arg in ("status", "status_code") and isinstance(k.value, ast.Constant) \
                                and isinstance(k.value.value, int) and k.value.value >= 400:
                            return True
        return False

    def _literal_choices(self, fi: C.FuncInfo, name_of: Callable[[ast.AST], Optional[str]],
                         parents: Dict[int, ast.AST], info: HandlerInfo) -> None:
        """Literals an input must equal to pass the handler's own allowlist guard."""
        var_names: Dict[str, str] = {}
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = name_of(node.value)
                if name is None:
                    # ``x = data["k"].lower()``: look through wrappers of the value
                    inner = node.value
                    while isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
                            and inner.func.attr in _WRAPPERS:
                        inner = inner.func.value
                    while isinstance(inner, ast.Call) and (C.dotted_name(inner.func) or "") in _WRAPPERS and inner.args:
                        inner = inner.args[0]
                    name = name_of(inner)
                if name is not None:
                    var_names[node.targets[0].id] = name
        for node in ast.walk(fi.node):
            if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
                continue
            left, right, op = node.left, node.comparators[0], node.ops[0]
            name = None
            if isinstance(left, ast.Name) and left.id in var_names:
                name = var_names[left.id]
            else:
                inner = left
                while isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr in _WRAPPERS:
                    inner = inner.func.value
                name = name_of(inner)
            if name is None:
                continue
            literals: List[str] = []
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                literals = [right.value]
            elif isinstance(op, (ast.In, ast.NotIn)) and isinstance(right, (ast.List, ast.Tuple, ast.Set)):
                literals = [e.value for e in right.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if not literals:
                continue
            parent = parents.get(id(node))
            if not isinstance(parent, ast.If) or parent.test is not node:
                continue
            allow_guard = isinstance(op, (ast.NotEq, ast.NotIn)) and self._denies(parent.body)
            allow_branch = isinstance(op, (ast.Eq, ast.In)) and not self._denies(parent.body)
            if allow_guard or allow_branch:
                info.choices.setdefault(name, literals[0])

    # ------------------------------------------------------------------------------------
    # the entry point
    # ------------------------------------------------------------------------------------
    def analyze(self, mod: ModuleScan, fi: C.FuncInfo, style: str, path_names: Sequence[str], *,
                skip_first: bool = False, extra_deps: Sequence[DepRef] = ()) -> HandlerInfo:
        """Analyse handler ``fi`` registered with ``style`` (``fastapi`` typed signature or ``starlette``
        Request-object endpoint) for a route whose template declares ``path_names``.  ``extra_deps`` are the
        dependencies declared outside the signature (decorator, router, ``include_router``, application)."""
        key = (mod.rel, fi.qualname, style, tuple(sorted(path_names)), skip_first,
               tuple((d.mod.rel, getattr(d.node, "lineno", 0), getattr(d.node, "col_offset", 0)) for d in extra_deps))
        if key in self._cache:
            return self._cache[key]
        info = HandlerInfo()
        self._cache[key] = info
        st = _State(path_names=set(path_names))
        accessed: List[Tuple[ast.AST, str]] = []
        handler_req: Set[str] = set()
        for dep in extra_deps:
            st.pending.append((dep, 1))
        if style == "fastapi":
            handler_req = self._signature(mod, fi, st, info, skip_first=skip_first, depth=0)
        else:
            plain = [a.arg for a in all_args(fi.node)]
            if skip_first and plain:
                plain = plain[1:]
            if plain:
                handler_req = {plain[0]}
        self._expand_dependencies(st, info)
        self._finish_body(st, info)
        seeds = dict(st.json_aliases)
        queue: List[Tuple[ModuleScan, C.FuncInfo, int, Set[str]]] = [(mod, fi, 0, handler_req)]
        for dmod, dfi, dreq in st.dep_funcs:
            queue.append((dmod, dfi, 1, dreq))
        seen: Set[Tuple[str, str]] = {(mod.rel, fi.qualname)} | {(m.rel, f.qualname) for m, f, _r in st.dep_funcs}
        while queue and len(info.reachable) < self.MAX_REACHABLE:
            cmod, cfi, depth, req = queue.pop(0)
            info.reachable.append((cmod.rel, cfi.qualname, cfi.line, cfi.end_line, depth))
            seed = seeds if depth == 0 else {}
            if (req or seed) and depth <= 3:
                self._extract_reads(cmod, cfi, req, seed, info, accessed)
            if depth < 3:
                for tmod, tfi, passed in self._called(cmod, cfi, req):
                    k2 = (tmod.rel, tfi.qualname)
                    if k2 not in seen:
                        seen.add(k2)
                        queue.append((tmod, tfi, depth + 1, passed))
        body = self.body_auth_evidence(mod, fi)
        if body:
            info.auth_evidence.append(body)
        self._choices(mod, fi, st, accessed, info)
        self._apply_choices_to_template(info)
        self._merge_inputs(info)
        return info

    # -- body assembly ------------------------------------------------------------------------
    def _emit_model(self, model: ModelInfo, prefix: str, parent_required: bool, info: HandlerInfo,
                    paths: List[str], attr_prefix: str, depth: int = 0) -> None:
        """Flatten ``model`` into JSON-path inputs; ``attr_prefix`` is the Python attribute chain
        (``"body."``) so ``body.fmt`` can be mapped back to the (aliased) JSON key."""
        for f in model.fields:
            path = prefix + f.name
            req = parent_required and f.required
            t = f.type
            info.model_attrs[attr_prefix + f.pyname] = path
            if f.pyname != f.name:
                info.aliases["json:" + f.pyname] = path
            if t.kind == "model" and t.model is not None and depth < 4:
                self._emit_model(t.model, path + "/", req, info, paths, attr_prefix + f.pyname + ".", depth + 1)
                continue
            info.inputs.append(InputSpec(name=path, location="json", required=req, type_hint=self._hint(t),
                                         role="sibling", default=f.default))
            paths.append(path)

    def _finish_body(self, st: _State, info: HandlerInfo) -> None:
        bps = st.body_params
        if not bps:
            return
        info.uses_json = True
        info.has_body_template = True
        info.body_required = any(bp.required for bp in bps)
        single = len(bps) == 1 and not bps[0].embed
        template: Any
        if single:
            bp = bps[0]
            t = bp.type
            key = bp.alias or bp.name
            if t.kind == "model" and t.model is not None:
                template = self.model_template(t.model)
                paths: List[str] = []
                self._emit_model(t.model, "", True, info, paths, bp.name + ".")
                info.model_params[bp.name] = paths
            elif t.kind == "dict":
                template = {}
                st.json_aliases[bp.name] = ("json", "")
            else:
                template = self.benign_json(t, key, bp.constraints)
                info.body_scalar = key
                info.inputs.append(InputSpec(name=key, location="json", required=bp.required,
                                             type_hint=self._hint(t), role="sibling"))
        else:
            template = {}
            for bp in bps:
                key = bp.alias or bp.name
                t = bp.type
                if t.kind == "model" and t.model is not None:
                    value: Any = self.model_template(t.model)
                    paths = []
                    self._emit_model(t.model, key + "/", bp.required, info, paths, bp.name + ".")
                    info.model_params[bp.name] = paths
                else:
                    value = self.benign_json(t, key, bp.constraints)
                    if t.kind == "dict":
                        st.json_aliases[bp.name] = ("json", key + "/")
                    info.inputs.append(InputSpec(name=key, location="json", required=bp.required,
                                                 type_hint=self._hint(t), role="sibling"))
                if bp.required:
                    template[key] = value
        info.body_template = template
        for bp in bps:
            if bp.type.kind == "model" and bp.type.model is not None:
                st.model_params[bp.name] = bp.type

    # -- choices -----------------------------------------------------------------------------------
    def _model_leaf(self, st: _State, expr: ast.AST) -> Optional[str]:
        """JSON path for ``param.field.sub`` rooted at a model-typed body parameter."""
        chain: List[str] = []
        cur = expr
        while isinstance(cur, ast.Attribute):
            chain.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name) or not chain or cur.id not in st.model_params:
            return None
        chain.reverse()
        bp = next((b for b in st.body_params if b.name == cur.id), None)
        if bp is None or bp.type.model is None:
            return None
        single = len(st.body_params) == 1 and not bp.embed
        parts: List[str] = [] if single else [bp.alias or bp.name]
        model: Optional[ModelInfo] = bp.type.model
        for attr in chain:
            if model is None:
                return None
            f = next((x for x in model.fields if x.pyname == attr), None)
            if f is None:
                return None
            parts.append(f.name)
            model = f.type.model if f.type.kind == "model" else None
        return "/".join(parts)

    def _choices(self, mod: ModuleScan, fi: C.FuncInfo, st: _State, accessed: Sequence[Tuple[ast.AST, str]],
                 info: HandlerInfo) -> None:
        by_node = {id(node): name for node, name in accessed}

        def name_of(node: ast.AST) -> Optional[str]:
            if id(node) in by_node:
                return by_node[id(node)]
            if isinstance(node, ast.Name) and node.id in st.name_map:
                return st.name_map[node.id]
            if isinstance(node, ast.Attribute):
                return self._model_leaf(st, node)
            return None

        self._literal_choices(fi, name_of, C.parent_map(fi.node), info)

    @staticmethod
    def _set_path(target: Any, path: str, value: Any) -> bool:
        parts = [p for p in path.split("/") if p]
        cur = target
        for part in parts[:-1]:
            if not isinstance(cur, dict):
                return False
            nxt = cur.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[part] = nxt
            cur = nxt
        if isinstance(cur, dict) and parts:
            cur[parts[-1]] = value
            return True
        return False

    def _apply_choices_to_template(self, info: HandlerInfo) -> None:
        if not info.has_body_template or not isinstance(info.body_template, dict):
            return
        json_paths = {s.name for s in info.inputs if s.location == "json"}
        for path, literal in info.choices.items():
            if path in json_paths:
                self._set_path(info.body_template, path, literal)

    @staticmethod
    def _merge_inputs(info: HandlerInfo) -> None:
        merged: Dict[Tuple[str, str], InputSpec] = {}
        for spec in info.inputs:
            key = (spec.location, spec.name)
            cur = merged.get(key)
            if cur is None:
                merged[key] = spec
                continue
            if spec.required:
                cur.required = True
            if cur.type_hint is None:
                cur.type_hint = spec.type_hint
            if cur.default is None and spec.default is not None:
                cur.default = spec.default
        names_json = [s.name for (loc, _n), s in merged.items() if loc == "json"]
        out: List[InputSpec] = []
        for (loc, name), spec in merged.items():
            if loc == "json" and any(other.startswith(name + "/") for other in names_json):
                continue
            out.append(spec)
        info.inputs = out
