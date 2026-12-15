"""The two sides of a mass-assignment finding, read statically: the model the request body is unpacked into (the
fields it declares, which of them a record needs, which ones it fills itself) and the fields the route names itself.

Purpose
    A mass-assignment sink (rule ``MASS_ASSIGN001``: ``User(**request.get_json())``,
    ``Note.objects.create(**data)``) lets a client write any field of the model.  The verifier sends the route's own
    fields plus ONE field the model declares and the route does not expect; the fix operator keeps only the fields
    the route names.  Both read what they need here, from the project's source alone.

What is read
    * The model class: the sink's callee (``User``, ``models.User``, ``User.objects.create``) resolved in the sink's
      module, through its imports, else by its name anywhere in the project.  Its fields are the class attributes
      built by an ORM field constructor - SQLAlchemy ``Column``/``db.Column``/``mapped_column`` (also annotated
      ``Mapped[...]``) and Django ``models.<Kind>Field`` - including those of the project classes it inherits.
    * The route's own fields: the keys the handler reads off the mapping it unpacks (``data["name"]``,
      ``data.get("email")``, ``"name" in data``) or off the request body directly (``request.form["name"]``,
      ``request.get_json().get("email")``).

Invariants
    * Static only: files are parsed with :mod:`ast`; nothing of the project is imported or run.
    * Unknown stays unknown: a field whose type is not recognised is ``other``; a model whose fields cannot be read
      is ``None``.  Nothing is invented: every field name comes from the model's own declaration.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

#: SQLAlchemy column types -> field kind.
_SA_KINDS = {
    "String": "text", "Text": "text", "Unicode": "text", "UnicodeText": "text", "VARCHAR": "text", "CHAR": "text",
    "Integer": "int", "BigInteger": "int", "SmallInteger": "int", "INTEGER": "int",
    "Boolean": "bool", "BOOLEAN": "bool",
    "Float": "float", "Numeric": "float", "DECIMAL": "float", "REAL": "float",
}
#: ``Mapped[...]`` annotation types -> field kind.
_PY_KINDS = {"str": "text", "int": "int", "bool": "bool", "float": "float"}
#: Django model field classes -> field kind (relations and dates are ``other``).
_DJANGO_KINDS = {
    "CharField": "text", "TextField": "text", "SlugField": "text", "EmailField": "text", "URLField": "text",
    "IntegerField": "int", "BigIntegerField": "int", "SmallIntegerField": "int", "PositiveIntegerField": "int",
    "PositiveSmallIntegerField": "int", "PositiveBigIntegerField": "int",
    "BooleanField": "bool", "NullBooleanField": "bool",
    "FloatField": "float", "DecimalField": "float",
}
#: Django fields a record gets a value for without the client (primary keys, timestamps, relations to many rows).
_DJANGO_AUTO = ("AutoField", "BigAutoField", "SmallAutoField")
_DJANGO_RELATIONS = ("ForeignKey", "OneToOneField")
_DJANGO_SKIP = ("ManyToManyField", "GenericRelation", "GenericForeignKey")
_SA_FIELD_CALLS = ("Column", "mapped_column")
#: Request attributes that hold the whole body as one mapping (as the scanner's whole-body read).
_BODY_ATTRS = ("json", "get_json", "form", "POST", "data")
_KEY_READS = ("get", "pop", "getlist")
_MAX_DEPTH = 4
_MAX_SCAN_FILES = 2000


@dataclass(frozen=True)
class ModelField:
    """One field a model declares."""

    name: str
    kind: str = "other"                 # text | int | float | bool | other
    primary_key: bool = False
    foreign_key: bool = False
    nullable: bool = True
    has_default: bool = False           # the declaration gives it a value (default, server default, auto timestamp)
    default: Any = None                 # that default, when it is a literal
    email: bool = False                 # an e-mail column (a value that looks like one is sent)
    implicit_default: bool = False      # the ORM stores a value of its own without one (Django's "" for text)
    max_length: Optional[int] = None    # the longest text the column takes, when declared

    @property
    def required(self) -> bool:
        """A record cannot be stored without a value for it."""
        return not self.primary_key and not self.nullable and not self.has_default and not self.implicit_default


@dataclass
class ModelInfo:
    """A model class of the project and the fields it declares (inherited ones first)."""

    name: str
    file: str                           # POSIX, project-relative
    line: int
    orm: str                            # "sqlalchemy" | "django"
    fields: List[ModelField] = field(default_factory=list)

    def get(self, name: str) -> Optional[ModelField]:
        for f in self.fields:
            if f.name == name:
                return f
        return None

    @property
    def names(self) -> List[str]:
        return [f.name for f in self.fields]


# --------------------------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------------------------

def _read(root: Path, rel: str) -> Optional[str]:
    try:
        base = root.resolve()
        target = (base / rel).resolve()
        target.relative_to(base)
        return target.read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, ValueError):
        return None


def _parse(text: Optional[str]) -> Optional[ast.Module]:
    if not text:
        return None
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None


def _dotted(node: Optional[ast.AST]) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return "%s.%s" % (base, node.attr) if base else ""
    return ""


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _literal(node: Optional[ast.AST]) -> Tuple[bool, Any]:
    """``(True, value)`` for a literal constant (``-1`` included), else ``(False, None)``."""
    if isinstance(node, ast.Constant) and not isinstance(node.value, (bytes, type(Ellipsis))):
        return True, node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant) \
            and isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
        return True, -node.operand.value
    return False, None


def _keyword(call: ast.Call, name: str) -> Optional[ast.expr]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _true(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _false(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def model_class_name(call: str) -> Optional[str]:
    """The model class a sink call names: ``User`` for ``User``, ``models.User`` and ``User.objects.create``."""
    text = re.sub(r"\s+", "", call or "")
    if not text:
        return None
    if ".objects." in text:
        text = text.split(".objects.", 1)[0]
    name = _last(text)
    return name if re.match(r"^[A-Za-z_]\w*$", name) else None


# --------------------------------------------------------------------------------------------
# locating the class
# --------------------------------------------------------------------------------------------

def _module_files(root: Path, module: str, from_rel: str) -> List[str]:
    """Project files a module name (``app.models``, ``.models``, ``models``) can be, nearest the importer first."""
    dots = len(module) - len(module.lstrip("."))
    bare = module.lstrip(".")
    here = os.path.dirname(from_rel)
    candidates: List[str] = []
    if dots:
        base = here
        for _ in range(dots - 1):
            base = os.path.dirname(base)
        stem = os.path.join(base, *bare.split(".")) if bare else base
        candidates += [stem + ".py", os.path.join(stem, "__init__.py")]
    elif bare:
        parts = bare.split(".")
        for prefix in (here, ""):
            stem = os.path.join(prefix, *parts)
            candidates += [stem + ".py", os.path.join(stem, "__init__.py")]
        # a package of the project imported by its full name from a deeper directory
        for parent in Path(here).parents:
            stem = os.path.join(str(parent), *parts) if str(parent) != "." else os.path.join(*parts)
            candidates += [stem + ".py", os.path.join(stem, "__init__.py")]
    out: List[str] = []
    for c in candidates:
        c = os.path.normpath(c).replace("\\", "/")
        if c.startswith("../") or c in out:
            continue
        if (root / c).is_file():
            out.append(c)
    return out


def _top_class(tree: ast.Module, name: str) -> Optional[ast.ClassDef]:
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name == name:
            return stmt
    return None


def _imported(tree: ast.Module, alias: str) -> Optional[Tuple[str, str]]:
    """``(module, name)`` ``alias`` is imported as (``from .models import User`` -> ``(".models", "User")``,
    ``import app.models as m`` -> ``("app.models", "")``)."""
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom):
            module = "." * (stmt.level or 0) + (stmt.module or "")
            for a in stmt.names:
                if (a.asname or a.name) == alias:
                    return module, a.name
        elif isinstance(stmt, ast.Import):
            for a in stmt.names:
                if (a.asname or a.name.split(".")[0]) == alias:
                    return (a.name if a.asname else a.name.split(".")[0]), ""
    return None


def _resolve_class(root: Path, rel: str, tree: ast.Module, name: str, depth: int = 0
                   ) -> Optional[Tuple[str, ast.Module, ast.ClassDef]]:
    """The class ``name`` (as written in ``rel``, possibly ``module.Class``) refers to."""
    if depth > _MAX_DEPTH:
        return None
    if "." in name:
        head, last = name.rsplit(".", 1)
        imported = _imported(tree, head.split(".")[0])
        if imported is None:
            return None
        module = imported[0] if not imported[1] else (imported[0].rstrip(".") + "." + imported[1]
                                                      if imported[0].strip(".") else imported[0] + imported[1])
        rest = head.split(".")[1:]
        if rest:
            module = module.rstrip(".") + "." + ".".join(rest)
        for other in _module_files(root, module, rel):
            other_tree = _parse(_read(root, other))
            cls = _top_class(other_tree, last) if other_tree is not None else None
            if cls is not None:
                return other, other_tree, cls
        return None
    cls = _top_class(tree, name)
    if cls is not None:
        return rel, tree, cls
    imported = _imported(tree, name)
    if imported is not None and imported[1]:
        for other in _module_files(root, imported[0], rel):
            if other == rel:
                continue
            other_tree = _parse(_read(root, other))
            if other_tree is None:
                continue
            found = _resolve_class(root, other, other_tree, imported[1], depth + 1)
            if found is not None:
                return found
    return None


def _search_class(root: Path, name: str, near: str) -> Optional[Tuple[str, ast.Module, ast.ClassDef]]:
    """A top-level class ``name`` anywhere in the project, the one nearest ``near`` first."""
    from pyspector.verify.adapters.common import iter_python_files, rel_posix

    pattern = re.compile(r"^class\s+%s\b" % re.escape(name), re.M)
    found: List[Tuple[int, str, ast.Module, ast.ClassDef]] = []
    near_dir = os.path.dirname(near)
    for path in iter_python_files(root, limit=_MAX_SCAN_FILES):
        rel = rel_posix(path, root)
        text = _read(root, rel)
        if not text or not pattern.search(text):
            continue
        tree = _parse(text)
        cls = _top_class(tree, name) if tree is not None else None
        if cls is not None:
            common = os.path.commonpath([near_dir or ".", os.path.dirname(rel) or "."]) if near_dir else ""
            found.append((-len(common), rel, tree, cls))
    if not found:
        return None
    found.sort(key=lambda t: (t[0], t[1]))
    return found[0][1], found[0][2], found[0][3]


# --------------------------------------------------------------------------------------------
# reading the fields
# --------------------------------------------------------------------------------------------

def _sa_field(name: str, call: ast.Call, annotation: Optional[ast.expr]) -> ModelField:
    kind = "other"
    foreign = False
    length: Optional[int] = None
    for arg in call.args:
        target = arg.func if isinstance(arg, ast.Call) else arg
        last = _last(_dotted(target))
        if last in _SA_KINDS and kind == "other":
            kind = _SA_KINDS[last]
            if isinstance(arg, ast.Call) and arg.args:
                ok, value = _literal(arg.args[0])
                length = value if ok and isinstance(value, int) and not isinstance(value, bool) else None
        if last == "ForeignKey":
            foreign = True
    nullable_annotation: Optional[bool] = None
    if annotation is not None:
        kind_from, nullable_annotation = _mapped_kind(annotation)
        if kind == "other" and kind_from:
            kind = kind_from
    primary = _true(_keyword(call, "primary_key"))
    nullable_kw = _keyword(call, "nullable")
    if nullable_kw is not None:
        nullable = not _false(nullable_kw)
    elif nullable_annotation is not None and _last(_dotted(call.func)) == "mapped_column":
        nullable = nullable_annotation
    else:
        nullable = not primary
    default_node = _keyword(call, "default")
    has_default = default_node is not None or _keyword(call, "server_default") is not None \
        or _keyword(call, "insert_default") is not None
    _ok, default = _literal(default_node)
    return ModelField(name=name, kind=kind, primary_key=primary, foreign_key=foreign, nullable=nullable,
                      has_default=has_default, default=default if _ok else None,
                      email=bool(re.search(r"e?mail", name, re.I)) and kind == "text", max_length=length)


def _mapped_kind(annotation: ast.expr) -> Tuple[Optional[str], Optional[bool]]:
    """``(kind, nullable)`` of a ``Mapped[...]`` annotation (``Mapped[Optional[str]]`` -> ``("text", True)``)."""
    if not (isinstance(annotation, ast.Subscript) and _last(_dotted(annotation.value)) == "Mapped"):
        return None, None
    inner = annotation.slice
    if isinstance(inner, ast.Index):  # pragma: no cover - Python 3.8 AST shape
        inner = inner.value  # type: ignore[attr-defined]
    nullable = False
    if isinstance(inner, ast.Subscript) and _last(_dotted(inner.value)) == "Optional":
        nullable = True
        inner = inner.slice
    elif isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.BitOr):
        if isinstance(inner.right, ast.Constant) and inner.right.value is None:
            nullable, inner = True, inner.left
    return _PY_KINDS.get(_dotted(inner)), nullable


def _django_field(name: str, call: ast.Call) -> Optional[ModelField]:
    kind_name = _last(_dotted(call.func))
    if kind_name in _DJANGO_SKIP:
        return None
    primary = _true(_keyword(call, "primary_key")) or kind_name in _DJANGO_AUTO
    nullable = _true(_keyword(call, "null"))
    default_node = _keyword(call, "default")
    auto = _true(_keyword(call, "auto_now")) or _true(_keyword(call, "auto_now_add"))
    kind = _DJANGO_KINDS.get(kind_name, "other")
    ok, default = _literal(default_node)
    ok_length, length = _literal(_keyword(call, "max_length"))
    # a text field without a default is stored as "" (Django's own default for it), never NULL
    return ModelField(name=name, kind=kind, primary_key=primary, foreign_key=kind_name in _DJANGO_RELATIONS,
                      nullable=nullable, has_default=default_node is not None or auto,
                      default=default if ok else None, implicit_default=kind == "text" and not nullable,
                      email=kind_name == "EmailField" or (kind == "text" and bool(re.search(r"e?mail", name, re.I))),
                      max_length=length if ok_length and isinstance(length, int) else None)


def _own_fields(cls: ast.ClassDef) -> Tuple[List[ModelField], Optional[str]]:
    fields: List[ModelField] = []
    orm: Optional[str] = None
    for stmt in cls.body:
        target: Optional[str] = None
        value: Optional[ast.expr] = None
        annotation: Optional[ast.expr] = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target, value = stmt.targets[0].id, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target, value, annotation = stmt.target.id, stmt.value, stmt.annotation
        if target is None or target.startswith("__"):
            continue
        if isinstance(value, ast.Call):
            callee = _dotted(value.func)
            last = _last(callee)
            if last in _SA_FIELD_CALLS:
                fields.append(_sa_field(target, value, annotation))
                orm = orm or "sqlalchemy"
                continue
            if (callee.startswith("models.") and last.endswith("Field")) or last in _DJANGO_KINDS \
                    or last in _DJANGO_RELATIONS + _DJANGO_AUTO + _DJANGO_SKIP:
                found = _django_field(target, value)
                if found is not None:
                    fields.append(found)
                    orm = orm or "django"
                continue
        if value is None and annotation is not None:
            kind, nullable = _mapped_kind(annotation)
            if kind is not None:
                fields.append(ModelField(name=target, kind=kind, nullable=bool(nullable)))
                orm = orm or "sqlalchemy"
    return fields, orm


def _collect(root: Path, rel: str, tree: ast.Module, cls: ast.ClassDef, depth: int,
             seen: Set[Tuple[str, str]]) -> Tuple[List[ModelField], Optional[str]]:
    key = (rel, cls.name)
    if depth > _MAX_DEPTH or key in seen:
        return [], None
    seen.add(key)
    merged: Dict[str, ModelField] = {}
    orm: Optional[str] = None
    for base in cls.bases:
        name = _dotted(base)
        if not name or _last(name) in ("Model", "DeclarativeBase", "object"):
            continue
        found = _resolve_class(root, rel, tree, name)
        if found is None:
            continue
        inherited, base_orm = _collect(root, found[0], found[1], found[2], depth + 1, seen)
        for f in inherited:
            merged[f.name] = f
        orm = orm or base_orm
    own, own_orm = _own_fields(cls)
    for f in own:
        merged.pop(f.name, None)
        merged[f.name] = f
    return list(merged.values()), own_orm or orm


def find_model(project_root: Any, descriptor: Any) -> Optional[ModelInfo]:
    """The model class ``descriptor``'s sink writes the request body into, with its fields (``None`` when it cannot
    be read)."""
    if project_root is None:
        return None
    root = Path(project_root)
    sink = getattr(descriptor, "sink", None)
    call = getattr(sink, "call", "") if sink is not None else ""
    name = model_class_name(call)
    if not name:
        return None
    loc = getattr(sink, "location", None)
    rel = ((getattr(loc, "file", "") if loc is not None else "") or getattr(descriptor, "file_path", "") or "")
    rel = rel.replace("\\", "/")
    tree = _parse(_read(root, rel)) if rel else None
    found = None
    if tree is not None:
        qualified = re.sub(r"\s+", "", call)
        if ".objects." in qualified:
            qualified = qualified.split(".objects.", 1)[0]
        found = _resolve_class(root, rel, tree, qualified)
    if found is None:
        found = _search_class(root, name, rel)
    if found is None:
        return None
    cls_rel, cls_tree, cls = found
    fields, orm = _collect(root, cls_rel, cls_tree, cls, 0, set())
    if not fields or orm is None:
        return None
    if orm == "django" and not any(f.primary_key for f in fields):
        fields = [ModelField(name="id", kind="int", primary_key=True, nullable=False)] + fields
    return ModelInfo(name=cls.name, file=cls_rel, line=cls.lineno, orm=orm, fields=fields)


# --------------------------------------------------------------------------------------------
# the route's own fields
# --------------------------------------------------------------------------------------------

def _enclosing_function(tree: ast.Module, line: int) -> Optional[ast.AST]:
    best: Optional[ast.AST] = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", None) or node.lineno
            if node.lineno <= line <= end and (best is None or node.lineno >= best.lineno):  # type: ignore[attr-defined]
                best = node
    return best


def unpacked_value(func: ast.AST, line: int, call_text: str) -> Optional[ast.expr]:
    """The ``**`` argument of the sink call on ``line`` inside ``func``."""
    wanted = re.sub(r"\s+", "", call_text or "")
    found: List[ast.Call] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and node.lineno <= line <= (getattr(node, "end_lineno", None) or node.lineno):
            if any(kw.arg is None for kw in node.keywords):
                found.append(node)
    if not found:
        return None
    exact = [c for c in found if re.sub(r"\s+", "", ast.unparse(c.func)) == wanted]
    call = (exact or found)[0]
    return next(kw.value for kw in call.keywords if kw.arg is None)


def _body_read(node: ast.AST) -> bool:
    """``request.<body>`` / ``request.<body>()`` (the whole body, as the scanner's sink reads it)."""
    while isinstance(node, ast.Await):
        node = node.value
    if isinstance(node, ast.Call):
        if not node.args and isinstance(node.func, ast.Attribute) and node.func.attr in ("to_dict", "dict"):
            return _body_read(node.func.value)
        node = node.func
    if not isinstance(node, ast.Attribute) or node.attr not in _BODY_ATTRS:
        return False
    base = _dotted(node.value)
    return base in ("request", "req", "self.request")


def route_named_fields(project_root: Any, descriptor: Any) -> List[str]:
    """The fields the handler of ``descriptor``'s sink names itself, in source order: keys it reads off the mapping it
    unpacks into the model or off the request body directly."""
    if project_root is None:
        return []
    root = Path(project_root)
    sink = getattr(descriptor, "sink", None)
    loc = getattr(sink, "location", None)
    rel = ((getattr(loc, "file", "") if loc is not None else "") or getattr(descriptor, "file_path", "") or "")
    line = int((getattr(loc, "line", 0) if loc is not None else 0) or getattr(descriptor, "line_number", 0) or 0)
    tree = _parse(_read(root, rel.replace("\\", "/"))) if rel else None
    if tree is None or line <= 0:
        return []
    func = _enclosing_function(tree, line)
    if func is None:
        return []
    value = unpacked_value(func, line, getattr(sink, "call", "") or "")
    names: Set[str] = set()
    if isinstance(value, ast.Name):
        names.add(value.id)
    # the locals the handler binds to the body (``data = request.get_json()``, ``... or {}``) name its fields too
    for node in ast.walk(func):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            bound = node.value.values[0] if isinstance(node.value, ast.BoolOp) and node.value.values else node.value
            if _body_read(bound):
                names.add(node.targets[0].id)
    return named_keys(func, names)


def named_keys(func: ast.AST, mapping_names: Iterable[str]) -> List[str]:
    """String keys ``func`` reads off one of ``mapping_names`` or off the request body: ``m["k"]``, ``m.get("k")``,
    ``m.pop("k")``, ``"k" in m``."""
    names = set(mapping_names)

    def is_mapping(node: ast.AST) -> bool:
        return (isinstance(node, ast.Name) and node.id in names) or _body_read(node)

    found: List[Tuple[int, int, str]] = []
    for node in ast.walk(func):
        key: Optional[ast.AST] = None
        if isinstance(node, ast.Subscript) and is_mapping(node.value):
            key = node.slice
            if isinstance(key, ast.Index):  # pragma: no cover - Python 3.8 AST shape
                key = key.value  # type: ignore[attr-defined]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _KEY_READS \
                and node.args and is_mapping(node.func.value):
            key = node.args[0]
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)) \
                and is_mapping(node.comparators[0]):
            key = node.left
        if isinstance(key, ast.Constant) and isinstance(key.value, str) and re.match(r"^[A-Za-z_]\w*$", key.value):
            found.append((getattr(node, "lineno", 0), getattr(node, "col_offset", 0), key.value))
    out: List[str] = []
    for _line, _col, name in sorted(found):
        if name not in out:
            out.append(name)
    return out


__all__ = ["ModelField", "ModelInfo", "find_model", "model_class_name", "named_keys", "route_named_fields",
           "unpacked_value"]
