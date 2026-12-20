"""The calls between the functions of an Odoo addons tree that its source names statically, and the controller routes
that reach a function through them.

A finding whose flow starts in a function no route decorator is on (a helper method of a controller that reads the
request Odoo binds for every request, a model method a handler calls) is served by the route of a handler that calls
that function, directly or through other calls.  The calls followed are the ones whose callee the code names:

* ``self.method(...)`` and ``super().method(...)``: a method of the class or of a class of the tree it derives from;
  in a model class, of any class of the tree that defines or extends the same model (``_name``, else ``_inherit``)
  or a model it inherits from: Odoo assembles a model from all of them;
* ``function(...)``: a function of the module, or one it imports from a module of the tree (``from .x import f``,
  ``from odoo.addons.<addon>.x import f``);
* ``<...>.env['model'].method(...)``: a method of a class of that model, also through the recordset methods that keep
  the model (:data:`SAME_MODEL`) and through a local name the function binds the model to
  (``Request = request.env['approval.request']``).

A call on any other receiver (a record a lookup returned) names no callee statically and is not followed.  Functions
are the module-level ones and the methods of module-level classes.

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.verify.adapters import common as C

__all__ = ["CallIndex", "FuncRef", "MAX_DEPTH", "SAME_MODEL"]

#: Recordset methods whose result is a recordset of the receiver's model.
SAME_MODEL = ("sudo", "with_user", "with_context", "browse", "exists")
#: How many calls away from a route handler a function is still looked for.
MAX_DEPTH = 8
#: Imports and class bases are followed this deep.
_MAX_FOLLOW = 6


@dataclass(frozen=True)
class FuncRef:
    """A function of the tree: its project-relative file and its ``__qualname__`` (``Class.method``, ``function``)."""

    file: str
    qualname: str


@dataclass(eq=False)
class _Module:
    rel: str
    path: Path
    tree: ast.Module
    functions: Dict[str, "_Func"] = field(default_factory=dict)
    classes: Dict[str, "_Class"] = field(default_factory=dict)


@dataclass(eq=False)
class _Class:
    name: str
    node: ast.ClassDef
    module: _Module
    #: the model the class defines or extends: its ``_name``, else the first model its ``_inherit`` lists
    model: Optional[str]
    #: the models its ``_inherit`` lists
    inherits: Tuple[str, ...]
    methods: Dict[str, "_Func"] = field(default_factory=dict)


@dataclass(eq=False)
class _Func:
    ref: FuncRef
    node: ast.AST
    module: _Module
    cls: Optional[_Class]
    #: decorated with Odoo's route decorator
    route: bool


def _strings(node: Optional[ast.expr]) -> Tuple[str, ...]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, (ast.List, ast.Tuple)):
        return tuple(e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
    return ()


def _class_models(node: ast.ClassDef) -> Tuple[Optional[str], Tuple[str, ...]]:
    name: Tuple[str, ...] = ()
    inherits: Tuple[str, ...] = ()
    for stmt in node.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if stmt.targets[0].id == "_name":
                name = _strings(stmt.value)[:1]
            elif stmt.targets[0].id == "_inherit":
                inherits = _strings(stmt.value)
    model = name[0] if name else (inherits[0] if inherits else None)
    return model, inherits


def _own_nodes(fn: ast.AST) -> List[ast.AST]:
    """The nodes of a function's own body (not those of the functions, classes and lambdas it defines)."""
    out: List[ast.AST] = []

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            out.append(child)
            visit(child)

    visit(fn)
    return out


class CallIndex:
    """The functions of some addons of a tree, the calls between them its source names, and the route handlers that
    reach a function through those calls.

    ``addon_dirs`` are the project-relative directories of the addons whose functions are indexed (callers are looked
    for among them); ``addon_roots`` maps every addon of the tree to its directory (``odoo.addons.<addon>`` imports
    resolve through it); ``is_route(module, function)`` tells a route handler."""

    def __init__(self, root: Path, addon_dirs: Sequence[str], addon_roots: Dict[str, str],
                 is_route: Callable[[ast.Module, ast.AST], bool]) -> None:
        self.root = Path(root).resolve()
        self.addon_roots = dict(addon_roots)
        self.is_route = is_route
        self._modules: Dict[Path, Optional[_Module]] = {}
        self._indexed: List[_Module] = []
        self._callers: Optional[Dict[FuncRef, List[_Func]]] = None
        self._by_model: Optional[Dict[str, List[_Class]]] = None
        self._base_cache: Dict[int, List[_Class]] = {}
        for directory in addon_dirs:
            for path in C.iter_python_files(self.root / directory):
                module = self._module(path)
                if module is not None:
                    self._indexed.append(module)

    # -- the modules -------------------------------------------------------------------------------
    def _module(self, path: Path) -> Optional[_Module]:
        path = Path(path).resolve()
        if path in self._modules:
            return self._modules[path]
        self._modules[path] = None
        tree = C.parse_python(path)
        if tree is None:
            return None
        module = _Module(rel=C.rel_posix(path, self.root), path=path, tree=tree)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                model, inherits = _class_models(node)
                cls = _Class(name=node.name, node=node, module=module, model=model, inherits=inherits)
                module.classes[node.name] = cls
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        cls.methods[item.name] = _Func(ref=FuncRef(module.rel, "%s.%s" % (node.name, item.name)),
                                                       node=item, module=module, cls=cls,
                                                       route=self.is_route(tree, item))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                module.functions[node.name] = _Func(ref=FuncRef(module.rel, node.name), node=node, module=module,
                                                    cls=None, route=False)
        self._modules[path] = module
        return module

    def _module_named(self, module: _Module, level: int, dotted: str) -> Optional[_Module]:
        """The module of the tree an import names: relative to ``module``'s package, or ``odoo.addons.<addon>...``."""
        parts = [p for p in dotted.split(".") if p]
        if level:
            base = module.path.parent
            for _ in range(level - 1):
                base = base.parent
        elif len(parts) >= 3 and parts[:2] == ["odoo", "addons"] and parts[2] in self.addon_roots:
            base = self.root / self.addon_roots[parts[2]]
            parts = parts[3:]
        else:
            return None
        target = base.joinpath(*parts) if parts else base
        candidates = ([target.with_suffix(".py")] if parts else []) + [target / "__init__.py"]
        for candidate in candidates:
            if candidate.is_file():
                try:
                    candidate.resolve().relative_to(self.root)
                except ValueError:
                    return None
                return self._module(candidate)
        return None

    def _symbol(self, module: _Module, name: str, depth: int = 0) -> Optional[object]:
        """What a module-level name of ``module`` is: a function or class of the tree, or a module of the tree."""
        if depth > _MAX_FOLLOW:
            return None
        if name in module.functions:
            return module.functions[name]
        if name in module.classes:
            return module.classes[name]
        for node in module.tree.body:
            if not isinstance(node, ast.ImportFrom):
                continue
            for alias in node.names:
                if (alias.asname or alias.name) != name:
                    continue
                source = self._module_named(module, node.level, node.module or "")
                found = self._symbol(source, alias.name, depth + 1) if source is not None else None
                if found is not None:
                    return found
                # ``from . import utils``: the module itself
                return self._module_named(module, node.level, ".".join(p for p in (node.module, alias.name) if p))
        return None

    # -- the callees of a call -----------------------------------------------------------------------
    def _bases(self, cls: _Class) -> List[_Class]:
        """The classes of the tree ``cls`` derives from, nearest first."""
        cached = self._base_cache.get(id(cls))
        if cached is not None:
            return cached
        self._base_cache[id(cls)] = []
        out: List[_Class] = []
        pending: List[Tuple[_Class, int]] = [(cls, 0)]
        while pending:
            current, depth = pending.pop(0)
            if depth >= _MAX_FOLLOW:
                continue
            for base in current.node.bases:
                found: Optional[object] = None
                if isinstance(base, ast.Name):
                    found = self._symbol(current.module, base.id)
                elif isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name):
                    owner = self._symbol(current.module, base.value.id)
                    if isinstance(owner, _Module):
                        found = self._symbol(owner, base.attr)
                if isinstance(found, _Class) and found is not cls and found not in out:
                    out.append(found)
                    pending.append((found, depth + 1))
        self._base_cache[id(cls)] = out
        return out

    def _model_classes(self, model: str) -> List[_Class]:
        """The indexed classes of ``model`` and of the models they inherit from (mixins), transitively."""
        if self._by_model is None:
            by_model: Dict[str, List[_Class]] = {}
            for module in self._indexed:
                for cls in module.classes.values():
                    if cls.model is not None:
                        by_model.setdefault(cls.model, []).append(cls)
            self._by_model = by_model
        wanted, found, queue = {model}, [], deque([model])
        while queue:
            for cls in self._by_model.get(queue.popleft(), []):
                found.append(cls)
                for parent in cls.inherits:
                    if parent not in wanted:
                        wanted.add(parent)
                        queue.append(parent)
        return found

    def _self_targets(self, cls: Optional[_Class], name: str, skip_own: bool = False) -> List[_Func]:
        if cls is None:
            return []
        if cls.model is not None:
            return [c.methods[name] for c in self._model_classes(cls.model)
                    if name in c.methods and not (skip_own and c is cls)]
        for candidate in ([] if skip_own else [cls]) + self._bases(cls):
            if name in candidate.methods:
                return [candidate.methods[name]]
        return []

    @staticmethod
    def _model_of(node: ast.expr, local_models: Dict[str, Optional[str]]) -> Optional[str]:
        """The model a receiver is a recordset of: ``self`` (the function's own class), ``<...>.env['model']``, either
        through :data:`SAME_MODEL` calls, or a local name bound to one of those."""
        while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in SAME_MODEL:
            node = node.func.value
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "env":
            key = C.subscript_slice(node)
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                return key.value
            return None
        if isinstance(node, ast.Name):
            if node.id == "self":
                return "self"
            return local_models.get(node.id)
        return None

    def _callees(self, fn: _Func) -> List[_Func]:
        nodes = _own_nodes(fn.node)
        local_models: Dict[str, Optional[str]] = {}
        for assign in nodes:
            if isinstance(assign, ast.Assign) and len(assign.targets) == 1 and isinstance(assign.targets[0], ast.Name):
                name = assign.targets[0].id
                model = self._model_of(assign.value, {})
                # a name bound to two different things names neither
                local_models[name] = model if local_models.get(name, model) == model else None
        out: List[_Func] = []
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            targets: List[_Func] = []
            func = call.func
            if isinstance(func, ast.Attribute):
                receiver = func.value
                if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) \
                        and receiver.func.id == "super":
                    targets = self._self_targets(fn.cls, func.attr, skip_own=True)
                else:
                    model = self._model_of(receiver, local_models)
                    if model == "self":
                        targets = self._self_targets(fn.cls, func.attr)
                    elif model is not None:
                        targets = [c.methods[func.attr] for c in self._model_classes(model) if func.attr in c.methods]
                    elif isinstance(receiver, ast.Name):
                        owner = self._symbol(fn.module, receiver.id)
                        if isinstance(owner, _Module):
                            found = self._symbol(owner, func.attr)
                            targets = [found] if isinstance(found, _Func) else []
            elif isinstance(func, ast.Name):
                found = self._symbol(fn.module, func.id)
                targets = [found] if isinstance(found, _Func) else []
            out.extend(t for t in targets if t is not fn and t not in out)
        return out

    # -- the routes that reach a function --------------------------------------------------------------
    def _caller_map(self) -> Dict[FuncRef, List[_Func]]:
        if self._callers is None:
            callers: Dict[FuncRef, List[_Func]] = {}
            for module in self._indexed:
                functions = list(module.functions.values())
                for cls in module.classes.values():
                    functions.extend(cls.methods.values())
                for fn in functions:
                    for callee in self._callees(fn):
                        callers.setdefault(callee.ref, []).append(fn)
            self._callers = callers
        return self._callers

    def find(self, file: str, qualname: str) -> Optional[_Func]:
        """The indexed function ``qualname`` of ``file`` (a module-level function or a method of a module-level
        class)."""
        head, _, rest = qualname.partition(".")
        for module in self._indexed:
            if not C.paths_match(module.rel, file):
                continue
            if not rest:
                return module.functions.get(head)
            cls = module.classes.get(head)
            return cls.methods.get(rest) if cls is not None else None
        return None

    def routes_reaching(self, file: str, qualname: str, max_depth: int = MAX_DEPTH) -> List[Tuple[FuncRef, int]]:
        """The route handlers whose calls reach the function, nearest first (``(handler, calls between them)``; the
        function itself, a handler, at 0).  A handler ends the walk: what calls it is no request's entry."""
        start = self.find(file, qualname)
        if start is None:
            return []
        callers = self._caller_map()
        out: List[Tuple[FuncRef, int]] = []
        seen: Set[FuncRef] = {start.ref}
        queue = deque([(start, 0)])
        while queue:
            fn, depth = queue.popleft()
            if fn.route:
                out.append((fn.ref, depth))
                continue
            if depth >= max_depth:
                continue
            for caller in sorted(callers.get(fn.ref, []), key=lambda f: (f.ref.file, getattr(f.node, "lineno", 0))):
                if caller.ref not in seen:
                    seen.add(caller.ref)
                    queue.append((caller, depth + 1))
        return out
