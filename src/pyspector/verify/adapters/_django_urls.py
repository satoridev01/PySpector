"""Static URLconf resolution and route-table construction for the Django adapter.

Starting at ``ROOT_URLCONF`` (or the single-file ``settings.configure(ROOT_URLCONF=__name__)``
module) this module walks ``urlpatterns`` the way Django's resolver would, **without importing or
executing anything**, and produces one :class:`~pyspector.verify.adapters.base.RouteSpec` per
(path, HTTP method, handler).

Understood constructs
---------------------
* ``path()`` / ``re_path()`` / ``url()`` (aliased imports, dotted ``django.urls.path``, star imports),
  nested ``include()`` (module strings, module objects, ``(patterns, app_name)`` tuples, inline lists,
  ``namespace=``/``app_name``), ``urlpatterns +=``, ``.append`` / ``.extend``, ``a + b``, ``*router.urls``,
  ``format_suffix_patterns`` / ``i18n_patterns`` wrappers and URL-list factory functions
  (``urlpatterns = build_urlpatterns()``);
* function views (with ``require_*`` / ``api_view`` / ``csrf_exempt`` ... decorators, also applied in
  the URLconf: ``login_required(views.f)``), class-based views via ``as_view()`` (``View``,
  ``TemplateView``, ``FormView``, generic views, DRF ``APIView`` / generics; one route per HTTP method;
  handlers inherited from framework classes are attributed to the project class), DRF ``ViewSet``
  routers (``DefaultRouter`` / ``SimpleRouter`` registrations incl. ``@action`` routes, ``as_view({...})``
  bindings);
* path converters (``<int:pk>``), ``re_path`` named groups (kept verbatim) and unnamed regex
  pieces (turned into a matching sample string);
* settings: ``DJANGO_SETTINGS_MODULE`` (manage.py / wsgi / asgi / environment hints), ``ROOT_URLCONF``
  through ``from .base import *`` chains, ``MIDDLEWARE``, ``REST_FRAMEWORK`` default permissions.

Invariants: static only; every failure to understand a construct degrades to "route not discovered"
(plus an entry in :attr:`DjangoModel.notes`); recursion is bounded and cycle-safe; the route order
is the declaration order (deterministic).

Python 3.9 compatible.
"""
from __future__ import annotations

import ast
import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from pyspector.findings.model import InputSpec
from pyspector.verify.adapters import common as C
from pyspector.verify.adapters._django_inputs import (
    HTTP_METHOD_NAMES,
    DecoratorEffects,
    HandlerInfo,
    InputAnalyzer,
    decorator_effects,
    is_auth_decorator_name,
    mixin_effects,
    permission_effects,
    _class_names,
)
from pyspector.verify.adapters._django_symbols import ClassInfo, ModuleInfo, Symbols, is_module_name
from pyspector.verify.adapters.base import RouteSpec

METHOD_ORDER = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE")
_URL_CALLEES = ("path", "re_path", "url", "include")
_URL_WRAPPERS = frozenset({"format_suffix_patterns", "i18n_patterns", "list", "tuple", "sorted"})
_GETTEXT = frozenset({"_", "gettext", "gettext_lazy", "ugettext", "ugettext_lazy", "pgettext", "pgettext_lazy"})
_KNOWN_VIEW_DECORATORS = frozenset({
    "login_required", "permission_required", "user_passes_test", "staff_member_required", "csrf_exempt",
    "csrf_protect", "ensure_csrf_cookie", "require_POST", "require_GET", "require_safe", "require_http_methods",
    "cache_page", "never_cache", "cache_control", "vary_on_headers", "vary_on_cookie", "gzip_page", "condition",
    "xframe_options_exempt", "xframe_options_deny", "xframe_options_sameorigin", "sensitive_post_parameters",
    "sensitive_variables", "api_view", "method_decorator", "login_not_required", "superuser_required",
})
_ROUTER_NAMES = frozenset({"DefaultRouter", "SimpleRouter", "BaseRouter", "NestedDefaultRouter", "NestedSimpleRouter"})
_STD_ACTIONS = ("list", "create", "retrieve", "update", "partial_update", "destroy")
_LIST_MAPPING = (("get", "list"), ("post", "create"))
_DETAIL_MAPPING = (("get", "retrieve"), ("put", "update"), ("patch", "partial_update"), ("delete", "destroy"))
#: framework view classes -> HTTP methods their inherited ``dispatch`` handlers serve
_GENERIC_METHODS: Dict[str, Tuple[str, ...]] = {
    "TemplateView": ("get",), "ListView": ("get",), "DetailView": ("get",), "ArchiveIndexView": ("get",),
    "YearArchiveView": ("get",), "MonthArchiveView": ("get",), "WeekArchiveView": ("get",),
    "DayArchiveView": ("get",), "TodayArchiveView": ("get",), "DateDetailView": ("get",),
    "RedirectView": ("get", "post", "put", "patch", "delete"),
    "FormView": ("get", "post", "put"), "CreateView": ("get", "post", "put"), "UpdateView": ("get", "post", "put"),
    "DeleteView": ("get", "post", "delete"),
    "ListAPIView": ("get",), "CreateAPIView": ("post",), "RetrieveAPIView": ("get",), "DestroyAPIView": ("delete",),
    "UpdateAPIView": ("put", "patch"), "ListCreateAPIView": ("get", "post"),
    "RetrieveUpdateAPIView": ("get", "put", "patch"), "RetrieveDestroyAPIView": ("get", "delete"),
    "RetrieveUpdateDestroyAPIView": ("get", "put", "patch", "delete"),
    # the logins of Django apps: django.contrib.auth's form view and simplejwt's token view (run43-30d's Django apps
    # had no login route while their urls.py routed ``auth_views.LoginView.as_view()``, ``TokenObtainPairView``)
    "LoginView": ("get", "post"), "TokenObtainPairView": ("post",),
}
_VIEWSET_ACTIONS: Dict[str, Tuple[str, ...]] = {
    "ModelViewSet": _STD_ACTIONS, "ReadOnlyModelViewSet": ("list", "retrieve"),
    "ListModelMixin": ("list",), "CreateModelMixin": ("create",), "RetrieveModelMixin": ("retrieve",),
    "UpdateModelMixin": ("update", "partial_update"), "DestroyModelMixin": ("destroy",),
}
_EXTERNAL_VIEW_PREFIXES = ("django.views.generic", "rest_framework.", "django.contrib.auth.views.",
                           "rest_framework_simplejwt.views.")
#: an external URLconf ``include()``-d by the project -> the view classes it routes, by path (Django's account views:
#: ``path("accounts/", include("django.contrib.auth.urls"))`` serves the login at ``accounts/login/``)
_EXTERNAL_URLCONFS: Dict[str, Tuple[Tuple[str, str, str], ...]] = {
    "django.contrib.auth.urls": (("login/", "django.contrib.auth.views.LoginView", "login"),),
}
#: framework hook -> the HTTP methods / viewset actions on whose behalf the framework calls it (others: all)
_HOOK_SCOPE: Dict[str, Set[str]] = {
    "perform_create": {"create", "post"}, "perform_update": {"update", "partial_update", "put", "patch"},
    "perform_destroy": {"destroy", "delete"}, "form_valid": {"post", "put"}, "form_invalid": {"post", "put"},
    "get_success_url": {"post", "put"}, "get_context_data": {"get"}, "get_template_names": {"get"},
}


def method_sort_key(method: str) -> Tuple[int, str]:
    m = method.upper()
    return (METHOD_ORDER.index(m) if m in METHOD_ORDER else len(METHOD_ORDER), m)


def sorted_methods(methods: Sequence[str]) -> List[str]:
    out: List[str] = []
    for m in sorted((x.upper() for x in methods), key=method_sort_key):
        if m not in out:
            out.append(m)
    return out


# --------------------------------------------------------------------------------------------
# regex -> sample path
# --------------------------------------------------------------------------------------------

def _matching_paren(s: str, start: int) -> int:
    depth = 0
    i = start
    in_class = False
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_alternatives(s: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    in_class = False
    cur: List[str] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            cur.append(s[i:i + 2])
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _escape_sample(ch: str) -> str:
    if ch in "dD":
        return "1"
    if ch in "wW":
        return "a"
    if ch in "sS":
        return "_"
    if ch in "bBAZ":
        return ""
    return ch


def regex_to_path(pattern: str) -> str:
    """A sample URL fragment matched by a ``re_path`` regex; named groups are kept verbatim
    (``(?P<pk>\\d+)``), optional pieces are dropped, classes / ``.`` / ``\\d`` become a sample char."""
    s = pattern[1:] if pattern.startswith("^") else pattern
    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "$":
            i += 1
            continue
        atom = ""
        if ch == "\\":
            atom = _escape_sample(s[i + 1]) if i + 1 < n else ""
            i += 2
        elif ch == "(":
            j = _matching_paren(s, i)
            if j < 0:
                break
            inner = s[i + 1:j]
            if inner.startswith("?P<"):
                atom = s[i:j + 1]
            elif inner.startswith("?:"):
                atom = regex_to_path(_split_alternatives(inner[2:])[0])
            elif inner.startswith("?"):
                atom = ""
            else:
                atom = regex_to_path(_split_alternatives(inner)[0])
            i = j + 1
        elif ch == "[":
            j = i + 1
            if j < n and s[j] == "^":
                j += 1
            if j < n and s[j] == "]":
                j += 1
            while j < n and s[j] != "]":
                j += 2 if s[j] == "\\" else 1
            body = s[i + 1:j]
            if body.startswith("^"):
                atom = "a"
            elif body.startswith("\\"):
                atom = _escape_sample(body[1]) if len(body) > 1 else "a"
            else:
                atom = body[:1] or "a"
            i = j + 1
        elif ch == ".":
            atom = "a"
            i += 1
        elif ch == "|":
            break                                              # top-level alternation: keep the first branch
        else:
            atom = ch
            i += 1
        if i < n and s[i] in "?*":
            i += 1
            if i < n and s[i] == "?":
                i += 1
            atom = ""
        elif i < n and s[i] == "+":
            i += 1
            if i < n and s[i] == "?":
                i += 1
        elif i < n and s[i] == "{":
            j = s.find("}", i)
            if j > 0:
                m = re.match(r"^\{(\d+)", s[i:j + 1])
                count = int(m.group(1)) if m else 1
                atom = atom * count
                i = j + 1
        out.append(atom)
    return "".join(out)


def path_hint(converter: str) -> Optional[str]:
    """InputSpec ``type_hint`` for a path converter."""
    conv = converter.lower()
    if conv in ("int", "uuid", "slug", "str", "path"):
        return conv
    if conv.startswith("regex:"):
        pattern = conv[6:]
        if re.fullmatch(r"(\\d|\[0-9\])[+*]?(\{[\d,]+\})?", pattern) or pattern in ("\\d+", "[0-9]+"):
            return "int"
    return None


# --------------------------------------------------------------------------------------------
# model
# --------------------------------------------------------------------------------------------

@dataclass
class Router:
    """A DRF router with its ``register()`` calls."""

    mod: ModuleInfo
    name: str
    trailing_slash: bool = True
    registrations: List[Tuple[str, ast.expr, ModuleInfo, int]] = field(default_factory=list)   # prefix, viewset, mod, line


@dataclass
class WalkContext:
    stack: List[str] = field(default_factory=list)
    out: List[RouteSpec] = field(default_factory=list)
    urlconf: str = ""


class DjangoModel:
    """Static model of one Django application directory (see module docstring)."""

    MAX_DEPTH = 12

    def __init__(self, project_root: Path, app_dir: str = ".", env_hints: Sequence[str] = ()) -> None:
        self.symbols = Symbols(project_root, app_dir)
        self.root = self.symbols.root
        self.app_dir = app_dir
        self.inputs = InputAnalyzer(self.symbols)
        self.env_hints = [h for h in env_hints if is_module_name(h)]
        self.notes: List[str] = []
        self.settings: Optional[ModuleInfo] = None
        self.settings_module: Optional[str] = None
        self.configure_mod: Optional[ModuleInfo] = None
        self.root_urlconfs: List[ModuleInfo] = []
        self.middleware: List[str] = []
        self.drf_default_auth: Optional[bool] = None
        self.manage_py: Optional[str] = None                   # project-relative path of manage.py
        self._routers: Dict[Tuple[str, str], Optional[Router]] = {}
        self._loaded = False

    # -- loading ---------------------------------------------------------------------------------
    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        self.symbols.load_all()
        self._find_manage_py()
        self._find_settings()
        self._find_configure()
        self._read_settings()
        self._find_root_urlconf()

    def _find_manage_py(self) -> None:
        for name in ("manage.py",):
            candidate = self.symbols.base / name
            if candidate.is_file():
                self.manage_py = C.rel_posix(candidate, self.root)
                return

    @staticmethod
    def _settings_assignment(node: ast.AST, ev: C.SafeEval) -> Optional[str]:
        """``"x.settings"`` for ``os.environ.setdefault("DJANGO_SETTINGS_MODULE", "x.settings")`` & friends."""
        if isinstance(node, ast.Call):
            fn = C.dotted_name(node.func) or ""
            if fn.endswith(("environ.setdefault", "environ.update", "putenv", "setdefault")) and len(node.args) >= 2:
                if ev.eval_str(node.args[0]) == "DJANGO_SETTINGS_MODULE":
                    return ev.eval_str(node.args[1])
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript):
            target = node.targets[0]
            if (C.dotted_name(target.value) or "").endswith("environ") \
                    and ev.eval_str(C.subscript_slice(target)) == "DJANGO_SETTINGS_MODULE":
                return ev.eval_str(node.value)
        return None

    def _find_settings(self) -> None:
        candidates: List[str] = list(self.env_hints)
        order = {"manage.py": 0, "wsgi.py": 1, "asgi.py": 2}
        mods = sorted(self.symbols.modules.values(), key=lambda m: (order.get(m.path.name, 3), m.rel))
        for mod in mods:
            if "DJANGO_SETTINGS_MODULE" not in mod.source:
                continue
            ev = self.symbols.consts.evaluator(mod.path)
            for node in ast.walk(mod.tree):
                value = self._settings_assignment(node, ev)
                if value and is_module_name(value) and value not in candidates:
                    candidates.append(value)
        for dotted in candidates:
            file = self.symbols.index.file_for_module(dotted)
            mod = self.symbols.module(file) if file is not None else None
            if mod is not None:
                self.settings, self.settings_module = mod, dotted
                return
        # no declared settings module: a module that defines INSTALLED_APPS
        found: List[ModuleInfo] = []
        for mod in sorted(self.symbols.modules.values(), key=lambda m: m.rel):
            if self.symbols.settings_defined(mod, "INSTALLED_APPS") or self.symbols.settings_defined(mod, "ROOT_URLCONF"):
                found.append(mod)
        if not found:
            return
        star_targets = {str(f) for m in found for _a, f in m.star_imports if f is not None}
        leaves = [m for m in found if str(m.path) not in star_targets] or found
        preferred = ("settings", "dev", "local", "development", "prod", "production", "base")
        leaves.sort(key=lambda m: (preferred.index(m.path.stem) if m.path.stem in preferred else len(preferred), m.rel))
        chosen = leaves[0]
        name = self.symbols.index.module_name(chosen.path)
        if name and is_module_name(name):
            self.settings, self.settings_module = chosen, name
            if len(leaves) > 1:
                self.notes.append("settings-module-guessed: %s (alternatives: %s)" % (
                    name, ", ".join(sorted(m.rel for m in leaves[1:4]))))

    def _find_configure(self) -> None:
        """A single-file project: ``settings.configure(..., ROOT_URLCONF=__name__)``."""
        for mod in sorted(self.symbols.modules.values(), key=lambda m: m.rel):
            if "configure" not in mod.source:
                continue
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call) and (C.dotted_name(node.func) or "").endswith("settings.configure"):
                    self.configure_mod = mod
                    return

    def _read_settings(self) -> None:
        if self.settings is not None:
            mw = self.symbols.settings_value(self.settings, "MIDDLEWARE")
            self.middleware = [m for m in mw if isinstance(m, str)] if isinstance(mw, (list, tuple)) else []
            found = self.symbols.settings_node(self.settings, "REST_FRAMEWORK")
            if found is not None and isinstance(found[1], ast.Dict):
                for key, value in zip(found[1].keys, found[1].values):
                    if isinstance(key, ast.Constant) and key.value == "DEFAULT_PERMISSION_CLASSES":
                        names = self.symbols.eval_in(found[0], value)
                        listed = [n.rsplit(".", 1)[-1] for n in names if isinstance(n, str)] \
                            if isinstance(names, (list, tuple)) else []
                        self.drf_default_auth = bool(listed) and not all(n == "AllowAny" for n in listed)
        elif self.configure_mod is not None:
            for node in ast.walk(self.configure_mod.tree):
                if isinstance(node, ast.Call) and (C.dotted_name(node.func) or "").endswith("settings.configure"):
                    for kw in node.keywords:
                        if kw.arg == "MIDDLEWARE":
                            mw = self.symbols.eval_in(self.configure_mod, kw.value)
                            self.middleware = [m for m in mw if isinstance(m, str)] if isinstance(mw, (list, tuple)) else []

    def _find_root_urlconf(self) -> None:
        value: Any = C.UNKNOWN
        if self.settings is not None:
            value = self.symbols.settings_value(self.settings, "ROOT_URLCONF")
            if not isinstance(value, str):
                found = self.symbols.settings_node(self.settings, "ROOT_URLCONF")
                if found is not None and isinstance(found[1], ast.Name) and found[1].id == "__name__":
                    value = self.symbols.index.module_name(found[0].path) or C.UNKNOWN
        if not isinstance(value, str) and self.configure_mod is not None:
            for node in ast.walk(self.configure_mod.tree):
                if isinstance(node, ast.Call) and (C.dotted_name(node.func) or "").endswith("settings.configure"):
                    for kw in node.keywords:
                        if kw.arg == "ROOT_URLCONF":
                            if isinstance(kw.value, ast.Name) and kw.value.id == "__name__":
                                value = self.symbols.index.module_name(self.configure_mod.path) or C.UNKNOWN
                            else:
                                value = self.symbols.eval_in(self.configure_mod, kw.value)
        if isinstance(value, str):
            file = self.symbols.index.file_for_module(value)
            mod = self.symbols.module(file) if file is not None else None
            if mod is not None:
                self.root_urlconfs = [mod]
                return
            if self.configure_mod is not None and value in ("__main__", self.configure_mod.path.stem):
                self.root_urlconfs = [self.configure_mod]
                return
        if self.settings_module and "." in self.settings_module:
            sibling = self.settings_module.rsplit(".", 2)[0] + ".urls" if self.settings_module.count(".") >= 2 else None
            for guess in filter(None, [self.settings_module.rsplit(".", 1)[0] + ".urls", sibling]):
                file = self.symbols.index.file_for_module(guess)
                mod = self.symbols.module(file) if file is not None else None
                if mod is not None and "urlpatterns" in mod.top_vars:
                    self.root_urlconfs = [mod]
                    self.notes.append("root-urlconf-guessed: %s" % guess)
                    return
        candidates = [m for m in self.symbols.modules.values() if "urlpatterns" in m.top_vars]
        if self.configure_mod is not None and "urlpatterns" in self.configure_mod.top_vars:
            self.root_urlconfs = [self.configure_mod]
            return
        if candidates:
            top = [m for m in candidates if m.path.name == "urls.py"] or candidates
            depth = min(m.rel.count("/") for m in top)
            self.root_urlconfs = sorted((m for m in top if m.rel.count("/") == depth), key=lambda m: m.rel)
            self.notes.append("root-urlconf-guessed: %s" % ", ".join(m.rel for m in self.root_urlconfs))

    # -- urlpatterns collection ------------------------------------------------------------------
    @staticmethod
    def _self_resolved(value: ast.expr, name: str, previous: Sequence[ast.expr]) -> ast.expr:
        """``value`` with every reference to ``name`` replaced by the list built so far
        (``urlpatterns = urlpatterns + extra``)."""
        if not any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(value)):
            return value

        class _Replace(ast.NodeTransformer):
            def visit_Name(self, node: ast.Name) -> ast.AST:  # noqa: N802 - ast API
                if node.id == name:
                    return ast.List(elts=[ast.Starred(value=e, ctx=ast.Load()) for e in previous], ctx=ast.Load())
                return node

        return _Replace().visit(copy.deepcopy(value))

    def _collect(self, body: Sequence[ast.stmt], name: str, top: bool = True) -> List[ast.expr]:
        """Expressions that make up the list variable ``name`` in order (``=``, ``+=``, ``append`` / ``extend``)."""
        out: List[ast.expr] = []
        for node in body:
            if isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                    value = self._self_resolved(node.value, name, out)
                    if top:
                        out = [value]
                    else:
                        out.append(value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name \
                    and node.value is not None:
                value = self._self_resolved(node.value, name, out)
                if top:
                    out = [value]
                else:
                    out.append(value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == name \
                    and isinstance(node.op, ast.Add):
                out.append(node.value)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) \
                    and isinstance(node.value.func, ast.Attribute) and isinstance(node.value.func.value, ast.Name) \
                    and node.value.func.value.id == name and node.value.func.attr in ("append", "extend", "insert"):
                call = node.value
                if call.args:
                    arg = call.args[-1]
                    out.append(ast.List(elts=[arg], ctx=ast.Load()) if call.func.attr in ("append", "insert") else arg)
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For)):
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(node, attr, None)
                    if isinstance(sub, list):
                        out.extend(self._collect(sub, name, top=False))
                for handler in getattr(node, "handlers", []) or []:
                    out.extend(self._collect(handler.body, name, top=False))
        return out

    def flatten(self, mod: ModuleInfo, expr: ast.AST, scope: Optional[Dict[str, List[ast.expr]]] = None,
                depth: int = 0) -> List[Tuple[ModuleInfo, ast.expr]]:
        """The pattern elements (``path()`` calls, ``X.urls`` attributes) an expression stands for."""
        if depth > self.MAX_DEPTH:
            return []
        out: List[Tuple[ModuleInfo, ast.expr]] = []
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                out.extend(self.flatten(mod, elt, scope, depth + 1))
        elif isinstance(expr, ast.Starred):
            out.extend(self.flatten(mod, expr.value, scope, depth + 1))
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            out.extend(self.flatten(mod, expr.left, scope, depth + 1))
            out.extend(self.flatten(mod, expr.right, scope, depth + 1))
        elif isinstance(expr, ast.Name):
            if scope is not None and expr.id in scope:
                for value in scope[expr.id]:
                    out.extend(self.flatten(mod, value, scope, depth + 1))
            else:
                sym = self.symbols.resolve(mod, expr.id)
                if sym is not None and sym.kind == "var" and sym.mod is not None:
                    for value in self._collect(sym.mod.tree.body, sym.name or expr.id):
                        out.extend(self.flatten(sym.mod, value, None, depth + 1))
        elif isinstance(expr, ast.Attribute):
            if expr.attr == "urls":
                out.append((mod, expr))
            elif expr.attr == "urlpatterns":
                sym = self.symbols.resolve(mod, C.dotted_name(expr.value))
                if sym is not None and sym.kind == "module" and sym.mod is not None:
                    for value in self._collect(sym.mod.tree.body, "urlpatterns"):
                        out.extend(self.flatten(sym.mod, value, None, depth + 1))
        elif isinstance(expr, ast.Call):
            canon = self._canonical(mod, expr.func)
            if canon in ("path", "re_path", "url"):
                out.append((mod, expr))
            elif canon == "include":
                pass
            else:
                callee = C.dotted_name(expr.func) or ""
                last = callee.split(".")[-1]
                if last in _URL_WRAPPERS:
                    for arg in expr.args:
                        out.extend(self.flatten(mod, arg, scope, depth + 1))
                elif callee:
                    sym = self.symbols.resolve(mod, callee)
                    if sym is not None and sym.kind == "func" and sym.mod is not None and sym.func is not None:
                        out.extend(self._flatten_function(sym.mod, sym.func, depth + 1))
        seen: Set[int] = set()
        unique = []
        for item in out:
            if id(item[1]) not in seen:
                seen.add(id(item[1]))
                unique.append(item)
        return unique

    def _flatten_function(self, mod: ModuleInfo, fi: C.FuncInfo, depth: int) -> List[Tuple[ModuleInfo, ast.expr]]:
        """The patterns a URL-list factory function returns (``return [...]`` / ``return patterns``)."""
        scope: Dict[str, List[ast.expr]] = {}
        names: Set[str] = set()
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        names.add(t.id)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
        for name in names:
            scope[name] = self._collect(fi.node.body, name, top=False)
        out: List[Tuple[ModuleInfo, ast.expr]] = []
        for node in ast.walk(fi.node):
            if isinstance(node, ast.Return) and node.value is not None:
                out.extend(self.flatten(mod, node.value, scope, depth + 1))
        return out

    def _canonical(self, mod: ModuleInfo, func: ast.AST) -> Optional[str]:
        """``path`` / ``re_path`` / ``url`` / ``include`` when ``func`` names the Django URL helper."""
        dotted = C.dotted_name(func)
        if not dotted:
            return None
        sym = self.symbols.resolve(mod, dotted)
        if sym is not None and sym.kind == "external" and sym.origin:
            if sym.origin.startswith(("django.urls", "django.conf.urls")):
                last = sym.origin.rsplit(".", 1)[-1]
                return last if last in _URL_CALLEES else None
            return None
        if sym is None and "." not in dotted and dotted in _URL_CALLEES and mod.django_star:
            return dotted
        return None

    def _route_text(self, mod: ModuleInfo, node: Optional[ast.AST]) -> Optional[str]:
        if node is None:
            return None
        value = self.symbols.eval_in(mod, node)
        if isinstance(value, str):
            return value
        if isinstance(node, ast.Call) and node.args and (C.dotted_name(node.func) or "").split(".")[-1] in _GETTEXT:
            inner = self.symbols.eval_in(mod, node.args[0])
            return inner if isinstance(inner, str) else None
        return None

    # -- the walk ---------------------------------------------------------------------------------
    def routes(self) -> List[RouteSpec]:
        """The deduplicated route table."""
        self.load()
        ctx = WalkContext()
        for mod in self.root_urlconfs:
            ctx.urlconf = mod.rel
            ctx.stack = [mod.rel]
            elements: List[Tuple[ModuleInfo, ast.expr]] = []
            for value in self._collect(mod.tree.body, "urlpatterns"):
                elements.extend(self.flatten(mod, value))
            self._walk(mod, elements, "", "", ctx, 0)
        out: List[RouteSpec] = []
        seen: Set[Tuple[str, str, str, str]] = set()
        for r in ctx.out:
            key = (r.path, ",".join(r.methods), r.handler_qualname, r.file or "")
            if key not in seen:
                seen.add(key)
                out.append(r)
        return out

    def _walk(self, mod: ModuleInfo, elements: Sequence[Tuple[ModuleInfo, ast.expr]], prefix: str, ns: str,
              ctx: WalkContext, depth: int) -> None:
        if depth > self.MAX_DEPTH:
            self.notes.append("urlconf-nesting-too-deep")
            return
        for emod, node in elements:
            if isinstance(node, ast.Attribute):                 # router.urls / admin.site.urls
                self._expand_urls_attr(emod, node, prefix, ns, ctx)
                continue
            if not isinstance(node, ast.Call):
                continue
            canon = self._canonical(emod, node.func)
            if canon not in ("path", "re_path", "url"):
                continue
            route_node = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "route"), None)
            view_node = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "view"), None)
            text = self._route_text(emod, route_node)
            if text is None or view_node is None:
                self.notes.append("non-constant-route: %s:%d" % (emod.rel, getattr(node, "lineno", 0)))
                continue
            piece = text if canon == "path" else regex_to_path(text)
            full = prefix + piece
            name_node = next((k.value for k in node.keywords if k.arg == "name"), None)
            url_name = self.symbols.eval_in(emod, name_node) if name_node is not None else None
            url_name = url_name if isinstance(url_name, str) else None
            if isinstance(view_node, ast.Call) and self._canonical(emod, view_node.func) == "include":
                self._include(emod, view_node, full, ns, ctx, depth)
                continue
            kwargs_node = node.args[2] if len(node.args) > 2 else next(
                (k.value for k in node.keywords if k.arg == "kwargs"), None)
            self._view(emod, view_node, full, canon, url_name, ns, kwargs_node, ctx)

    def _include(self, emod: ModuleInfo, call: ast.Call, full: str, ns: str, ctx: WalkContext, depth: int) -> None:
        arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "arg"), None)
        ns_kw = next((k.value for k in call.keywords if k.arg == "namespace"), None)
        namespace = self.symbols.eval_in(emod, ns_kw) if ns_kw is not None else None
        namespace = namespace if isinstance(namespace, str) else None
        app_name: Optional[str] = None
        if isinstance(arg, ast.Tuple) and len(arg.elts) == 2:
            name_val = self.symbols.eval_in(emod, arg.elts[1])
            app_name = name_val if isinstance(name_val, str) else None
            arg = arg.elts[0]
        target_mod: Optional[ModuleInfo] = None
        elements: List[Tuple[ModuleInfo, ast.expr]] = []
        inline = False                                          # patterns given as a list / variable, not a module
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            file = self.symbols.index.file_for_module(arg.value)
            target_mod = self.symbols.module(file) if file is not None else None
            if target_mod is None:
                # an external app URLconf (admin, auth, third party): the routes of the ones known here
                for piece, origin, url_name in _EXTERNAL_URLCONFS.get(arg.value, ()):
                    self._external_view_route(origin, full + piece, DecoratorEffects(),
                                              {"via": "include", "url_name": url_name, "namespace": ns or None,
                                               "urlconf": ctx.urlconf}, ctx)
                return
        elif isinstance(arg, (ast.Name, ast.Attribute)):
            if isinstance(arg, ast.Attribute) and arg.attr == "urls":
                self._expand_urls_attr(emod, arg, full, ns, ctx)
                return
            sym = self.symbols.resolve(emod, C.dotted_name(arg))
            if sym is None or sym.kind == "external":
                return
            if sym.kind == "module":
                target_mod = sym.mod
            elif sym.kind == "var" and sym.mod is not None:
                for value in self._collect(sym.mod.tree.body, sym.name or ""):
                    elements.extend(self.flatten(sym.mod, value))
                target_mod, inline = sym.mod, True
            else:
                return
        elif isinstance(arg, (ast.List, ast.Tuple, ast.Call)):
            elements = self.flatten(emod, arg)
            target_mod, inline = emod, True
        else:
            return
        if target_mod is None:
            return
        if not inline and app_name is None and "app_name" in target_mod.top_vars:
            module_app = self.symbols.eval_in(target_mod, ast.Name(id="app_name", ctx=ast.Load()))
            app_name = module_app if isinstance(module_app, str) else None
        label = namespace or app_name
        child_ns = ns + (":" if ns and label else "") + label if label else ns
        if inline:
            self._walk(target_mod, elements, full, child_ns, ctx, depth + 1)
            return
        if target_mod.rel in ctx.stack:
            return
        for value in self._collect(target_mod.tree.body, "urlpatterns"):
            elements.extend(self.flatten(target_mod, value))
        ctx.stack.append(target_mod.rel)
        saved = ctx.urlconf
        ctx.urlconf = target_mod.rel
        try:
            self._walk(target_mod, elements, full, child_ns, ctx, depth + 1)
        finally:
            ctx.stack.pop()
            ctx.urlconf = saved

    # -- routers ------------------------------------------------------------------------------------
    def _is_router_call(self, mod: ModuleInfo, value: ast.expr) -> bool:
        if not isinstance(value, ast.Call):
            return False
        dotted = C.dotted_name(value.func)
        sym = self.symbols.resolve(mod, dotted) if dotted else None
        if sym is None:
            return False
        if sym.kind == "external":
            return bool(sym.origin) and sym.origin.rsplit(".", 1)[-1] in _ROUTER_NAMES
        if sym.kind == "class" and sym.cls is not None:
            return bool(self.symbols.external_base_names(sym.cls) & _ROUTER_NAMES)
        return False

    def _router_for(self, mod: ModuleInfo, name: str) -> Optional[Router]:
        key = (mod.rel, name)
        if key in self._routers:
            return self._routers[key]
        self._routers[key] = None
        values = mod.top_vars.get(name) or []
        if not values or not self._is_router_call(mod, values[-1]):
            return None
        call = values[-1]
        assert isinstance(call, ast.Call)
        router = Router(mod=mod, name=name)
        for kw in call.keywords:
            if kw.arg == "trailing_slash":
                value = self.symbols.eval_in(mod, kw.value)
                if value is False or value == "":
                    router.trailing_slash = False
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "register" \
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == name and len(node.args) >= 2:
                prefix = self._route_text(mod, node.args[0])
                if prefix is None:
                    self.notes.append("non-constant-router-prefix: %s:%d" % (mod.rel, node.lineno))
                    continue
                router.registrations.append((prefix, node.args[1], mod, node.lineno))
        self._routers[key] = router
        return router

    def _expand_urls_attr(self, emod: ModuleInfo, node: ast.Attribute, prefix: str, ns: str, ctx: WalkContext) -> None:
        base = C.dotted_name(node.value)
        sym = self.symbols.resolve(emod, base) if base else None
        if sym is None or sym.kind != "var" or sym.mod is None or sym.name is None:
            return
        router = self._router_for(sym.mod, sym.name)
        if router is None:
            return
        for reg_prefix, viewset_expr, reg_mod, _line in router.registrations:
            ci = self.symbols.resolve_class_expr(reg_mod, viewset_expr)
            if ci is None:
                continue
            self._viewset_routes(ci, prefix, reg_prefix.strip("/"), router.trailing_slash, ns, ctx)

    def _viewset_routes(self, ci: ClassInfo, prefix: str, reg_prefix: str, trailing: bool, ns: str,
                        ctx: WalkContext) -> None:
        slash = "/" if trailing else ""
        base = prefix + (reg_prefix + "/" if reg_prefix else "")
        lookup = self._lookup(ci)
        list_path = prefix + reg_prefix + slash if reg_prefix else prefix
        detail_path = base + "<%s>" % lookup[0] + slash
        converter = lookup[1]
        if converter != "str":
            detail_path = base + "<%s:%s>" % (converter, lookup[0]) + slash
        implemented = self._viewset_actions(ci)
        for mapping, path, detail in ((_LIST_MAPPING, list_path, False), (_DETAIL_MAPPING, detail_path, True)):
            bound = {m: a for m, a in mapping if a in implemented}
            if bound:
                self._mapped_routes(ci, path, bound, ns, ctx, via="router", url_name=None)
        for action_name, deco in self._extra_actions(ci):
            url_path = deco["url_path"] or action_name
            path = (detail_path if deco["detail"] else base) + url_path + slash
            bound = {m.lower(): action_name for m in (deco["methods"] or ["get"])}
            self._mapped_routes(ci, path, bound, ns, ctx, via="router", url_name=deco["url_name"],
                                action_effects=deco["effects"])

    def _lookup(self, ci: ClassInfo) -> Tuple[str, str]:
        name = "pk"
        found = self.symbols.class_attr(ci, "lookup_url_kwarg") or self.symbols.class_attr(ci, "lookup_field")
        if found is not None:
            value = self.symbols.eval_in(found[0].mod, found[1])
            if isinstance(value, str) and re.match(r"^[A-Za-z_]\w*$", value):
                name = value
        converter = "str"
        regex = self.symbols.class_attr(ci, "lookup_value_regex")
        if regex is not None:
            value = self.symbols.eval_in(regex[0].mod, regex[1])
            if isinstance(value, str) and re.fullmatch(r"(\\d|\[0-9\])[+*]?", value):
                converter = "int"
        return name, converter

    def _viewset_actions(self, ci: ClassInfo) -> Set[str]:
        actions: Set[str] = set()
        for name in _STD_ACTIONS:
            if self.symbols.class_method(ci, name) is not None:
                actions.add(name)
        for base in self.symbols.external_base_names(ci):
            actions.update(_VIEWSET_ACTIONS.get(base, ()))
        return actions

    def _extra_actions(self, ci: ClassInfo) -> List[Tuple[str, Dict[str, Any]]]:
        out: List[Tuple[str, Dict[str, Any]]] = []
        seen: Set[str] = set()
        for c in self.symbols.class_chain(ci):
            ev = self.symbols.consts.evaluator(c.mod.path)
            for name, fi in c.methods.items():
                if name in seen:
                    continue
                for dec in fi.node.decorator_list:
                    dotted, call = C.decorator_parts(dec)
                    if dotted and dotted.split(".")[-1] == "action" and call is not None:
                        kws = {k.arg: k.value for k in call.keywords if k.arg}
                        detail = ev.eval(kws.get("detail")) if "detail" in kws else False
                        methods = ev.eval(kws.get("methods")) if "methods" in kws else None
                        url_path = ev.eval(kws.get("url_path")) if "url_path" in kws else None
                        url_name = ev.eval(kws.get("url_name")) if "url_name" in kws else None
                        effects = DecoratorEffects()
                        if "permission_classes" in kws:
                            effects.merge(permission_effects(_class_names(kws["permission_classes"]),
                                                             "permission_classes"))
                        seen.add(name)
                        out.append((name, {
                            "detail": detail is True,
                            "methods": [m for m in methods if isinstance(m, str)] if isinstance(methods, (list, tuple)) else None,
                            "url_path": url_path if isinstance(url_path, str) else None,
                            "url_name": url_name if isinstance(url_name, str) else None,
                            "effects": effects,
                        }))
                        break
        return out

    # -- views ----------------------------------------------------------------------------------------
    def _peel(self, emod: ModuleInfo, node: ast.AST) -> Tuple[ast.AST, DecoratorEffects]:
        """Strip decorator wrappers applied in the URLconf (``login_required(views.f)``)."""
        effects = DecoratorEffects()
        for _ in range(8):
            if not isinstance(node, ast.Call) or not node.args or len(node.args) != 1:
                break
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr == "as_view":
                break
            head = f.func if isinstance(f, ast.Call) else f
            dotted = C.dotted_name(head) or ""
            last = dotted.split(".")[-1]
            if last in _KNOWN_VIEW_DECORATORS or (last and is_auth_decorator_name(last)):
                effects.merge(decorator_effects(self.symbols, emod, [f]))
                node = node.args[0]
                continue
            break
        return node, effects

    def _view(self, emod: ModuleInfo, view_node: ast.AST, full: str, via: str, url_name: Optional[str], ns: str,
              kwargs_node: Optional[ast.AST], ctx: WalkContext) -> None:
        node, wrapper = self._peel(emod, view_node)
        extras: Dict[str, Any] = {"via": via, "url_name": url_name, "namespace": ns or None, "urlconf": ctx.urlconf}
        if kwargs_node is not None:
            kw = self.symbols.eval_in(emod, kwargs_node)
            if isinstance(kw, dict):
                extras["url_kwargs"] = sorted(str(k) for k in kw)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):          # legacy 'app.views.func'
            module_name, _, attr = node.value.rpartition(".")
            file = self.symbols.index.file_for_module(module_name)
            target = self.symbols.module(file) if file is not None else None
            sym = self.symbols.lookup_top(target, attr) if target is not None else None
            if sym is not None and sym.kind == "func" and sym.mod is not None and sym.func is not None:
                self._function_route(sym.mod, sym.func, full, wrapper, extras, ctx)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "as_view":
            mapping_node = node.args[0] if node.args else None
            mapping: Optional[Dict[str, str]] = None
            if isinstance(mapping_node, ast.Dict):
                mv = self.symbols.eval_in(emod, mapping_node)
                if isinstance(mv, dict):
                    mapping = {str(k).lower(): str(v) for k, v in mv.items()}
            base = C.dotted_name(node.func.value)
            sym = self.symbols.resolve(emod, base) if base else None
            extras["via"] = "as_view"
            if sym is not None and sym.kind == "class" and sym.cls is not None:
                if mapping is not None:
                    self._mapped_routes(sym.cls, full, mapping, ns, ctx, via="as_view", url_name=url_name,
                                        wrapper=wrapper, extras=extras)
                else:
                    self._class_routes(sym.cls, full, wrapper, extras, ctx)
            elif sym is not None and sym.kind == "external" and sym.origin \
                    and sym.origin.startswith(_EXTERNAL_VIEW_PREFIXES):
                self._external_view_route(sym.origin, full, wrapper, extras, ctx)
            return
        if isinstance(node, (ast.Name, ast.Attribute)):
            sym = self.symbols.resolve(emod, C.dotted_name(node))
            if sym is not None and sym.kind == "func" and sym.mod is not None and sym.func is not None:
                self._function_route(sym.mod, sym.func, full, wrapper, extras, ctx)

    # -- route construction ---------------------------------------------------------------------------
    def _auth(self, effects: DecoratorEffects, info: HandlerInfo, drf: bool, explicit_permissions: bool
              ) -> Tuple[Optional[bool], List[str]]:
        """``(auth_required, evidence)``.  ``authentication_classes`` only name *how* a user is identified;
        they require authentication only together with a permission that rejects anonymous users."""
        evidence = list(effects.auth) + [e for e in info.auth_evidence if e not in effects.auth]
        enforcing = [e for e in evidence if not e.startswith("authentication_classes")]
        if drf and not explicit_permissions and not effects.open_access and not enforcing and self.drf_default_auth:
            evidence.append("REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES")
            enforcing.append(evidence[-1])
        if any("LoginRequiredMiddleware" in m for m in self.middleware) and not effects.open_access:
            evidence.append("LoginRequiredMiddleware")
            enforcing.append("LoginRequiredMiddleware")
        if enforcing:
            return True, evidence
        if effects.open_access:
            return False, evidence
        custom = [m for m in self.middleware if not m.startswith("django.") and re.search(
            r"(auth|login|jwt|token|permission|session)", m.rsplit(".", 1)[-1], re.I)]
        if custom:
            return None, evidence + ["middleware:" + custom[0]]
        return False, evidence

    def _spec(self, path: str, methods: Sequence[str], handler: str, qualname: str, mod: Optional[ModuleInfo],
              line: Optional[int], end_line: Optional[int], info: HandlerInfo, effects: DecoratorEffects,
              extras: Dict[str, Any], drf: bool, explicit_permissions: bool, body_kind: Optional[str] = None
              ) -> RouteSpec:
        template = "/" + path.lstrip("/")
        params: List[InputSpec] = []
        converters: Dict[str, str] = {}
        for p in C.parse_path_params(template, "django"):
            params.append(InputSpec(name=p.name, location="path", required=True, type_hint=path_hint(p.converter),
                                    role="sibling"))
            converters[p.name] = p.converter
        seen = {(p.name, p.location) for p in params}
        for spec in info.inputs:
            if (spec.name, spec.location) not in seen:
                seen.add((spec.name, spec.location))
                params.append(spec)
        auth, evidence = self._auth(effects, info, drf, explicit_permissions)
        meta = dict(extras)
        meta.update({
            "helpers": [list(h) for h in info.reachable],
            "path_converters": converters,
            "choices": dict(info.choices),
            "data_names": list(info.data_names),
            "auth_evidence": evidence,
            "csrf_protect": effects.csrf_protect,
            "registered": True,
            "served": True,
        })
        return RouteSpec(
            path=template, methods=sorted_methods(methods) or ["GET"], handler=handler, handler_qualname=qualname,
            file=mod.rel if mod is not None else None, line=line, end_line=end_line,
            module=(self.symbols.index.module_name(mod.path) if mod is not None else None),
            params=params, body_kind=body_kind or info.body_kind(), auth_required=auth, extras=meta)

    def _function_route(self, mod: ModuleInfo, fi: C.FuncInfo, full: str, wrapper: DecoratorEffects,
                        extras: Dict[str, Any], ctx: WalkContext) -> None:
        effects = DecoratorEffects()
        effects.merge(decorator_effects(self.symbols, mod, fi.node.decorator_list))
        effects.merge(wrapper)
        info = self.inputs.analyze(mod, fi, None)
        meta = dict(extras)
        if effects.api_view:
            meta["via"] = "api_view"
        if effects.methods is not None:
            methods = list(effects.methods) or ["GET"]
        elif info.methods_guard:
            methods = list(info.methods_guard)
            meta["methods_inferred"] = True
        elif info.methods_eq:
            methods = list(info.methods_eq) + ["GET"]
            meta["methods_inferred"] = True
        elif info.uses_form or info.uses_files or info.uses_raw_body or info.uses_json or info.uses_data:
            methods = ["GET", "POST"]
            meta["methods_inferred"] = True
        else:
            methods = ["GET"]
            meta["methods_inferred"] = True
        explicit = any(e.startswith("permission_classes") for e in effects.auth) or effects.open_access
        ctx.out.append(self._spec(full, methods, fi.name, fi.qualname, mod, fi.line, fi.end_line, info, effects,
                                  meta, drf=effects.api_view, explicit_permissions=explicit))

    def _class_effects(self, ci: ClassInfo, wrapper: DecoratorEffects) -> Tuple[DecoratorEffects, bool, bool]:
        effects = DecoratorEffects()
        explicit = False
        for c in self.symbols.class_chain(ci):
            effects.merge(decorator_effects(self.symbols, c.mod, c.node.decorator_list))
        effects.merge(mixin_effects(self.symbols.external_base_names(ci)))
        for attr in ("permission_classes", "authentication_classes"):
            found = self.symbols.class_attr(ci, attr)
            if found is not None:
                names = _class_names(found[1])
                effects.merge(permission_effects(names, attr))
                if attr == "permission_classes":
                    explicit = True
        effects.merge(wrapper)
        drf = any(o.startswith("rest_framework") for o in self.symbols.external_bases(ci))
        return effects, drf, explicit or effects.open_access

    def _hooks(self, ci: ClassInfo, action: Optional[str] = None
               ) -> List[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo]]]:
        """Framework-called methods of the class (``form_valid``, ``perform_create``, ``get_queryset`` ...)
        that run on behalf of ``action`` (an HTTP method or viewset action; ``None`` = all)."""
        hooks: List[Tuple[ModuleInfo, C.FuncInfo, Optional[ClassInfo]]] = []
        seen: Set[str] = set()
        for c in self.symbols.class_chain(ci):
            for name, fi in c.methods.items():
                if name in seen or name in HTTP_METHOD_NAMES or (name.startswith("__") and name.endswith("__")):
                    continue
                if name in ("http_method_not_allowed", "as_view"):
                    continue
                seen.add(name)
                if action is not None and name in _HOOK_SCOPE and action not in _HOOK_SCOPE[name]:
                    continue
                hooks.append((c.mod, fi, ci))
        return hooks

    def _class_routes(self, ci: ClassInfo, full: str, wrapper: DecoratorEffects, extras: Dict[str, Any],
                      ctx: WalkContext) -> None:
        effects, drf, explicit = self._class_effects(ci, wrapper)
        defined: Dict[str, Tuple[ClassInfo, C.FuncInfo]] = {}
        for name in HTTP_METHOD_NAMES:
            found = self.symbols.class_method(ci, name)
            if found is not None:
                defined[name] = found
        implied: Set[str] = set()
        for base in self.symbols.external_base_names(ci):
            implied.update(_GENERIC_METHODS.get(base, ()))
        methods = set(defined) | implied
        allowed = self.symbols.class_attr(ci, "http_method_names")
        if allowed is not None:
            value = self.symbols.eval_in(allowed[0].mod, allowed[1])
            if isinstance(value, (list, tuple)):
                methods &= {str(v).lower() for v in value}
        for method in sorted(methods, key=lambda m: method_sort_key(m)):
            if method in defined:
                owner, fi = defined[method]
                info = self.inputs.analyze(owner.mod, fi, ci)
                handler, qual = method, "%s.%s" % (owner.qualname, method)
                line, end = fi.line, fi.end_line
                mod = owner.mod
                meta = dict(extras)
            else:
                hooks = self._hooks(ci, method)
                info = self.inputs.analyze(ci.mod, None, ci, hooks) if hooks else HandlerInfo()
                handler, qual = method, "%s.%s" % (ci.qualname, method)
                line, end, mod = ci.line, ci.end_line, ci.mod
                meta = dict(extras)
                meta["implied"] = True
            meta["class"] = ci.qualname
            ctx.out.append(self._spec(full, [method.upper()], handler, qual, mod, line, end, info, effects, meta,
                                      drf=drf, explicit_permissions=explicit))

    def _external_view_route(self, origin: str, full: str, wrapper: DecoratorEffects, extras: Dict[str, Any],
                             ctx: WalkContext) -> None:
        name = origin.rsplit(".", 1)[-1]
        methods = _GENERIC_METHODS.get(name)
        if not methods:
            return
        effects = DecoratorEffects()
        effects.merge(wrapper)
        meta = dict(extras)
        meta.update({"external": origin, "implied": True})
        for method in methods:
            ctx.out.append(self._spec(full, [method.upper()], name, name + "." + method, None, None, None,
                                      HandlerInfo(), effects, meta, drf=origin.startswith("rest_framework"),
                                      explicit_permissions=False, body_kind="none"))

    def _mapped_routes(self, ci: ClassInfo, full: str, mapping: Dict[str, str], ns: str, ctx: WalkContext,
                       via: str, url_name: Optional[str], wrapper: Optional[DecoratorEffects] = None,
                       extras: Optional[Dict[str, Any]] = None, action_effects: Optional[DecoratorEffects] = None
                       ) -> None:
        """Routes of a ViewSet binding ``{http method: action name}`` (router registrations, ``as_view({...})``)."""
        wrap = DecoratorEffects()
        if wrapper is not None:
            wrap.merge(wrapper)
        effects, drf, explicit = self._class_effects(ci, wrap)
        if action_effects is not None:
            effects.merge(action_effects)
            explicit = explicit or any(e.startswith("permission_classes") for e in action_effects.auth) \
                or action_effects.open_access
        for method in sorted(mapping, key=method_sort_key):
            action = mapping[method]
            found = self.symbols.class_method(ci, action)
            meta = dict(extras or {})
            meta.update({"via": via, "url_name": url_name, "namespace": ns or None, "urlconf": ctx.urlconf,
                         "class": ci.qualname, "action": action})
            if found is not None:
                owner, fi = found
                info = self.inputs.analyze(owner.mod, fi, ci)
                eff = DecoratorEffects()
                eff.merge(effects)
                eff.merge(decorator_effects(self.symbols, owner.mod, fi.node.decorator_list))
                ctx.out.append(self._spec(full, [method.upper()], action, "%s.%s" % (owner.qualname, action),
                                          owner.mod, fi.line, fi.end_line, info, eff, meta, drf=drf,
                                          explicit_permissions=explicit))
            else:
                hooks = self._hooks(ci, action)
                info = self.inputs.analyze(ci.mod, None, ci, hooks) if hooks else HandlerInfo()
                meta["implied"] = True
                ctx.out.append(self._spec(full, [method.upper()], action, "%s.%s" % (ci.qualname, action), ci.mod,
                                          ci.line, ci.end_line, info, effects, meta, drf=drf,
                                          explicit_permissions=explicit))

