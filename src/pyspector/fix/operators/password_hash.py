"""Operator ``framework-password-hashing`` (family ``plaintext-password``).

Hashes a credential at the site that *stores* it, with the primitive that matches the framework in use::

    User.objects.create(username=u, password=pw)            ->  User.objects.create(username=u, password=make_password(pw))        # Django
    Account(username=u, password=pw).save()                 ->  Account(username=u, password=generate_password_hash(pw)).save()    # Flask / Werkzeug
    account.password = pw; account.save()                   ->  account.password = generate_password_hash(pw); account.save()
    cur.execute("INSERT INTO users (name, password) VALUES (?, ?)", (n, pw))
                                                            ->  ... (n, generate_password_hash(pw))
    ... password=pw                                         ->  ... password=_hash_password_securely(pw)                               # hashlib.scrypt fallback

Store shapes handled
    * a ``password=``/``passwd=``/``pwd=`` keyword of the sink call (``Model.objects.create``, a model
      constructor, ``get_or_create``/``update_or_create``) and the same key of a ``defaults={...}`` dict
      literal;
    * ``obj.password = value`` followed by ``obj.save()`` / ``session.add(obj)`` in the same function (the
      assignment is rewritten, never the ``save()`` call);
    * ``cursor.execute("INSERT ... (cols) VALUES (?, ...)", (params))`` and ``UPDATE ... SET password = ?``
      with literal SQL and a literal parameter tuple/list: the parameter bound to the password column.

Scheme (parameter ``scheme``; ``auto`` decides from the code)
    ``werkzeug`` -> ``werkzeug.security.generate_password_hash`` (Flask, or a module that already imports it);
    ``django``   -> ``django.contrib.auth.hashers.make_password`` (Django, or a module that already imports it);
    ``scrypt``   -> standard-library fallback (FastAPI/aiohttp/plain code without either framework): a
                    self-contained injected helper ``_hash_password_securely`` using ``hashlib.scrypt`` that writes the
                    Werkzeug-compatible ``scrypt:32768:8:1$<salt>$<hex>`` format, plus (``include_verifier``)
                    the constant-time ``_check_password_hash``.
    The needed import is added idempotently; an existing import (or alias) is reused; a clash with a different
    binding of the same name refuses.  Nothing from pyspector is ever imported by the patched app.

Login comparison sites (important)
    Hashing the stored value breaks any code that still compares the *plaintext*.  Verification sites must use
    the matching check function (``check_password_hash(stored, given)`` / ``check_password(given, stored)`` /
    ``_check_password_hash``).  This operator therefore **refuses** when it finds a plaintext comparison of a
    password-named value in the same module (``user.password == given``, ``row["password"] != pw``,
    ``compare_digest(stored_password, pw)``, ORM lookups ``.filter(password=...)``, SQL
    ``SELECT ... WHERE password = ?``) - and, with ``check_other_modules`` (default true), in any other
    project module.  Comparisons against literals/``None`` and confirm-password checks
    (``password != confirm``) are not credential lookups and are ignored.  The operator never edits the
    comparison site: it cannot know the data model it reads.

Refuses (:class:`NoSafeFix`) when a plaintext comparison site exists (above), the value is a constant
(a hard-coded credential should be removed), the value is already hashed (``make_password(...)``,
``hashlib...``), no ``password`` assignment/keyword/column can be bound to the sink, the SQL is not literal or
its parameters are not a literal tuple/list, the helper/import name is bound to something else, or a framework
cannot be told apart and ``scheme`` is ``auto`` with conflicting evidence.

Behavioural notes
    * Stored values are now hashes: any code that *reads* the column for display or comparison changes
      meaning (the refusal above guards comparisons it can see).
    * ``generate_password_hash(None)`` raises; ``make_password(None)`` stores an unusable password.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import libcst as cst
from libcst.metadata import BuiltinAssignment

from pyspector.fix import cstutil
from pyspector.fix.operators.base import Edit, FixOperator, Match, MatchContext, NoSafeFix
from pyspector.fix.registry import validate_params

OPERATOR_ID = "framework-password-hashing"

PWD_KEYS = ("password", "passwd", "pwd")
_PWD_NAME_RE = re.compile(r"(?i)(?:^|[^a-z])(?:pass(?:word|wd|phrase)?|pwd|pw|secret|credential)(?:[^a-z]|$)|password|passwd")
_CONFIRM_RE = re.compile(r"(?i)confirm|repeat|retype|again|verify|password_?2|passwd_?2|pw2|pwd2|new_?password_?2")
_HASHED_RE = re.compile(r"(?i)(?:generate_password_hash|make_password|hash_password|hashpw|pbkdf2|scrypt|argon2|"
                        r"bcrypt|hexdigest|digest|hash|encrypt|_hash_password_securely)$")
_SQL_PWD_COL = re.compile(r"(?i)^[\"`\[]?(?:password|passwd|pwd|passphrase)[\"`\]]?$")
_SQL_COMPARE_RE = re.compile(r"(?is)\bselect\b.*\bwhere\b.*\b(?:pass(?:word|wd)?|pwd|passphrase)\s*(?:=|!=|<>|\bin\b|\blike\b)")
#: a statement that READS the stored credential column (``SELECT password FROM users``): whatever the application
#: does with the value afterwards (``==``, ``compare_digest``, a dict lookup...) is a plaintext comparison
_SQL_READ_RE = re.compile(r"(?is)\bselect\b[^;]*?(?<![\w.])[\"`\[]?(?:password|passwd|pwd|passphrase)[\"`\]]?\b[^;]*?\bfrom\b")
_VERIFIERS = ("check_password_hash", "check_password", "_check_password_hash", "checkpw", "verify_password",
              "password_verify", "verify_hash")

SAVE_METHODS = ("save",)
ADD_METHODS = ("add", "merge")
EXEC_METHODS = ("execute", "executemany")
LOOKUP_METHODS = ("filter", "get", "filter_by", "exists", "first", "exclude", "where", "one", "scalar")

HASH_SPECS = {
    "werkzeug": ("generate_password_hash", "werkzeug.security"),
    "django": ("make_password", "django.contrib.auth.hashers"),
}
SCRYPT_HASH = "_hash_password_securely"
SCRYPT_CHECK = "_check_password_hash"
SCRYPT_HASH_SOURCE = '''def _hash_password_securely(password):
    """Return a salted scrypt hash of ``password`` (Werkzeug-compatible ``scrypt:n:r:p$salt$hex``)."""
    import hashlib
    import secrets

    n, r, p = 32768, 8, 1
    salt = secrets.token_hex(8)
    digest = hashlib.scrypt(str(password).encode("utf-8"), salt=salt.encode("utf-8"), n=n, r=r, p=p,
                            maxmem=132 * n * r * p, dklen=64)
    return "scrypt:%d:%d:%d$%s$%s" % (n, r, p, salt, digest.hex())
'''
SCRYPT_CHECK_SOURCE = '''def _check_password_hash(stored, password):
    """Constant-time check of ``password`` against a hash made by ``_hash_password_securely``."""
    import hashlib
    import hmac

    try:
        method, salt, expected = stored.split("$", 2)
        scheme, n, r, p = method.split(":")
        if scheme != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        digest = hashlib.scrypt(str(password).encode("utf-8"), salt=salt.encode("utf-8"), n=n, r=r, p=p,
                                maxmem=132 * n * r * p, dklen=64)
    except (AttributeError, ValueError):
        return False
    return hmac.compare_digest(digest.hex(), expected)
'''


# --------------------------------------------------------------------------------------------
# plaintext comparison detection
# --------------------------------------------------------------------------------------------

def _is_literal(expr: cst.BaseExpression) -> bool:
    return (cstutil.literal_value(expr) is not None
            or isinstance(expr, (cst.Integer, cst.Float, cst.FormattedString))
            or (isinstance(expr, cst.Name) and expr.value in ("None", "True", "False")))


def _pwdish(expr: cst.BaseExpression) -> bool:
    """Does ``expr`` read a password-named value (attribute, key, ``.get('password')`` or a name)?"""
    if isinstance(expr, cst.Name):
        return bool(_PWD_NAME_RE.search(expr.value))
    if isinstance(expr, cst.Attribute):
        return bool(_PWD_NAME_RE.search(expr.attr.value))
    if isinstance(expr, cst.Subscript):
        for el in expr.slice:
            if isinstance(el, cst.SubscriptElement) and isinstance(el.slice, cst.Index):
                key = cstutil.literal_value(el.slice.value)
                if key is not None and _PWD_NAME_RE.search(key):
                    return True
        return False
    if isinstance(expr, cst.Call) and isinstance(expr.func, cst.Attribute) and expr.func.attr.value in ("get", "pop") \
            and expr.args:
        key = cstutil.literal_value(expr.args[0].value)
        return key is not None and bool(_PWD_NAME_RE.search(key))
    return False


def _compare_sites(module: cst.Module) -> List[Tuple[str, cst.CSTNode]]:
    """``(description, node)`` for every plaintext credential comparison in ``module``."""
    found: List[Tuple[str, cst.CSTNode]] = []
    source_text = module.code
    verifier_present = any(v in source_text for v in _VERIFIERS)
    value_comparison = False

    class _Cmp(cst.CSTVisitor):
        """Is there any ``a == b`` / ``compare_digest(a, b)`` between two non-literal values?"""

        def visit_Comparison(self, node: cst.Comparison) -> None:
            nonlocal value_comparison
            operands = [node.left] + [t.comparator for t in node.comparisons]
            if any(isinstance(t.operator, (cst.Equal, cst.NotEqual)) for t in node.comparisons) \
                    and not any(_is_literal(o) for o in operands):
                value_comparison = True

        def visit_Call(self, node: cst.Call) -> None:
            nonlocal value_comparison
            if (cstutil.dotted_name(node.func) or "").endswith("compare_digest") and len(node.args) == 2 \
                    and not any(_is_literal(a.value) for a in node.args):
                value_comparison = True

    module.visit(_Cmp())

    def text(node: cst.CSTNode) -> str:
        return module.code_for_node(node)

    class _V(cst.CSTVisitor):
        def visit_Comparison(self, node: cst.Comparison) -> None:
            operands = [node.left] + [t.comparator for t in node.comparisons]
            ops = [t.operator for t in node.comparisons]
            if not any(isinstance(o, (cst.Equal, cst.NotEqual)) for o in ops):
                return
            if any(_is_literal(o) for o in operands):
                return
            if not any(_pwdish(o) for o in operands):
                return
            if any(_CONFIRM_RE.search(text(o)) for o in operands):
                return
            found.append(("comparison %s" % text(node).strip()[:60], node))

        def visit_Call(self, node: cst.Call) -> None:
            func = cstutil.dotted_name(node.func) or ""
            if func.endswith("compare_digest") and len(node.args) == 2:
                values = [a.value for a in node.args]
                if any(_pwdish(v) for v in values) and not any(_is_literal(v) for v in values) \
                        and not any(_CONFIRM_RE.search(text(v)) for v in values):
                    found.append(("compare_digest(%s)" % text(node)[:50], node))
            elif isinstance(node.func, cst.Attribute) and node.func.attr.value in LOOKUP_METHODS:
                for arg in node.args:
                    if arg.keyword is not None and arg.keyword.value in PWD_KEYS and not _is_literal(arg.value):
                        found.append(("lookup .%s(%s=...)" % (node.func.attr.value, arg.keyword.value), node))

        def _sql(self, node: cst.CSTNode, value: Optional[str]) -> None:
            if value and _SQL_COMPARE_RE.search(value):
                found.append(("SQL comparison on a password column", node))
            elif value and _SQL_READ_RE.search(value) and not verifier_present and value_comparison:
                found.append(("SQL read of the stored password column compared in plaintext", node))

        def _built(self, node: cst.BaseExpression) -> None:
            try:
                build = cstutil.analyze_string_build(node)
            except cstutil.StringFormError:
                return
            self._sql(node, build.skeleton("?"))

        def visit_SimpleString(self, node: cst.SimpleString) -> None:
            self._sql(node, cstutil.literal_value(node))

        def visit_FormattedString(self, node: cst.FormattedString) -> None:
            self._built(node)

        def visit_ConcatenatedString(self, node: cst.ConcatenatedString) -> None:
            self._built(node)

        def visit_BinaryOperation(self, node: cst.BinaryOperation) -> None:
            if isinstance(node.operator, (cst.Add, cst.Modulo)):
                self._built(node)

    module.visit(_V())
    return found


# --------------------------------------------------------------------------------------------
# the operator
# --------------------------------------------------------------------------------------------

class PasswordHashOperator(FixOperator):
    id = OPERATOR_ID
    families = ("plaintext-password",)
    param_schema: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "scheme": {
                "type": "string",
                "enum": ["auto", "werkzeug", "django", "scrypt"],
                "default": "auto",
                "description": "hashing primitive; auto picks the framework in use (Django make_password, "
                               "Flask/Werkzeug generate_password_hash, else a hashlib.scrypt helper)",
            },
            "include_verifier": {
                "type": "boolean",
                "default": True,
                "description": "scrypt scheme: also inject the constant-time _check_password_hash helper",
            },
            "check_other_modules": {
                "type": "boolean",
                "default": True,
                "description": "also refuse when another project module compares a stored password in plaintext",
            },
        },
        "additionalProperties": False,
    }
    priority = 10

    def describe(self) -> str:
        return ("Hash a plaintext password where it is stored (Werkzeug generate_password_hash / Django "
                "make_password / hashlib.scrypt fallback); refuse when a plaintext comparison site exists")

    # ---------------------------------------------------------------------------------------
    def match(self, ctx: MatchContext) -> Optional[Match]:
        parsed = ctx.parsed
        line, col, end_line, end_col = ctx.sink_span()
        if line <= 0:
            raise NoSafeFix("the finding has no source line", self.id)

        def accept(call: cst.Call) -> bool:
            if isinstance(call.func, cst.Attribute) and call.func.attr.value in \
                    SAVE_METHODS + ADD_METHODS + EXEC_METHODS:
                return True
            for arg in call.args:
                if arg.keyword is not None and arg.keyword.value in PWD_KEYS:
                    return True
                if arg.keyword is not None and isinstance(arg.value, cst.Dict) and self._dict_password(arg.value):
                    return True
                if arg.star == "**" and ctx.descriptor.sink.argument.keyword in PWD_KEYS:
                    return True
            return False

        try:
            call = cstutil.locate_call(parsed, line, col, end_line, end_col, accept)
        except cstutil.SpanError as exc:
            if str(exc).startswith("no acceptable"):
                return None
            raise NoSafeFix("cannot locate the sink call: %s" % exc, self.id)

        targets = self._targets(ctx, call)
        for expr in targets:
            self._check_value(expr)
        # the node that is edited (the engine checks that the edit touched its lines): for ``obj.password = x;
        # obj.save()`` that is the assigned value, not the ``save()`` call on another line
        return Match(operator=self.id, file=ctx.file, node=targets[0],
                     description="hash %d stored password value(s)" % len(targets),
                     info={"parsed": parsed, "call": call, "targets": targets, "ctx": ctx})

    # -- store shapes -----------------------------------------------------------------------
    @staticmethod
    def _dict_password(d: cst.Dict) -> Optional[cst.BaseExpression]:
        for el in d.elements:
            if isinstance(el, cst.DictElement):
                key = cstutil.literal_value(el.key)
                if key is not None and key in PWD_KEYS:
                    return el.value
        return None

    def _targets(self, ctx: MatchContext, call: cst.Call) -> List[cst.BaseExpression]:
        # 1. keyword / defaults={...} on the sink call itself
        targets: List[cst.BaseExpression] = []
        for arg in call.args:
            if arg.keyword is not None and arg.keyword.value in PWD_KEYS:
                targets.append(arg.value)
            elif arg.keyword is not None and isinstance(arg.value, cst.Dict):
                value = self._dict_password(arg.value)
                if value is not None:
                    targets.append(value)
        if targets:
            return targets
        if any(a.star == "**" for a in call.args) and not (
                isinstance(call.func, cst.Attribute) and call.func.attr.value in SAVE_METHODS + ADD_METHODS + EXEC_METHODS):
            raise NoSafeFix("the sink call unpacks **kwargs: the stored password cannot be located", self.id)
        if not isinstance(call.func, cst.Attribute):
            raise NoSafeFix("no password keyword on the sink call", self.id)
        method = call.func.attr.value
        if method in EXEC_METHODS:
            return self._sql_targets(ctx, call)
        if method in SAVE_METHODS:
            if isinstance(call.func.value, cst.Call):       # Model(username=u, password=pw).save()
                inner = [a for a in call.func.value.args
                         if a.keyword is not None and a.keyword.value in PWD_KEYS]
                if inner:
                    return [a.value for a in inner]
            return self._assignment_targets(ctx, call, self._receiver_name(call.func.value))
        if method in ADD_METHODS:
            if len(call.args) == 1 and isinstance(call.args[0].value, cst.Name) and not call.args[0].star:
                return self._assignment_targets(ctx, call, call.args[0].value.value)
            raise NoSafeFix("session.%s(...) without a plain object name" % method, self.id)
        raise NoSafeFix("no password value is passed to the sink call", self.id)

    def _receiver_name(self, expr: cst.BaseExpression) -> str:
        if isinstance(expr, cst.Name):
            return expr.value
        raise NoSafeFix("the saved object is not a plain variable: the password assignment cannot be located",
                        self.id)

    def _assignment_targets(self, ctx: MatchContext, call: cst.Call, obj: str) -> List[cst.BaseExpression]:
        parsed = ctx.parsed
        func: Optional[cst.CSTNode] = call
        while func is not None and not isinstance(func, cst.FunctionDef):
            func = parsed.parent_of(func)
        root: cst.CSTNode = func if func is not None else parsed.module
        call_span = parsed.span(call)
        found: List[cst.BaseExpression] = []

        class _V(cst.CSTVisitor):
            def visit_Assign(self, node: cst.Assign) -> None:
                for t in node.targets:
                    tgt = t.target
                    if isinstance(tgt, cst.Attribute) and isinstance(tgt.value, cst.Name) \
                            and tgt.value.value == obj and tgt.attr.value in PWD_KEYS:
                        sp = parsed.span(node)
                        if (sp.end_line, sp.end_col) <= (call_span.line, call_span.col):
                            found.append(node.value)

        root.visit(_V())
        if not found:
            raise NoSafeFix("no assignment of %s.password before the save/add call: the stored value cannot be "
                            "located" % obj, self.id)
        if len(found) != 1:
            raise NoSafeFix("%s.password is assigned several times before the save/add call" % obj, self.id)
        return found

    def _sql_targets(self, ctx: MatchContext, call: cst.Call) -> List[cst.BaseExpression]:
        positional = [a for a in call.args if a.keyword is None]
        if cstutil.has_star_args(call) or len(positional) != 2 or call.func.attr.value != "execute":  # type: ignore[union-attr]
            raise NoSafeFix("only execute(<literal SQL>, <literal parameters>) can be rewritten", self.id)
        sql = cstutil.literal_value(positional[0].value)
        if sql is None:
            raise NoSafeFix("the SQL statement is not a literal string", self.id)
        params = positional[1].value
        if not isinstance(params, (cst.Tuple, cst.List)) or any(not isinstance(e, cst.Element)
                                                                for e in params.elements):
            raise NoSafeFix("the SQL parameters are not a literal tuple/list", self.id)
        elements = [e for e in params.elements if isinstance(e, cst.Element)]
        index = self._password_placeholder_index(sql)
        if index is None:
            raise NoSafeFix("no password column bound to a '?'/'%s' placeholder was found in the SQL", self.id)
        if index >= len(elements):
            raise NoSafeFix("the SQL has more placeholders than parameters", self.id)
        return [elements[index].value]

    def _password_placeholder_index(self, sql: str) -> Optional[int]:
        flat = re.sub(r"'(?:[^']|'')*'", "''", sql)
        ph = re.compile(r"\?|%s")
        ins = re.match(r"(?is)^\s*insert\s+(?:or\s+\w+\s+)?into\s+[\w.\"`\[\]]+\s*\(([^)]*)\)\s*values\s*\((.*)\)", flat)
        if ins:
            cols = [c.strip() for c in ins.group(1).split(",")]
            vals = [v.strip() for v in self._split_values(ins.group(2))]
            if len(cols) != len(vals):
                return None
            hits = [i for i, c in enumerate(cols) if _SQL_PWD_COL.match(c)]
            if len(hits) != 1 or not ph.fullmatch(vals[hits[0]]):
                return None
            before = sum(len(ph.findall(v)) for v in vals[:hits[0]])
            offset = len(ph.findall(flat[:ins.start(2)]))
            return offset + before
        upd = re.match(r"(?is)^\s*update\s+[\w.\"`\[\]]+\s+set\s+(.*?)(\s+where\s+.*)?$", flat)
        if upd:
            sets = self._split_values(upd.group(1))
            hit: Optional[int] = None
            count = 0
            for item in sets:
                m = re.match(r"(?is)^\s*([\"`\[]?\w+[\"`\]]?)\s*=\s*(.*)$", item)
                if m and _SQL_PWD_COL.match(m.group(1)):
                    if hit is not None or not ph.fullmatch(m.group(2).strip()):
                        return None
                    hit = count
                count += len(ph.findall(item))
            return hit
        return None

    @staticmethod
    def _split_values(text: str) -> List[str]:
        parts: List[str] = []
        depth = 0
        cur = ""
        for ch in text:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
            else:
                cur += ch
        parts.append(cur)
        return parts

    def _check_value(self, expr: cst.BaseExpression) -> None:
        if _is_literal(expr) and not isinstance(expr, cst.FormattedString):
            raise NoSafeFix("the stored password is a constant: a hard-coded credential should be removed, not "
                            "hashed", self.id)
        if isinstance(expr, cst.Call):
            names: List[str] = []

            class _Names(cst.CSTVisitor):
                def visit_Name(self, node: cst.Name) -> None:
                    names.append(node.value)

            expr.func.visit(_Names())
            if any(_HASHED_RE.search(n) or n == "hashlib" for n in names):
                raise NoSafeFix("the stored password is already hashed (%s(...))" % ".".join(names), self.id)

    # ---------------------------------------------------------------------------------------
    def _scheme(self, ctx: MatchContext, parsed: cstutil.ParsedSource, requested: str) -> str:
        if requested != "auto":
            return requested
        from pyspector.fix.operators.sql_param import _imported_modules
        modules = _imported_modules(parsed.module)
        top = {m.split(".")[0] for m in modules}
        existing = {name for _, name in self._imported_hash_names(parsed.module)}
        if "make_password" in existing and "generate_password_hash" not in existing:
            return "django"
        if "generate_password_hash" in existing and "make_password" not in existing:
            return "werkzeug"
        framework = ctx.descriptor.normalized_framework or ctx.facts.get("framework")
        django = "django" in top or framework == "django"
        flask = bool({"flask", "werkzeug"} & top) or framework == "flask"
        if django and not flask:
            return "django"
        if flask and not django:
            return "werkzeug"
        if django and flask:
            raise NoSafeFix("both Django and Flask/Werkzeug are imported: set the scheme explicitly", self.id)
        return "scrypt"

    @staticmethod
    def _imported_hash_names(module: cst.Module) -> List[Tuple[str, str]]:
        """``(local alias, original name)`` for ``from werkzeug.security/django...hashers import ...``."""
        out: List[Tuple[str, str]] = []
        for stmt in module.body:
            if not isinstance(stmt, cst.SimpleStatementLine):
                continue
            for small in stmt.body:
                if isinstance(small, cst.ImportFrom) and not isinstance(small.names, cst.ImportStar) \
                        and small.module is not None and not small.relative:
                    mod = cstutil.dotted_name(small.module)
                    for alias in small.names:
                        orig = cstutil.dotted_name(alias.name)
                        if mod == "werkzeug.security" and orig == "generate_password_hash" \
                                or mod == "django.contrib.auth.hashers" and orig == "make_password":
                            local = (cstutil.dotted_name(alias.asname.name) if alias.asname  # type: ignore[arg-type]
                                     else orig)
                            out.append((local or "", orig or ""))
        return out

    def _comparison_refusal(self, ctx: MatchContext, parsed: cstutil.ParsedSource, check_other: bool) -> None:
        for desc, node in _compare_sites(parsed.module):
            line = parsed.span(node).line if node in parsed._positions() else 0
            raise NoSafeFix("a plaintext password comparison remains in %s (line %d: %s): hashing the stored value "
                            "would lock users out - verify with check_password_hash/check_password instead"
                            % (ctx.file, line, desc), self.id)
        if not check_other:
            return
        root = ctx.project_root
        scanned = 0
        skip_dirs = {".git", "venv", ".venv", "node_modules", "__pycache__", "site-packages", "tests", "test",
                     "migrations", ".tox", "build", "dist"}
        for dirpath, dirnames, filenames in os.walk(str(root)):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith("."))
            for name in sorted(filenames):
                if not name.endswith(".py") or name.startswith("test_") or name.endswith("_test.py"):
                    continue
                path = Path(dirpath) / name
                rel = path.relative_to(root).as_posix()
                if rel == ctx.file:
                    continue
                scanned += 1
                if scanned > 2000:
                    return
                try:
                    if path.stat().st_size > 1_000_000:
                        continue
                    module = cst.parse_module(path.read_bytes())
                except Exception:  # an unreadable or unparsable sibling module is not our concern
                    continue
                for desc, node in _compare_sites(module):
                    raise NoSafeFix("a plaintext password comparison exists in %s (%s): hashing the stored value "
                                    "would lock users out - verify with check_password_hash/check_password "
                                    "instead" % (rel, desc), self.id)

    # ---------------------------------------------------------------------------------------
    def apply(self, match: Match, params: Dict[str, Any]) -> Edit:
        params = validate_params(self.id, params)
        info = match.info
        parsed: cstutil.ParsedSource = info["parsed"]
        call: cst.Call = info["call"]
        ctx: MatchContext = info["ctx"]
        targets: List[cst.BaseExpression] = info["targets"]

        self._comparison_refusal(ctx, parsed, bool(params["check_other_modules"]))
        scheme = self._scheme(ctx, parsed, params["scheme"])

        module_funcs: List[str] = []
        import_needed: Optional[Tuple[str, str]] = None
        if scheme == "scrypt":
            hash_name = SCRYPT_HASH
            module_funcs.append(SCRYPT_HASH_SOURCE)
            if params["include_verifier"]:
                module_funcs.append(SCRYPT_CHECK_SOURCE)
        else:
            hash_name, mod = HASH_SPECS[scheme]
            local: Optional[str] = None
            for alias, orig in self._imported_hash_names(parsed.module):
                if orig == hash_name:
                    local = alias
            if local is not None:
                hash_name = local
            else:
                if cstutil.module_binds(parsed.module, hash_name) or any(
                        not isinstance(a, BuiltinAssignment)
                        for a in cstutil._assignments_at(parsed, call, hash_name)):
                    raise NoSafeFix("the name %r is already bound to something else in this module" % hash_name,
                                    self.id)
                import_needed = (mod, hash_name)

        pairs: List[Tuple[cst.CSTNode, cst.CSTNode]] = [
            (expr, cstutil.call_node(cst.Name(hash_name), [expr])) for expr in targets]
        module = cstutil.replace_nodes(parsed.module, pairs)
        if import_needed is not None:
            stmt = cst.parse_statement("from %s import %s\n" % import_needed)
            module = cstutil._insert_statement(module, stmt, blank_before=0, blank_after=0)
        for source in module_funcs:
            try:
                module = cstutil.add_module_function(module, source)
            except cstutil.ImportConflict as exc:
                raise NoSafeFix(str(exc), self.id)
        notes = ["the stored password is hashed with %s (%s)" % (hash_name, scheme),
                 "login/verification code must compare with the matching check function, never with =="]
        if scheme == "scrypt" and params["include_verifier"]:
            notes.append("verify with %s(stored_hash, given_password)" % SCRYPT_CHECK)
        if scheme == "werkzeug":
            notes.append("verify with werkzeug.security.check_password_hash(stored_hash, given_password)")
        if scheme == "django":
            notes.append("verify with django.contrib.auth.hashers.check_password(given_password, stored_hash)")
        return Edit(file=match.file, new_source=module.code, notes=notes, encoding=parsed.encoding)

    def postconditions(self, ctx: MatchContext, edit: Edit, params: Dict[str, Any]) -> List[str]:
        try:
            cstutil.parse_source(edit.new_source.encode(edit.encoding))
        except (ValueError, UnicodeEncodeError) as exc:
            return ["edited source does not parse: %s" % exc]
        if not any(n in edit.new_source for n in (SCRYPT_HASH, "generate_password_hash", "make_password")):
            return ["no hashing call was introduced"]
        return []


OPERATOR = PasswordHashOperator()
