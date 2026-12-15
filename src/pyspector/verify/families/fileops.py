"""File-operation family verifier (verifier id ``fileops``; families ``file-operation``, ``symlink``,
``cookie-file``).

Sinks: file writes (``Path.write_text`` / ``write_bytes`` / ``touch``, ``open(..., 'w'|'a'|'x')``,
``FileStorage.save``), deletes (``unlink`` / ``os.remove`` / ``rmdir`` / ``shutil.rmtree``), directory
creation (``mkdir`` / ``os.makedirs``), reads (``Path.read_text`` / ``read_bytes``: delegated to the read
plans of :mod:`pyspector.verify.families.path`), symlink creation (``os.symlink`` / ``Path.symlink_to``)
and cookie-jar files (``MozillaCookieJar`` / ``LWPCookieJar``).  Template-name sinks (Django ``render``)
are refused - see ``path``.

How a plan is chosen
    :func:`~pyspector.verify.families.path.analyze_path_slot` locates the attacker value inside the path
    (join / prefix / suffix / filters) and :func:`~pyspector.verify.families.path.path_shapes` orders the
    ``absolute`` / ``traversal`` / ``nested`` / ``percent`` values.  Each operation then fixes its
    harmless action and oracle (all paths below the per-run canary directory, never anywhere else):

    ========  ============================================  =====================================
    op        what the harness provides                     effect that proves the operation
    ========  ============================================  =====================================
    write     nothing (the target must not exist)           the file ``<canary>/<token>_w`` exists
    delete    a seeded victim file/dir + a seed receipt     victim gone while the receipt remains
    mkdir     nothing                                       the directory ``<canary>/<token>_dir`` exists
    symlink   dst tainted: nothing / src tainted: a secret  link exists / the link (static or audit
              target file                                   derived path) reads back the secret
    cookie    a cookie-jar file with a wrong magic header   the jar's own ``LoadError`` naming the
              (and the secret as a cookie line)             file, or the file rewritten (``save()``)
    ========  ============================================  =====================================

Invariants
    * HARMLESS: every created/removed object lives under ``ctx.canary_dir`` and is either created by the
      harness for exactly this purpose (victims, secrets, cookie files) or must not exist before the
      request (write/mkdir/link targets - ``precheck`` refuses stale ones).
    * Fresh tokens per plan (path token = ``tokens[0]``, secret, control token); controls carry their own
      target/seed parameters so a state change caused by the exploit can never fail a control.
    * The effect is bound to THIS request: the probe observation must have ``matched_planned_sink`` and
      ``carries_canary``; the oracle check never relies on HTTP status.
    * The negative control sends a benign in-root-looking value in the same slot; any effect from it
      fails the control (``effect_observed``).

Python 3.9 compatible.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any, Dict, List, Optional

from pyspector.verify.families.base import (
    BypassVariant,
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    legitimate_control,
    negative_control,
    new_plan,
)
from pyspector.verify.families.path import (
    LEGIT_STATUSES,
    OP_COOKIE,
    OP_DELETE,
    OP_MKDIR,
    OP_READ,
    OP_RENDER,
    OP_SYMLINK,
    OP_WRITE,
    PathSlot,
    fs_outcome,
    analyze_path_slot,
    benign_value,
    bound_to_request,
    evaluate_read,
    last_segment,
    merged_view,
    path_shapes,
    path_value,
    plan_read,
    precheck_fs,
    read_bypass_variants,
    split_suffix,
)
from pyspector.verify.models import ExploitPlan, OracleSpec
from pyspector.verify.sandbox.base import RunningApp

ORACLE_KIND = "canary-file"
COOKIE_DOMAIN = "127.0.0.1"
FAR_FUTURE = 4102444800            # 2100-01-01: the cookie must survive load() filtering of expired cookies
_TREE_LAST = {"rmtree"}
_EMPTY_DIR_LAST = {"rmdir", "removedirs"}


# --------------------------------------------------------------------------------------------
# cookie-jar file contents
# --------------------------------------------------------------------------------------------

def cookie_file_content(call: str, secret: str) -> str:
    """The harness jar file for ``call`` (Mozilla/Netscape unless it names an LWP jar).

    It has a deliberately WRONG magic header (plus the secret as a would-be cookie line), so loading it
    fails loudly with the jar's own ``LoadError`` naming the file: the observable proof that the app
    opened exactly this file.  Nothing in it is a usable cookie."""
    header = "#LWP-Cookies-INVALID" if "lwp" in (call or "").lower() else "# PySpector canary: not a cookie jar"
    return "%s\n%s\tFALSE\t/\tFALSE\t%d\tpyspector\t%s\n" % (header, COOKIE_DOMAIN, FAR_FUTURE, secret)


# --------------------------------------------------------------------------------------------
# plan builders
# --------------------------------------------------------------------------------------------

def _controls_params(control_token: str, **extra: Any) -> Dict[str, Any]:
    params: Dict[str, Any] = {"tokens": [control_token]}
    params.update(extra)
    return {"negative": params}


def _finish(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str,
            value: str, control_value: str, params: Dict[str, Any], op: str) -> Optional[ExploitPlan]:
    try:
        malicious = ctx.request(value, variant)
        negative = negative_control(ctx, control_value, variant)
        legit = legitimate_control(ctx, "readme.txt", variant, expect_status=LEGIT_STATUSES)
    except Exception as exc:
        ctx.notes.append("variant %r skipped: %s" % (variant, exc))
        return None
    params = dict(params)
    params.setdefault("canary_dir", ctx.canary_dir)
    params["mode"] = op
    oracle = OracleSpec(kind=ORACLE_KIND, params=params)
    return new_plan(ctx, verifier=verifier, request=malicious, oracle=oracle, controls=[negative, legit],
                    shape={"payload": shape, "op": op, "sink_kind": last_segment(slot.call),
                           "slot": "joined" if slot.joined else ("prefixed" if slot.has_prefix else "whole")})


def _plan_write(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str
                ) -> Optional[ExploitPlan]:
    f = ctx.canary_factory
    token, ctl = f.token("write").token, f.token("ctl").token
    name_suffix, sub_suffix = split_suffix(slot)
    base = posixpath.join(ctx.canary_dir, "%s_w" % token)
    ctl_base = posixpath.join(ctx.canary_dir, "%s_w" % ctl)
    seeds: List[Dict[str, Any]] = []
    ctl_seeds: List[Dict[str, Any]] = []
    if sub_suffix:      # a literal sub-path below the attacker-chosen name: its parent must exist
        seeds.append({"path": base + name_suffix, "dir": True})
        ctl_seeds.append({"path": ctl_base + name_suffix, "dir": True})
    target = base + name_suffix + sub_suffix
    params = {
        "tokens": [token, ctl], "target_path": target, "seed": seeds,
        "controls": _controls_params(ctl, target_path=ctl_base + name_suffix + sub_suffix, seed=ctl_seeds),
    }
    return _finish(verifier, ctx, slot, shape, variant, path_value(shape, base, slot),
                   benign_value(posixpath.basename(ctl_base), slot), params, OP_WRITE)


def _plan_delete(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str
                 ) -> Optional[ExploitPlan]:
    f = ctx.canary_factory
    token, ctl = f.token("del").token, f.token("ctl").token
    name_suffix, sub_suffix = split_suffix(slot)
    last = last_segment(slot.call)

    def victim(tok: str) -> Dict[str, Any]:
        base = posixpath.join(ctx.canary_dir, "%s_victim" % tok)
        receipt = posixpath.join(ctx.canary_dir, "%s_receipt" % tok)
        target = base + name_suffix
        seeds: List[Dict[str, Any]] = [{"path": receipt, "content": tok + "\n"}]
        if last in _TREE_LAST:
            seeds.append({"path": posixpath.join(target + sub_suffix, "keep.txt"), "content": tok + "\n"})
        elif last in _EMPTY_DIR_LAST:
            seeds.append({"path": target + sub_suffix, "dir": True})
        else:
            seeds.append({"path": target + sub_suffix, "content": tok + "\n"})
        return {"base": base, "target": target + sub_suffix, "receipt": receipt, "seed": seeds}

    ev, ec = victim(token), victim(ctl)
    params = {
        "tokens": [token, ctl], "target_path": ev["target"], "receipt_path": ev["receipt"], "seed": ev["seed"],
        "controls": _controls_params(ctl, target_path=ec["target"], receipt_path=ec["receipt"], seed=ec["seed"]),
    }
    return _finish(verifier, ctx, slot, shape, variant, path_value(shape, ev["base"], slot),
                   benign_value(posixpath.basename(ec["base"]), slot), params, OP_DELETE)


def _plan_mkdir(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str
                ) -> Optional[ExploitPlan]:
    f = ctx.canary_factory
    token, ctl = f.token("mkdir").token, f.token("ctl").token
    name_suffix, sub_suffix = split_suffix(slot)
    base = posixpath.join(ctx.canary_dir, "%s_dir" % token)
    ctl_base = posixpath.join(ctx.canary_dir, "%s_dir" % ctl)
    params = {
        "tokens": [token, ctl], "target_path": base + name_suffix + sub_suffix, "seed": [],
        "controls": _controls_params(ctl, target_path=ctl_base + name_suffix + sub_suffix, seed=[]),
    }
    return _finish(verifier, ctx, slot, shape, variant, path_value(shape, base, slot),
                   benign_value(posixpath.basename(ctl_base), slot), params, OP_MKDIR)


def _plan_symlink(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str
                  ) -> Optional[ExploitPlan]:
    f = ctx.canary_factory
    token, secret, ctl, ctl_secret = (f.token("link").token, f.token("secret").token,
                                      f.token("ctl").token, f.token("ctlsecret").token)
    name_suffix, sub_suffix = split_suffix(slot)
    if slot.arg_role == "dst":
        # the attacker chooses where the link is created: it must land in the canary directory
        base = posixpath.join(ctx.canary_dir, "%s_link" % token)
        ctl_base = posixpath.join(ctx.canary_dir, "%s_link" % ctl)
        params = {
            "tokens": [token, ctl, secret], "target_path": base + name_suffix + sub_suffix, "role": "dst",
            "seed": [], "controls": _controls_params(ctl, target_path=ctl_base + name_suffix + sub_suffix, seed=[]),
        }
        return _finish(verifier, ctx, slot, shape, variant, path_value(shape, base, slot),
                       benign_value(posixpath.basename(ctl_base), slot), params, OP_SYMLINK)
    # the attacker chooses what the link points at: the harness provides a secret file outside the root
    base = posixpath.join(ctx.canary_dir, "%s_target" % token)
    ctl_base = posixpath.join(ctx.canary_dir, "%s_target" % ctl)
    target = base + name_suffix + sub_suffix
    ctl_target = ctl_base + name_suffix + sub_suffix
    params = {
        "tokens": [token, ctl, secret, ctl_secret], "target_path": target, "role": "src", "secret": secret,
        "link_path": slot.link_path or "",
        "seed": [{"path": target, "content": secret + "\n"}],
        "controls": _controls_params(ctl, target_path=ctl_target, secret=ctl_secret,
                                     seed=[{"path": ctl_target, "content": ctl_secret + "\n"}]),
    }
    return _finish(verifier, ctx, slot, shape, variant, path_value(shape, base, slot),
                   benign_value(posixpath.basename(ctl_base), slot), params, OP_SYMLINK)


def _plan_cookie(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot, shape: str, variant: str
                 ) -> Optional[ExploitPlan]:
    f = ctx.canary_factory
    token, secret, ctl, ctl_secret = (f.token("jar").token, f.token("secret").token,
                                      f.token("ctl").token, f.token("ctlsecret").token)
    name_suffix, sub_suffix = split_suffix(slot)
    base = posixpath.join(ctx.canary_dir, "%s_cookies" % token)
    ctl_base = posixpath.join(ctx.canary_dir, "%s_cookies" % ctl)
    target = base + name_suffix + sub_suffix
    ctl_target = ctl_base + name_suffix + sub_suffix
    content = cookie_file_content(slot.call, secret)
    ctl_content = cookie_file_content(slot.call, ctl_secret)
    params = {
        "tokens": [token, ctl, secret, ctl_secret], "target_path": target, "secret": secret,
        "seed_content": content, "seed": [{"path": target, "content": content}],
        "controls": _controls_params(ctl, target_path=ctl_target, secret=ctl_secret, seed_content=ctl_content,
                                     seed=[{"path": ctl_target, "content": ctl_content}]),
    }
    return _finish(verifier, ctx, slot, shape, variant, path_value(shape, base, slot),
                   benign_value(posixpath.basename(ctl_base), slot), params, OP_COOKIE)


_BUILDERS = {OP_WRITE: _plan_write, OP_DELETE: _plan_delete, OP_MKDIR: _plan_mkdir,
             OP_SYMLINK: _plan_symlink, OP_COOKIE: _plan_cookie}


def plan_fileop(verifier: FamilyVerifier, ctx: PlanContext, slot: PathSlot) -> List[ExploitPlan]:
    """Plans for ``slot.op`` (``read`` delegates to the path read plans); ``[]`` with a note when the
    operation cannot be exercised safely."""
    if slot.op == OP_READ:
        return plan_read(verifier, ctx, slot)
    builder = _BUILDERS.get(slot.op)
    if builder is None:
        if slot.op == OP_RENDER:
            ctx.notes.append("template-name sinks are not exercised: template loaders confine the name to "
                             "their search path, so no harness file outside the root can be reached")
        else:
            ctx.notes.append("sink %r is not a recognised file operation" % (slot.call,))
        return []
    if slot.op == OP_SYMLINK and slot.arg_role == "src" and not slot.link_path:
        ctx.notes.append("link location is not statically known; it is derived from the audit event at run time")
    shapes = path_shapes(slot, ctx.descriptor.flow_shape, ctx.recipe.payload_family)
    plans: List[ExploitPlan] = []
    for shape in shapes:
        for variant in ctx.variants():
            if len(plans) >= ctx.limit:
                return plans
            plan = builder(verifier, ctx, slot, shape, variant)
            if plan is not None:
                plans.append(plan)
    return plans


# --------------------------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------------------------

def _symlink_destination(ctx: EvalContext, view: Dict[str, Any]) -> Optional[str]:
    """Where the link was created: the statically resolved name, else parsed from the ``os.symlink``
    audit event of the planned sink (the preview is ``"<src> <dst>"`` and may be truncated)."""
    link = str(view.get("link_path") or "")
    if link:
        return link
    token = str((view.get("tokens") or [""])[0])
    try:
        from pyspector.verify.instrument.events import corroboration
    except ImportError:  # pragma: no cover
        return None
    needle = str(view.get("target_path") or "").lstrip("/")
    for event in corroboration(ctx.events, ctx.plan.sink, names=["os.symlink"], after_ts=ctx.request_ts):
        if token not in (event.get("canaries") or ()):
            continue
        preview = str(event.get("arg") or "")
        idx = preview.find(needle) if needle else -1
        if idx >= 0:
            rest = preview[idx + len(needle):].strip()
            if rest:
                return rest
    return None


def evaluate_fileop(ctx: EvalContext, view: Dict[str, Any]) -> EvalOutcome:
    """Oracle for every non-read operation (see the module table)."""
    mode = str(view.get("mode") or "")
    if mode in (OP_READ, "read-system"):
        return evaluate_read(ctx, view)
    target = str(view.get("target_path") or "")
    if not target:
        return fs_outcome(ORACLE_KIND, False, "no target path recorded")
    if not bound_to_request(ctx):
        return fs_outcome(ORACLE_KIND, False, "planned sink not observed carrying this run's path token")
    run = ctx.run
    data = {"path": target, "op": mode}
    if mode == OP_WRITE:
        exists = run.file_exists(target)
        return fs_outcome(ORACLE_KIND, exists,
                       "file %s %s outside the intended root" % (target, "was created" if exists else "absent"), data)
    if mode == OP_MKDIR:
        exists = run.file_exists(target)
        return fs_outcome(ORACLE_KIND, exists,
                       "directory %s %s" % (target, "was created" if exists else "absent"), data)
    if mode == OP_DELETE:
        receipt = str(view.get("receipt_path") or "")
        if not receipt or not run.file_exists(receipt):
            return fs_outcome(ORACLE_KIND, False, "victim was never seeded (no receipt): deletion cannot be proven", data)
        gone = not run.file_exists(target)
        return fs_outcome(ORACLE_KIND, gone, "seeded victim %s %s" % (target, "was removed" if gone else "still exists"),
                       data)
    if mode == OP_SYMLINK:
        return _evaluate_symlink(ctx, view, data)
    if mode == OP_COOKIE:
        return _evaluate_cookie(ctx, view, data)
    return fs_outcome(ORACLE_KIND, False, "unknown file-operation mode %r" % (mode,))


def _evaluate_symlink(ctx: EvalContext, view: Dict[str, Any], data: Dict[str, Any]) -> EvalOutcome:
    target = str(view.get("target_path") or "")
    if view.get("role") == "dst":
        exists = ctx.run.file_exists(target)
        return fs_outcome(ORACLE_KIND, exists,
                       "link %s %s" % (target, "was created" if exists else "absent"), data)
    link = _symlink_destination(ctx, view)
    secret = str(view.get("secret") or "")
    if not link:
        return fs_outcome(ORACLE_KIND, False, "link location unknown: no link observed", data)
    if not ctx.run.file_exists(link):
        return fs_outcome(ORACLE_KIND, False, "link %s was not created" % (link,), dict(data, link=link))
    content = ctx.run.read_file(link)
    points = bool(secret and content is not None and secret.encode("utf-8") in content)
    return fs_outcome(ORACLE_KIND, points,
                   "link %s %s the canary file %s" % (link, "points at" if points else "does not resolve to", target),
                   dict(data, link=link))


_LOAD_ERROR_RE = re.compile(
    r"""(['"])(?P<path>(?:(?!\1).)+)\1 does not look like a (?:Netscape format cookies|Set-Cookie3 \(LWP\) format) file""")


def load_error_paths(text: str) -> List[str]:
    """Quoted file names of every cookiejar ``LoadError`` text in ``text`` (``repr`` of the name)."""
    return [m.group("path") for m in _LOAD_ERROR_RE.finditer(text or "")]


def _evaluate_cookie(ctx: EvalContext, view: Dict[str, Any], data: Dict[str, Any]) -> EvalOutcome:
    """The seeded jar file is deliberately NOT a valid jar: when the app loads exactly this file, the
    cookiejar module raises ``LoadError("<path> does not look like a ... file")`` naming the path as it
    was passed.  That text only exists if the open succeeded, i.e. the path resolved to the existing
    harness file; to rule out an app that merely echoes similar words, the quoted path must be absolute
    and normalise to the harness file's path.  The text is searched in the response of THIS request and
    (for the exploit only: the log is not windowed) in the application log.  A rewrite of the file
    (``save``) is the second signal."""
    target = str(view.get("target_path") or "")
    texts = [resp.text() for resp in ctx.responses]
    if ctx.control is None:
        try:
            texts.append(ctx.run.logs() or "")
        except Exception:
            pass
    want = posixpath.normpath(target)
    for text in texts:
        for quoted in load_error_paths(text):
            if posixpath.isabs(quoted) and posixpath.normpath(quoted) == want:
                return fs_outcome(ORACLE_KIND, True,
                                  "the cookiejar module parsed the harness file %s (LoadError names the path)" % (target,),
                                  data)
    seeded = str(view.get("seed_content") or "")
    content = ctx.run.read_file(target)
    if content is not None and seeded and content.decode("utf-8", "replace") != seeded:
        return fs_outcome(ORACLE_KIND, True, "the cookie-jar file %s was rewritten by the app" % (target,), data)
    return fs_outcome(ORACLE_KIND, False, "cookie-jar file %s untouched" % (target,), data)


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class FileOpsVerifier(FamilyVerifier):
    id = "fileops"
    families = ("file-operation", "symlink", "cookie-file")
    oracle_kinds = (ORACLE_KIND, "distinctive-system", "response-contains")

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        loc = ctx.descriptor.sink.location
        source = ctx.read_project_file(loc.file or ctx.descriptor.file_path)
        slot = analyze_path_slot(ctx.descriptor, source)
        plans = plan_fileop(self, ctx, slot)
        if not plans and not ctx.notes:
            ctx.notes.append("no file-operation payload applies to this slot")
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(LEGIT_STATUSES)

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        return precheck_fs(ctx)

    def bypass_variants(self, plan: ExploitPlan, run: RunningApp) -> List[BypassVariant]:
        return read_bypass_variants(plan)          # the reads are path's read plans; other operations have none

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        return evaluate_fileop(ctx, merged_view(ctx))


VERIFIER = FileOpsVerifier()
