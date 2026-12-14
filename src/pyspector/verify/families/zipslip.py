"""Archive-extraction family verifier (verifier id ``zipslip``, family ``zip-slip``).

Sinks: an uploaded archive extracted without checking its member names - ``tf.extractall(dest)`` /
``tf.extract(member, dest)`` on a ``tarfile.open(fileobj=upload.stream)`` or ``zipfile.ZipFile(upload)`` object, as
run43-30d's repositories write them (``with tarfile.open(fileobj=f.stream) as tf: tf.extractall(UPLOADS)``).

What is proven
    An uploaded archive writes a file outside the extraction directory: its one member is named ``../`` sixteen times
    and then the sandbox's canary directory and this plan's token, so wherever the app extracts, the member lands at
    ``<canary dir>/<token>_zs``.  The file exists after the request, and the probe's audit hook recorded it being
    opened inside the extraction call of the finding (``archive-escape`` oracle).  Python's ``zipfile`` drops
    ``..`` components and Python 3.14's ``tarfile`` refuses the member (``data`` filter), so those never verify:
    only an extraction that really writes outside its directory does.

Controls
    * ``negative``: the same archive format with an ordinary member name carrying a fresh token: it is extracted
      inside the directory, and its own target in the canary directory never appears.
    * ``legitimate``: an archive with one ordinary text file, which must keep working (4xx counts).

Invariants
    * The archive is built per plan (fresh token in the member name) and carried as base64 multipart content; a replay
      rebuilds it with the rebound token and canary directory (``rebind_payloads``).
    * The format follows what the code opens (``tarfile`` or ``zipfile``, both when the function names neither).

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import io
import posixpath
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import (
    EvalContext,
    EvalOutcome,
    FamilyVerifier,
    PlanContext,
    new_plan,
    read_project_file,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec

ORACLE_KIND = "archive-escape"
DEPTH = 16
_SUFFIX = "_zs"


def archive_formats(source: Optional[str], line: int) -> List[str]:
    """The formats the function around ``line`` opens (``tar``, ``zip``), both when it names neither."""
    lines = (source or "").splitlines()
    window = "\n".join(lines[max(0, line - 40):line + 1])
    found = [fmt for fmt, pattern in (("tar", r"\btarfile\b|\bTarFile\b"), ("zip", r"\bzipfile\b|\bZipFile\b"))
             if re.search(pattern, window)]
    return found or ["tar", "zip"]


def escape_name(canary_dir: str, token: str) -> str:
    """The member name that lands at ``<canary_dir>/<token>_zs`` from any extraction directory."""
    return "../" * DEPTH + canary_dir.strip("/") + "/" + token + _SUFFIX


def build_archive(fmt: str, member: str, content: bytes) -> bytes:
    """An uncompressed tar or a stored zip holding one member ``member`` with ``content``."""
    buf = io.BytesIO()
    if fmt == "tar":
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            info = tarfile.TarInfo(member)
            info.size = len(content)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(content))
    else:
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(member, content)
    return buf.getvalue()


def _upload(request: RequestSpec, fmt: str, member: str, token: str) -> Optional[RequestSpec]:
    """``request`` whose uploaded file is the archive (the adapter's own file part, else one named ``file``)."""
    out = RequestSpec.from_dict(request.to_dict())
    files = dict(out.files or {})
    name = next(iter(files), None)
    if name is None:
        return None
    files[name] = {"filename": "%s.%s" % (token, fmt), "content_type": "application/x-tar" if fmt == "tar" else
                   "application/zip", "content_b64": base64.b64encode(build_archive(fmt, member, b"pyspector "
                                                                                    + token.encode())).decode()}
    out.files = files
    out.encoding = "multipart"
    return out


class ZipSlipVerifier(FamilyVerifier):
    id = "zipslip"
    families = ("zip-slip",)
    oracle_kinds = (ORACLE_KIND,)

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Path) -> Optional[str]:
        call = descriptor.sink.call if descriptor.sink is not None else ""
        if call.rsplit(".", 1)[-1] not in ("extractall", "extract"):
            return "the finding's call is not an archive extraction"
        return None

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        source = read_project_file(ctx.project_root, ctx.descriptor.file_path)
        formats = archive_formats(source, ctx.descriptor.line_number)
        factory = ctx.canary_factory
        plans: List[ExploitPlan] = []
        variants = [v for v in ctx.variants() if v == "multipart"] or ["multipart"]
        for fmt in formats:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    break
                token = factory.token("zs").token
                control_token = factory.token("ctl").token
                target = posixpath.join(ctx.canary_dir, token + _SUFFIX)
                control_target = posixpath.join(ctx.canary_dir, control_token + _SUFFIX)
                try:
                    carrier = ctx.request(token, variant)
                except Exception as exc:  # the adapter cannot express an upload for this route
                    ctx.notes.append("variant %r skipped: %s" % (variant, exc))
                    continue
                malicious = _upload(carrier, fmt, escape_name(ctx.canary_dir, token), token)
                negative = _upload(carrier, fmt, control_token + _SUFFIX, control_token)
                legit = _upload(carrier, fmt, "readme.txt", "readme")
                if malicious is None or negative is None or legit is None:
                    ctx.notes.append("the route reads no uploaded file to carry an archive")
                    continue
                params = {"tokens": [token, control_token], "format": fmt, "target_path": target,
                          "member": escape_name(ctx.canary_dir, token), "canary_dir": ctx.canary_dir,
                          "controls": {"negative": {"tokens": [control_token], "target_path": control_target}}}
                plans.append(new_plan(ctx, verifier=self, request=malicious,
                                      oracle=OracleSpec(kind=ORACLE_KIND, params=params),
                                      controls=[ControlSpec(name="negative", kind="negative", request=negative),
                                                ControlSpec(name="legitimate", kind="legitimate", request=legit,
                                                            expect_status=list(range(200, 500)))],
                                      shape={"payload": "traversal-member", "format": fmt}))
        if not plans and not ctx.notes:
            ctx.notes.append("no request variant could upload an archive to this route")
        return plans

    def legitimate_expect(self) -> Optional[List[int]]:
        return list(range(200, 500))

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        target = str(ctx.params.get("target_path") or "")
        if target and ctx.run is not None and ctx.run.file_exists(target):
            return "the target %s already exists" % target
        return None

    def rebind_payloads(self, plan: ExploitPlan, rebind: Callable[[str], str]) -> List[Tuple[str, str]]:
        """The archive carries the token and the canary directory inside base64: rebuild it for the replay."""
        p = plan.oracle.params
        fmt, canary_dir = str(p.get("format") or "tar"), str(p.get("canary_dir") or "")
        out: List[Tuple[str, str]] = []
        tokens = list(p.get("tokens") or [])
        members = [(tokens[0], escape_name(canary_dir, tokens[0]))] if tokens else []
        if len(tokens) > 1:
            members.append((tokens[1], tokens[1] + _SUFFIX))
        for token, member in members:
            old = base64.b64encode(build_archive(fmt, member, b"pyspector " + token.encode())).decode()
            new_token = rebind(token)
            new_member = member.replace(token, new_token).replace(canary_dir.strip("/"), rebind(canary_dir).strip("/"))
            new = base64.b64encode(build_archive(fmt, new_member, b"pyspector " + new_token.encode())).decode()
            out.append((old, new))
        return out

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        p = plan.oracle.params
        return "a %s archive whose one member is named %r, so its extraction writes %s" % (
            p.get("format", "tar"), p.get("member", ""), p.get("target_path", ""))

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        params = ctx.control_params() if ctx.control is not None else ctx.params
        tokens = params.get("tokens") or []
        token = tokens[0] if tokens else None
        target = str(params.get("target_path") or "")
        exists = bool(target) and ctx.run is not None and ctx.run.file_exists(target)
        sink_id = ctx.plan.sink.sink_id
        in_sink = any(e.get("kind") == "audit" and e.get("in_sink") == sink_id and token
                      and token in (e.get("canaries") or e.get("tokens") or []) for e in ctx.events or [])
        observed = exists and in_sink
        what = "the control's archive" if ctx.control is not None else "the archive"
        if observed:
            detail = "%s's extraction wrote %s, outside the extraction directory" % (what, target)
        elif exists:
            detail = "%s exists, but no write to it was recorded inside the extraction call" % target
        else:
            detail = "%s was not written by %s's extraction" % (target, what)
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail,
                                                    data={"target_path": target, "format": params.get("format")}))


VERIFIER = ZipSlipVerifier()
