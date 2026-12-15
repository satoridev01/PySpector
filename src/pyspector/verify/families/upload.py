"""Served-upload family verifier (verifier id ``upload``, family ``unrestricted-upload``; rule ``UPLOAD001``).

Sink: an upload saved under the file name its sender chose - Werkzeug's ``f.save(os.path.join(UPLOADS, f.filename))``
or a storage's ``save(f.name, f)`` - the Python form of JSSpector's ``file.mv(path.join(dir, file.name))``: the name
keeps its extension, so the stored file keeps the type its sender gave it.

What is proven (oracle ``served-upload``, JSSpector's ``ServedUpload`` signal with the script really run)
    The route stores a per-run page - ``<token>.html``, then ``<token>.svg`` - whose script calls the browser oracle's
    binding with this plan's token (``pyspector_xss("<token>")``, see :mod:`pyspector.verify.oracle.browser`).  The
    upload is looked for where the upload's response names it, then under the directories applications serve uploads
    from (JSSpector's list); it must come back from the application's own origin with status 200 as a page a browser
    renders (``text/html``, ``application/xhtml+xml``, ``image/svg+xml``, or no type at all), not as a download
    (``Content-Disposition: attachment``), carrying the script.  Opened there in the isolated browser, its script runs
    with this plan's token: script of any uploader runs with the origin's cookies and storage.  The probe sees the
    token (the file name) reach the planned save call.

Controls
    * ``negative``: the same upload as an inert ``<control token>.txt`` (``text/plain``) carrying the same script with
      the control's own token: wherever it is served, no script of it runs;
    * ``legitimate``: an ordinary upload (a 1x1 PNG image) that must keep working.

Invariants
    * The script only calls the oracle's binding, which exists in the oracle browser alone: no network, DOM, cookie
      or navigation access; the browser oracle also blocks every request outside the app and oracle origins.
    * Only GET requests fetch the upload back (``evaluate`` never changes the application's state); each upload is
      judged once per run (``_judged`` cache), as the engine polls ``evaluate``.
    * The pages are carried as base64 content, so a replay that re-mints the tokens (the fix proof) rebuilds them
      with the new ones (``rebind_payloads``).
    * Without a browser the result is ``inconclusive`` (``browser-unavailable`` ...), never ``verified``: when the
      upload was served as a page and the probe saw the planned call carry the token, ``effect_observed`` is set so
      the engine reports the infrastructure gap instead of ``not-reproduced`` (as the ``xss`` verifier does).

Python 3.9 compatible.
"""
from __future__ import annotations

import base64
import threading
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import EvalContext, EvalOutcome, FamilyVerifier, PlanContext, new_plan
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec
from pyspector.verify.oracle.browser import BrowserOracle, payload_call

ORACLE_KIND = "served-upload"
REASON_UNAVAILABLE = "browser-unavailable"
REASON_ERROR = "browser-error"
REASON_UNREACHABLE = "browser-unreachable"

#: ``(extension, content type, document template)``: the pages JSSpector uploads, with the oracle binding's call in a
#: script where JSSpector puts its marker text
DOCUMENTS = (
    ("html", "text/html", "<!doctype html><html><body><script>{call}</script></body></html>"),
    ("svg", "image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg"><script>{call}</script></svg>'),
)
INERT = ("txt", "text/plain")
#: content types a browser renders as a document that runs script (an empty one is sniffed)
EXECUTABLE_TYPES = ("", "text/html", "application/xhtml+xml", "image/svg+xml")
#: the directories JSSpector looks for a served upload under (``sandbox.rs`` ``served_upload``)
SERVED_DIRS = ("", "uploads/", "upload/", "files/", "public/", "public/uploads/", "static/", "static/uploads/",
               "images/", "img/", "media/", "avatars/", "assets/", "assets/uploads/", "attachments/", "documents/")
#: a 1x1 PNG: the ordinary upload of the legitimate control (JSSpector's ``PLANTED_IMAGE_PNG``)
PNG_1X1 = bytes.fromhex(
    "89504e47 0d0a1a0a 0000000d 49484452 00000001 00000001 08060000 001f15c4"
    "89000000 0b494441 5478da63 fccfc050 0f000485 018084a9 8c210000 00004945"
    "4e44ae42 6082")
_SESSION_HEADERS = ("authorization", "cookie", "host")


def document(extension: str, token: str) -> str:
    """The uploaded page of ``extension`` whose script calls the oracle binding with ``token``."""
    template = next(t for ext, _type, t in DOCUMENTS if ext == extension)
    return template.replace("{call}", payload_call(token))


def upload_paths_in(response: str, name: str) -> List[str]:
    """Paths where the upload response says the file ``name`` went: each mention of the name, back to the quote,
    space, bracket or ``=`` before it, as a path of the app (a URL's path, or a path on disk tried whole and without
    each leading directory, which an app serves from below its static root).  JSSpector's ``upload_paths_in``."""
    out: List[str] = []
    start_at = 0
    while name:
        at = response.find(name, start_at)
        if at < 0:
            break
        start_at = at + len(name)
        cut = max(response.rfind(c, 0, at) for c in "\"' (<>=\n")
        candidate = response[cut + 1:at + len(name)]
        if "://" in candidate:
            rest = candidate.split("://", 1)[1]
            slash = rest.find("/")
            path = rest[slash:] if slash >= 0 else None
        elif candidate.startswith("/"):
            path = candidate
        else:
            path = "/" + (candidate[2:] if candidate.startswith("./") else candidate)
        if path is None or ".." in path:
            continue
        rest = path
        while True:
            out.append(rest)
            nxt = rest.find("/", 1)
            if nxt < 0:
                break
            rest = rest[nxt:]
    return out


def candidate_paths(response: str, name: str) -> List[str]:
    """Where to look for the upload ``name``: what the response names, then JSSpector's served directories."""
    paths = upload_paths_in(response, name) + ["/%s%s" % (d, name) for d in SERVED_DIRS]
    return list(dict.fromkeys(paths))


def served_as_page(content_type: str, disposition: str) -> bool:
    """Whether a response of ``content_type`` and ``Content-Disposition`` is opened as a document that runs script."""
    essence = (content_type or "").split(";")[0].strip().lower()
    return essence in EXECUTABLE_TYPES and not (disposition or "").strip().lower().startswith("attachment")


def _session_only(request: RequestSpec) -> RequestSpec:
    """A GET carrying only what identifies the client of ``request`` (its cookies and session headers)."""
    headers = {k: v for k, v in request.headers.items() if k.lower() in _SESSION_HEADERS}
    return RequestSpec(method="GET", path="/", headers=headers, cookies=dict(request.cookies), encoding="query")


def _upload(carrier: RequestSpec, field: str, filename: str, content_type: str, content: bytes) -> RequestSpec:
    """``carrier`` whose file part ``field`` uploads ``content`` as ``filename`` (a form field of that name the
    adapter filled instead is dropped)."""
    out = RequestSpec.from_dict(carrier.to_dict())
    files = dict(out.files or {})
    files[field] = {"filename": filename, "content_type": content_type,
                    "content_b64": base64.b64encode(content).decode("ascii")}
    out.files = files
    out.json, out.body = None, None
    if out.form is not None:
        out.form = {k: v for k, v in out.form.items() if k != field} or None
    out.headers = {k: v for k, v in out.headers.items() if k.lower() != "content-type"}
    out.encoding = "multipart"
    return out


class UploadVerifier(FamilyVerifier):
    id = "upload"
    families = ("unrestricted-upload",)
    oracle_kinds = (ORACLE_KIND,)

    def __init__(self, browser: Optional[BrowserOracle] = None) -> None:
        self._browser = browser
        self._lock = threading.Lock()
        self._judged: Dict[Tuple[str, str], Dict[str, Any]] = {}

    # -- browser provider: the xss verifier's, so one switch (PYSPECTOR_XSS_BROWSER) and one container serve both --
    @property
    def browser(self) -> BrowserOracle:
        if self._browser is not None:
            return self._browser
        from pyspector.verify.families import xss

        return xss.VERIFIER.browser

    @browser.setter
    def browser(self, value: Optional[BrowserOracle]) -> None:
        self._browser = value
        with self._lock:
            self._judged.clear()

    def _browser_ready(self, ctx: EvalContext) -> Tuple[Optional[BrowserOracle], str, str]:
        """``(browser, reason, detail)``; ``browser`` is ``None`` when no visit can be performed."""
        from pyspector.verify.families.xss import _host_is_local

        browser = self.browser
        sandbox_browser = getattr(ctx.run, "sandbox_browser", None)
        if callable(sandbox_browser) and not _host_is_local(ctx.run.base_url) \
                and not getattr(browser, "reaches_sandbox_network", False):
            browser = sandbox_browser()          # Docker: Chromium on the sandbox network, as the app sees it
        if not browser.available():
            return None, REASON_UNAVAILABLE, browser.unavailable_reason() or "browser oracle unavailable"
        if not _host_is_local(ctx.run.base_url) and not getattr(browser, "reaches_sandbox_network", False):
            return None, REASON_UNREACHABLE, ("the app is only reachable inside the sandbox network (%s) while "
                                              "the browser oracle runs on the host" % ctx.run.base_url)
        return browser, "", ""

    # -- planning -----------------------------------------------------------------------------
    def static_refusal(self, descriptor: FindingDescriptor, project_root: Any) -> Optional[str]:
        source = descriptor.source
        if source is None or source.kind != "http-file":
            return "the saved name does not come from an uploaded file (source %s)" % (
                source.kind if source is not None else "unknown")
        return None

    @staticmethod
    def _field(ctx: PlanContext, carrier: RequestSpec) -> str:
        """The file part the route reads: the finding's source name when the request has that part, else the
        request's first file part, else the source name."""
        name = ctx.descriptor.source.name if ctx.descriptor.source is not None else None
        files = carrier.files or {}
        if name and name in files:
            return name
        return next(iter(files), None) or name or "file"

    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        try:
            carrier = ctx.request("pyspector", ctx.recipe.variant or "multipart")
        except Exception as exc:  # the adapter cannot express an upload for this route
            ctx.notes.append("variant 'multipart' skipped: %s" % exc)
            return []
        field = self._field(ctx, carrier)
        factory = ctx.canary_factory
        plans: List[ExploitPlan] = []
        for extension, content_type, _template in DOCUMENTS:
            if len(plans) >= ctx.limit:
                break
            token = factory.token("upl").token
            control_token = factory.token("uplctl").token
            name = "%s.%s" % (token, extension)
            control_name = "%s.%s" % (control_token, INERT[0])
            malicious = _upload(carrier, field, name, content_type, document(extension, token).encode("utf-8"))
            negative = _upload(carrier, field, control_name, INERT[1],
                               document(extension, control_token).encode("utf-8"))
            legitimate = _upload(carrier, field, "%s.png" % factory.token("upllegit").token, "image/png", PNG_1X1)
            params: Dict[str, Any] = {
                "tokens": [token, control_token], "filename": name, "content_type": content_type,
                "document": extension,
                "controls": {"negative": {"tokens": [control_token], "filename": control_name}},
                "browser": {"timeout_s": 10.0, "settle_ms": 500},
            }
            plans.append(new_plan(ctx, verifier=self, request=malicious,
                                  oracle=OracleSpec(kind=ORACLE_KIND, params=params),
                                  controls=[ControlSpec(name="negative", kind="negative", request=negative),
                                            ControlSpec(name="legitimate", kind="legitimate", request=legitimate)],
                                  shape={"payload": "%s-page" % extension, "field": field}))
        return plans

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        p = plan.oracle.params
        return ("an upload named %s (%s) whose script calls the isolated browser's oracle binding with this run's "
                "token" % (p.get("filename", ""), p.get("content_type", "")))

    def rebind_payloads(self, plan: ExploitPlan, rebind: Callable[[str], str]) -> List[Tuple[str, str]]:
        """The uploaded pages carry their tokens inside base64 content: rebuild them for a replay (the exploit's and
        the inert control's, which holds the same page)."""
        p = plan.oracle.params
        extension = str(p.get("document") or "html")
        if extension not in (ext for ext, _type, _template in DOCUMENTS):
            return []
        out: List[Tuple[str, str]] = []
        for token in [str(t) for t in (p.get("tokens") or []) if t]:
            old = base64.b64encode(document(extension, token).encode("utf-8")).decode("ascii")
            new = base64.b64encode(document(extension, rebind(token)).encode("utf-8")).decode("ascii")
            out.append((old, new))
        return out

    # -- evaluation ---------------------------------------------------------------------------
    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        if ctx.control is not None and ctx.control.kind != "negative":
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False,
                                                     detail="legitimate controls are not oracle-evaluated"))
        params = ctx.control_params() if ctx.control is not None else ctx.params
        token = str((params.get("tokens") or [""])[0])
        name = str(params.get("filename") or "")
        if not token or not name:
            return EvalOutcome(False, OracleEvidence(kind=ORACLE_KIND, observed=False, detail="no upload recorded"))
        key = (str(getattr(ctx.run, "base_url", "")), token)
        with self._lock:
            judged = self._judged.get(key)
        if judged is None:
            request = ctx.control.request if ctx.control is not None else ctx.plan.request
            judged = self._judge(ctx, request, token, name)
            if judged.get("reason") not in (REASON_UNAVAILABLE, REASON_ERROR, REASON_UNREACHABLE):
                with self._lock:
                    if len(self._judged) >= 256:
                        self._judged.pop(next(iter(self._judged)))
                    self._judged[key] = judged
        data = {k: v for k, v in judged.items() if k not in ("reason", "browser_detail")}
        data["sink"] = {"observed": ctx.observation is not None,
                        "matched_planned_sink": bool(ctx.observation and ctx.observation.matched_planned_sink),
                        "carries_canary": bool(ctx.observation and ctx.observation.carries_canary)}
        what = "the control's upload %s" % name if ctx.control is not None else "the upload %s" % name
        served = judged.get("served") or {}
        if judged.get("reason"):
            sink_bound = bool(ctx.control is None and data["sink"]["matched_planned_sink"]
                              and data["sink"]["carries_canary"])
            detail = "%s: %s; %s came back at GET %s as %s" % (
                judged["reason"], judged.get("browser_detail") or "", what, served.get("path"),
                served.get("content_type") or "a page with no content type")
            return EvalOutcome(sink_bound, OracleEvidence(kind=ORACLE_KIND, observed=False, detail=detail,
                                                          data=dict(data, reason=judged["reason"])),
                               notes=[judged["reason"] + ": no verdict without browser execution evidence"],
                               inconclusive_reason=judged["reason"] if ctx.control is None else None)
        observed = bool(judged.get("executed"))
        if observed:
            detail = ("%s came back at GET %s from the application's own origin as %s, and its script ran in the "
                      "isolated browser with this run's token: script of any uploader runs with the origin's cookies "
                      "and storage" % (what, served.get("path"), served.get("content_type") or "a page with no "
                                                                                              "content type"))
        elif served:
            detail = "%s came back at GET %s as %s, but no script of it ran" % (
                what, served.get("path"), served.get("content_type") or "a page with no content type")
        elif judged.get("inert"):
            inert = judged["inert"]
            detail = "%s came back at GET %s only as %s, which a browser does not run" % (
                what, inert.get("path"), inert.get("content_type") or "?")
        else:
            detail = "%s was not served from any of %d paths of the application" % (what, judged.get("looked", 0))
        return EvalOutcome(observed, OracleEvidence(kind=ORACLE_KIND, observed=observed, detail=detail, data=data))

    def _judge(self, ctx: EvalContext, request: RequestSpec, token: str, name: str) -> Dict[str, Any]:
        """Look for the upload ``name`` from the application's own origin and open it in the browser when it is
        served as a page: ``{"looked", "served"?, "inert"?, "executed"?, "reason"?, "browser_detail"?}``."""
        response = ctx.response
        text = response.text() if response is not None and response.ok else ""
        marker = payload_call(token)
        base = _session_only(request)
        paths = candidate_paths(text, name)
        out: Dict[str, Any] = {"looked": len(paths)}
        for path in paths:
            spec = RequestSpec.from_dict(dict(base.to_dict(), path=path))
            try:
                got = ctx.run.request(spec)
            except Exception:  # noqa: BLE001 - an unreachable path is no served upload
                continue
            if not got.ok or got.status != 200 or marker not in got.text():
                continue
            content_type = got.header("content-type") or ""
            seen = {"path": path, "status": got.status, "content_type": content_type,
                    "disposition": got.header("content-disposition") or ""}
            if not served_as_page(content_type, seen["disposition"]):
                out.setdefault("inert", seen)
                continue
            out["served"] = seen
            browser, reason, why = self._browser_ready(ctx)
            if browser is None:
                out.update(reason=reason, browser_detail=why)
                return out
            opts = ctx.plan.oracle.params.get("browser") or {}
            visit = browser.visit(spec, base_url=ctx.run.base_url, tokens=[token], oracle_url=ctx.run.oracle_url,
                                  timeout_s=float(opts.get("timeout_s", 10.0)),
                                  settle_ms=int(opts.get("settle_ms", 500)))
            if not visit.available:
                out.update(reason=REASON_UNAVAILABLE, browser_detail=visit.error or "browser unavailable")
                return out
            out["executed"] = token in visit.executed
            out["blocked"] = list(visit.blocked)[:10]
            if visit.error and not visit.executed:
                out.update(reason=REASON_ERROR, browser_detail=visit.error)
            return out
        return out


VERIFIER = UploadVerifier()


@contextmanager
def use_browser(browser: Optional[BrowserOracle]) -> Iterator[UploadVerifier]:
    """Temporarily make ``browser`` the oracle of the module-level :data:`VERIFIER` (tests, embedding)."""
    previous = VERIFIER._browser
    VERIFIER.browser = browser
    try:
        yield VERIFIER
    finally:
        VERIFIER.browser = previous


__all__ = ["DOCUMENTS", "ORACLE_KIND", "SERVED_DIRS", "UploadVerifier", "VERIFIER", "candidate_paths", "document",
           "served_as_page", "upload_paths_in", "use_browser"]
