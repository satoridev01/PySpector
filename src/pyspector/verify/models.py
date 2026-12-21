"""Exploit-plan and verification-result models shared by adapters, family verifiers, the engine,
the sandbox, the fix proof and the JSON v2 report.

Central invariant (plan section 2): a finding is ``verified`` only when the malicious input produces
the expected effect, the negative control does not, and the planned sink is observed.  HTTP 4xx/5xx
alone never constitute proof.  :meth:`VerificationResult.proof_errors` encodes that rule once; every
producer and the reporter must call it, and the engine downgrades a result to ``inconclusive`` when
it returns anything.

Extend by adding fields with defaults - never rename or remove one.  Python 3.9 compatible.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlencode, urlsplit

from pyspector.findings.model import to_plain

OUTCOMES = (
    "verified",
    "not-reproduced",        # app ran, every plan was tried, no causal effect observed
    "inconclusive",          # infrastructure uncertainty (build/start/health/timeouts) - never a security result
    "skipped",               # not attempted on purpose (budget, filter, no route, needs external service)
    "static-only",           # rule/finding cannot claim runtime exploitation
    "unsupported-framework", # causal but no adapter for the detected framework
    "not-attempted",         # verification was not requested
)

#: The value a Socket.IO event carries in a data argument of its handler other than the one under test.
SOCKETIO_FILLER = "pyspector"
#: the path segments ``curl`` squashes out of a URL unless told not to (``--path-as-is``): a request whose path walks
#: out of its route with ``../`` would reach another route
DOT_SEGMENTS = (".", "..")

#: a run of one repeated unit at least this long is written in a reproduction as ``"$(repeat UNIT COUNT)"``: a ReDoS
#: payload of a hundred thousand characters would otherwise be the command (and the reviewer's whole prompt)
REPEAT_MIN_CHARS = 256
#: the shell function such a reproduction defines first (POSIX sh and awk; the unit is read from the environment, so
#: neither awk nor the shell rewrites it)
REPEAT_FUNCTION = """repeat() { R="$1" awk -v n="$2" 'BEGIN { while (i++ < n) printf "%s", ENVIRON["R"] }'; }"""
_RUN_RE = re.compile(r"([^\n]{1,8}?)\1{15,}", re.S)


def shell_word(text: str) -> Tuple[str, bool]:
    """``(word, repeated)``: ``text`` quoted as one shell word, each run of a repeated unit of at least
    :data:`REPEAT_MIN_CHARS` characters written as ``"$(repeat UNIT COUNT)"`` (``repeated`` says whether one was)."""
    parts: List[str] = []
    repeated = False
    start = 0
    for match in _RUN_RE.finditer(text):
        unit = match.group(1)
        if match.end() - match.start() < REPEAT_MIN_CHARS:
            continue
        if match.start() > start:
            parts.append(shlex.quote(text[start:match.start()]))
        parts.append('"$(repeat %s %d)"' % (shlex.quote(unit), (match.end() - match.start()) // len(unit)))
        repeated = True
        start = match.end()
    if not repeated:
        return shlex.quote(text), False
    if start < len(text):
        parts.append(shlex.quote(text[start:]))
    return "".join(parts), True

#: Oracle kinds that can never be causal proof on their own.
WEAK_ORACLE_KINDS = ("http-status", "status-code", "error-response", "response-time")

#: Oracle kinds understood by the first complete version (family verifiers choose one).
ORACLE_KINDS = (
    "canary-file",          # a harmless marker file appeared / was read / was deleted in the sandbox
    "http-callback",        # the oracle listener received a request carrying the run token (SSRF, deser)
    "distinctive-system",   # a disposable sandbox returned /etc/shadow or /etc/passwd, with two miss controls
    "response-contains",    # computed/leaked value appears in the response (SSTI, eval, traversal read)
    "response-differential",# malicious vs control responses differ in the expected way (SQL, ORM)
    "sql-differential",
    "redirect-location",    # 3xx Location points at the oracle host
    "browser-xss",          # script executed in the isolated browser
    "log-stream",           # forged record appeared in captured logs
    "stored-value",         # stored credential equals the plaintext canary
    "attribute-probe",      # attacker-chosen attribute was read/written on a probe object
    "state-differential",
    "backtracking-time",    # a calibrated attack string kept the app matching for seconds, a same-length control not
    "query-operator",       # the request value reached a database query as an operator object ({"$ne": token})
    "forged-claims",        # a token signed with a key the app cannot know was decoded into the attacker's claims
    "archive-escape",       # an uploaded archive's member was written outside the extraction directory, in the call
    "credentialed-cors",    # a per-run foreign origin was granted Access-Control-Allow-Origin with credentials
    "served-upload",        # a per-run upload came back from the app's origin as a page whose script ran in the browser
    "protected-field-differential",  # a count over a field the caller cannot read tells a fresh canary above/below
)


# --------------------------------------------------------------------------------------------
# Plan models
# --------------------------------------------------------------------------------------------

@dataclass
class RequestSpec:
    """One HTTP request, fully resolved (no templates).  At most one of ``body``/``json``/``form``/
    ``files`` is set; ``encoding`` records how the tainted value is carried."""

    method: str = "GET"
    path: str = "/"                                   # already URL-encoded, without query string
    query: Dict[str, List[str]] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None                        # raw text body
    json: Optional[Any] = None                        # JSON body
    form: Optional[Dict[str, List[str]]] = None       # application/x-www-form-urlencoded
    files: Optional[Dict[str, Dict[str, str]]] = None # multipart: name -> {filename, content, content_type}
    encoding: str = "query"                           # query|form|json|multipart|path|header|cookie|body
    follow_redirects: bool = False
    timeout_s: float = 10.0
    route: str = ""                                   # the route it targets, parameters written {name}: how it is named
    #: a Socket.IO event instead of an HTTP request: ``{"event", "namespace", "path", "position", "arity"}``; ``json``
    #: is the event argument at ``position`` among the handler's ``arity`` data arguments (``oracle/client.py`` sends it
    #: over Engine.IO long-polling)
    socketio: Optional[Dict[str, Any]] = None
    #: a setup step that creates a record: the input of the exploit (and its controls) that names the record takes the
    #: id this step's JSON-RPC answer returns, so a replay names the record it created (a fresh database numbers it
    #: differently)
    result_into: Optional[str] = None
    #: An Odoo HTTP POST gets the CSRF token of this page in the same session before it is sent.  The page is
    #: fetched anew for a fix replay; a token from a previous sandbox must never be reused.
    csrf_page: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RequestSpec":
        return cls(
            method=str(data.get("method", "GET")).upper(),
            path=str(data.get("path", "/")),
            query={str(k): [str(x) for x in (v if isinstance(v, list) else [v])]
                   for k, v in (data.get("query") or {}).items()},
            headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
            cookies={str(k): str(v) for k, v in (data.get("cookies") or {}).items()},
            body=data.get("body"),
            json=data.get("json"),
            form=({str(k): [str(x) for x in (v if isinstance(v, list) else [v])]
                   for k, v in data["form"].items()} if data.get("form") is not None else None),
            files=data.get("files"),
            encoding=str(data.get("encoding", "query")),
            follow_redirects=bool(data.get("follow_redirects", False)),
            timeout_s=float(data.get("timeout_s", 10.0)),
            route=str(data.get("route") or ""),
            socketio=dict(data["socketio"]) if isinstance(data.get("socketio"), dict) else None,
            result_into=str(data["result_into"]) if data.get("result_into") else None,
            csrf_page=str(data["csrf_page"]) if data.get("csrf_page") else None,
        )

    def socketio_packet(self) -> str:
        """The Socket.IO packet that emits this event with acknowledgement id 1 (``421["event",...]``)."""
        info = self.socketio or {}
        args: List[Any] = [SOCKETIO_FILLER] * max(int(info.get("arity") or 1), 1)
        position = min(max(int(info.get("position") or 0), 0), len(args) - 1)
        args[position] = self.json
        namespace = str(info.get("namespace") or "/")
        prefix = "" if namespace == "/" else namespace + ","
        return "42%s1%s" % (prefix, json.dumps([str(info.get("event") or "")] + args, separators=(",", ":")))

    def curl(self, base_url: str = "http://127.0.0.1:8000", helper: bool = True) -> str:
        """A runnable ``curl`` reproduction of this request against ``base_url``; a long run of one repeated unit is
        written as ``"$(repeat UNIT COUNT)"`` (:func:`shell_word`), after the function's definition unless ``helper``
        is false (a script that defines it once)."""
        if self.socketio is not None:
            return self._socketio_curl(base_url)
        url = base_url.rstrip("/") + self.path
        if self.query:
            pairs = [(k, v) for k, vals in self.query.items() for v in vals]
            url += "?" + urlencode(pairs)
        parts = ["curl", "-sS", "-i", "-X", self.method]
        if any(segment in DOT_SEGMENTS for segment in self.path.split("/")):
            parts.append("--path-as-is")
        if self.follow_redirects:
            parts.append("-L")
        headers = dict(self.headers)
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())
        if self.json is not None:
            headers.setdefault("Content-Type", "application/json")
        for k, v in headers.items():
            parts += ["-H", "%s: %s" % (k, v)]
        if self.json is not None:
            parts += ["--data-raw", json.dumps(self.json, separators=(",", ":"))]
        elif self.form is not None:
            for k, vals in self.form.items():
                for v in vals:
                    parts += ["--data-urlencode", "%s=%s" % (k, v)]
        elif self.files is not None:
            for name, part in self.files.items():
                if part.get("content_b64") is not None:          # a binary file: uploaded from disk
                    parts += ["-F", "%s=@%s" % (name, part.get("filename", name))]
                else:
                    parts += ["-F", "%s=%s;filename=%s" % (name, part.get("content", ""), part.get("filename", name))]
        elif self.body is not None:
            parts += ["--data-raw", self.body]
        parts.append(url)
        words = [shell_word(p) for p in parts]
        command = " ".join(w for w, _ in words)
        return "%s; %s" % (REPEAT_FUNCTION, command) if helper and any(r for _, r in words) else command

    def _socketio_curl(self, base_url: str) -> str:
        """The event as ``curl`` calls over Engine.IO long-polling: open a session, connect the namespace, read the
        connection's answer, emit the event with an acknowledgement id, read the acknowledgement."""
        info = self.socketio or {}
        url = base_url.rstrip("/") + "/" + str(info.get("path") or "socket.io").strip("/") + "/?EIO=4&transport=polling"
        namespace = str(info.get("namespace") or "/")
        prefix = "" if namespace == "/" else namespace + ","
        cookie = "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())
        common = ["-sS"] + (["-H", "Cookie: " + cookie] if cookie else [])
        common += [x for k, v in self.headers.items() for x in ("-H", "%s: %s" % (k, v))]
        quoted = " ".join(shlex.quote(c) for c in common)
        session = '"%s&sid=$sid"' % url
        post = "curl %s -X POST -H 'Content-Type: text/plain;charset=UTF-8' --data-raw %%s %s" % (quoted, session)
        return " && ".join([
            "sid=$(curl %s %s | sed -E 's/.*\"sid\":\"([^\"]+)\".*/\\1/')" % (quoted, shlex.quote(url)),
            post % shlex.quote("40" + prefix),
            "curl %s %s" % (quoted, session),
            post % shlex.quote(self.socketio_packet()),
            "curl %s %s" % (quoted, session),
        ])


@dataclass
class SinkTarget:
    """The planned sink the probe must observe (binds runtime evidence to the static finding)."""

    sink_id: str                          # stable id the probe stamps on its records (from finding_id)
    file: str                             # POSIX path relative to the project root
    line: int
    call: str                             # dotted name as written ("subprocess.run")
    end_line: Optional[int] = None
    argument_index: Optional[int] = None
    argument_keyword: Optional[str] = None
    function: Optional[str] = None
    col: Optional[int] = None             # start column of the call expression (ast col_offset, UTF-8 bytes)
    end_col: Optional[int] = None         # end column (ast end_col_offset, UTF-8 bytes)
    observe_result: bool = False          # the probe also records the tokens the call's return value carries

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SinkTarget":
        return cls(
            sink_id=str(data.get("sink_id", "")),
            file=str(data.get("file", "")),
            line=int(data.get("line") or 0),
            call=str(data.get("call", "")),
            end_line=data.get("end_line"),
            argument_index=data.get("argument_index"),
            argument_keyword=data.get("argument_keyword"),
            function=data.get("function"),
            col=data.get("col"),
            end_col=data.get("end_col"),
            observe_result=bool(data.get("observe_result", False)),
        )


@dataclass
class OracleSpec:
    kind: str                             # one of ORACLE_KINDS
    params: Dict[str, Any] = field(default_factory=dict)  # fresh per-run canaries/tokens live here

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OracleSpec":
        return cls(kind=str(data.get("kind", "")), params=dict(data.get("params") or {}))


@dataclass
class ControlSpec:
    """A control request.  ``negative`` must NOT produce the effect (benign value in the same slot);
    ``legitimate`` is normal use that must keep working (also after a fix)."""

    name: str
    kind: str                             # "negative" | "legitimate"
    request: RequestSpec = field(default_factory=RequestSpec)
    expect_status: Optional[List[int]] = None   # acceptable statuses for legitimate controls (default 2xx/3xx)
    #: the response itself (not only its status) must survive a fix: a legitimate control that replays the app's
    #: own documented usage of the input (``verify.presentation.documented_examples``)
    compare_response: bool = False
    #: ``False``: the control shows how the original app behaves but a correct fix may change its answer (the SSRF
    #: control's destination is the sandbox's internal oracle, the only one reachable offline, which a destination
    #: policy rightly refuses); the fix proof records it without requiring it to be preserved
    preserve: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ControlSpec":
        return cls(
            name=str(data.get("name", "")),
            kind=str(data.get("kind", "negative")),
            request=RequestSpec.from_dict(data.get("request") or {}),
            expect_status=data.get("expect_status"),
            compare_response=bool(data.get("compare_response", False)),
            preserve=bool(data.get("preserve", True)),
        )


@dataclass
class ExploitPlan:
    """A deterministic, replayable exploit plan.  Recipes choose and parameterise ``operators`` but
    payloads/canaries are generated fresh for every run by the family verifier."""

    plan_id: str
    finding_id: str
    family: str
    verifier: str
    framework: str
    sink: SinkTarget
    request: RequestSpec                              # the malicious request
    controls: List[ControlSpec] = field(default_factory=list)
    oracle: OracleSpec = field(default_factory=lambda: OracleSpec(kind=""))
    setup: List[RequestSpec] = field(default_factory=list)   # executed first (e.g. store payload, log in)
    operators: List[str] = field(default_factory=list)       # exploit operators applied (recipe-selectable)
    recipes: List[str] = field(default_factory=list)         # recipe ids consulted (attribution)
    shape: Dict[str, str] = field(default_factory=dict)      # applicability facts (entry_shape, flow_shape, ...)
    #: credentials the requests carry from a session the setup minted (``{"headers": [...], "cookies": [...]}``): a
    #: replay in another sandbox mints its own, so these recorded values are dropped before its setup runs
    session: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ExploitPlan":
        return cls(
            plan_id=str(data.get("plan_id", "")),
            finding_id=str(data.get("finding_id", "")),
            family=str(data.get("family", "")),
            verifier=str(data.get("verifier", "")),
            framework=str(data.get("framework", "")),
            sink=SinkTarget.from_dict(data.get("sink") or {}),
            request=RequestSpec.from_dict(data.get("request") or {}),
            controls=[ControlSpec.from_dict(c) for c in (data.get("controls") or [])],
            oracle=OracleSpec.from_dict(data.get("oracle") or {}),
            setup=[RequestSpec.from_dict(r) for r in (data.get("setup") or [])],
            operators=[str(o) for o in (data.get("operators") or [])],
            recipes=[str(r) for r in (data.get("recipes") or [])],
            shape={str(k): str(v) for k, v in (data.get("shape") or {}).items()},
            session={str(k): [str(x) for x in (v or [])] for k, v in (data.get("session") or {}).items()},
        )


# --------------------------------------------------------------------------------------------
# Result models
# --------------------------------------------------------------------------------------------

@dataclass
class ProbeObservation:
    """One record emitted by the injected probe at the planned call site."""

    sink_id: str
    file: str
    line: int
    call: str
    matched_planned_sink: bool = False    # file+line(+span)+call agree with the SinkTarget
    carries_canary: bool = False          # the dangerous argument contains this run's canary/payload
    argument_index: Optional[int] = None
    argument_digest: Optional[str] = None # sha256 of the repr of the dangerous argument (never raw data)
    ts: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProbeObservation":
        return cls(
            sink_id=str(data.get("sink_id", "")),
            file=str(data.get("file", "")),
            line=int(data.get("line") or 0),
            call=str(data.get("call", "")),
            matched_planned_sink=bool(data.get("matched_planned_sink", False)),
            carries_canary=bool(data.get("carries_canary", False)),
            argument_index=data.get("argument_index"),
            argument_digest=data.get("argument_digest"),
            ts=data.get("ts"),
        )


@dataclass
class OracleEvidence:
    kind: str
    observed: bool
    detail: str = ""
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OracleEvidence":
        return cls(
            kind=str(data.get("kind", "")),
            observed=bool(data.get("observed", False)),
            detail=str(data.get("detail", "")),
            data=dict(data.get("data") or {}),
        )


@dataclass
class ControlResult:
    name: str
    kind: str                             # "negative" | "legitimate"
    passed: bool                          # negative: no effect; legitimate: behaved normally
    effect_observed: bool = False
    status: Optional[int] = None
    detail: str = ""
    #: legitimate controls: ``status|content-type|digest of the normalised body`` - what the fix proof compares
    #: before/after a patch so a fix that hard-codes or breaks the response cannot pass as "controls preserved"
    fingerprint: Optional[str] = None
    #: legitimate controls of a command sink: the program and arguments the request asked the system to run, and
    #: the program the answer says is not installed (the fix proof's evidence when the environment lacks it)
    exec_call: Optional[List[str]] = None
    missing_program: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ControlResult":
        return cls(
            name=str(data.get("name", "")),
            kind=str(data.get("kind", "negative")),
            passed=bool(data.get("passed", False)),
            effect_observed=bool(data.get("effect_observed", False)),
            status=data.get("status"),
            detail=str(data.get("detail", "")),
            fingerprint=(str(data["fingerprint"]) if data.get("fingerprint") else None),
            exec_call=([str(a) for a in data["exec_call"]] if isinstance(data.get("exec_call"), list) else None),
            missing_program=(str(data["missing_program"]) if data.get("missing_program") else None),
        )


#: ``VerificationEngine.replay(..., variants=ALL_VARIANTS)``: replay every bypass variant the family derives.
ALL_VARIANTS = ("*",)


@dataclass
class VariantResult:
    """One bypass variant of a verified exploit replayed on one tree (the fix proof): the same attack with its request
    value written another way its family knows (``FamilyVerifier.bypass_variants``), judged by the same oracle.  It
    never carries the value itself: ``label`` says how the value is written, without the sandbox's hosts, paths or
    tokens, so a fix cannot be fitted to one name."""

    variant_id: str                       # stable across replays: "absolute-path", "protocol-relative", ...
    label: str = ""                       # how the value is written, in words
    advice: str = ""                      # what a fix that stops every spelling does
    #: the oracle's raw verdict (sink binding waived): what a patched tree is judged by
    effect_observed: bool = False
    bound_effect: bool = False            # the effect bound to the planned sink
    sink_observed: bool = False
    error: Optional[str] = None           # the variant could not be checked on this tree (no answer, not prepared)

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VariantResult":
        return cls(
            variant_id=str(data.get("variant_id", "")),
            label=str(data.get("label", "")),
            advice=str(data.get("advice", "")),
            effect_observed=bool(data.get("effect_observed", False)),
            bound_effect=bool(data.get("bound_effect", False)),
            sink_observed=bool(data.get("sink_observed", False)),
            error=(str(data["error"]) if data.get("error") else None),
        )


@dataclass
class AttemptRecord:
    """One exploit attempt (a plan variant) - recorded for time-to-proof and recipe attribution."""

    strategy: str                         # e.g. "native:query", "recipe:<id>:json-body"
    status: Optional[int] = None
    effect_observed: bool = False
    sink_observed: bool = False
    duration_s: float = 0.0
    error: Optional[str] = None
    recipe_id: Optional[str] = None
    # diagnostics of an attempt that did not prove the finding (what to improve next)
    request: str = ""                     # "POST /api/items (json)": method, path and where the value went
    carries_canary: bool = False          # the planned sink was reached WITH this run's payload
    detail: str = ""                      # the oracle's verdict ("rows 0 vs baseline 0")
    authenticated: bool = False           # the request carried the sandbox's signed-in session
    body_excerpt: str = ""                # first characters of an error response (4xx/5xx), why it was refused
    answer: str = ""                      # first characters of any response (a refusal answered with 200, as a
                                          # JSON-RPC route gives it), what the AI lanes are told the app said
    suggestion: Optional[int] = None      # the AI suggestion whose shape it sent (its index in the lanes' list)
    stdout: str = ""                      # bounded HTTP transcript of this request (winning attempt -> PoC)
    stderr: str = ""                      # transport error when no response was received
    exit_code: Optional[int] = None        # curl-compatible: an HTTP response is 0, transport failure is nonzero

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    def diagnostic(self) -> Dict[str, Any]:
        """The compact form the report carries for a finding that was not verified."""
        out: Dict[str, Any] = {"strategy": self.strategy, "request": self.request, "status": self.status,
                               "sink_reached": self.sink_observed, "canary_at_sink": self.carries_canary,
                               "effect": self.effect_observed}
        for key in ("detail", "error", "body_excerpt"):
            value = getattr(self, key)
            if value:
                out[key] = value
        if self.answer and self.answer != self.body_excerpt:
            out["answer"] = self.answer           # what the app said (a refusal answered with 200)
        if self.suggestion is not None:
            out["suggestion"] = self.suggestion
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttemptRecord":
        return cls(
            strategy=str(data.get("strategy", "")),
            status=data.get("status"),
            effect_observed=bool(data.get("effect_observed", False)),
            sink_observed=bool(data.get("sink_observed", False)),
            authenticated=bool(data.get("authenticated", False)),
            duration_s=float(data.get("duration_s", 0.0)),
            error=data.get("error"),
            recipe_id=data.get("recipe_id"),
            request=str(data.get("request") or ""),
            carries_canary=bool(data.get("carries_canary", False)),
            detail=str(data.get("detail") or ""),
            body_excerpt=str(data.get("body_excerpt") or ""),
            answer=str(data.get("answer") or ""),
            suggestion=(int(data["suggestion"]) if data.get("suggestion") is not None else None),
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            exit_code=(int(data["exit_code"]) if data.get("exit_code") is not None else None),
        )


@dataclass
class Reproduction:
    requests: List[RequestSpec] = field(default_factory=list)   # setup + malicious (+ controls)
    curl: List[str] = field(default_factory=list)
    environment: Dict[str, str] = field(default_factory=dict)   # runtime, python, image, framework, ...
    stdout: str = ""                                           # bounded output of the malicious request
    stderr: str = ""
    exit_code: Optional[int] = None
    target: str = ""                                           # the application's base URL the ``curl`` name

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Reproduction":
        return cls(
            requests=[RequestSpec.from_dict(r) for r in (data.get("requests") or [])],
            curl=[str(c) for c in (data.get("curl") or [])],
            environment={str(k): str(v) for k, v in (data.get("environment") or {}).items()},
            stdout=str(data.get("stdout") or ""),
            stderr=str(data.get("stderr") or ""),
            exit_code=(int(data["exit_code"]) if data.get("exit_code") is not None else None),
            target=str(data.get("target") or ""),
        )


@dataclass
class RecipeAttribution:
    id: str
    kind: str                             # "detection" | "exploit" | "fix"
    maturity: str = "guidance"
    role: str = "accelerated"             # accelerated | enabled | fallback | rejected

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RecipeAttribution":
        return cls(
            id=str(data.get("id", "")),
            kind=str(data.get("kind", "")),
            maturity=str(data.get("maturity", "guidance")),
            role=str(data.get("role", "accelerated")),
        )


def _redact_path(value: Any, needle: str, placeholder: str) -> Any:
    """``value`` (JSON-like) with every occurrence of ``needle`` replaced (report serialisation only)."""
    if isinstance(value, str):
        return value.replace(needle, placeholder)
    if isinstance(value, list):
        return [_redact_path(v, needle, placeholder) for v in value]
    if isinstance(value, dict):
        return {k: _redact_path(v, needle, placeholder) for k, v in value.items()}
    return value


#: Attempts listed in the report of a finding that was not verified.
MAX_REPORTED_ATTEMPTS = 12


@dataclass
class VerificationResult:
    finding_id: str
    outcome: str = "not-attempted"        # one of OUTCOMES
    reason: str = ""
    verifier: Optional[str] = None
    framework: Optional[str] = None
    runtime: Optional[str] = None         # "docker" | "local"
    plan: Optional[ExploitPlan] = None
    attempts: List[AttemptRecord] = field(default_factory=list)
    controls: List[ControlResult] = field(default_factory=list)
    sink_observation: Optional[ProbeObservation] = None
    oracle: Optional[OracleEvidence] = None
    reproduction: Optional[Reproduction] = None
    recipes: List[RecipeAttribution] = field(default_factory=list)
    #: build_s, start_s, exploit_s, total_s, and what the exploit clock saw (``verify.budget``): signal_s, extended_s,
    #: cut_s, in seconds after the app was ready
    timing: Dict[str, float] = field(default_factory=dict)
    ai: Dict[str, Any] = field(default_factory=dict)          # AI exploit lanes asked (models, hints, notes)
    #: how the proof reads for a person (``verify.presentation``): the payload in words, the observed effect, the
    #: negative control, a harmless demonstration and the app's documented usage; never part of the verdict
    presentation: Dict[str, Any] = field(default_factory=dict)

    # -- invariants -------------------------------------------------------------------------
    def proof_errors(self) -> List[str]:
        """Reasons why ``outcome == 'verified'`` is NOT justified; empty when the proof is complete."""
        errs: List[str] = []
        if self.plan is None:
            errs.append("no exploit plan recorded")
        if self.oracle is None or not self.oracle.observed:
            errs.append("expected effect was not observed by the oracle")
        elif self.oracle.kind in WEAK_ORACLE_KINDS or not self.oracle.kind:
            errs.append("oracle kind %r is not causal proof" % (self.oracle.kind,))
        distinctive_system = self.oracle is not None and self.oracle.kind == "distinctive-system"
        so = self.sink_observation
        if so is None:
            errs.append("planned sink was not observed")
        else:
            if not so.matched_planned_sink:
                errs.append("observed call does not match the planned file/line/sink")
            if not so.carries_canary and not distinctive_system and not (
                    self.oracle is not None and self.oracle.kind == "archive-escape"):
                errs.append("sink argument does not carry this run's canary")
        negative_controls = [c for c in self.controls if c.kind == "negative"]
        if not negative_controls:
            errs.append("no negative control")
        if distinctive_system and len(negative_controls) < 2:
            errs.append("distinctive system-file proof needs two negative controls")
        for c in self.controls:
            if not c.passed and not _uninformative_legitimate(c):
                errs.append("control %r failed" % (c.name,))
            if c.kind == "negative" and c.effect_observed:
                errs.append("negative control %r produced the effect" % (c.name,))
        if self.reproduction is None or not self.reproduction.requests:
            errs.append("no reproduction evidence")
        return errs

    def is_verified(self) -> bool:
        return self.outcome == "verified" and not self.proof_errors()

    # -- (de)serialisation ------------------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VerificationResult":
        return cls(
            finding_id=str(data.get("finding_id", "")),
            outcome=str(data.get("outcome", "not-attempted")),
            reason=str(data.get("reason", "")),
            verifier=data.get("verifier"),
            framework=data.get("framework"),
            runtime=data.get("runtime"),
            plan=ExploitPlan.from_dict(data["plan"]) if data.get("plan") else None,
            attempts=[AttemptRecord.from_dict(a) for a in (data.get("attempts") or [])],
            controls=[ControlResult.from_dict(c) for c in (data.get("controls") or [])],
            sink_observation=(ProbeObservation.from_dict(data["sink_observation"])
                              if data.get("sink_observation") else None),
            oracle=OracleEvidence.from_dict(data["oracle"]) if data.get("oracle") else None,
            reproduction=Reproduction.from_dict(data["reproduction"]) if data.get("reproduction") else None,
            recipes=[RecipeAttribution.from_dict(r) for r in (data.get("recipes") or [])],
            timing={str(k): float(v) for k, v in (data.get("timing") or {}).items()},
            ai=dict(data.get("ai") or {}),
            presentation=dict(data.get("presentation") or {}),
        )

    def _oracle_netlocs(self) -> List[str]:
        """The private addresses the oracle had in this proof (``oracle:9000``, or the callback host it answered
        under): a published proof names ``CALLBACK_HOST`` instead."""
        params = self.plan.oracle.params if self.plan is not None else {}
        out: List[str] = []
        for key in ("oracle_url", "callback"):
            value = str(params.get(key) or "")
            if "://" in value:
                out.append(urlsplit(value).netloc)
        if params.get("target_netloc"):
            out.append(str(params["target_netloc"]))
        return [n for n in dict.fromkeys(out) if n]

    def to_report_fields(self, base_url: str = "http://127.0.0.1:8000") -> Dict[str, Any]:
        """JSON v2 per-finding fields the report contract's findings carry to Satori: ``exploitation``
        (outcome/how/reason/tried + rich proof) and, when verified, ``poc`` (reproduction command +
        bounded evidence)."""
        errors = self.proof_errors() if self.outcome == "verified" else []
        outcome = self.outcome if not errors else "inconclusive"
        exploitation: Dict[str, Any] = {
            "outcome": outcome,
            "tried": len(self.attempts),
        }
        if outcome == "verified":
            so, orc = self.sink_observation, self.oracle
            tokens = list(self.plan.oracle.params.get("tokens") or []) if self.plan is not None else []
            if orc is not None and orc.kind == "http-callback" and tokens and so is not None:
                exploitation["how"] = (
                    "the isolated marker service received CANARY `%s`; the same request executed the planned sink "
                    "`%s:%s` (`%s`), observed by a controller-injected runtime marker; negative controls clean"
                    % (tokens[0], so.file, so.line, so.call)
                )
            else:
                exploitation["how"] = "%s oracle observed the effect at %s:%s (%s); negative controls clean" % (
                    orc.kind if orc else "?", so.file if so else "?", so.line if so else "?", so.call if so else "?")
            if self.plan is not None and self.plan.oracle.params.get("mode") == "import-name":
                # name-based importers: the interpreter tried to import an attacker-chosen NAME; no attacker
                # code ran, so say exactly that instead of implying arbitrary code execution
                exploitation["how"] += "; attempt proof only (an attacker-chosen module name was imported, no attacker-supplied code ran)"
                exploitation["qualifier"] = "attempt-proof"
        else:
            exploitation["reason"] = self.reason if not errors else "; ".join(errors)
        for key in ("verifier", "framework", "runtime"):
            value = getattr(self, key)
            if value:
                exploitation[key] = value
        if outcome == "verified" and any(a.authenticated and a.effect_observed for a in self.attempts):
            exploitation["authenticated"] = True     # the exploit needed the sandbox's signed-in ordinary user
        if self.plan is not None:
            exploitation["plan"] = {
                "plan_id": self.plan.plan_id,
                "method": self.plan.request.method,
                "path": self.plan.request.path,
                "encoding": self.plan.request.encoding,
                "operators": list(self.plan.operators),
                "oracle": self.plan.oracle.kind,
            }
            if self.plan.request.route:
                exploitation["plan"]["route"] = self.plan.request.route
            mcp = {key[4:]: value for key, value in self.plan.shape.items()
                   if key in ("mcp_server", "mcp_tool", "mcp_transport")}
            call = self.plan.request.json if isinstance(self.plan.request.json, dict) else {}
            if mcp and "tool" not in mcp and call.get("method") == "tools/call":
                # the low-level server's call_tool handler serves every tool: the one the exploit called
                name = (call.get("params") or {}).get("name") if isinstance(call.get("params"), dict) else None
                if isinstance(name, str) and name:
                    mcp["tool"] = name
            if mcp:
                # the MCP tool the exploit called and how the sandbox reached its server (``stdio``: only the client
                # that starts it can, which the CVSS rating reads as a local attack vector)
                exploitation["mcp"] = mcp
            if self.plan.oracle.kind == "protected-field-differential":
                # the Odoo search the exploit made: the vulnerable model and its many2one, the comodel and its protected
                # field, the model the attacker counted through (the hop) and the record the canary was stored on
                params = self.plan.oracle.params
                hop = params.get("hop") if isinstance(params.get("hop"), dict) else {}
                odoo = {"model": params.get("model"), "field": params.get("field"), "comodel": params.get("comodel"),
                        "protected_field": params.get("protected"),
                        "hop": "%s.%s" % (hop.get("model"), hop.get("field")) if hop else None,
                        "record": params.get("record")}
                exploitation["odoo"] = {k: v for k, v in odoo.items() if v not in (None, "")}
        if self.controls:
            exploitation["controls"] = [c.to_dict() for c in self.controls]
        if self.sink_observation is not None or self.oracle is not None:
            exploitation["evidence"] = {
                "sink": self.sink_observation.to_dict() if self.sink_observation else None,
                "oracle": self.oracle.to_dict() if self.oracle else None,
            }
        if self.recipes:
            exploitation["recipes"] = [r.to_dict() for r in self.recipes]
        if self.timing:
            exploitation["timing"] = dict(self.timing)
        if self.ai:
            exploitation["ai"] = dict(self.ai)
        if outcome != "verified" and self.attempts:
            # why each attempt did not prove the finding: status, whether the sink was reached (with the payload),
            # the oracle's verdict and the start of an error response - what the next improvement needs
            exploitation["attempts"] = [a.diagnostic() for a in self.attempts[:MAX_REPORTED_ATTEMPTS]]
        out: Dict[str, Any] = {"exploitation": to_plain(exploitation)}
        canary_dir = str(self.plan.oracle.params.get("canary_dir") or "") if self.plan is not None else ""
        if outcome == "verified" and self.reproduction is not None:
            from pyspector.verify.presentation import (
                HTTP_SECTION, TRANSCRIPT_LIMIT, demonstration_block, effect_block, id_output, markers_for,
                oracle_log_line, public_fields, transcript_excerpt)

            curls = self.reproduction.curl or [r.curl(base_url) for r in self.reproduction.requests]
            evidence = str(exploitation.get("how") or "")
            oracle_kind = self.oracle.kind if self.oracle is not None else ""
            shown = self.presentation or {}
            # an out-of-band effect (a canary file, an oracle request) leads the output, then the HTTP exchange
            effect = effect_block(shown, oracle_kind)
            if oracle_kind == "http-callback":
                evidence += ("; the effect is out of band: the output below starts with the request the isolated "
                             "oracle received" if effect else
                             "; the effect is out of band, so it may not appear in the HTTP output below")
            elif oracle_kind == "canary-file":
                evidence += ("; the filesystem effect is out of band: the output below starts with the canary file "
                             "the exploited process wrote; with the clean negative control it is the proof" if effect
                             else "; the filesystem effect is out of band and may not appear in the HTTP output "
                             "below; the fresh canary file and clean negative control are the proof")
            elif oracle_kind == "browser-xss":
                evidence += ("; script execution is observed in the isolated browser and may not be visible in "
                             "the raw HTTP output below")
            elif oracle_kind == "log-stream":
                evidence += ("; the forged record is observed in the isolated application log and may not be "
                             "visible in the HTTP output below")
            elif oracle_kind == "distinctive-system":
                target = str((self.oracle.data or {}).get("target") or "the requested system file")
                evidence += "; the HTTP output below contains data read from %s" % target
            elif oracle_kind == "credentialed-cors":
                evidence += ("; the grant is in the response headers below (Access-Control-Allow-Origin naming the "
                             "request's foreign origin and Access-Control-Allow-Credentials: true)")
            elif oracle_kind == "served-upload":
                served = (self.oracle.data or {}).get("served") or {}
                evidence += ("; the upload is served back at %s from the application's own origin and its script "
                             "runs in the isolated browser, which may not be visible in the upload's HTTP output "
                             "below" % (served.get("path") or "a path of the application"))
            elif oracle_kind == "protected-field-differential":
                found = (self.oracle.data or {}) if self.oracle is not None else {}
                params = self.plan.oracle.params if self.plan is not None else {}
                evidence += ("; the count is the JSON-RPC answer below: %s record(s) for %s > %s where the "
                             "administrator stored %s, 0 above it (negative control), and the same user's own search "
                             "of %s.%s was refused with AccessError" % (
                                 found.get("count"), params.get("protected"), params.get("above"),
                                 params.get("canary"), params.get("comodel"), params.get("protected")))
            full = self.reproduction.stdout or ""
            # what a reader sees first: the out-of-band effect, else the harmless demonstration (``id``)
            lead = effect or demonstration_block(shown)
            limit = max(600, TRANSCRIPT_LIMIT - len(lead) - len(HTTP_SECTION) - 1)
            compact = transcript_excerpt(full, markers_for(self), limit=limit) if full else ""
            if lead:
                compact = lead + HTTP_SECTION + "\n" + compact
            summary: List[str] = []
            if shown.get("payload"):
                summary.append("Payload: %s." % str(shown["payload"]).rstrip("."))
            if shown.get("observed"):
                summary.append("Observed: %s" % shown["observed"])
            for entry in (shown.get("oracle_log") or [])[:1]:
                summary.append("Oracle log: %s" % oracle_log_line(entry))
            negative = shown.get("negative_control") or {}
            if negative.get("observed"):
                summary.append("Negative control (the same request with a benign value): %s" % negative["observed"])
            demo = shown.get("demonstration") or {}
            if demo.get("output"):
                uid = id_output(demo["output"]) or str(demo["output"]).strip()[:200]
                summary.append("Demonstration (%s): %s" % (demo.get("what") or "a follow-up request", uid))
            documented = shown.get("documented_usage") or {}
            if documented.get("value"):
                summary.append("Documented use: %r (%s) answers HTTP %s; a fix must keep that response unchanged"
                               % (documented["value"], documented.get("source"), documented.get("status")))
            poc: Dict[str, Any] = {
                "command": " && ".join(curls[:1]) if curls else None,
                "commands": curls,
                "evidence": evidence + ("\n" + "\n".join(summary) if summary else ""),
                "output_safety": "sink-bound-transcript",
                "environment": self.reproduction.environment or None,
                "stdout": compact or None,
                "stderr": self.reproduction.stderr or None,
                "exit_code": self.reproduction.exit_code,
            }
            if compact and compact != full:
                poc["stdout_full"] = full
            for key in ("payload", "observed", "negative_control", "demonstration", "documented_usage", "canary",
                        "oracle_log"):
                if shown.get(key):
                    poc[key] = shown[key]
            # published, the proof names neither the sandbox's oracle nor its application (CALLBACK_HOST,
            # TARGET_HOST); the public Satori callback that recorded the mirrored hit is named as it is
            netlocs = self._oracle_netlocs()
            poc = public_fields(to_plain(poc), self.reproduction.target or _app_base(curls, netlocs), netlocs)
            relayed = shown.get("public_callback") or {}
            if relayed.get("relayed"):
                # first: consumers keep only the start of the evidence (Satori, 500 characters)
                poc["evidence"] = "External reference: %s %s%s\n%s" % (
                    relayed.get("what") or "the hit was mirrored to", relayed.get("url"),
                    " (recorded by Satori)" if relayed.get("confirmed") else "", poc["evidence"])
                poc["public_callback"] = to_plain(relayed)
            out["poc"] = poc
        if canary_dir and canary_dir not in ("/", "/canary"):
            out = _redact_path(out, canary_dir, "<canary-dir>")   # a host temp path is private run evidence
        return out


_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?")


def _app_base(curls: Sequence[str], oracle_netlocs: Sequence[str]) -> str:
    """The application base URL a stored reproduction names (results saved before ``Reproduction.target``): the
    request URL is ``curl``'s last argument, so the last URL that is not the oracle's."""
    for command in list(curls)[:1]:
        found = [u for u in _URL_RE.findall(command) if urlsplit(u).netloc not in oracle_netlocs]
        if found:
            return found[-1]
    return ""


def _uninformative_legitimate(control: Any) -> bool:
    """A legitimate control the app refused as invalid input (a 4xx, no effect): the benign sample the verifier
    picked did not suit the route (``400 unsupported URL``), so it exercised no normal use and contradicts nothing.
    The negative control - the benign value in the exploited slot - is what proves the effect comes from the
    injection, and it is never excused; a 5xx or an effect in a legitimate control still fails the proof."""
    status = getattr(control, "status", None)
    return (getattr(control, "kind", "") == "legitimate" and not getattr(control, "effect_observed", False)
            and isinstance(status, int) and 400 <= status < 500)
