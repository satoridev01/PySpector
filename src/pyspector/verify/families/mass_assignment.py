"""Mass-assignment family verifier (verifier id ``mass_assignment``, family ``mass-assignment``).

Sink (rule ``MASS_ASSIGN001``): the request body unpacked wholesale into a model the project declares - the
constructor ``Model(**data)`` or Django's ``Model.objects.create(**data)`` - so the client decides which fields the
stored record gets.

What is proven
    The write the route is meant to receive - the fields it names itself and those the model requires - plus ONE field
    the model declares and the route does not expect, with a fresh value, is stored: the record read back through the
    application's own read routes (GET routes without a path parameter, or with one filled with the id the write
    answered) shows that field holding the value the request sent.  Only fields the model itself declares are sent
    (:mod:`pyspector.verify.model_fields`), never an invented name.  The field is one the model fills itself (its
    declaration gives a default: a role, a plan, a balance) or a flag (a boolean column): the client choosing it is
    what the route does not grant.

    * A text field carries a per-run token: a read-back showing exactly that value under the field's name is the proof
      (``stored-value``).
    * A flag or a number carries the value its default is not (``true`` for a default ``false``): the record is found
      by the per-run token of one of the route's own text fields, and a control write without the field must store
      something else (``state-differential``).

    The write's own response counts as a read-back only when it shows the record rather than the request: the object
    holding the field must also carry a value the request did not send (the id the record got).

Controls
    * ``negative``: the same write without the extra field, its own token in one of the route's text fields.  The
      read-back must not show the field holding the control's token (text), nor the exploit's value in the control's
      record (flag/number) - the oracle tells the stored field apart from the record's other values.
    * ``legitimate``: the route's own write with fresh values; must answer 2xx/3xx.

Invariants
    * Harmless: ordinary records of the application with throw-away values; nothing is deleted or overwritten.
    * The exploit is bound to the planned sink: the probe at the model call sees this run's token in its arguments
      (the field's own value, else the record's identity token).
    * Read-backs are GET requests carrying the session the write used, issued only once the sink was bound.

Python 3.9 compatible.
"""
from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pyspector.findings.model import FindingDescriptor
from pyspector.verify.families.base import EvalContext, EvalOutcome, FamilyVerifier, PlanContext, new_plan
from pyspector.verify.families.code import sink_bound
from pyspector.verify.model_fields import ModelField, ModelInfo, find_model, route_named_fields
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleEvidence, OracleSpec, RequestSpec, SinkTarget
from pyspector.verify.planning import sink_target_for

ORACLE_STORED = "stored-value"
ORACLE_DIFF = "state-differential"
#: Kinds of field a value can be chosen for, in the order they are tried (a text value proves itself).
KIND_ORDER = {"text": 0, "bool": 1, "int": 2, "float": 2}
_BODY_LOCATIONS = ("json", "form", "body")
_WRITE_VARIANTS = ("json", "form")
_PLACEHOLDER = "pyspector"
_MAX_LISTS = 4
_MAX_ITEMS = 2
_MAX_FIELDS = 3
_PATH_PARAM = re.compile(r"<(?:[^<>:]*:)?([A-Za-z_]\w*)>|\{([A-Za-z_]\w*)(?::[^{}]*)?\}")
_SKIP_READ = re.compile(r"health|static|favicon|log-?out|sign-?out|delete|remove|socket\.io", re.I)
_ID_KEYS = ("id", "pk", "uuid")
_TRUE_TEXT = ("true", "1", "yes", "on")
_FALSE_TEXT = ("false", "0", "no", "off")
_MAX_NODES = 5000


# --------------------------------------------------------------------------------------------
# which fields
# --------------------------------------------------------------------------------------------

def expected_fields(model: ModelInfo, named: Sequence[str], route: Any = None) -> List[str]:
    """The fields the route expects: those its handler names (and its framework declares for the body), then those
    the model cannot store a record without."""
    out: List[str] = []
    for name in named:
        if name not in out:
            out.append(name)
    for spec in (getattr(route, "params", None) or []):
        name = str(getattr(spec, "name", "") or "")
        if getattr(spec, "location", "") in _BODY_LOCATIONS and re.match(r"^[A-Za-z_]\w*$", name) and name not in out:
            out.append(name)
    for f in model.fields:
        if f.required and f.name not in out:
            out.append(f.name)
    return out


def extra_candidates(model: ModelInfo, expected: Sequence[str]) -> List[ModelField]:
    """Fields the model declares and the route does not expect, that the model fills itself (a declared default) or
    that are flags: text first (its value proves itself), then flags, then numbers; declaration order within a kind."""
    found = [f for f in model.fields
             if f.name not in expected and not f.primary_key and not f.foreign_key and f.kind in KIND_ORDER
             and (f.has_default or f.kind == "bool")]
    return sorted(found, key=lambda f: KIND_ORDER[f.kind])


def _token(ctx: PlanContext, label: str, field: Optional[ModelField]) -> Optional[str]:
    """A fresh token that fits ``field`` (``None`` when its declared length cannot hold one)."""
    limit = field.max_length if field is not None else None
    if limit is None or limit >= 19:
        return ctx.canary_factory.token(label).token
    if limit >= 11:
        return ctx.canary_factory.token(label, nbytes=4).token
    return None


def _text_value(ctx: PlanContext, label: str, field: Optional[ModelField]) -> Tuple[Optional[str], Optional[str]]:
    """``(value, token)`` for a text field: the token itself, as an address for an e-mail field."""
    token = _token(ctx, label, field)
    if token is None:
        return None, None
    if field is not None and field.email:
        address = "%s@example.invalid" % token
        if field.max_length is None or len(address) <= field.max_length:
            return address, token
    return token, token


def extra_value(field: ModelField, token: str) -> Any:
    """The value sent in the extra field: the token (text), else the value its default is not."""
    if field.kind == "text":
        return token
    if field.kind == "bool":
        return (not field.default) if isinstance(field.default, bool) else True
    number = 100000 + int(token[-6:], 16) % 800000
    if field.default == number:
        number += 1
    return number + 0.5 if field.kind == "float" else number


def route_payload(ctx: PlanContext, model: ModelInfo, expected: Sequence[str], label: str
                  ) -> Tuple[Optional[Dict[str, Any]], List[str], Optional[List[str]], str]:
    """``(payload, tokens, identity, problem)``: fresh values for the route's own fields, the tokens they carry, the
    ``[field, value]`` a record of this write is found by (its first text field holding a token) and, when no
    payload can be built, why."""
    payload: Dict[str, Any] = {}
    tokens: List[str] = []
    identity: Optional[List[str]] = None
    for name in expected:
        f = model.get(name)
        if f is None or f.kind == "text":
            value, token = _text_value(ctx, "%s%d" % (label, len(tokens)), f)
            if value is None:
                if f is not None and f.required:
                    return None, tokens, None, "the model's %s field (at most %s characters) cannot hold a token" % (
                        name, f.max_length)
                continue
            payload[name] = value
            tokens.append(str(token))
            if identity is None and f is not None:
                identity = [name, value]
        elif f.kind == "int":
            payload[name] = 1
        elif f.kind == "float":
            payload[name] = 1.5
        elif f.kind == "bool":
            payload[name] = False
        elif f.required:
            return None, tokens, None, ("the model requires %s, a %s field no request value can fill"
                                        % (name, "relation" if f.foreign_key else "non-scalar"))
    return payload, tokens, identity, ""


# --------------------------------------------------------------------------------------------
# the requests
# --------------------------------------------------------------------------------------------

def write_request(ctx: PlanContext, variant: str, payload: Dict[str, Any]) -> RequestSpec:
    """The route's write (method, path, session) carrying ``payload`` as its whole body."""
    req = RequestSpec.from_dict(ctx.request(_PLACEHOLDER, variant).to_dict())
    req.query = {k: v for k, v in req.query.items() if v != [_PLACEHOLDER]}
    req.files = None
    req.body = None
    if variant == "json":
        req.json, req.form, req.encoding = dict(payload), None, "json"
    else:
        req.json, req.form, req.encoding = None, {k: [str(v)] for k, v in payload.items()}, "form"
    return req


def _model_words(model: ModelInfo) -> List[str]:
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", model.name).lower()
    words = [model.name.lower(), snake, snake.replace("_", "-")]
    return list(dict.fromkeys(w for w in words + [w + "s" for w in words] if w))


def read_routes(ctx: PlanContext, model: ModelInfo) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The app's GET routes that may show the model's records: ``(lists, items)``.  A list route has no path
    parameter; an item route has one, filled with the id the write answered.  Routes that name the model come first,
    then those of the sink's file."""
    from pyspector.verify.recipes_runtime import benign_input_value

    words = _model_words(model)
    here = ctx.active_route
    sink_file = ctx.descriptor.sink.location.file or ctx.descriptor.file_path
    lists: List[Tuple[Tuple[int, int, int], Dict[str, Any]]] = []
    items: List[Tuple[Tuple[int, int, int], Dict[str, Any]]] = []
    for index, route in enumerate(ctx.app.routes):
        methods = [m.upper() for m in (route.methods or [])]
        path = route.path or ""
        if (methods and "GET" not in methods) or not path.startswith("/") or "(?P<" in path or _SKIP_READ.search(path):
            continue
        params = [m.group(1) or m.group(2) for m in _PATH_PARAM.finditer(path)]
        if len(params) > 1:
            continue
        query = {p.name: [benign_input_value(p)] for p in route.params if p.location == "query" and p.required}
        text = ("%s %s" % (path, route.handler or "")).lower()
        named = any(re.search(r"(?<![a-z])%s(?![a-z])" % re.escape(w), text) for w in words)
        same_file = bool(route.file and sink_file and route.file == sink_file)
        if not named and not same_file and route is not here:
            continue
        rank = (0 if named else 1, 0 if same_file else 1, index)
        entry = {"path": path, "query": query}
        if params:
            entry["param"] = params[0]
            items.append((rank, entry))
        else:
            lists.append((rank, entry))
    lists.sort(key=lambda t: t[0])
    items.sort(key=lambda t: t[0])

    def unique(found: List[Tuple[Any, Dict[str, Any]]], limit: int) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for _rank, entry in found:
            if entry not in out:
                out.append(entry)
            if len(out) >= limit:
                break
        return out

    return unique(lists, _MAX_LISTS), unique(items, _MAX_ITEMS)


# --------------------------------------------------------------------------------------------
# reading records back
# --------------------------------------------------------------------------------------------

def same_value(got: Any, want: Any) -> bool:
    """Whether a stored value ``got`` (as a JSON document or a text rendering shows it) is the value sent."""
    if isinstance(want, bool):
        if isinstance(got, bool):
            return got is want
        if isinstance(got, (int, float)):
            return float(got) == float(want)
        if isinstance(got, str):
            return got.strip().lower() in (_TRUE_TEXT if want else _FALSE_TEXT)
        return False
    if isinstance(want, (int, float)):
        if isinstance(got, bool) or got is None:
            return False
        try:
            return float(got) == float(want)
        except (TypeError, ValueError):
            return False
    return isinstance(got, str) and got == want


def records_in(document: Any) -> List[Dict[str, Any]]:
    """Every JSON object of ``document`` (records may be nested under ``data``, ``items``, ``results``...)."""
    out: List[Dict[str, Any]] = []
    stack = [document]
    seen = 0
    while stack and seen < _MAX_NODES:
        node = stack.pop()
        seen += 1
        if isinstance(node, dict):
            out.append(node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return out


def _json(text: str) -> Any:
    stripped = (text or "").strip()
    if stripped[:1] not in ("{", "["):
        return None
    try:
        return json.loads(stripped)
    except ValueError:
        return None


def _key_text(text: str, name: str, value: Any) -> bool:
    """``name`` shown with ``value`` in a non-JSON rendering (``name: value``, ``name=value``, ``'name': 'value'``)."""
    shown = value if isinstance(value, str) else json.dumps(value)
    pattern = r"(?<![A-Za-z0-9_])[\"']?%s[\"']?\s*[:=]\s*[\"']?%s(?![A-Za-z0-9_])" % (re.escape(name), re.escape(shown))
    return re.search(pattern, text or "") is not None


def _shows_record(record: Dict[str, Any], sent: Dict[str, Any]) -> bool:
    """The object holds a value under a key the request did not send (the record's id): it shows the record, not an
    echo of the request."""
    return any(key not in sent and not isinstance(value, (dict, list)) and value not in (None, "")
               for key, value in record.items())


def _record_id(document: Any, response: Any) -> Optional[str]:
    """The id the write answered: an ``id``-like key of the object it returned, else its ``Location`` header."""
    for record in records_in(document) if document is not None else []:
        for key in _ID_KEYS:
            value = record.get(key)
            if isinstance(value, (int, str)) and not isinstance(value, bool) and str(value).strip():
                return str(value)
    location = ""
    try:
        location = str(response.header("location") or "")
    except Exception:  # noqa: BLE001 - a response without headers has no location
        location = ""
    match = re.search(r"/([A-Za-z0-9_-]+)/?(?:[?#].*)?$", location)
    return match.group(1) if match else None


# --------------------------------------------------------------------------------------------
# the verifier
# --------------------------------------------------------------------------------------------

class MassAssignmentVerifier(FamilyVerifier):
    id = "mass_assignment"
    families = ("mass-assignment",)
    oracle_kinds = (ORACLE_STORED, ORACLE_DIFF)

    def sink_targets(self, descriptor: FindingDescriptor) -> List[SinkTarget]:
        # the whole mapping is unpacked into the call: every argument carries the request's values
        return [dataclasses.replace(sink_target_for(descriptor), argument_index=None, argument_keyword=None)]

    def static_refusal(self, descriptor: FindingDescriptor, project_root: Path) -> Optional[str]:
        model = find_model(project_root, descriptor)
        if model is None:
            return "the model the request body is written into (%s) could not be read from the source" % (
                descriptor.sink.call or "?")
        expected = expected_fields(model, route_named_fields(project_root, descriptor))
        if not extra_candidates(model, expected):
            return ("the model %s declares no field beyond those the route expects that it fills itself or that is a "
                    "flag (fields: %s)" % (model.name, ", ".join(model.names) or "none"))
        return None

    # -- planning ---------------------------------------------------------------------------
    def build_plans(self, ctx: PlanContext) -> List[ExploitPlan]:
        model = find_model(ctx.project_root, ctx.descriptor)
        if model is None:
            ctx.notes.append("the model the request body is written into could not be read from the source")
            return []
        named = route_named_fields(ctx.project_root, ctx.descriptor)
        expected = expected_fields(model, named, ctx.active_route)
        candidates = extra_candidates(model, expected)[:_MAX_FIELDS]
        if not candidates:
            ctx.notes.append("the model %s declares no field beyond those the route expects" % model.name)
            return []
        lists, items = read_routes(ctx, model)
        variants = [v for v in ctx.variants() if v in _WRITE_VARIANTS]
        if not variants:
            encoding = ctx.descriptor.request_encoding
            variants = [encoding] if encoding in _WRITE_VARIANTS else ["json"]
        plans: List[ExploitPlan] = []
        for field in candidates:
            for variant in variants:
                if len(plans) >= ctx.limit:
                    return plans
                plan = self._plan(ctx, model, expected, field, variant, lists, items)
                if plan is not None:
                    plans.append(plan)
        if not plans and not ctx.notes:
            ctx.notes.append("no write of the route can carry a field of %s" % model.name)
        return plans

    def _plan(self, ctx: PlanContext, model: ModelInfo, expected: Sequence[str], field: ModelField, variant: str,
              lists: List[Dict[str, Any]], items: List[Dict[str, Any]]) -> Optional[ExploitPlan]:
        attack, attack_tokens, identity, problem = route_payload(ctx, model, expected, "mas")
        negative, negative_tokens, negative_identity, _ = route_payload(ctx, model, expected, "mac")
        legit, legit_tokens, _legit_identity, _ = route_payload(ctx, model, expected, "mal")
        if attack is None or negative is None or legit is None:
            ctx.notes.append(problem or "the route's own fields cannot be filled")
            return None
        if field.kind != "text" and identity is None:
            ctx.notes.append("field %s is a %s and no text field of the route tells its record apart" % (
                field.name, field.kind))
            return None
        if variant == "form" and (field.kind != "text" or any(not isinstance(v, str) for v in attack.values())):
            ctx.notes.append("a form body carries text only: field %s (%s) is sent as JSON" % (field.name, field.kind))
            return None
        token = _token(ctx, "maf", field) if field.kind == "text" else ctx.canary_factory.token("man").token
        if token is None:
            ctx.notes.append("field %s (at most %s characters) cannot hold a token" % (field.name, field.max_length))
            return None
        value = extra_value(field, token)
        attack[field.name] = value
        try:
            request = write_request(ctx, variant, attack)
            negative_request = write_request(ctx, variant, negative)
            legit_request = write_request(ctx, variant, legit)
        except Exception as exc:  # the adapter cannot express this variant for the route
            ctx.notes.append("variant %r skipped: %s" % (variant, exc))
            return None
        binding = token if field.kind == "text" else attack_tokens[0] if attack_tokens else token
        tokens = [binding] + [t for t in [token] + attack_tokens + negative_tokens + legit_tokens if t != binding]
        params: Dict[str, Any] = {
            "tokens": tokens,
            "model": model.name,
            "field": field.name,
            "kind": field.kind,
            "value": value,
            "default": field.default,
            "identity": identity,
            "sent": attack,
            "route_fields": list(expected),
            "lists": lists,
            "items": items,
            "controls": {"negative": {"tokens": list(negative_tokens), "identity": negative_identity,
                                      "sent": negative}},
        }
        controls = [
            ControlSpec(name="negative", kind="negative", request=negative_request),
            ControlSpec(name="legitimate", kind="legitimate", request=legit_request),
        ]
        oracle = OracleSpec(kind=ORACLE_STORED if field.kind == "text" else ORACLE_DIFF, params=params)
        return new_plan(ctx, verifier=self, request=request, oracle=oracle, controls=controls,
                        shape={"payload": "extra-%s-field" % field.kind, "field": field.name, "model": model.name,
                               "label": "mass-assignment/%s" % field.kind})

    def explain(self, plan: ExploitPlan) -> Optional[str]:
        params = plan.oracle.params
        field, value = params.get("field"), params.get("value")
        expected = [str(e) for e in params.get("route_fields") or []]
        default = params.get("default")
        return ("the route's own write (%s) plus `%s`: %s, a field the model %s declares%s and the route does not "
                "expect" % (", ".join(expected) or "no field of its own", field, json.dumps(value), params.get("model"),
                            " (default %s)" % json.dumps(default) if default is not None else ""))

    # -- evaluation ---------------------------------------------------------------------------
    def _records(self, ctx: EvalContext, sent: Dict[str, Any], with_response: bool = True
                 ) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str], List[str]]:
        """``(records, texts, read)``: the objects the write's response (when it shows a record) and the read
        routes return, the non-JSON bodies read, and what was read."""
        records: List[Tuple[str, Dict[str, Any]]] = []
        texts: List[str] = []
        read: List[str] = []
        response = ctx.response if with_response else None
        document = _json(response.text()) if response is not None and response.ok else None
        params = ctx.plan.oracle.params
        requests: List[Tuple[str, RequestSpec]] = []
        for entry in params.get("lists") or []:
            requests.append((str(entry["path"]), self._read_request(ctx, str(entry["path"]), entry.get("query"))))
        record_id = _record_id(document, response) if response is not None else None
        if record_id:
            for entry in params.get("items") or []:
                path = _PATH_PARAM.sub(lambda m: record_id if (m.group(1) or m.group(2)) == entry.get("param")
                                       else m.group(0), str(entry["path"]))
                requests.append((path, self._read_request(ctx, path, entry.get("query"))))
        for label, spec in requests:
            try:
                answer = ctx.run.request(spec)
            except Exception:  # noqa: BLE001 - an unreadable route shows nothing
                continue
            if not (answer.ok and 200 <= answer.status < 300):
                continue
            read.append(label)
            text = answer.text()
            body = _json(text)
            if body is None:
                texts.append(text)
                continue
            records.extend((label, r) for r in records_in(body))
        # the write's own response last: a separate read of the stored record is the stronger evidence
        if document is not None:
            records.extend(("the write's response", r) for r in records_in(document) if _shows_record(r, sent))
        return records, texts, read

    @staticmethod
    def _read_request(ctx: EvalContext, path: str, query: Any) -> RequestSpec:
        """A GET of ``path`` carrying the session (cookies, credentials, Host) the write was sent with."""
        sent = ctx.control.request if ctx.control is not None else ctx.plan.request
        carried = {h.lower() for h in (ctx.plan.session or {}).get("headers") or []} | {"host", "authorization"}
        headers = {k: v for k, v in sent.headers.items() if k.lower() in carried}
        return RequestSpec(method="GET", path=path, query=dict(query or {}), headers=headers,
                           cookies=dict(sent.cookies or {}), encoding="query", timeout_s=10.0)

    def precheck(self, ctx: EvalContext) -> Optional[str]:
        params = ctx.params
        if ctx.control is not None or params.get("kind") != "text":
            return None
        records, texts, _read = self._records(ctx, {}, with_response=False)
        field, value = str(params.get("field")), params.get("value")
        if any(same_value(r.get(field), value) for _l, r in records) or any(_key_text(t, field, value) for t in texts):
            return "field %s already holds %r before this attempt" % (field, value)
        return None

    def evaluate(self, ctx: EvalContext) -> EvalOutcome:
        top = ctx.params
        field, kind, value = str(top.get("field")), str(top.get("kind")), top.get("value")
        oracle = ORACLE_STORED if kind == "text" else ORACLE_DIFF
        if ctx.control is not None:
            return self._evaluate_control(ctx, field, kind, value, oracle)
        bound, why = sink_bound(ctx)
        if not bound:
            return EvalOutcome(False, OracleEvidence(kind=oracle, observed=False,
                                                     detail="not bound to the planned sink (%s)" % why), [why])
        records, texts, read = self._records(ctx, dict(top.get("sent") or {}))
        identity = top.get("identity") or None
        hit: Optional[str] = None
        for label, record in records:
            if not same_value(record.get(field), value):
                continue
            if kind != "text" and not (identity and same_value(record.get(identity[0]), identity[1])):
                continue
            hit = label
            break
        if hit is None and kind == "text":
            hit = next(("a read route" for t in texts if _key_text(t, field, value)), None)
        sources = ", ".join(read) or "no read route answered"
        if hit is None:
            return EvalOutcome(False, OracleEvidence(
                kind=oracle, observed=False, data={"read": read, "field": field},
                detail="no record shows %s holding %s (read: %s)" % (field, json.dumps(value), sources)))
        whose = "" if kind == "text" else " in the record of %s %s" % (identity[0], json.dumps(identity[1]))
        detail = ("%s showed the model %s's field %s holding %s%s, which the request sent and the route does not "
                  "expect" % (hit, top.get("model"), field, json.dumps(value), whose))
        return EvalOutcome(True, OracleEvidence(kind=oracle, observed=True, detail=detail,
                                                data={"field": field, "value": value, "model": top.get("model"),
                                                      "read": read, "source": hit}))

    def _evaluate_control(self, ctx: EvalContext, field: str, kind: str, value: Any, oracle: str) -> EvalOutcome:
        cp = ctx.control_params()
        records, texts, read = self._records(ctx, dict(cp.get("sent") or {}))
        tokens = [str(t) for t in cp.get("tokens") or []]
        if kind == "text":
            shown = [t for t in tokens if any(same_value(r.get(field), t) for _l, r in records)
                     or any(_key_text(x, field, t) for x in texts)]
            detail = ("field %s %s the control's own value (read: %s)"
                      % (field, "holds" if shown else "does not hold", ", ".join(read) or "none"))
            return EvalOutcome(bool(shown), OracleEvidence(kind=oracle, observed=bool(shown), detail=detail))
        identity = cp.get("identity") or None
        mine = [r for _l, r in records if identity and same_value(r.get(identity[0]), identity[1])]
        if not mine:
            # the value the model gives the field by itself cannot be compared: the differential is not shown
            return EvalOutcome(True, OracleEvidence(
                kind=oracle, observed=True,
                detail="the write without %s left no record the read routes show (read: %s): what the model stores "
                       "by itself cannot be compared" % (field, ", ".join(read) or "none")))
        same = any(same_value(r.get(field), value) for r in mine)
        stored = [r.get(field) for r in mine]
        return EvalOutcome(same, OracleEvidence(
            kind=oracle, observed=same,
            detail="the write without %s stored %s" % (field, json.dumps(stored[0]) if stored else "nothing")))


VERIFIER = MassAssignmentVerifier()
