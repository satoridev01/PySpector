"""The ``upload`` family verifier: the pages it uploads (HTML then SVG, each running the oracle binding with the plan's
token), its controls (the same upload as an inert ``.txt``, an ordinary PNG), where it looks for the upload served back
(what the response names, then JSSpector's directories) and its oracle (served as a page from the application's own
origin and its script run in the browser).  Offline: a fake running app and ``FakeBrowser``."""
from __future__ import annotations

import base64
from typing import Dict, List, Tuple

import pytest

from pyspector.findings.model import ArgumentInfo, FindingDescriptor, InputSpec, Location, SinkInfo, SourceInfo
from pyspector.verify.adapters.base import AppModel, RouteSpec
from pyspector.verify.families.base import EvalContext, PlanContext
from pyspector.verify.families.upload import (
    PNG_1X1,
    SERVED_DIRS,
    UploadVerifier,
    candidate_paths,
    document,
    served_as_page,
    upload_paths_in,
)
from pyspector.verify.models import ControlSpec, ExploitPlan, OracleSpec, ProbeObservation, RequestSpec, SinkTarget
from pyspector.verify.oracle.browser import FakeBrowser, payload_call
from pyspector.verify.oracle.canary import CanaryFactory
from pyspector.verify.recipes_runtime import RequestRecipe
from pyspector.verify.sandbox.base import HttpResult, LaunchSpec


# --------------------------------------------------------------------------------------------
# documents, served types and where to look
# --------------------------------------------------------------------------------------------

def test_the_pages_only_call_the_oracle_binding_with_the_token():
    for extension in ("html", "svg"):
        page = document(extension, "pysabc")
        assert payload_call("pysabc") in page and "<script>" in page
        assert "fetch" not in page and "cookie" not in page and "location" not in page
    assert document("svg", "pysabc").startswith('<svg xmlns="http://www.w3.org/2000/svg">')
    assert PNG_1X1.startswith(b"\x89PNG\r\n\x1a\n") and PNG_1X1.endswith(b"IEND\xaeB`\x82")


@pytest.mark.parametrize("content_type, disposition, page", [
    ("text/html; charset=utf-8", "", True),
    ("image/svg+xml", "", True),
    ("application/xhtml+xml", "inline", True),
    ("", "", True),                                   # no type: the browser sniffs it
    ("text/plain", "", False),
    ("application/octet-stream", "", False),
    ("text/html", 'attachment; filename="x.html"', False),
])
def test_only_a_type_a_browser_runs_and_no_download_is_a_page(content_type, disposition, page):
    assert served_as_page(content_type, disposition) is page


def test_the_paths_the_upload_response_names_are_tried_whole_and_below_each_directory():
    name = "pysabc.html"
    assert upload_paths_in('{"url": "/static/uploads/pysabc.html"}', name) == [
        "/static/uploads/pysabc.html", "/uploads/pysabc.html", "/pysabc.html"]
    assert upload_paths_in("saved to public/uploads/pysabc.html", name) == [
        "/public/uploads/pysabc.html", "/uploads/pysabc.html", "/pysabc.html"]
    assert upload_paths_in('<a href="http://localhost:5000/files/pysabc.html">', name) == [
        "/files/pysabc.html", "/pysabc.html"]
    assert upload_paths_in('{"path": "../../pysabc.html"}', name) == []
    assert upload_paths_in("stored", name) == []


def test_after_the_named_paths_come_jsspectors_directories():
    paths = candidate_paths('{"url": "/media/pysabc.html"}', "pysabc.html")
    assert paths[0] == "/media/pysabc.html"
    assert paths[1:] == [p for p in ["/%spysabc.html" % d for d in SERVED_DIRS] if p != "/media/pysabc.html"]
    assert "/uploads/pysabc.html" in paths and "/static/uploads/pysabc.html" in paths


# --------------------------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------------------------

class UploadAdapter:
    def variants(self, app, route, descriptor):
        return ["multipart"]

    def build_request(self, app, route, descriptor, value, variant):
        return RequestSpec(method="POST", path=route.path, encoding="multipart", form={"title": ["sample"]},
                           files={"file": {"filename": "sample.txt", "content": value, "content_type": "text/plain"}})


def descriptor(kind: str = "http-file") -> FindingDescriptor:
    return FindingDescriptor(
        finding_id="pys1-" + "u" * 16, fingerprint="u" * 40, rule_id="UPLOAD001", family="unrestricted-upload",
        sink_family="upload-save", classification="causal", verifier="upload",
        sink=SinkInfo(call="f.save", location=Location(file="app.py", line=13),
                      argument=ArgumentInfo(index=0, expression="os.path.join(UPLOADS, f.filename)")),
        source=SourceInfo(expression='request.files["file"]', kind=kind, name="file"),
        required_inputs=[InputSpec(name="file", location="file", role="tainted")],
        file_path="app.py", line_number=13, request_encoding="multipart", flow_shape="join")


def plans_for(verifier: UploadVerifier) -> List[ExploitPlan]:
    route = RouteSpec(path="/upload", methods=["POST"], handler="upload", handler_qualname="upload")
    app = AppModel(framework="flask", project_root="/p", app_dir="/p", routes=[route],
                   launch=LaunchSpec(command=["python", "app.py"]))
    ctx = PlanContext(descriptor=descriptor(), app=app, route=route, adapter=UploadAdapter(),
                      canary_factory=CanaryFactory(seed=5), canary_dir="/canary", oracle_url="http://oracle:9000",
                      recipe=RequestRecipe(), limit=8)
    return verifier.build_plans(ctx)


def part(spec: RequestSpec) -> Dict[str, str]:
    return spec.files["file"]


def test_an_html_then_an_svg_page_named_by_the_token_are_uploaded_in_the_routes_file_part():
    plans = plans_for(UploadVerifier())
    assert [p.shape["payload"] for p in plans] == ["html-page", "svg-page"]
    for plan, (extension, content_type) in zip(plans, (("html", "text/html"), ("svg", "image/svg+xml"))):
        token = plan.oracle.params["tokens"][0]
        upload = part(plan.request)
        assert upload["filename"] == "%s.%s" % (token, extension) == plan.oracle.params["filename"]
        assert upload["content_type"] == content_type
        assert base64.b64decode(upload["content_b64"]).decode() == document(extension, token)
        assert plan.request.form == {"title": ["sample"]} and plan.request.encoding == "multipart"
        assert plan.oracle.kind == "served-upload"


def test_the_controls_upload_the_same_page_as_inert_text_and_an_ordinary_image():
    plan = plans_for(UploadVerifier())[0]
    negative, legitimate = plan.controls
    control_token = plan.oracle.params["controls"]["negative"]["tokens"][0]
    assert negative.kind == "negative" and part(negative.request)["filename"] == control_token + ".txt"
    assert part(negative.request)["content_type"] == "text/plain"
    assert base64.b64decode(part(negative.request)["content_b64"]).decode() == document("html", control_token)
    assert legitimate.kind == "legitimate" and part(legitimate.request)["filename"].endswith(".png")
    assert base64.b64decode(part(legitimate.request)["content_b64"]) == PNG_1X1


def test_a_name_saved_from_anything_but_an_upload_is_refused_before_any_app_starts():
    verifier = UploadVerifier()
    assert verifier.static_refusal(descriptor("http-file"), None) is None
    assert "uploaded file" in verifier.static_refusal(descriptor("http-query"), None)


# --------------------------------------------------------------------------------------------
# evaluate
# --------------------------------------------------------------------------------------------

TOKEN, CONTROL = "pysexploit", "pyscontrol"
NAME, CONTROL_NAME = TOKEN + ".html", CONTROL + ".txt"


class FakeRun:
    """The running app: ``served`` maps a path to ``(content type, body, disposition)``."""

    base_url = "http://127.0.0.1:8000"
    oracle_url = "http://127.0.0.1:9000"

    def __init__(self, served: Dict[str, Tuple[str, str, str]]):
        self.served = served
        self.asked: List[str] = []

    def request(self, spec: RequestSpec) -> HttpResult:
        self.asked.append(spec.path)
        if spec.path not in self.served:
            return HttpResult(status=404, headers={"content-type": "text/html"}, body=b"not found")
        content_type, body, disposition = self.served[spec.path]
        headers = {"content-type": content_type}
        if disposition:
            headers["content-disposition"] = disposition
        return HttpResult(status=200, headers=headers, body=body.encode())


def evaluate(run: FakeRun, browser: FakeBrowser, control: bool = False, response: str = "saved",
             bound: bool = True):
    params = {"tokens": [TOKEN, CONTROL], "filename": NAME, "content_type": "text/html",
              "controls": {"negative": {"tokens": [CONTROL], "filename": CONTROL_NAME}}}
    plan = ExploitPlan(plan_id="p", finding_id="f", family="unrestricted-upload", verifier="upload",
                       framework="flask", sink=SinkTarget(sink_id="s", file="app.py", line=13, call="f.save"),
                       request=RequestSpec(method="POST", path="/upload", cookies={"session": "abc"}),
                       oracle=OracleSpec(kind="served-upload", params=params))
    spec = ControlSpec(name="negative", kind="negative", request=RequestSpec(method="POST", path="/upload")) \
        if control else None
    observation = ProbeObservation(sink_id="s", file="app.py", line=13, call="f.save", matched_planned_sink=bound,
                                   carries_canary=bound)
    verifier = UploadVerifier(browser=browser)
    return verifier.evaluate(EvalContext(plan=plan, responses=[HttpResult(status=200, body=response.encode())],
                                         run=run, control=spec, observation=observation))


def page(token: str) -> str:
    return document("html", token)


def test_the_upload_served_as_a_page_whose_script_runs_is_the_effect():
    run = FakeRun({"/uploads/" + NAME: ("text/html; charset=utf-8", page(TOKEN), "")})
    browser = FakeBrowser(executes=lambda url, spec: [TOKEN] if url.endswith("/uploads/" + NAME) else [])
    out = evaluate(run, browser)
    assert out.effect_observed and out.evidence.observed and out.evidence.kind == "served-upload"
    assert out.evidence.data["served"]["path"] == "/uploads/" + NAME
    assert "its script ran in the isolated browser" in out.evidence.detail
    (visited_url, visited), = browser.visits
    assert visited.method == "GET" and visited.cookies == {"session": "abc"}   # as the uploader's own client


def test_the_path_the_response_names_is_looked_at_first():
    run = FakeRun({"/media/2026/" + NAME: ("text/html", page(TOKEN), "")})
    out = evaluate(run, FakeBrowser(executes=[TOKEN]), response='{"url": "/media/2026/%s"}' % NAME)
    assert out.effect_observed and run.asked[0] == "/media/2026/" + NAME


@pytest.mark.parametrize("content_type, disposition", [("text/plain", ""), ("application/octet-stream", ""),
                                                       ("text/html", "attachment")])
def test_an_upload_served_as_text_or_as_a_download_is_not(content_type, disposition):
    run = FakeRun({"/static/uploads/" + NAME: (content_type, page(TOKEN), disposition)})
    browser = FakeBrowser(executes=[TOKEN])
    out = evaluate(run, browser)
    assert not out.effect_observed and browser.visits == []
    assert "which a browser does not run" in out.evidence.detail


def test_an_upload_never_served_or_whose_script_does_not_run_is_not():
    out = evaluate(FakeRun({}), FakeBrowser(executes=[TOKEN]))
    assert not out.effect_observed and "was not served" in out.evidence.detail
    run = FakeRun({"/uploads/" + NAME: ("text/html", page(TOKEN), "")})
    out = evaluate(run, FakeBrowser(executes=["pysother"]))
    assert not out.effect_observed and "no script of it ran" in out.evidence.detail
    # a path answering 200 without this upload's script is no served upload
    out = evaluate(FakeRun({"/" + NAME: ("text/html", "<html>index</html>", "")}), FakeBrowser(executes=[TOKEN]))
    assert not out.effect_observed


def test_without_a_browser_a_page_served_with_the_sink_bound_is_inconclusive_never_verified():
    run = FakeRun({"/uploads/" + NAME: ("text/html", page(TOKEN), "")})
    out = evaluate(run, FakeBrowser(is_available=False, reason="playwright is not installed"))
    assert out.inconclusive_reason == "browser-unavailable" and not out.evidence.observed
    assert out.effect_observed                     # the engine reports the gap, not "not reproduced"
    out = evaluate(run, FakeBrowser(is_available=False), bound=False)
    assert not out.effect_observed and out.inconclusive_reason == "browser-unavailable"


def test_the_inert_control_upload_fails_the_proof_only_when_its_script_runs():
    run = FakeRun({"/uploads/" + CONTROL_NAME: ("text/plain", page(CONTROL), "")})
    assert not evaluate(run, FakeBrowser(executes=[CONTROL]), control=True).effect_observed
    served_as_html = FakeRun({"/uploads/" + CONTROL_NAME: ("text/html", page(CONTROL), "")})
    assert evaluate(served_as_html, FakeBrowser(executes=[CONTROL]), control=True).effect_observed


def test_the_payload_reads_as_the_upload():
    plan = plans_for(UploadVerifier())[1]
    text = UploadVerifier().explain(plan)
    assert plan.oracle.params["filename"] in text and "image/svg+xml" in text


def test_a_replay_rebuilds_the_uploaded_pages_with_the_rebound_tokens():
    from pyspector.verify.planning import rebind_plan

    verifier = UploadVerifier()
    plan = plans_for(verifier)[1]                       # the SVG page
    old, old_control = plan.oracle.params["tokens"]
    mapping = {old: "pysnewexploit", old_control: "pysnewcontrol"}
    pairs = verifier.rebind_payloads(plan, lambda s: mapping.get(s, s))
    replayed = rebind_plan(plan, pairs + list(mapping.items()))
    upload = part(replayed.request)
    assert upload["filename"] == "pysnewexploit.svg"
    assert base64.b64decode(upload["content_b64"]).decode() == document("svg", "pysnewexploit")
    negative = part(replayed.controls[0].request)
    assert base64.b64decode(negative["content_b64"]).decode() == document("svg", "pysnewcontrol")
    assert replayed.oracle.params["controls"]["negative"]["filename"] == "pysnewcontrol.txt"


def test_the_poc_output_starts_with_where_the_upload_was_served_back():
    from pyspector.verify.presentation import effect_block

    shown = {"served_upload": {"path": "/uploads/" + NAME, "status": 200, "content_type": "text/html; charset=utf-8"}}
    block = effect_block(shown, "served-upload")
    assert block.startswith("== the upload served back by the application ==")
    assert "GET /uploads/%s -> HTTP 200 (text/html; charset=utf-8)" % NAME in block
    assert effect_block({}, "served-upload") == ""
