"""P2 §12 · the passport, verified against a real render rather than its markup.

The existing passport tests pin the HTML. That is necessary and not sufficient:
the document that reaches a customer is a PDF, produced by weasyprint's native
libraries, and the route swallows ANY exception from that step and quietly
returns HTML with a 200. So HTML-only tests pass in exactly the situation the
customer is worst served by.

The route no longer degrades. It returns a PDF or a 500, and BOTH directions are
exercised live below: on a host whose native stack does not load, the failure
path is the real one rather than a simulation; on a host where it does, the
success path renders for real and the failure test steps aside.

The PDF itself was rendered and read in the production image (Debian + pango /
cairo / gdk-pixbuf, per backend/Dockerfile) during the §12 sweep: 5 pages,
application/pdf, all four @page margin boxes, and every counter traceable to
six ingested events. Since 2026-09-20 it also renders on this Windows host
(see the live tier at the end of this file) and the text layer is read back.
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import zlib

import pytest

from app.db import SessionLocal
from app.schemas import Verdict

PASSPORT_PY = (pathlib.Path(__file__).resolve().parents[2] / "app" / "routers" / "passport.py")
TEMPLATE = (pathlib.Path(__file__).resolve().parents[2]
            / "app" / "templates" / "compliance_passport.html")


@pytest.fixture(scope="module")
def source() -> str:
    return PASSPORT_PY.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def template() -> str:
    return TEMPLATE.read_text(encoding="utf-8")


# ── a PDF or an honest error, exercised live ───────────────────────────────

def test_a_broken_renderer_returns_500_not_html_with_a_200(make_org, client):
    """The whole point of the change. weasyprint's native libs are absent on this
    host, so this is the genuine failure, not a stub — and it must NOT come back
    as a 200 carrying a substitute document.

    A caller cannot tell HTML-labelled-success from a real passport, so the old
    behaviour meant a pipeline expecting evidence would file the wrong artefact.
    A 500 gets retried or escalated."""
    org = make_org()
    r = client.post("/v1/passport", headers=org["auth"], json={})
    # Skip ONLY when a genuine PDF came back, i.e. this host can render. Keying
    # the skip on status 200 alone made the test skip instead of fail when the
    # HTML-200 degrade was reintroduced — a guard that steps aside for the very
    # bug it exists to catch.
    if r.headers.get("content-type") == "application/pdf":
        pytest.skip("weasyprint renders on this host — see the success test below")
    assert r.status_code == 500, f"expected a loud failure, got {r.status_code}"
    assert "text/html" not in r.headers.get("content-type", "")
    assert r.json()["detail"] == "could not render the passport PDF"
    # The failure must not ship the document it could not render.
    assert "Compliance Passport" not in r.text
    assert "<html" not in r.text.lower()


def test_a_working_renderer_returns_the_pdf(make_org, client, monkeypatch):
    """The other direction, with a stub standing in for the native stack: given a
    renderer that produces bytes, the route must hand back application/pdf and
    the download filename."""
    import sys
    import types

    stub = types.ModuleType("weasyprint")

    class _HTML:
        def __init__(self, string=None, **kw):
            self._s = string

        def write_pdf(self):
            assert "Compliance Passport" in self._s, "the template did not render"
            return b"%PDF-1.7\nstub"

    stub.HTML = _HTML
    monkeypatch.setitem(sys.modules, "weasyprint", stub)

    org = make_org()
    r = client.post("/v1/passport", headers=org["auth"], json={})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert "filename=passport.pdf" in r.headers["content-disposition"]
    assert r.content.startswith(b"%PDF-")


def test_the_route_never_answers_with_html(source):
    """Structural backstop: HTMLResponse must not come back into this module."""
    assert "HTMLResponse" not in source.replace(
        "This used to fall back to HTMLResponse on any failure, so a caller asking", "")


# ── the logging hard rule ──────────────────────────────────────────────────

def test_the_failure_path_logs_the_exception_type_not_its_text(source):
    """/v1/passport is authenticated, and a weasyprint failure carries library
    paths and system detail in its message. The type name distinguishes "no PDF
    renderer" from "the template blew up", which is all this line is for."""
    m = re.search(r"except Exception as exc:(.*?)raise HTTPException", source, re.S)
    assert m, "the weasyprint failure path moved — re-check what it logs"
    block = m.group(1)
    assert "type(exc).__name__" in block, "log the exception TYPE, never str(exc)"
    assert not re.search(r"log\.\w+\([^)]*,\s*exc\s*\)", block), (
        "passing `exc` to a logger formats str(exc) — an authenticated call must "
        "not put the renderer's own message in the log")


# ── the route's contract ───────────────────────────────────────────────────

def test_the_pdf_path_declares_the_pdf_media_type(source):
    assert 'media_type="application/pdf"' in source
    assert "filename=passport.pdf" in source


def test_the_renderer_import_stays_lazy(source):
    """A missing native lib must not stop the app booting — the import lives
    inside the handler, not at module scope."""
    head = source[:source.index("def ")]
    assert "from weasyprint" not in head, "weasyprint must not be imported at import time"
    assert "from weasyprint import HTML" in source


# ── §12.5 · pagination and the cover, in the print CSS ─────────────────────

def test_all_four_page_margin_boxes_are_declared(template):
    """These are what produce the running header and "Page n of m". They render
    only in the PDF, so nothing else in the suite would notice them going."""
    page_rule = template[template.index("@page{"):template.index("@page :first")]
    for box in ("@top-left", "@top-right", "@bottom-left", "@bottom-right"):
        assert box in page_rule, f"{box} margin box is gone — page furniture lost"
    assert 'content:"Page " counter(page) " of " counter(pages)' in page_rule


def test_the_running_header_carries_the_mark(template):
    """P6e §12.5 · a page torn out of the middle of the document should still
    identify itself. The mark rides @top-left beside the title."""
    page_rule = template[template.index("@page{"):template.index("@page :first")]
    top_left = page_rule[page_rule.index("@top-left{"):page_rule.index("@top-right{")]
    assert "content:url(" in top_left, "the running header lost its mark"
    assert "Foxy Audit — Compliance Passport" in top_left,         "the header title must survive beside the mark, not be replaced by it"


def test_the_header_mark_is_a_compact_svg_not_the_cover_png(template):
    """This box repeats on EVERY page. The cover's mark is a 59 KB base64 PNG;
    the same blob in a CSS content value is slow and fragile in weasyprint, and
    it would be re-emitted per page. The whole header asset is a few hundred
    bytes of SVG."""
    page_rule = template[template.index("@page{"):template.index("@page :first")]
    top_left = page_rule[page_rule.index("@top-left{"):page_rule.index("@top-right{")]
    m = re.search(r'content:url\("(data:image/[^"]+)"\)', top_left)
    assert m, "the header mark is not an inline data URI"
    uri = m.group(1)
    assert uri.startswith("data:image/svg+xml"),         "the header mark must be SVG — a PNG here repeats on every page"
    assert len(uri) < 2048, f"the header mark is {len(uri)} bytes; it repeats per page"
    assert "image/png" not in top_left


def test_the_cover_mark_is_sized_in_css_not_by_attributes(template):
    """What actually sizes the cover mark in the PDF.

    This used to assert on the width= ATTRIBUTE. weasyprint ignores width=/height=
    on <img> entirely (measured in P6e: a 256px source with width="24" lays out at
    256x256), so that assertion was reading a value with no effect on the output —
    it passed for as long as the mark was rendering full-size and wrong.

    The CSS rule is the thing under test. The attributes are asserted only to be
    IN STEP with it, so an HTML preview and the PDF agree.
    """
    css = re.search(r"\.brand-mark\{width:(\d+)px;height:(\d+)px;\}", template)
    assert css, "the .brand-mark CSS rule is gone — the PDF mark would render full-size"
    size = int(css.group(1))
    assert size == int(css.group(2)), "the mark must stay square"
    # A 256px source at 40px is a 6.4x downscale — still far above print DPI.
    assert 32 <= size <= 48, f"the cover mark is {size}px; it should stand with the wordmark"

    attr = re.search(r'<img class="brand-mark" width="(\d+)" height="(\d+)"', template)
    assert attr, "the cover mark changed shape"
    assert int(attr.group(1)) == int(attr.group(2)) == size,         "the inert width=/height= attributes have drifted from the CSS that does the work"


def test_the_cover_suppresses_the_running_header(template):
    """§12.5 · the cover carries its own identity block; repeating the running
    header on it is what made the old output look generated."""
    # To the block's own closing brace at column 0 — the inner margin boxes each
    # end in "}" too, so the first "}" is nowhere near the end of the rule.
    m = re.search(r"@page :first\{(.*?)\n\}", template, re.S)
    assert m, "@page :first is gone — the cover would grow a running header"
    assert m.group(1).count("content:none") >= 4, "the cover must clear all four boxes"


# ── §12.6 · deterministic content only ────────────────────────────────────

def test_the_template_renders_no_generated_prose(template):
    """Every figure comes from a passport.py counter. If a "Summary (generated)"
    block ever lands it must be labelled as such and must not replace a computed
    value — until then, the words should not appear at all."""
    lowered = template.lower()
    for banned in ("lorem", "placeholder", "todo", "example.com", "sample data"):
        assert banned not in lowered, f"{banned!r} in an evidence document"


def test_the_verify_url_is_omitted_rather_than_broken(source):
    """§12.4 · the URL only renders when the workspace actually published a badge
    token. Printing a link that 404s would be worse than printing none, and the
    sweep confirmed both branches: absent for the seed org, present once a token
    existed."""
    assert re.search(r"verify_url\s*=\s*\(?f?\"", source), "verify_url is gone"
    assert "public_badge_token" in source
    assert "else None" in source, "an unpublished badge must yield no URL at all"


def test_the_verify_url_resolves_on_the_host_that_serves_the_dashboard(
        make_org, client, monkeypatch):
    """#2 · the URL printed into the Passport is `dashboard_url` with
    `/dashboard` stripped, and nothing exercised the result against the route.

    The derivation is sound for a structural reason: `/dashboard` and
    `/verify/{token}` are routes of one ASGI app (customer_api), and the proxies
    pass that host through whole. Pinned from both ends here — the two routes
    resolve on the same app, and the exact path the document prints answers 200
    with the public status page — so moving either route off customer_api, or
    changing the derivation, fails this before a PDF carries a dead link."""
    import sys
    import types
    import uuid
    from urllib.parse import urlparse

    from app.config import get_settings
    from app.main import customer_api
    from app.models import Organization

    assert customer_api.url_path_for("dashboard") == "/dashboard"
    assert customer_api.url_path_for("public_verify_page", token="t") == "/verify/t", \
        "the public verify page left customer_api — the dashboard's origin no longer serves it"

    org = make_org()
    token = uuid.uuid4().hex
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(org["org_id"])).public_badge_token = token
        db.commit()
    finally:
        db.close()

    captured: dict = {}
    stub = types.ModuleType("weasyprint")

    class _HTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7\nstub"

    stub.HTML = _HTML
    monkeypatch.setitem(sys.modules, "weasyprint", stub)
    assert client.post("/v1/passport", headers=org["auth"], json={}).status_code == 200

    m = re.search(r'https?://[^\s<"]+/verify/[0-9a-f]+', captured["html"])
    assert m, "the document printed no verify URL for a workspace with a badge token"
    printed = urlparse(m.group(0))
    assert printed.netloc == urlparse(get_settings().dashboard_url).netloc
    assert printed.path == f"/verify/{token}"

    r = client.get(printed.path)
    assert r.status_code == 200, f"the printed path does not resolve: {r.status_code}"
    assert "Verification status" in r.text      # #476: the page title reads "Verification status · Foxy Audit"


# ── #352 / #51 · the real renderer, on a host that has it ──────────────────
#
# Everything above reads the HTML the template emits, or stands a stub in for
# the renderer. The artefact an auditor receives is the PDF, and until
# 2026-09-20 nothing in this repository had produced one: weasyprint imported
# here but its native stack did not load (OSError 0x7e on libgobject-2.0-0.dll).
# The cause was the DLL search path, not the runtime — CPython on Windows does
# not consult PATH for a DLL's own dependencies, and weasyprint reads
# WEASYPRINT_DLL_DIRECTORIES for exactly this:
#
#     WEASYPRINT_DLL_DIRECTORIES=C:/Users/<you>/gtk3/bin
#
# With that set the six-page document rendered and was read, page by page, on
# 2026-09-20 (A4, the three-column clause table inside the print measure, all
# four margin boxes). The tests below keep that true. They skip where the stack
# still cannot load; on the production image (Debian + pango/cairo) and on a
# host set up as above they render for real — a stub is never installed here.

def _weasyprint_or_none():
    """The real weasyprint, or None where its native stack does not load."""
    try:
        import weasyprint
        weasyprint.HTML(string="<p>probe</p>").render()
        return weasyprint
    except Exception:  # ImportError, or the OSError the native loader raises
        return None


_live = pytest.mark.skipif(
    _weasyprint_or_none() is None,
    reason="weasyprint's native stack does not load on this host "
           "(on Windows, point WEASYPRINT_DLL_DIRECTORIES at the GTK bin dir)")

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731

_BREACH = Verdict(policy_breach=True, decision="breach", risk_score=90,
                  reason="a social security number appears in the prompt metadata",
                  rules=["phi.ssn"], graded_by="ai")
_ESCALATED = Verdict(policy_breach=False, decision="human_review", risk_score=55,
                     reason="a clinical tag on a finance policy", rules=[], graded_by="ai")
_CLEAN = Verdict(policy_breach=False, decision="clean", risk_score=1,
                 reason="metadata looks ordinary for this policy tag", rules=[],
                 graded_by="ai")


def _populate(client, org, monkeypatch, configure_judge) -> None:
    """Twelve graded events — one breach, one escalation, ten clean — so every
    section of the document has something to lay out, including a policy table
    with three rows and a non-trivial compliance rate."""
    configure_judge(org["org_id"])
    for seed, tag in ([("brk", "breach"), ("esc", "escalate")]
                      + [(f"ok{i}", "chat") for i in range(10)]):
        body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
                "token_count": 10, "policy_tag": tag}
        assert client.post("/v1/logs/batch", headers=org["auth"],
                           json=[body]).status_code == 202
    from app import worker as workermod
    monkeypatch.setattr(
        workermod.gemini, "evaluate",
        lambda meta, policy_config=None, history=None, api_key=None, model=None:
            {"breach": _BREACH, "escalate": _ESCALATED}.get(meta["policy_tag"], _CLEAN))
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 100, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


@pytest.fixture
def real_render(monkeypatch):
    """The route's `from weasyprint import HTML` resolves at call time, so a
    recording subclass on the module sees exactly the string and fetcher the
    route hands the real renderer. Nothing is stubbed: the bytes in the
    response came out of weasyprint's own write_pdf(). `document()` renders the
    same arguments once more to a laid-out Document, which is how the text
    layer and the box geometry are read per page — weasyprint's box tree is
    the text layer, before it is encoded into font subsets."""
    weasyprint = _weasyprint_or_none()
    seen: dict = {}
    real = weasyprint.HTML

    class Recording(real):
        def __init__(self, *args, **kwargs):
            seen["args"], seen["kwargs"] = args, kwargs
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(weasyprint, "HTML", Recording)
    seen["document"] = lambda: real(*seen["args"], **seen["kwargs"]).render()
    return seen


def _page_texts(document) -> list[str]:
    """One whitespace-normalised string per page, in reading order. The margin
    boxes (running header, page numbers) are laid out separately and are not in
    the page box, so this is the body of each page only."""
    from weasyprint.formatting_structure import boxes
    out = []
    for page in document.pages:
        words = [b.text for b in page._page_box.descendants()
                 if isinstance(b, boxes.TextBox)]
        out.append(re.sub(r"\s+", " ", " ".join(words)).strip())
    return out


def _pdf_page_count(pdf: bytes) -> int:
    """Page objects in the DELIVERED bytes. weasyprint packs its objects into a
    compressed object stream, so that is inflated first; `/Type /Page` (not
    `/Pages`, the tree root) is one per page."""
    n = 0
    for m in re.finditer(rb"/Type /ObjStm.*?stream\r?\n(.*?)\r?\nendstream", pdf, re.S):
        n += len(re.findall(rb"/Type /Page(?![a-z])", zlib.decompress(m.group(1))))
    return n


@_live
def test_every_laid_out_box_stays_inside_the_page(
        make_org, client, monkeypatch, configure_judge, real_render):
    """#352 · the print measure, the page breaks and the clause table, measured.

    Phase 5 rebuilt the clause table from four columns to three inside a
    ~150 mm measure and nobody had seen the result. This walks every box
    weasyprint laid out and refuses one whose right or bottom edge leaves the
    page — a cell wider than its column, a hash that would not wrap, a table
    that overflowed the sheet — and refuses a section heading stranded as the
    last thing on a page."""
    org = make_org("Render Health Systems", access="demo")  # L41 · #642: one nobody approved is refused at ingest (402)
    _populate(client, org, monkeypatch, configure_judge)
    r = client.post("/v1/passport", headers=org["auth"], json={})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    document = real_render["document"]()

    assert len(document.pages) >= 5, "the document lost most of its sections"
    for number, page in enumerate(document.pages, start=1):
        boxes_on_page = [b for b in page._page_box.descendants()
                         if getattr(b, "position_x", None) is not None]
        for box in boxes_on_page:
            right = box.position_x + box.margin_width()
            bottom = box.position_y + box.margin_height()
            tag = getattr(box, "element_tag", type(box).__name__)
            assert right <= page.width + 0.5, (
                f"page {number}: <{tag}> runs {right - page.width:.1f}px past the "
                f"right edge — the print measure overflowed")
            assert bottom <= page.height + 0.5, (
                f"page {number}: <{tag}> runs {bottom - page.height:.1f}px past "
                f"the bottom edge — content was cut rather than paginated")
        # A heading must be followed by content on its own page.
        for h in (b for b in boxes_on_page if getattr(b, "element_tag", "") == "h2"):
            below = [b for b in boxes_on_page
                     if b is not h and b.position_y >= h.position_y + h.margin_height()
                     and getattr(b, "element_tag", "") not in ("h2", "html", "body")]
            assert below, f"page {number}: a section heading is stranded at the foot of the page"

    # The clause table made it through whole: every body row the template
    # emitted is laid out, on some page, as a table row.
    from weasyprint.formatting_structure import boxes
    emitted = sum(body.count("<tr") for body in re.findall(
        r"<tbody>(.*?)</tbody>", real_render["kwargs"]["string"], re.S))
    laid_out = sum(len(group.children)
                   for page in document.pages for group in page._page_box.descendants()
                   if isinstance(group, boxes.TableRowGroupBox) and not group.is_header)
    assert emitted and laid_out == emitted, (
        f"{emitted} table body rows in the HTML, {laid_out} laid out")


_SECTIONS_IN_ORDER = (
    "01 AUDIT SUMMARY", "02 HOST-SIDE ENFORCEMENT", "03 SDK CAPTURE COVERAGE",
    "04 POLICY BREAKDOWN", "05 POLICY CONFIGURATION EVIDENCE",
    "06 VERIFICATION RECORD", "WHAT THIS EVIDENCES", "HOW TO VERIFY THIS INDEPENDENTLY",
)


@_live
def test_the_delivered_pdf_carries_the_document_in_its_text_layer(
        make_org, client, monkeypatch, configure_judge, real_render):
    """#51 · the artefact an auditor receives, produced by the route through the
    real renderer, and read back as text page by page.

    Every other passport test asserts on the HTML before weasyprint sees it,
    which is how a real defect hid (weasyprint ignoring <img width>): the
    markup was right and the rendering was not. This reads what was laid out.
    A figure the CSS hides, a section the pagination drops, a hash a font
    cannot set — none of those change the HTML, all of them change this."""
    org = make_org("Render Health Systems", access="demo")  # L41 · #642: one nobody approved is refused at ingest (402)
    _populate(client, org, monkeypatch, configure_judge)
    r = client.post("/v1/passport", headers=org["auth"], json={})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    pdf = r.content
    assert pdf.startswith(b"%PDF-1.") and pdf.rstrip().endswith(b"%%EOF")

    document = real_render["document"]()
    assert _pdf_page_count(pdf) == len(document.pages) >= 5, \
        "the delivered bytes and the laid-out document disagree on the page count"
    pages = _page_texts(document)

    # The cover: title, the workspace, the seal's verdict, and the root hash.
    cover = pages[0]
    assert "Compliance Passport" in cover and "Render Health Systems" in cover
    assert "CHAIN VERIFIED" in cover, "the seal's verdict is not in the text layer"
    root = re.search(r"\b[0-9a-f]{64}\b", cover)
    assert root, "the root chain hash is not on the cover"

    whole = " ".join(pages)
    # The four figures, as laid out — twelve events, ten compliant, one breach.
    assert re.search(r"12 TOTAL EVENTS 10 COMPLIANT 1 BREACHES 83\.3% COMPLIANCE RATE", whole), \
        whole[:600]
    # §06 repeats the cover's root hash: the two values an auditor compares.
    assert whole.count(root.group(0)) >= 2, "the root hash is not repeated in §06"
    # Every section survived pagination, in order.
    positions = [whole.find(s) for s in _SECTIONS_IN_ORDER]
    assert all(p >= 0 for p in positions), \
        [s for s, p in zip(_SECTIONS_IN_ORDER, positions) if p < 0]
    assert positions == sorted(positions), "sections are out of order in the text layer"
    # Content-blind on the page as on the wire: no per-event hash is printed.
    assert _h("p-brk") not in whole and _h("r-brk") not in whole
