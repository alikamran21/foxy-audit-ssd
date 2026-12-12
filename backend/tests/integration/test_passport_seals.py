"""#25 · the passport's seals live in files; the one to embed is chosen in Python;
the images did not change.

Before #25 `compliance_passport.html` was 192,161 bytes: three ~30 KB base64
seals (gold / red / amber) that Jinja parsed on every render and used one of,
beside a 44 KB cover mark rendered at 40 px. Owner decision 2026-09-21 (b):
move the seals to files, pick the one to embed from Python at render time,
shrink the mark to its display size — and the seals themselves must still
appear exactly as they did. The renderer stays offline and self-contained by
construction: the bytes are inlined as `data:` URIs read at import, there is
no `base_url`, and nothing is fetched.

The "before" here is written down: the three digests below were measured from
the base64 literals in the template at `cda0adf`, the last commit that carried
them. The "after" is what the renderer embeds. They must agree byte for byte.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
from pathlib import Path

import pytest

from app.routers import passport as passport_router
from tests.integration.test_passport_document import (
    _break_the_chain, _html, _ingest, _seal_image,
)

_SEAL_DIR = Path(__file__).resolve().parents[2] / "app" / "templates" / "seals"
_TEMPLATE = Path(__file__).resolve().parents[2] / "app" / "templates" / "compliance_passport.html"

#: sha256 of each seal's PNG bytes as the template carried them at cda0adf.
SEAL_DIGESTS_BEFORE = {
    "verified": "3523d4e43cb8563f41b52d2f614060621392c8c7214ac7a8939ab97b8702b28e",
    "failed": "3ec29ef051367f76b2d87a8b2dc2533f8027d256cf3a1977df03d57f3bae5896",
    "noevents": "8b19ab094a544cf578859e0ee1681e1d46d620eb1e6fad5f29ab21f86d09e3b5",
}
#: the shrunk mark: 120 px (three times its 40 px CSS box) from the 256 px
#: source whose digest was 8c41feef…; pinned so a re-export is a decision
BRAND_MARK_DIGEST = "4bc23b5602107e24217d3d21d9cfe598f65fe4ac710f1c4c029ca77fa542aa71"

PNG_MAGIC = bytes.fromhex("89504e470d0a1a0a")


def _png_size(blob: bytes) -> tuple[int, int]:
    """Width and height from the IHDR chunk — no image library needed."""
    assert blob.startswith(PNG_MAGIC), "not a PNG"
    return int.from_bytes(blob[16:20], "big"), int.from_bytes(blob[20:24], "big")


def _rendered(doc: str, css_class: str) -> bytes:
    m = re.search(rf'class="{css_class}"[^>]*src="data:image/png;base64,([^"]+)"', doc)
    assert m, f"the {css_class} image is gone from the cover"
    return base64.b64decode(m.group(1), validate=True)


# ── the images did not change ────────────────────────────────────────────────

@pytest.mark.parametrize("state", ["verified", "failed", "noevents"])
def test_each_seal_file_is_the_image_the_template_used_to_carry(state):
    blob = (_SEAL_DIR / f"seal-{state}.png").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SEAL_DIGESTS_BEFORE[state], (
        f"seal-{state}.png is not the image the template carried at cda0adf")
    assert _png_size(blob) == (320, 320)


def test_the_mark_file_is_the_shrunk_logo():
    blob = (_SEAL_DIR / "brand-mark.png").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == BRAND_MARK_DIGEST
    assert _png_size(blob) == (120, 120)
    assert len(blob) < 20_000, "the mark grew back past the size #25 shrank it to"


# ── the renderer embeds exactly those bytes, choosing by chain state ────────

def test_a_verified_chain_embeds_the_gold_seal_byte_for_byte(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, 4)
    doc = _html(client, org, monkeypatch)
    assert _seal_image(doc) == "verified"
    assert hashlib.sha256(_rendered(doc, "seal")).hexdigest() == SEAL_DIGESTS_BEFORE["verified"]


def test_a_broken_chain_embeds_the_red_seal_byte_for_byte(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, 4)
    _break_the_chain(client, org, monkeypatch)
    doc = _html(client, org, monkeypatch)
    assert _seal_image(doc) == "failed"
    assert hashlib.sha256(_rendered(doc, "seal")).hexdigest() == SEAL_DIGESTS_BEFORE["failed"]


def test_an_empty_period_embeds_the_amber_seal_byte_for_byte(make_org, client, monkeypatch):
    org = make_org()
    doc = _html(client, org, monkeypatch)
    assert _seal_image(doc) == "noevents"
    assert hashlib.sha256(_rendered(doc, "seal")).hexdigest() == SEAL_DIGESTS_BEFORE["noevents"]


def test_the_cover_mark_is_embedded_at_its_display_size(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _ingest(client, org, 2)
    doc = _html(client, org, monkeypatch)
    mark = _rendered(doc, "brand-mark")
    assert hashlib.sha256(mark).hexdigest() == BRAND_MARK_DIGEST
    assert _png_size(mark) == (120, 120)


def test_the_choice_is_made_in_python_on_the_same_word_the_template_branches_on():
    """`_seal_uri` reads the `chain_verification` word; anything but verified /
    failed — today `not_checked` — is the no-events seal, as the template's
    `{% else %}` always chose it."""
    uri = passport_router._seal_uri
    assert uri("verified") == passport_router._SEAL_URIS["verified"]
    assert uri("failed") == passport_router._SEAL_URIS["failed"]
    assert uri("not_checked") == passport_router._SEAL_URIS["noevents"]
    assert uri("anything-else") == passport_router._SEAL_URIS["noevents"]
    assert len({uri("verified"), uri("failed"), uri("not_checked")}) == 3


# ── the template is light and the renderer stays offline ────────────────────

def test_the_template_carries_no_image_literal_any_more():
    tpl = _TEMPLATE.read_text(encoding="utf-8")
    assert "base64," not in tpl, "an image literal is back in the template"
    assert "{{ seal_src }}" in tpl and "{{ brand_mark_src }}" in tpl
    assert _TEMPLATE.stat().st_size < 60_000, (
        f"the template is {_TEMPLATE.stat().st_size} bytes; it was 192,161 with the "
        "seals inline and 43,510 without them")


def test_no_base_url_and_nothing_to_fetch(make_org, client, monkeypatch):
    """The owner's condition: no base_url, the head still names no http://."""
    source = Path(passport_router.__file__).read_text(encoding="utf-8")
    assert "base_url=" not in source, "the renderer was handed a base_url"
    assert "FileSystemLoader" in source and "url_fetcher=_passport_url_fetcher" in source
    org = make_org(access="demo")
    _ingest(client, org, 1)
    doc = _html(client, org, monkeypatch)
    assert "http://" not in doc.split("<style>")[0]
    # every image on the cover is a data: URI — the fetcher would refuse anything else
    for src in re.findall(r'<img[^>]*src="([^"]+)"', doc):
        assert src.startswith("data:image/png;base64,"), src
    with pytest.raises(ValueError):
        passport_router._passport_url_fetcher("file:///etc/passwd")
