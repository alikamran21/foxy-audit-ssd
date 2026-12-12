"""#549 · the versions a terms acceptance records are the versions the site serves.

`POST /v1/terms/accept` writes `TERMS_VERSION` and `PRIVACY_VERSION`, the two documents welcome.html's tick names.
The backend's image does not carry the sale pages, so the numbers are constants, and this holds them to the pages:
a version bump on terms.html or privacy.html fails here until the constant moves with it, so no record ever names a
version nobody was shown.
"""

from __future__ import annotations

import re
from pathlib import Path

from app.routers.terms import PRIVACY_VERSION, TERMS_VERSION

SALE = Path(__file__).resolve().parents[2] / "foxy-sale-page"


def _served(page: str) -> str:
    html = (SALE / page).read_text(encoding="utf-8")
    found = set(re.findall(r'<div class="updated">[^<]*Version (\d+\.\d+)</div>', html))
    assert len(found) == 1, f"{page}: expected one version in its header, found {sorted(found)}"
    return found.pop()


def test_the_terms_version_is_the_one_terms_html_serves():
    assert TERMS_VERSION == _served("terms.html")


def test_the_privacy_version_is_the_one_privacy_html_serves():
    assert PRIVACY_VERSION == _served("privacy.html")


def test_the_welcome_tick_names_exactly_these_two_documents():
    html = (SALE / "welcome.html").read_text(encoding="utf-8")
    label = re.search(r'<label class="terms">(.*?)</label>', html, re.S).group(1)
    assert re.findall(r'href="([^"]+)"', label) == ["/terms", "/privacy"], (     # the clean addresses since L26
        "the tick names other documents now; the record's two versions no longer describe it")
