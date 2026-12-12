"""L63 · check 16 on the share page and in the Passport (f5-live-proof.md, Amendment 13, MAIN's additions).

Both say Live proof checks every hour; check 16's line says it is checked once a day, in the fewest words, and no other
line does. The routes' own comment names L63's pack.
"""

from __future__ import annotations

import html
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.db import SessionLocal
from app.models import Organization
from tests.integration.test_l55_passport import _flat, _html, _section

BACKEND = Path(__file__).resolve().parents[2]


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _record(org_id, check, result, at, evidence=None):
    from app import proof
    db = SessionLocal()
    try:
        proof.record(db, check, None if org_id is None else uuid.UUID(str(org_id)),
                     proof.Outcome(result, evidence or {"n": 1}), at)
        db.commit()
    finally:
        db.close()


def test_the_share_page_says_check_16_runs_once_a_day(make_org, client):
    org = make_org(name="Acme")
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(org["org_id"])).public_proof_token = "tok-once-a-day"
        db.commit()
    finally:
        db.close()
    now = _now().replace(hour=2, minute=0, second=7)
    _record(org["org_id"], "evidence_pack", "pass", now)
    _record(org["org_id"], "chain", "pass", now)
    body = html.unescape(client.get("/proof/tok-once-a-day").text)
    items = re.findall(r"<li>(.*?)</li>", body, re.S)
    pack = [i for i in items if "public verifier checks your evidence pack" in i]
    assert len(pack) == 1 and re.search(r"Checked once a day, last \d{4}-\d\d-\d\d 02:00 UTC", pack[0]), pack
    assert not [i for i in items if "once a day" in i and i not in pack]
    assert "every hour" in body


def test_the_passport_row_says_check_16_runs_once_a_day(make_org, client, monkeypatch):
    from app import proof
    org = make_org(access="demo")
    _record(org["org_id"], "evidence_pack", "pass", _now() - timedelta(hours=3))
    sec = _flat(_section(_html(client, org, monkeypatch)))
    assert re.search(re.escape(proof.PLAIN["evidence_pack"]) + r" \(once a day\) 1 1 0 0 Passed", sec), sec
    assert sec.count("once a day") == 1, sec


def test_the_routes_comment_names_l63s_pack():
    src = (BACKEND / "app" / "routers" / "proof.py").read_text(encoding="utf-8")
    assert "L57's pack" not in src and "L63's evidence pack" in src
