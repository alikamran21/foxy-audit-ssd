"""L66 · empty means today, restated by Amendment 1, M5: in L66 a profile, empty or full, changes no record, verdict,
check result, Passport section or badge byte.

One workspace, read twice with no profile (the control: a read that moves on its own cannot prove anything), then
given a FULL profile (every rule, every region but "anywhere", every kind of data but "no personal data", a declared
high-risk use), then read again. The same batch is ingested and graded before and after, with the judge stubbed at
the socket and with no judge reachable, and each pair of rows must carry the same verdicts and snapshot.

What moves whatever a profile holds (M5), and is therefore not compared here: the platform isolation check's
evidence (its roster gains `profile_versions`), the account export (it gains a section) and `/v1/auth/me` and
`/v1/onboarding` (each gains a key).
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import company_profile as cp
from app import openai_judge, proof
from app import worker as workermod
from app.config import get_settings
from app.crypto_secrets import encrypt_secret
from app.db import SessionLocal, engine
from app.models import OrgPolicy

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _route_to_openai(org_id) -> None:
    """As `test_judge_rules_floor`: the workspace's own OpenAI key, so the real judge path runs."""
    import uuid
    db = SessionLocal()
    try:
        oid = uuid.UUID(str(org_id))
        row = db.get(OrgPolicy, oid) or OrgPolicy(org_id=oid)
        row.judge_provider, row.judge_key_mode = "openai", "own"
        row.openai_key_enc = encrypt_secret("sk-proj-TENANT-OWN", oid, "openai")
        db.add(row)
        db.commit()
    finally:
        db.close()


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def _judge_answers(monkeypatch, *, decision: str, reason: str) -> None:
    """The real `openai_judge.evaluate`, stubbed at its socket, as `test_judge_rules_floor` does."""
    payload = {"output_text": json.dumps({"policy_breach": decision == "breach", "reason": reason,
                                          "risk_score": 1, "decision": decision, "rules": []})}
    monkeypatch.setattr(openai_judge.urllib_request, "urlopen", lambda *a, **k: _Response(payload))


class _Clock(datetime):
    """The Passport's and the badge's clock, frozen per test just after its records, so every read prints the same
    time over a period that holds them."""
    at: datetime

    @classmethod
    def now(cls, tz=None):
        return cls.at if tz else cls.at.replace(tzinfo=None)


def _batch(tag: str, system_id: str) -> list[dict]:
    meta = {"system_id": system_id}
    return [
        {"prompt_hash": _h(f"{tag}-p1"), "response_hash": _h(f"{tag}-r1"), "token_count": 40, "policy_tag": "hipaa",
         "pii_signals": ["email", "health_id", "health_info"], "event_metadata": meta},
        {"prompt_hash": _h(f"{tag}-p2"), "response_hash": _h(f"{tag}-r2"), "token_count": 40, "policy_tag": "chat",
         "pii_signals": ["prompt_injection"], "event_metadata": meta},
        {"prompt_hash": _h(f"{tag}-p3"), "response_hash": _h(f"{tag}-r3"), "token_count": 40, "policy_tag": "chat",
         "event_metadata": meta},
        {"prompt_hash": _h(f"{tag}-p4"), "response_hash": _h(f"{tag}-r4"), "token_count": 90000, "policy_tag": "chat",
         "pii_signals": ["credit_card"], "event_metadata": meta},
    ]


def _grade_all() -> None:
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 50, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def _rows(org_id) -> list[dict]:
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT local_verdict, verdict_hash, gemini_verdict, event_metadata->>'policy_snapshot_hash', pii_signals "
            "FROM audit_logs WHERE org_id = :o ORDER BY seq"), {"o": org_id}).all()
    return [{"local": r[0], "verdict_hash": r[1], "graded": r[2], "snapshot": r[3], "signals": r[4]} for r in rows]


def _full_profile(admin, system_id: str) -> None:
    every_region = [c for c, _w, _s in cp.REGIONS if c != "anywhere"]
    r = admin.put("/v1/profile", json={
        "expected_version": 0, "industry": "healthcare", "rules": [c for c, _w, _s in cp.RULES],
        "rules_other": ["A local rule"], "regions": every_region, "regions_other": ["Switzerland"]})
    assert r.status_code == 200, r.text
    r = admin.put(f"/v1/systems/{system_id}/profile", json={
        "expected_version": 1, "use": "credit_scoring", "eu_ai_act_level": "high_risk",
        "data_kinds": [k[0] for k in cp.DATA_KINDS if k[0] != "no_personal_data"],
        "data_kinds_other": ["Payroll records"]})
    assert r.status_code == 200, r.text


def _passport_html(client, org, monkeypatch) -> str:
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7 stub %%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    r = client.post("/v1/passport", headers=org["auth"])
    assert r.status_code == 200, r.text
    return captured["html"]


def _checks(org_id) -> dict:
    """Each workspace check, unrecorded, at the frozen time. `check_chain` remembers its last recompute from genesis in
    process memory (`proof._GENESIS_DONE`), so each read starts from the same process state."""
    proof._GENESIS_DONE.pop(str(org_id), None)
    out, db, settings = {}, SessionLocal(), get_settings()
    try:
        for check in proof.WORKSPACE_CHECKS:
            got = getattr(proof, f"check_{check}")(db, org_id, settings, _Clock.at)
            db.rollback()
            out[check] = None if got is None else (got.result, json.dumps(got.evidence, sort_keys=True, default=str))
    finally:
        db.close()
    return out


def _surfaces(client, admin, org, token, monkeypatch) -> dict:
    from app.routers import badge, passport
    monkeypatch.setattr(passport, "datetime", _Clock)
    monkeypatch.setattr(badge, "datetime", _Clock)
    return {
        "stats": client.get("/v1/stats", headers=org["auth"]).json(),
        "verify": client.get("/v1/verify", headers=org["auth"]).json(),
        "coverage": admin.get("/v1/coverage").json(),
        "systems": admin.get("/v1/systems").json(),
        "passport": _passport_html(client, org, monkeypatch),
        "badge_svg": client.get(f"/v1/badge/{token}.svg").text,
        "badge_status": client.get(f"/v1/badge/{token}/status").json(),
        "checks": _checks(org["org_id"]),
    }


@pytest.mark.parametrize("judge", ["stubbed", "unavailable"])
def test_a_full_profile_changes_no_record_verdict_check_passport_or_badge(make_org, login, client, monkeypatch,
                                                                          judge):
    org = make_org(access="demo")
    admin = login(org["admin_email"], org["admin_password"])
    system_id = admin.post("/v1/systems", json={"name": "clinic-bot", "purpose": "Answers patients"}).json()["id"]
    if judge == "stubbed":
        _route_to_openai(org["org_id"])
        _judge_answers(monkeypatch, decision="clean", reason="the metadata looks ordinary, nothing to flag here")
    token = admin.post("/v1/account/badge").json()["token"]

    assert client.post("/v1/logs/batch", headers=org["auth"], json=_batch("a", system_id)).status_code == 202
    _grade_all()
    _Clock.at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=5)
    before = _surfaces(client, admin, org, token, monkeypatch)
    assert _surfaces(client, admin, org, token, monkeypatch) == before, "the control: a read moved on its own"
    with engine.connect() as conn:
        head = conn.execute(text("SELECT chain_hash FROM audit_logs WHERE org_id = :o ORDER BY seq DESC LIMIT 1"),
                            {"o": org["org_id"]}).scalar()
    assert head in before["passport"] and before["stats"]["total_logged"] == 4, "the reads must cover the records"
    assert before["checks"]["chain"] and before["checks"]["chain"][0] == "pass", before["checks"]["chain"]

    _full_profile(admin, system_id)
    assert admin.get("/v1/profile").json()["version"] == 2

    after = _surfaces(client, admin, org, token, monkeypatch)
    for surface in before:
        assert after[surface] == before[surface], surface

    assert client.post("/v1/logs/batch", headers=org["auth"], json=_batch("b", system_id)).status_code == 202
    _grade_all()
    rows = _rows(org["org_id"])
    assert len(rows) == 8
    for old, new in zip(rows[:4], rows[4:]):
        assert new == old
    assert [r["local"]["decision"] for r in rows[:4]] == ["breach", "breach", "clean", "breach"]
    graded_by = {r["graded"]["graded_by"] for r in rows}
    assert graded_by == ({"ai"} if judge == "stubbed" else {"rules"}), graded_by
