"""L44 · the backend tidy-ups that need a database (foxy-extras plans/l44-dashboard-console.md).

- #639 · one `terms.record_acceptance` writes every terms acceptance. A Google sign-up and the welcome page's tick
  record exactly what they recorded at 6d299020; and a Google sign-up's scope for that write ends with it, so the
  rest of the request runs as every other sign-in door does before its session (`_scope_org` left the whole
  transaction as the confined role).
- #620 · a process still on the old pepper cannot authenticate a key a process on the new pepper has moved: the
  runbook's "restart every API process together", proved.
- #586 · the anchor check and the walk recompute the staff chain one way (`recompute_admin_head` was a second walk
  that skipped the stored link), and name a record the table contradicts one way (`out_of_order`).
"""

from __future__ import annotations

import types
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.db import SessionLocal, engine
from app.main import app
from app.models import Organization, User
from app.routers.terms import PRIVACY_VERSION, TERMS_VERSION

from test_admin_chain_retention import _anchor_at, _anchor_verdict, _chain, _no_anchors_either_side, _verify  # noqa: F401
from test_api_key_pepper_rotation import A, B, _ingest, _issue_key, _key_row, _hmac, peppers  # noqa: F401


def _acceptances(org_id) -> list[tuple]:
    with engine.begin() as conn:
        return [tuple(r) for r in conn.execute(
            text("SELECT terms_version, privacy_version, source FROM terms_acceptances WHERE org_id = :o"),
            {"o": str(org_id)})]


def _google(monkeypatch, claims: dict) -> None:
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)


# ── #639 ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_google_sign_up_and_the_welcome_tick_record_what_they_recorded_before(make_org, client, monkeypatch):
    """Same rows, same versions: one row each, the deployment's versions, the route's source; a second tick of the
    same pair writes nothing (200)."""
    # L50: Terms 2.8 (the 14-day money-back guarantee); L55: Privacy 3.22 (section 9, Live proof's results kept 400 days);
    # L62 rework 1: Privacy 3.23 (section 9, the deletion receipts and the erasure mail)
    assert (TERMS_VERSION, PRIVACY_VERSION) == ("2.8", "3.24")
    _google(monkeypatch, {"sub": "g-l44-new", "email": "new@l44.example", "email_verified": True, "name": "New"})
    assert client.post("/v1/auth/google", json={"credential": "tok", "terms_accepted": True}).status_code == 200
    db = SessionLocal()
    try:
        g_org = db.execute(select(User.org_id).where(User.email == "new@l44.example")).scalar_one()
    finally:
        db.close()
    assert _acceptances(g_org) == [("2.8", "3.24", "google")]

    org = make_org()
    with TestClient(app) as fresh:              # no session cookie from the sign-up above: the key alone
        first = fresh.post("/v1/terms/accept", headers=org["auth"])
        again = fresh.post("/v1/terms/accept", headers=org["auth"])
    assert (first.status_code, again.status_code) == (201, 200), (first.text, again.text)
    assert first.json() == {"status": "recorded", "terms_version": "2.8", "privacy_version": "3.24"}
    assert again.json()["status"] == "already_recorded"
    assert _acceptances(org["org_id"]) == [("2.8", "3.24", "welcome")]


def test_a_google_sign_up_gives_the_role_back_after_its_acceptance(monkeypatch):
    """`_provision_google_org` scoped the transaction to the new workspace for the FORCE-RLS write and left it so:
    anything the door read afterwards, before its commit, ran as the confined role. The write's scope ends with it."""
    from app.routers.auth_google import _provision_google_org
    db = SessionLocal()
    try:
        session_user = db.execute(text("SELECT session_user")).scalar()
        admin = _provision_google_org(db, "role@l44.example", "Role", "g-l44-role")
        assert db.execute(text("SELECT current_user")).scalar() == session_user, "the confined role outlived the write"
        assert db.get(Organization, admin.org_id) is not None
        db.flush()
        rows = db.execute(text("SELECT source FROM terms_acceptances WHERE org_id = :o"),
                          {"o": str(admin.org_id)}).scalars().all()
        assert rows == ["google"]
    finally:
        db.rollback()
        db.close()


# ── #620 ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_process_still_on_the_old_pepper_cannot_authenticate_a_moved_key(make_org, login, peppers):  # noqa: F811
    """A rolling restart's window: one process already on the new pepper moves the key on its first use; a process
    still on the old pepper alone (no previous pepper: it never saw the new one) then refuses it. The runbook
    recreates every API process together for this."""
    org = make_org(access="pro")
    key, key_id = _issue_key(login, org, "rolling")
    peppers(B, previous=A)                      # the restarted process
    assert _ingest(key) == 202
    assert _key_row(key_id).key_hash == _hmac(B, key)
    peppers(A)                                  # a process not yet restarted
    assert _ingest(key) == 401


# ── #586 ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_anchor_check_reads_a_rewritten_link_as_the_walk_does(make_staff):
    """An entry inside the anchored range whose stored `prev_hash` was rewritten: the walk says it does not follow
    the one before it; `recompute_admin_head` recomputed from its own link, ignored the stored one, and the anchor
    check answered that the chain matches the published root."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [3, 2, 1])
    _anchor_at(3, hashes[2], age_days=0.5)
    with engine.begin() as conn:
        conn.execute(text("UPDATE admin_actions SET prev_hash = :h WHERE seq = 2"), {"h": "0" * 64})
    walk = _verify()
    assert walk["ok"] is False and walk["kind"] == "out_of_order" and walk["first_broken_seq"] == 2, walk
    anchor = _anchor_verdict()
    assert anchor["ok"] is False, f"the anchor check reads a broken link as the published chain: {anchor}"
    # L44 rework 1 · R3 · and in the walk's word for it (it said `modified`)
    assert anchor["kind"] == walk["kind"] == "out_of_order", (walk, anchor)


def test_the_anchor_check_names_a_deleted_entry_as_the_walk_does(make_staff):
    """L44 rework 1 · R3 · an entry deleted from the middle of the anchored range: the walk says it is missing; the
    anchor check said the range was `modified`. Same fact, same word."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [5, 4, 3, 2])
    _anchor_at(4, hashes[3], age_days=0.5)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq = 2"))
    walk, anchor = _verify(), _anchor_verdict()
    assert walk["ok"] is False and walk["kind"] == "missing" and walk["first_broken_seq"] == 2, walk
    assert anchor["ok"] is False and anchor["kind"] == "missing", (walk, anchor)
