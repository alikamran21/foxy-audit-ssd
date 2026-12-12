"""L43 · #584 (the owner, 2026-10-30, decision 1): a Google sign-up accepts the terms, and the acceptance is recorded.

A workspace made by `POST /v1/auth/google` (the homepage's dialog or the sign-in page) got an org, an admin and a
`primary` key and no `terms_acceptances` row: the person never saw the terms on that path. Now both pages hold the
Google button until an "I agree to the Terms of Service and Privacy Policy" box is ticked and send `terms_accepted`
with the credential. A press that would create a workspace without it creates nothing and says why; with it, the
backend writes the acceptance (source `google`, the versions this deployment serves) in the transaction that creates
the workspace. A Google sign-in to an existing workspace records nothing new, ticked or not.
"""

from __future__ import annotations

import types

from sqlalchemy import select, text

from app.db import SessionLocal, engine
from app.models import Organization, User
from app.routers.terms import PRIVACY_VERSION, TERMS_VERSION

URL = "/v1/auth/google"


def _configure(monkeypatch, claims: dict) -> None:
    from app.routers import auth_google
    monkeypatch.setattr(auth_google, "get_settings",
                        lambda: types.SimpleNamespace(google_oauth_client_id="test-client-id", trial_days=7,
                                                      quota_for=lambda tier: 500))
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: claims)


def _acceptances(org_id) -> list[dict]:
    with engine.begin() as conn:
        return [dict(r) for r in conn.execute(text("SELECT * FROM terms_acceptances WHERE org_id = :o"),
                                              {"o": str(org_id)}).mappings()]


def _org_of(email: str):
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.email == email)).scalars().first()
        return None if user is None else db.get(Organization, user.org_id)
    finally:
        db.close()


def test_a_google_sign_up_records_the_terms_acceptance_with_the_workspace(client, monkeypatch):
    _configure(monkeypatch, {"sub": "g-l43-new", "email": "new@l43.example", "email_verified": True, "name": "New"})
    r = client.post(URL, json={"credential": "tok", "terms_accepted": True})
    assert r.status_code == 200, r.text
    org = _org_of("new@l43.example")
    assert org is not None, "no workspace was created"
    rows = _acceptances(org.id)
    assert len(rows) == 1, f"a Google sign-up wrote {len(rows)} acceptances"
    (row,) = rows
    assert (row["terms_version"], row["privacy_version"], row["source"]) == (TERMS_VERSION, PRIVACY_VERSION, "google")


def test_a_google_sign_up_without_the_tick_creates_nothing_and_says_why(client, monkeypatch):
    _configure(monkeypatch, {"sub": "g-l43-untick", "email": "untick@l43.example", "email_verified": True})
    for body in ({"credential": "tok"}, {"credential": "tok", "terms_accepted": False}):
        r = client.post(URL, json=body)
        assert r.status_code == 400, r.text
        assert "Terms of Service and Privacy Policy" in r.json()["detail"]
        assert not client.cookies.get("session"), "a refused sign-up was signed in"
    assert _org_of("untick@l43.example") is None, "a workspace was created with no terms accepted"


def test_a_google_sign_in_to_an_existing_workspace_records_nothing(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _configure(monkeypatch, {"sub": "g-l43-existing", "email": org["admin_email"], "email_verified": True})
    for body in ({"credential": "tok"}, {"credential": "tok", "terms_accepted": True}):
        r = client.post(URL, json=body)
        assert r.status_code == 200, r.text
    assert _acceptances(org["org_id"]) == [], "a sign-in to an existing workspace recorded an acceptance"
