"""L55 · the trust badge's "Verified" changes meaning (f5-live-proof.md, section 1, 4 and Amendment 3, 4).

"Verified" now means Live proof's `chain` and `anchor` checks both passed in the last 24 hours: the workspace's newest
result of each is `pass` and ran no more than 24 hours ago. A confirmed anchor alone is no longer enough. "Not yet
checked" when neither check has ever run for the workspace; "Not verified" otherwise. Anchoring off is
`not_configured`, so such a workspace is never "Verified". The same rule answers the SVG (`badge_svg`), the status
JSON and the public page (`_aggregate_status`, `/verify/{token}`). The badge keeps its audited count (D9).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.db import SessionLocal
from app.models import Organization


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _token(org) -> str:
    db = SessionLocal()
    try:
        o = db.get(Organization, uuid.UUID(org["org_id"]))
        o.public_badge_token = "badge-" + org["org_id"].replace("-", "")[:20]
        token = o.public_badge_token
        db.commit()
    finally:
        db.close()
    return token


def _record(org, check, result, at):
    from app import proof
    db = SessionLocal()
    try:
        proof.record(db, check, uuid.UUID(org["org_id"]), proof.Outcome(result, {}), at)
        db.commit()
    finally:
        db.close()


def _three(client, token):
    svg = client.get(f"/v1/badge/{token}.svg").text
    status = client.get(f"/v1/badge/{token}/status").json()
    page = client.get(f"/verify/{token}").text
    return svg, status, page


def test_a_confirmed_anchor_alone_is_not_verified(make_org, client):
    from app.anchor import anchor_org
    from tests.integration.l54_helpers import seed_chain
    org = make_org(access="demo")
    seed_chain(org["org_id"], 2)
    db = SessionLocal()
    try:
        anchor_org(db, uuid.UUID(org["org_id"]), force=True)          # stub provider: confirmed
    finally:
        db.close()
    svg, status, page = _three(client, _token(org))
    assert "Not yet checked" in svg and "Verified<" not in svg, svg
    assert status["verified"] is False and status["anchored"] is True, status
    assert "Not yet checked" in page and "Verified &amp; anchored" not in page


def test_verified_when_chain_and_anchor_passed_in_the_last_24_hours(make_org, client):
    org = make_org()
    now = _now()
    _record(org, "chain", "pass", now - timedelta(hours=1))
    _record(org, "anchor", "pass", now - timedelta(hours=23))
    svg, status, page = _three(client, _token(org))
    assert "✓ Verified" in svg, svg
    assert status["verified"] is True, status
    assert "Verified" in page and "passed in the last 24 hours" in page


@pytest.mark.parametrize("chain,anchor", [
    (("pass", 1), ("fail", 1)),
    (("fail", 1), ("pass", 1)),
    (("pass", 25), ("pass", 1)),                 # the chain result is older than 24 hours
    (("pass", 1), ("not_configured", 1)),        # anchoring off is never Verified
    (("pass", 1), None),                         # the anchor check never ran
])
def test_not_verified_unless_both_passed_in_the_last_24_hours(make_org, client, chain, anchor):
    org = make_org()
    now = _now()
    _record(org, "chain", chain[0], now - timedelta(hours=chain[1]))
    if anchor is not None:
        _record(org, "anchor", anchor[0], now - timedelta(hours=anchor[1]))
    svg, status, page = _three(client, _token(org))
    assert "Not verified" in svg and "✓ Verified" not in svg, svg
    assert status["verified"] is False, status
    assert "Not verified" in page


def test_the_newest_result_decides_not_an_older_pass(make_org, client):
    org = make_org()
    now = _now()
    _record(org, "chain", "pass", now - timedelta(hours=3))
    _record(org, "chain", "fail", now - timedelta(hours=1))
    _record(org, "anchor", "pass", now - timedelta(hours=1))
    assert client.get(f"/v1/badge/{_token(org)}/status").json()["verified"] is False


def test_another_workspaces_results_never_verify_this_badge(make_org, client):
    org, other = make_org(), make_org()
    now = _now()
    _record(other, "chain", "pass", now)
    _record(other, "anchor", "pass", now)
    svg = client.get(f"/v1/badge/{_token(org)}.svg").text
    assert "Not yet checked" in svg, svg


def test_the_badge_reads_run_as_the_confined_role_scoped_to_the_tokens_workspace(make_org, client, monkeypatch):
    """After the token lookup (the login role), `proof_state` scopes the session to the badge's workspace, so its reads
    of `proof_checks`, and the count and anchor reads after it, run as the confined role (row-level security)."""
    from sqlalchemy import text
    from app.routers import badge
    org = make_org()
    token = _token(org)
    seen = []
    real = badge._scope_org

    def spy(db, org_id):
        real(db, org_id)
        seen.append((db.execute(text("SELECT current_user")).scalar(), str(org_id)))

    monkeypatch.setattr(badge, "_scope_org", spy)
    for path in (f"/v1/badge/{token}.svg", f"/v1/badge/{token}/status", f"/verify/{token}"):
        assert client.get(path).status_code == 200, path
    assert seen == [("foxy_app", org["org_id"])] * 3, seen
