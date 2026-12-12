"""#510 (backend half, from L8) · a policy PUT writes only the fields it carries.

`update_policies` wrote ten fields unconditionally (the detection switches, the token threshold, the confidence, the
breach notice and its two destinations, the judge's provider and key mode), so a body that left one out wrote the
schema's default over what the workspace had chosen: a dashboard save sent before the stored policy had loaded reset
every one of them. `enforcement_mode`, `sdk_enforcement` and the model picks already kept what is stored when absent;
the ten now do too, and the account activity records what was stored, not the default of a field nobody sent.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app import urlsafety
from app.db import engine

CHOSEN = {
    "pii_detection": False, "prompt_injection": False, "regulated_data_mode": True,
    "max_token_threshold": 1234, "enforcement_mode": "monitor", "confidence_threshold": "low",
    "notify_on_breach": "none", "notify_email": "alerts@partial-put.test",
    "notify_webhook_url": "https://hooks.partial-put.test/foxy",
    "judge_provider": "openai", "judge_key_mode": "own",
}


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """The webhook URL is destination-checked and `.test` never resolves: pin it to a public address (#367)."""
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])


def _admin(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.put("/v1/policies", json=CHOSEN)
    assert r.status_code == 200, r.text
    return org, c


def _stored(c) -> dict:
    got = c.get("/v1/policies").json()
    return {k: got[k] for k in CHOSEN}


@pytest.mark.parametrize("body", [{"enforcement_mode": "block"}, {}], ids=["one-field", "empty"])
def test_a_partial_body_changes_nothing_it_does_not_carry(make_org, login, body):
    _, c = _admin(make_org, login)
    assert _stored(c) == CHOSEN
    r = c.put("/v1/policies", json=body)
    assert r.status_code == 200, r.text
    assert _stored(c) == {**CHOSEN, **body}


def test_a_field_that_is_sent_is_still_written(make_org, login):
    _, c = _admin(make_org, login)
    r = c.put("/v1/policies", json={"pii_detection": True, "notify_email": "", "notify_webhook_url": ""})
    assert r.status_code == 200, r.text
    got = _stored(c)
    assert got["pii_detection"] is True and got["notify_email"] is None and got["notify_webhook_url"] is None
    assert got["prompt_injection"] is False and got["notify_on_breach"] == "none"


def test_the_activity_records_what_was_stored(make_org, login):
    org, c = _admin(make_org, login)
    assert c.put("/v1/policies", json={"enforcement_mode": "block"}).status_code == 200
    with engine.begin() as conn:
        detail = conn.execute(text(
            "SELECT detail FROM account_actions WHERE org_id = :o AND action = 'policy.update' "
            "ORDER BY created_at DESC LIMIT 1"), {"o": org["org_id"]}).scalar_one()
    assert detail["notify_on_breach"] == "none" and detail["judge_key_mode"] == "own", detail


# ── L3 rework 1 · a stored value sent back unchanged never refuses a save ──────────────────────────────────────────
#
# Both clients send every field back (the dashboard's savePolicy, the desktop's save_body). A value stored when it
# was allowed, or before today's check, came back on every save and was judged again: a workspace downgraded after
# choosing Foxy's keys got 403 on any save (grading re-checks the plan, `judge_routing`), and a stored address that
# fails today's check got 422. Only a CHANGED value is judged now, as the webhook already was.

def _store(org_id, **cols) -> None:
    sets = ", ".join(f"{k} = :{k}" for k in cols)
    with engine.begin() as conn:
        conn.execute(text(f"UPDATE org_policies SET {sets} WHERE org_id = :o"), {**cols, "o": org_id})


def _sent_back(c, **changes) -> dict:
    """Every field as the clients send them: what GET returned, with `changes` on top."""
    return {**_stored(c), **changes}


def test_a_downgraded_workspace_with_foxys_keys_stored_still_saves(make_org, login):
    org, c = _admin(make_org, login)                 # a demo workspace: Foxy's keys are not on its plan
    _store(org["org_id"], judge_key_mode="platform")  # chosen while it had the plan, kept since
    r = c.put("/v1/policies", json=_sent_back(c, enforcement_mode="block"))
    assert r.status_code == 200, r.text
    got = _stored(c)
    assert got["enforcement_mode"] == "block" and got["judge_key_mode"] == "platform", got


def test_switching_to_foxys_keys_without_the_plan_is_still_refused(make_org, login):
    _, c = _admin(make_org, login)
    r = c.put("/v1/policies", json=_sent_back(c, judge_key_mode="platform"))
    assert r.status_code == 403, r.text
    assert _stored(c)["judge_key_mode"] == "own"


def test_a_stored_address_sent_back_unchanged_saves(make_org, login):
    org, c = _admin(make_org, login)
    _store(org["org_id"], notify_email="alerts-at-partial-put")    # stored before today's check
    r = c.put("/v1/policies", json=_sent_back(c, enforcement_mode="block"))
    assert r.status_code == 200, r.text
    assert _stored(c)["notify_email"] == "alerts-at-partial-put"


def test_a_new_malformed_address_is_still_refused(make_org, login):
    org, c = _admin(make_org, login)
    _store(org["org_id"], notify_email="alerts-at-partial-put")
    r = c.put("/v1/policies", json=_sent_back(c, notify_email="still-not-an-address"))
    assert r.status_code == 422, r.text
    assert _stored(c)["notify_email"] == "alerts-at-partial-put"
