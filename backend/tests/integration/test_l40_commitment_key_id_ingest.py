"""#477 (L40, SDK 1.20.0) · the commitment key id ingests, chains and exports.

`event_metadata` is already in the record hash and in the export, so the id
needs no migration, no chain change and no verifier change: it is one more
allowlisted key. A resend that the SDK's degrade ladder stripped of it is the
same event (a duplicate, not a 409), and a row in the shape SDK 1.13.0 sent,
with no metadata at all, is still taken as it was.
"""

from __future__ import annotations

import uuid

KEY_ID = "ab" * 8                # 16 lowercase hex, the shape the SDK sends


def _event(**overrides):
    event = {
        "event_id": str(uuid.uuid4()),
        "client_id": "c" * 32,
        "client_seq": 1,
        "event_type": "interaction",
        "commitment_alg": "hmac-sha256",
        "prompt_hash": "a" * 64,
        "response_hash": "b" * 64,
        "token_count": 3,
        "policy_tag": "hipaa",
        "pii_signals": [],
        "event_metadata": {"commitment_key_id": KEY_ID},
    }
    event.update(overrides)
    return event


def _export(client, org) -> list:
    response = client.get("/v1/logs/export?format=json", headers=org["auth"])
    assert response.status_code == 200, response.text
    return response.json()["logs"]


def test_a_row_carrying_the_key_id_ingests_and_exports(make_org, client):
    org = make_org(access="demo")
    event = _event()
    response = client.post("/v1/logs/batch", headers=org["auth"], json=[event])
    assert response.status_code == 202, response.text
    assert response.json()["receipts"][0]["status"] == "accepted"
    [row] = [r for r in _export(client, org) if r["event_id"] == event["event_id"]]
    # Beside what the server adds (`policy_snapshot`), the id as it was sent.
    assert row["event_metadata"]["commitment_key_id"] == KEY_ID


def test_a_resend_stripped_of_the_id_is_the_same_event(make_org, client):
    org = make_org(access="demo")
    event = _event()
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[event]).status_code == 202
    stripped = dict(event, event_metadata={})
    again = client.post("/v1/logs/batch", headers=org["auth"], json=[stripped])
    assert again.status_code == 202, again.text
    assert again.json()["receipts"][0]["status"] == "duplicate"


def test_a_resend_under_another_key_is_still_a_conflict(make_org, client):
    org = make_org(access="demo")
    event = _event()
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[event]).status_code == 202
    other = dict(event, prompt_hash="d" * 64,
                 event_metadata={"commitment_key_id": "cd" * 8})
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[other]).status_code == 409


def test_a_row_in_the_1_13_0_shape_is_still_taken(make_org, client):
    org = make_org(access="demo")
    old = _event()
    del old["event_metadata"]
    response = client.post("/v1/logs/batch", headers=org["auth"], json=[old])
    assert response.status_code == 202, response.text
    [row] = [r for r in _export(client, org) if r["event_id"] == old["event_id"]]
    assert "commitment_key_id" not in (row["event_metadata"] or {})


def test_a_key_id_in_another_shape_is_refused(make_org, client):
    org = make_org(access="demo")
    response = client.post("/v1/logs/batch", headers=org["auth"],
                           json=[_event(event_metadata={"commitment_key_id": "patient-4417"})])
    assert response.status_code == 422
    assert "patient-4417" not in response.text
