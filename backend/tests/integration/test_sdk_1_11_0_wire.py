"""Cut-over proof B1: what the SDK 1.11.0 client really sends is accepted here, and the chain holds.

Production's evaluators run SDK 1.11.0 (PyPI, production's `v1.11.0` tag, commit 804f4f25) and keep running it after
the cut-over; nobody can upgrade it for them. fixtures/sdk_1_11_0_requests.json holds the requests that client made,
taken from its own code by fixtures/sdk_1_11_0_capture.py (the JSON's `provenance` says how, with the sha256 of every
file it ran). Each one is replayed here byte for byte, with a key made the way production made a 1.11 user's key,
and the backend must answer what 1.11.0 needs:

  * a status below 400 and a JSON OBJECT: `dispatch._flush_spool` calls `raise_for_status()` and keeps any object as
    the event's receipt (a non-object body is wrapped, not failed, but an object is what the backend has to send);
  * a resend of one event_id is a `duplicate`, never a 409, or the spool retries it forever;
  * `GET /v1/policies` carries `sdk_enforcement`, the one field `org_policy._refresh` reads, in 1.11.0's vocabulary.

    python -m pytest tests/integration/test_sdk_1_11_0_wire.py -q
"""

from __future__ import annotations

import hashlib
import json
import re
import typing
import uuid

from sqlalchemy import text

from app.auth import current_pepper_id
from app.db import engine
from app.routers.policies import PolicyConfig
from app.schemas import COMMITMENT_ALGS
from tests.integration.cutover_helpers import (
    FIXTURES, KEY_MARKER, SDK_1_11_0_MODES, org_like_production, replay, sdk_1_11_0_fixture, sdk_1_11_0_posts,
)

#: Every scenario the capture ran: the kinds of event 1.11.0 emits, and its own resend.
SCENARIOS = {
    "observe_default_policy_no_agent", "observe_hipaa_agent_and_metadata", "block_mode_blocked",
    "block_mode_allowed", "redact_mode_redacted", "observe_host_exception", "salted_commitment",
    "resend_after_lost_response", "org_policy_fetch",
}

#: The fields 1.11.0's client.log_interaction can put in an event, and that the replayed rows must carry as sent.
CHAINED_FIELDS = ("prompt_hash", "response_hash", "token_count", "policy_tag", "agent", "pii_signals", "client_id",
                  "client_seq", "event_type", "commitment_alg")


def _events(posts=None) -> list[dict]:
    return [event for post in (posts or sdk_1_11_0_posts()) for event in json.loads(post["body"])]


def _unique_events() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for event in _events():
        out.setdefault(event["event_id"], event)
    return out


def _replay_all(client, org) -> list[tuple[dict, object]]:
    return [(post, replay(client, post, org["api_key"])) for post in sdk_1_11_0_posts()]


# ══ the capture is what it says it is ════════════════════════════════════════════════════════════════════════

def test_the_capture_is_what_its_provenance_says():
    fixture = sdk_1_11_0_fixture()
    prov = fixture["provenance"]
    assert prov["source_commit"] == "804f4f25bdfd4b47fd52dae74b3e4c908fcef413"
    assert prov["run"]["foxy_audit_version"] == "1.11.0"
    files = {path: digest for digest, path in (line.split("  ", 1) for line in prov["files_sha256"])}
    assert len(files) == len(prov["files_sha256"]) == 22, sorted(files)
    for name in ("client.py", "dispatch.py", "spool.py", "org_policy.py", "hashing.py", "config.py"):
        assert re.fullmatch(r"[0-9a-f]{64}", files[f"sdk/src/foxy_audit/{name}"]), name
    assert (FIXTURES / "sdk_1_11_0_capture.py").is_file(), "the script that made the capture is missing"
    assert {r["scenario"] for r in fixture["requests"]} == SCENARIOS

    for r in fixture["requests"]:
        body = r["body"].encode("utf-8")
        assert hashlib.sha256(body).hexdigest() == r["body_sha256"], f"{r['scenario']}: the body was edited"
        headers = dict(r["headers"])
        assert headers["Authorization"] == f"Bearer {KEY_MARKER}", "a recorded header carries a key"
        if r["method"] == "POST":
            assert int(headers["Content-Length"]) == len(body), r["scenario"]
            assert headers["Content-Type"] == "application/json"
    assert not re.search(r"foxy_sk_[0-9a-f]{8}", json.dumps(fixture)), "a key reached the fixture"


def test_1_11_0_puts_two_commitment_algorithms_on_the_wire_and_both_are_accepted_here():
    """The third, `sha256-legacy`, is chosen only by a client with no key, and a client with no key sends nothing
    (`FoxyConfig.enabled` is `bool(api_key)`). The capture measured it: a keyless call, zero requests. The backend
    still accepts it (test_commitment_alg.py) for rows an older SDK may have spooled."""
    on_wire = {e["commitment_alg"] for e in _events()}
    assert on_wire == {"hmac-sha256", "hmac-sha256-salted"}, on_wire
    assert on_wire <= COMMITMENT_ALGS
    assert sdk_1_11_0_fixture()["provenance"]["nokey_requests"] == 0


# ══ the replay ═══════════════════════════════════════════════════════════════════════════════════════════════

def test_every_captured_batch_gets_the_answer_1_11_0_keeps_as_its_receipt(client):
    org = org_like_production(access="evaluation")
    first_receipt: dict[str, dict] = {}
    statuses = []
    for post, r in _replay_all(client, org):
        assert r.status_code == 202, (post["scenario"], r.status_code, r.text)
        body = r.json()
        assert isinstance(body, dict), "1.11.0 keeps a JSON object as the receipt; this is not one"
        assert body["warnings"] == [], (post["scenario"], body["warnings"])
        sent = [e["event_id"] for e in json.loads(post["body"])]
        assert [rc["event_id"] for rc in body["receipts"]] == sent
        for rc in body["receipts"]:
            statuses.append(rc["status"])
            if rc["status"] == "accepted":
                first_receipt[rc["event_id"]] = rc
            else:
                original = first_receipt[rc["event_id"]]
                assert (rc["seq"], rc["chain_hash"]) == (original["seq"], original["chain_hash"]), (
                    "the resend's receipt names a different row than the original's")
    assert statuses == ["accepted"] * 8 + ["duplicate"], statuses


def test_the_rows_are_stored_as_sent_and_the_chain_validates(client):
    org = org_like_production(access="evaluation")
    _replay_all(client, org)
    with engine.connect() as conn:
        rows = {str(r["event_id"]): r for r in conn.execute(text(
            "SELECT * FROM audit_logs WHERE org_id = :o ORDER BY seq"), {"o": org["org_id"]}).mappings()}
    sent = _unique_events()
    assert set(rows) == set(sent), "a captured event is missing, or an extra row was written"
    for event_id, event in sent.items():
        row = rows[event_id]
        for field in CHAINED_FIELDS:
            assert row[field] == event.get(field), (event_id, field, row[field], event.get(field))
        stored = row["event_metadata"] or {}
        for k, v in (event.get("event_metadata") or {}).items():
            assert stored.get(k) == v, (event_id, k)
        assert row["chain_version"] == 5 and row["occurred_at"] is None
    assert [r["seq"] for r in rows.values()] == list(range(1, 9))

    v = client.get("/v1/verify", headers=org["auth"]).json()
    assert v["ok"] is True and v["count"] == 8 and v["first_broken_seq"] is None, v


def test_a_key_made_like_a_1_11_users_authenticates_and_is_stamped_on_first_use(client):
    """0082 added `api_keys.pepper_id` and stamped no row, so every production key arrives unstamped. It must still
    authenticate, and its first use stamps it, which the pepper rotation in the cut-over window relies on."""
    org = org_like_production(access="evaluation")
    key_id = uuid.UUID(org["api_key_id"])
    r = replay(client, sdk_1_11_0_posts(("observe_default_policy_no_agent",))[0], org["api_key"])
    assert r.status_code == 202, r.text
    with engine.connect() as conn:
        stamped, used = conn.execute(text("SELECT pepper_id, last_used_at FROM api_keys WHERE id = :i"),
                                     {"i": key_id}).one()
    assert stamped == current_pepper_id()
    assert used is not None


# ══ the org policy 1.11.0 reads ══════════════════════════════════════════════════════════════════════════════

def test_get_policies_answers_the_field_1_11_0_reads_in_its_own_vocabulary(client):
    org = org_like_production()
    fetch = next(r for r in sdk_1_11_0_fixture()["requests"] if r["scenario"] == "org_policy_fetch")
    assert (fetch["method"], fetch["path"]) == ("GET", "/v1/policies")

    r = replay(client, fetch, org["api_key"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body, dict) and "sdk_enforcement" in body, sorted(body)
    assert body["sdk_enforcement"] is None, "a workspace nobody configured must read as no opinion"

    # Every value the API can ever answer is one 1.11.0 understands. Read from the response model, not restated.
    answerable = set(typing.get_args(typing.get_args(PolicyConfig.model_fields["sdk_enforcement"].annotation)[0]))
    assert answerable == set(SDK_1_11_0_MODES), answerable
    for mode in SDK_1_11_0_MODES:
        with engine.begin() as conn:
            conn.execute(text("UPDATE org_policies SET sdk_enforcement = :m WHERE org_id = :o"),
                         {"m": mode, "o": org["org_id"]})
        got = replay(client, fetch, org["api_key"]).json()["sdk_enforcement"]
        assert got == mode, (mode, got)
