"""Cut-over proof B2: production's verifier, run over this tree's exports, says what it should.

Customers already hold production's `verifier/foxy_verify.py` (8e6a083, vendored here with its sha256), and the
cut-over does not reach their copies. It knows chains up to V4; this tree writes V5. These tests pin what that old
reader says about what this tree exports, beside what this tree's own verifier says:

  (i)   a V5 export whose rows carry no `occurred_at` (every shipped client today): intact under both;
  (ii)  a mixed ledger, V4 rows written the way production writes them and then V5 rows from this tree, in one
        workspace (production's one live ledger becomes exactly this at the cut-over): intact under both;
  (iii) one tampered row: broken under both, at that row;
  (iv)  page 1 of a paged export: the old verifier calls it a whole ledger "verified from genesis". A KNOWN
        LIMITATION, pinned so it is never mistaken for a regression or quietly forgotten; this tree's verifier
        calls it a segment;
  (v)   a V5 row WITH `occurred_at`, exported by a non-UTC session: the old verifier says broken (it folds the
        rendered text, V5 folds the instant); intact under UTC. A false "broken", never a false "intact".

    python -m pytest tests/integration/test_prod_verifier_skew.py -q
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db import SessionLocal, get_db
from app.main import app, customer_api
from tests.integration.cutover_helpers import (
    NEW_VERIFIER, PROD_VERIFIER, PROD_VERIFIER_SHA256, ingest_like_8e6a083, new_verifier, org_like_production,
    prod_verifier, replay, sdk_1_11_0_posts, sha256_of,
)

#: The first four captured scenarios are written as production writes them (V4); the rest arrive after the cut-over.
BEFORE = ("observe_default_policy_no_agent", "observe_hipaa_agent_and_metadata", "block_mode_blocked",
          "block_mode_allowed")
AFTER = ("redact_mode_redacted", "observe_host_exception", "salted_commitment", "resend_after_lost_response")

ZONES = ("UTC", "America/Los_Angeles", "Asia/Karachi")


def _export(client, org, query: str = "") -> dict:
    r = client.get(f"/v1/logs/export?format=json{query}", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()


def _old_cli(tmp_path, body: dict) -> tuple[int, str]:
    """Production's verifier as a customer runs it: its own process, the file on disk."""
    path = tmp_path / "export.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(PROD_VERIFIER), path.name], cwd=tmp_path, capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"}, timeout=120)
    return proc.returncode, proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")


def _replay(client, org, scenarios) -> None:
    for post in sdk_1_11_0_posts(scenarios):
        r = replay(client, post, org["api_key"])
        assert r.status_code == 202, r.text
        assert r.json()["warnings"] == [], r.json()["warnings"]


def _mixed_ledger(client) -> tuple[dict, dict]:
    """V4 rows written by production's statements, then V5 rows from this tree's ingest, in one workspace."""
    org = org_like_production(access="evaluation")
    events = [e for post in sdk_1_11_0_posts(BEFORE) for e in json.loads(post["body"])]
    written = ingest_like_8e6a083(org, events)
    assert [r["seq"] for r in written["rows"]] == [1, 2, 3, 4]
    _replay(client, org, AFTER)
    return org, _export(client, org)


# ══ the vendored file is production's ═══════════════════════════════════════════════════════════════════════

def test_the_vendored_verifier_is_production_s_and_not_this_tree_s():
    assert sha256_of(PROD_VERIFIER) == PROD_VERIFIER_SHA256, (
        "fixtures/prod_8e6a083_foxy_verify.py is not 8e6a083:verifier/foxy_verify.py; restore it, never edit it")
    assert sha256_of(NEW_VERIFIER) != PROD_VERIFIER_SHA256
    src = PROD_VERIFIER.read_text(encoding="utf-8")
    assert "def verify_export(" in src and "normalize_occurred_at" not in src, (
        "the vendored file knows V5's normalisation, so it is not the old reader")


# ══ (i) V5, no occurred_at ══════════════════════════════════════════════════════════════════════════════════

def test_a_v5_export_of_real_1_11_0_traffic_is_intact_under_both(client, tmp_path):
    org = org_like_production(access="evaluation")
    _replay(client, org, None)
    body = _export(client, org)
    assert [r["chain_version"] for r in body["logs"]] == [5] * 8
    assert all(r["occurred_at"] is None for r in body["logs"])

    old = prod_verifier().verify_export(body)
    assert (old["ok"], old["count"], old["detail"]) == (True, 8, "chain intact"), old
    new = new_verifier().verify_export(body)
    assert new["ok"] is True and new["complete"] is True and new["count"] == 8, new
    assert old["head"] == new["head"] == body["logs"][-1]["chain_hash"]

    code, out = _old_cli(tmp_path, body)
    assert code == 0 and "[OK]   chain intact - 8 rows verified from genesis" in out, out


# ══ (ii) V4 then V5 in one ledger ═══════════════════════════════════════════════════════════════════════════

def test_a_mixed_ledger_v4_then_v5_is_intact_under_both(client):
    org, body = _mixed_ledger(client)
    rows = body["logs"]
    assert [r["chain_version"] for r in rows] == [4, 4, 4, 4, 5, 5, 5, 5], "not a mixed ledger"
    assert rows[4]["prev_hash"] == rows[3]["chain_hash"], "the first V5 row does not continue the V4 chain"
    assert [r["client_seq"] for r in rows] == list(range(1, 9)), "the client's sequence broke at the junction"

    old = prod_verifier().verify_export(body)
    assert (old["ok"], old["count"]) == (True, 8), old
    new = new_verifier().verify_export(body)
    assert new["ok"] is True and new["complete"] is True, new
    v = client.get("/v1/verify", headers=org["auth"]).json()
    assert v["ok"] is True and v["count"] == 8, v


# ══ (iii) tampering ═════════════════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("seq", [2, 6], ids=["a-v4-row", "a-v5-row"])
def test_one_tampered_row_is_broken_under_both_at_that_row(client, seq):
    _org, body = _mixed_ledger(client)
    row = next(r for r in body["logs"] if r["seq"] == seq)
    row["token_count"] += 1

    old = prod_verifier().verify_export(body)
    assert (old["ok"], old["first_broken_seq"]) == (False, seq), old
    assert old["detail"] == f"chain hash mismatch at seq {seq}", old
    new = new_verifier().verify_export(body)
    assert (new["ok"], new["first_broken_seq"]) == (False, seq), new


# ══ (iv) a paged export ═════════════════════════════════════════════════════════════════════════════════════

def _pages(client, org, limit: int) -> list[dict]:
    pages, url = [], f"/v1/logs/export?format=json&limit={limit}"
    while url:
        r = client.get(url, headers=org["auth"])
        assert r.status_code == 200, r.text
        pages.append(r.json())
        nxt = pages[-1]["page"]["next"]
        url = (urlparse(nxt).path + "?" + urlparse(nxt).query) if nxt else None
        assert len(pages) <= 5, "page.next never stopped"
    return pages


def test_page_one_of_a_paged_export_reads_as_a_whole_ledger_to_the_old_verifier(client, tmp_path):
    """THE KNOWN LIMITATION, PINNED. Production's verifier has no idea a file can be a page: it recomputes from
    genesis, finds rows 1 to 3 intact, and prints the same sentence it prints for a whole ledger. Reachable only
    past EXPORT_PAGE_MAX rows (10,000; production's ledger has 133), and the site serves this tree's verifier."""
    org = org_like_production(access="evaluation")
    _replay(client, org, None)
    pages = _pages(client, org, 3)
    assert [[r["seq"] for r in p["logs"]] for p in pages] == [[1, 2, 3], [4, 5, 6], [7, 8]]
    first = pages[0]

    old = prod_verifier().verify_export(first)
    assert (old["ok"], old["count"], old["head_seq"], old["detail"]) == (True, 3, 3, "chain intact"), old
    code, out = _old_cli(tmp_path, first)
    assert code == 0 and "[OK]   chain intact - 3 rows verified from genesis" in out, out

    new = new_verifier().verify_export(first)
    assert new["ok"] is True and new["complete"] is False, "this tree's verifier must call page 1 a segment"
    whole = new_verifier().verify_pages(pages)
    assert whole["ok"] is True and whole["complete"] is True and whole["count"] == 8, whole

    # and a later page alone, to the old reader, is a gap at its first row
    later = prod_verifier().verify_export(pages[1])
    assert (later["ok"], later["first_broken_seq"], later["detail"]) == (
        False, 4, "sequence gap before seq 4"), later


# ══ (v) occurred_at under a non-UTC session ═════════════════════════════════════════════════════════════════

@pytest.fixture
def in_zone():
    """A client whose request runs on a DB session pinned to `zone` (SET LOCAL, so it never reaches the pool), with
    the zone each session reported, so a test can prove the pin took. Same shape as test_chain_v5_occurred_at.py."""
    seen: list[str] = []

    def _client(zone: str) -> TestClient:
        def _db():
            db = SessionLocal()
            try:
                assert zone in ZONES, zone
                db.execute(text(f"SET LOCAL TimeZone = '{zone}'"))
                seen.append(db.execute(text("SHOW TimeZone")).scalar_one())
                yield db
            finally:
                db.rollback()
                db.close()
        customer_api.dependency_overrides[get_db] = _db
        return TestClient(app)

    yield _client, seen
    customer_api.dependency_overrides.pop(get_db, None)


def test_a_v5_row_with_occurred_at_is_broken_to_the_old_verifier_only_under_a_non_utc_session(in_zone):
    """The old verifier folds `occurred_at` as the export renders it; V5 folds the UTC instant. Under a UTC session
    the two texts are the same string; under any other zone they differ and the old reader says broken at the first
    such row. Production's database runs `Etc/UTC` (R0, 2026-10-06), and no shipped client sends the field today."""
    mk, seen = in_zone
    org = org_like_production(access="evaluation")
    sent_at = datetime(2026, 7, 18, 9, 31, tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=5, minutes=30)))
    rows = [{"prompt_hash": hashlib.sha256(f"p{i}".encode()).hexdigest(),
             "response_hash": hashlib.sha256(f"r{i}".encode()).hexdigest(),
             "token_count": 10 + i, "policy_tag": "hipaa", "event_id": str(uuid.uuid4()),
             "client_id": "c-occurred-at", "client_seq": i, "event_type": "interaction",
             "commitment_alg": "hmac-sha256", "occurred_at": (sent_at + timedelta(minutes=i)).isoformat()}
            for i in (1, 2)]
    assert mk("UTC").post("/v1/logs/batch", json=rows, headers=org["auth"]).status_code == 202

    verdicts = {}
    for zone in ZONES:
        body = _export(mk(zone), org)
        assert seen[-1] == zone, f"asked for {zone}, the session reported {seen[-1]}"
        assert [r["chain_version"] for r in body["logs"]] == [5, 5]
        assert all(r["occurred_at"] for r in body["logs"]), "the rows lost occurred_at; nothing is tested"
        new = new_verifier().verify_export(body)
        assert new["ok"] is True, (zone, new)
        old = prod_verifier().verify_export(body)
        verdicts[zone] = (old["ok"], old["first_broken_seq"], old["detail"])
    assert verdicts == {
        "UTC": (True, None, "chain intact"),
        "America/Los_Angeles": (False, 1, "chain hash mismatch at seq 1"),
        "Asia/Karachi": (False, 1, "chain hash mismatch at seq 1"),
    }, verdicts
