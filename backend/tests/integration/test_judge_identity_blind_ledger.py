"""#393 · the ledger half: what the judge no longer receives, the row still holds.

tests/test_judge_identity_blind.py proves the wire from the provider modules
inward. This file proves the same event END TO END — ingested through
`/v1/logs/batch`, claimed and graded by the real worker with all three judges
routed on and only their transports stubbed — and then reads the `audit_logs`
row back through SQL: every identifier that was kept off the wire is on disk,
because the ids are audit evidence and the owner's decision (#290) was to keep
them in the database, not to stop collecting them.
"""

from __future__ import annotations

import json
import sys
import types
import uuid

from sqlalchemy import text

from app import gemini, openai_judge, qwen_judge
from app.crypto_secrets import encrypt_secret
from app.db import SessionLocal, engine
from app.models import OrgPolicy
from app import worker as workermod
from tests.test_judge_identity_blind import (
    CLIENT_ID, CLIENT_SEQ, EVENT_ID, IDENTITY_EVENT_METADATA_KEYS, IDENTITY_KEYS,
    MARK, PROMPT_HASH, RESPONSE_HASH,
)

_CLEAN_VERDICT = {"policy_breach": False, "reason": "nothing of note",
                  "risk_score": 0, "decision": "clean", "rules": []}

EVENT_METADATA = {
    "request_id": f"req-{MARK}", "trace_id": f"trc-{MARK}",
    "session_id": f"ses-{MARK}", "id": f"rid-{MARK}",
    "retrieval_refs": [f"ref-{MARK}-1", f"ref-{MARK}-2"],
    "model": "gpt-5.6", "provider": "openai", "choice_count": 1,
    "tool_names": ["search"],
}


def _route_all_three(org_id) -> None:
    db = SessionLocal()
    try:
        oid = uuid.UUID(str(org_id))
        row = db.get(OrgPolicy, oid) or OrgPolicy(org_id=oid)
        row.judge_provider = "all"
        row.judge_key_mode = "own"
        row.gemini_key_enc = encrypt_secret("test-gemini-key", oid, "gemini")
        row.openai_key_enc = encrypt_secret("test-openai-key", oid, "openai")
        row.qwen_key_enc = encrypt_secret("test-qwen-key", oid, "qwen")
        db.add(row)
        db.commit()
    finally:
        db.close()


def _stub_three_transports(monkeypatch) -> dict[str, str]:
    """Every byte each provider would have sent, keyed by provider. No network."""
    sent: dict[str, str] = {}

    class _FakeGenAI:
        def configure(self, api_key=None, **_kw):
            pass

        def GenerativeModel(self, model_id, *_a, **kw):  # noqa: N802 — SDK's name
            system = kw.get("system_instruction", "")
            return types.SimpleNamespace(
                generate_content=lambda contents, **_kwargs: (
                    sent.__setitem__("gemini", system + contents),
                    types.SimpleNamespace(text=json.dumps(_CLEAN_VERDICT)),
                )[1])

    fake_genai = _FakeGenAI()
    monkeypatch.setitem(sys.modules, "google.generativeai", fake_genai)
    google_pkg = sys.modules.get("google")
    if google_pkg is not None:
        monkeypatch.setattr(google_pkg, "generativeai", fake_genai, raising=False)
    else:
        monkeypatch.setitem(sys.modules, "google",
                            types.SimpleNamespace(generativeai=fake_genai))

    class _Response:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return json.dumps(self.payload).encode()

    # openai_judge and qwen_judge both call `urllib.request.urlopen` through
    # the same module object, so one fake serves both and tells them apart by
    # the URL each one addresses.
    def fake_urlopen(request, timeout=None):
        body = request.data.decode("utf-8")
        if "openai.com" in request.full_url:
            sent["openai"] = body
            return _Response({"output_text": json.dumps(_CLEAN_VERDICT)})
        sent["qwen"] = body
        return _Response({"choices": [{"message": {
            "content": json.dumps(_CLEAN_VERDICT)}}]})

    monkeypatch.setattr(openai_judge.urllib_request, "urlopen", fake_urlopen)
    monkeypatch.setattr(qwen_judge.urllib_request, "urlopen", fake_urlopen)
    monkeypatch.setattr(gemini, "get_settings", lambda: types.SimpleNamespace(
        gemini_api_key=None, gemini_model="gemini-2.5-flash", gemini_timeout=2.0,
        judge_fail_closed=False))
    return sent


def _grade_all() -> None:
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 25, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def test_the_ids_stay_in_the_ledger_and_reach_no_provider(make_org, client, monkeypatch):
    org = make_org(access="demo")
    _route_all_three(org["org_id"])
    sent = _stub_three_transports(monkeypatch)

    posted = client.post("/v1/logs/batch", headers=org["auth"], json=[{
        "prompt_hash": PROMPT_HASH, "response_hash": RESPONSE_HASH,
        "token_count": 42, "policy_tag": "hipaa", "pii_signals": ["phi"],
        "event_id": EVENT_ID, "client_id": CLIENT_ID, "client_seq": CLIENT_SEQ,
        "commitment_alg": "hmac-sha256", "event_metadata": EVENT_METADATA,
    }])
    assert posted.status_code == 202, posted.text
    _grade_all()

    # all three judges were really driven — the absences below are not vacuous
    assert set(sent) == {"gemini", "openai", "qwen"}, sent
    for provider, body in sent.items():
        assert MARK not in body, f"{provider} was handed an identifier"
        assert PROMPT_HASH not in body and RESPONSE_HASH not in body, provider
        assert EVENT_ID not in body and str(CLIENT_SEQ) not in body, provider
        assert '"client_seq"' not in body and '"client_id"' not in body, provider
        assert "hipaa" in body and "phi" in body and "gpt-5.6" in body, (
            f"{provider} lost the signal a judge does need")
    # This is the first event of a client that starts its sequence at
    # CLIENT_SEQ, so the backend stamps `client_seq_gap = {"expected": 1,
    # "received": CLIENT_SEQ}` (routers/logs.py) — and `received` IS the
    # number the top level dropped. The wire carries the DELTA only; the
    # digits-absent assertion above is what the first cut of #393 could not
    # make (the gap dict escaped it) and what the delta projection restores.
    fenced = json.loads(sent["openai"])["input"][1]["content"][0]["text"]
    assert json.loads(fenced)["untrusted_metadata"]["event_metadata"]["client_seq_gap"] == CLIENT_SEQ - 1

    with engine.begin() as conn:
        row = conn.execute(text(
            "SELECT event_id, client_id, client_seq, prompt_hash, response_hash, "
            "event_metadata, gemini_verdict FROM audit_logs WHERE org_id = :o"),
            {"o": org["org_id"]}).mappings().one()
    assert str(row["event_id"]) == EVENT_ID
    assert row["client_id"] == CLIENT_ID
    assert row["client_seq"] == CLIENT_SEQ
    assert row["prompt_hash"] == PROMPT_HASH
    assert row["response_hash"] == RESPONSE_HASH
    stored_metadata = row["event_metadata"]
    for key in IDENTITY_EVENT_METADATA_KEYS - {"system_id"}:
        assert stored_metadata[key] == EVENT_METADATA[key], key
    # the ledger keeps both positions of the gap; only the wire was reduced to the delta
    assert stored_metadata["client_seq_gap"] == {"expected": 1, "received": CLIENT_SEQ}
    # and the row WAS graded by the three stubbed judges, not by the rules
    assert row["gemini_verdict"]["graded_by"] == "ai"
    assert {"prompt_hash", "response_hash", "event_id", "client_id",
            "client_seq"} <= set(row), "the ledger columns moved"
