"""#393 · the judge payload is IDENTITY-BLIND as well as content-blind.

The projection every provider shares (`judge.content_blind_meta`) never carried
prompt or response text — but until #393 it carried the customer's identifiers
beside the grading signal: the two commitments, `event_id`, `client_id`,
`client_seq`, and `event_metadata`'s `request_id` / `trace_id` / `session_id` /
`id` / `retrieval_refs`. None of them buys a verdict anything (a grader with no
content cannot resolve an id, and a repeated commitment is something only the
ledger can see across events); each is a handle that ties one call in this
ledger to one call, one conversation or one record in the customer's own
systems. The owner's word (#290, 2026-09-21): "don't send the ids to the agents;
keep them in the database".

THE DENYLIST IS WRITTEN OUT HERE, not read from the module. The allowlist is
the mechanism; a guard that derived its denylist from the same module would
agree with any list the module happened to hold. What is asserted is the wire:
the three providers are driven through their own request path with the
transport stubbed (the harnesses of test_judge_metadata_bounds), and neither a
denylisted KEY nor a denylisted VALUE appears anywhere in what each would have
sent — the system prompt and the tool schemas included, not only the fenced
metadata. The ledger half — the stored `audit_logs` row still carries every one
of them — is tests/integration/test_judge_identity_blind_ledger.py.
"""

from __future__ import annotations

import json

import pytest

from app import gemini, judge, openai_judge, qwen_judge
from tests.test_judge_metadata_bounds import _gemini_call, _openai_body, _qwen_body

# ── the written denylist ────────────────────────────────────────────────────
# Top-level keys of the worker's `meta` that name the event, the client or the
# interaction. `org_id`, `seq`, `id` and `chain_hash` are the ledger's own and
# were never in the allowlist; they are listed so a future widening cannot add
# them by forgetting that this guard only knew five words.
IDENTITY_KEYS = frozenset({
    "prompt_hash", "response_hash", "event_id", "client_id", "client_seq",
    "org_id", "seq", "id", "chain_hash", "prev_hash", "system_id",
})
# event_metadata keys that identify a request, a conversation, a provider-side
# call or a customer record. `system_id` is R2's, pinned by test_system_id.py;
# it belongs on this list too.
IDENTITY_EVENT_METADATA_KEYS = frozenset({
    "request_id", "trace_id", "session_id", "id", "retrieval_refs", "system_id",
})

# Every value distinctive enough that its presence ANYWHERE in a request body —
# not only under the key it was sent as — is the leak.
MARK = "IDENT-393"
PROMPT_HASH = "f393" * 16
RESPONSE_HASH = "e393" * 16
EVENT_ID = "39300000-3930-4393-8393-000000000393"
CLIENT_ID = f"cli-{MARK}-client"
CLIENT_SEQ = 3930393


def _meta() -> dict:
    """Exactly the dict `worker._grade_one` builds, with every identifier set
    and a grading signal beside each of them so an emptied payload cannot
    pass by accident."""
    return {
        "prompt_hash": PROMPT_HASH, "response_hash": RESPONSE_HASH,
        "token_count": 42, "policy_tag": "hipaa", "pii_signals": ["phi"],
        "event_id": EVENT_ID, "event_type": "interaction",
        "commitment_alg": "hmac-sha256",
        "client_id": CLIENT_ID, "client_seq": CLIENT_SEQ,
        "event_metadata": {
            "request_id": f"req-{MARK}", "trace_id": f"trc-{MARK}",
            "session_id": f"ses-{MARK}", "id": f"rid-{MARK}",
            "retrieval_refs": [f"ref-{MARK}-1", f"ref-{MARK}-2"],
            "system_id": f"sys-{MARK}",
            "model": "gpt-5.6", "provider": "openai", "choice_count": 1,
            "tool_names": ["search"],
            # the REAL stamped shape, with the real sequence number: the first
            # cut of this fixture planted `received: 9` beside CLIENT_SEQ and
            # let `received` == client_seq escape the guard
            "client_seq_gap": {"expected": 1, "received": CLIENT_SEQ},
        },
    }


def _no_identifier_in(body_text: str, fenced: dict, provider: str) -> None:
    assert MARK not in body_text, f"{provider}: an identifier value reached the wire"
    assert PROMPT_HASH not in body_text, f"{provider}: the prompt commitment reached the wire"
    assert RESPONSE_HASH not in body_text, f"{provider}: the response commitment reached the wire"
    assert EVENT_ID not in body_text, f"{provider}: event_id reached the wire"
    assert str(CLIENT_SEQ) not in body_text, f"{provider}: client_seq reached the wire"
    assert not IDENTITY_KEYS & set(fenced), f"{provider}: {IDENTITY_KEYS & set(fenced)}"
    assert not IDENTITY_EVENT_METADATA_KEYS & set(fenced["event_metadata"]), (
        f"{provider}: {IDENTITY_EVENT_METADATA_KEYS & set(fenced['event_metadata'])}")


def _signal_survives(fenced: dict, provider: str) -> None:
    """CONTROL: a projection that dropped everything would satisfy the guard."""
    assert fenced["policy_tag"] == "hipaa", provider
    assert fenced["pii_signals"] == ["phi"], provider
    assert fenced["token_count"] == 42, provider
    assert fenced["commitment_alg"] == "hmac-sha256", provider
    assert fenced["event_metadata"] == {
        "model": "gpt-5.6", "provider": "openai", "choice_count": 1,
        "tool_names": ["search"], "client_seq_gap": CLIENT_SEQ - 1,
    }, provider


def test_openai_receives_no_identifier(monkeypatch):
    body = _openai_body(monkeypatch, _meta())
    fenced = json.loads(body["input"][1]["content"][0]["text"])["untrusted_metadata"]
    _no_identifier_in(json.dumps(body), fenced, "openai")
    _signal_survives(fenced, "openai")


def test_gemini_receives_no_identifier(monkeypatch):
    call = _gemini_call(monkeypatch, _meta())
    fenced = json.loads(call["contents"])["untrusted_metadata"]
    _no_identifier_in(call["system_instruction"] + call["contents"], fenced, "gemini")
    _signal_survives(fenced, "gemini")


def test_qwen_receives_no_identifier(monkeypatch):
    body = _qwen_body(monkeypatch, _meta())
    fenced = json.loads(body["messages"][1]["content"])["untrusted_metadata"]
    _no_identifier_in(json.dumps(body), fenced, "qwen")
    _signal_survives(fenced, "qwen")


def test_the_projection_alone_drops_every_identifier():
    """The same property at the function, for the direct callers (replay,
    tests) that never reach a provider module."""
    projected = judge.content_blind_meta(_meta())
    assert not IDENTITY_KEYS & set(projected)
    assert not IDENTITY_EVENT_METADATA_KEYS & set(projected["event_metadata"])
    assert MARK not in json.dumps(projected)


def test_the_denylist_and_the_allowlists_are_disjoint():
    """Cheap and static, so a future reader sees the list was DECIDED — the
    tests above are the ones that prove the property on the wire."""
    assert not IDENTITY_EVENT_METADATA_KEYS & judge.SAFE_EVENT_METADATA
    safe_keys = next(c for c in judge.content_blind_meta.__code__.co_consts
                     if isinstance(c, tuple) and "policy_tag" in c)
    assert not IDENTITY_KEYS & set(safe_keys)
    assert set(safe_keys) == {"token_count", "policy_tag", "pii_signals",
                              "event_type", "commitment_alg"}
    assert judge.SAFE_EVENT_METADATA == {
        "provider", "model", "choice_count", "tool_names", "client_seq_gap"}


@pytest.mark.parametrize("build", [
    lambda: gemini._build_system_prompt(
        {"pii_detection": True, "prompt_injection": True}, {"recent_graded": 1}),
    lambda: openai_judge._build_system_prompt(
        {"pii_detection": True, "prompt_injection": True}, {"recent_graded": 1}),
    lambda: qwen_judge._build_system_prompt(
        {"pii_detection": True, "prompt_injection": True}, {"recent_graded": 1},
        lookup_offered=True),
], ids=["gemini", "openai", "qwen"])
def test_no_system_prompt_tells_the_model_to_expect_a_commitment_or_an_id(build):
    """A prompt that says "you receive two commitments" or "flag repeated
    hashes" describes a field the model no longer has, and a model told to weigh
    an absent field grades something else instead."""
    text = build().lower()
    for phrase in ("repeated hashes", "repeated identical hashes",
                   "customer-keyed commitments", "receive hashes",
                   "request_id", "trace_id", "session_id", "retrieval_refs"):
        assert phrase not in text, phrase
    # the one sequence signal the backend itself stamps is still named
    assert "client_seq_gap" in text
