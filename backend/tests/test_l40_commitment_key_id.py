"""#477 (L40, SDK 1.20.0) · the backend takes `event_metadata["commitment_key_id"]`.

The id is 16 lowercase hex characters (the SDK's `hashing.commitment_key_id`),
accepted beside every other allowlisted key, refused in any other shape with the
phrase the SDK's degrade ladder reads, and never shown to the judge: a clean row
whose only metadata is the id projects exactly as a row without metadata did.
Hermetic: the ingest round trip and the export are in
`tests/integration/test_l40_commitment_key_id_ingest.py`.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app import judge
from app.schemas import LogIngest

KEY_ID = "ab" * 8                # 16 lowercase hex, the shape the SDK sends


def _ingest(**metadata):
    return LogIngest(prompt_hash="a" * 64, response_hash="b" * 64, token_count=3,
                     policy_tag="hipaa", commitment_alg="hmac-sha256",
                     event_metadata=metadata or None)


def test_the_key_id_is_accepted():
    assert _ingest(commitment_key_id=KEY_ID).event_metadata == {"commitment_key_id": KEY_ID}


def test_it_rides_beside_the_other_keys():
    row = _ingest(commitment_key_id=KEY_ID, decision="blocked", policy_rules=["pii.ssn"],
                  system_id="11111111-2222-4333-8444-555555555555")
    assert row.event_metadata["commitment_key_id"] == KEY_ID


@pytest.mark.parametrize("bad", ["AB" * 8, "ab" * 7 + "a", "ab" * 8 + "a",
                                 "patient-4417-mrn", 12345, None, ["ab" * 8]])
def test_any_other_shape_is_refused_by_name(bad):
    with pytest.raises(ValidationError) as caught:
        _ingest(commitment_key_id=bad)
    # The messages only: `input` is stripped by `main._validation_error_handler`.
    text = " ".join(e["msg"] for e in caught.value.errors())
    assert "event_metadata contains unsupported fields: commitment_key_id" in text
    assert "patient" not in text                       # the value is never quoted back


def test_the_judge_never_sees_it():
    with_id = judge.content_blind_meta({"token_count": 3, "policy_tag": "hipaa",
                                        "event_metadata": {"commitment_key_id": KEY_ID}})
    without = judge.content_blind_meta({"token_count": 3, "policy_tag": "hipaa",
                                        "event_metadata": None})
    assert with_id == without


def test_beside_other_keys_the_judge_sees_those_only():
    got = judge.content_blind_meta({"event_metadata": {"commitment_key_id": KEY_ID,
                                                       "decision": "blocked"}})
    assert "commitment_key_id" not in got["event_metadata"]


def test_an_empty_metadata_dict_projects_as_it_always_did():
    """L40 rework 1 (R8) · only a metadata of exactly the key id is read as none; `{}` is
    projected as `{}`, as it was before 1.20.0."""
    assert judge.content_blind_meta({"event_metadata": {}})["event_metadata"] == {}
