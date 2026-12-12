"""#477 (1.20.0) · which key made a record, carried with the record.

``event_metadata["commitment_key_id"]``: the first 16 hex characters of
HMAC-SHA-256 under the commitment key of a fixed label. Non-secret, the same for
the same key, different between keys. It rides on every keyed record, so the
clean path's payload is no longer metadata-free; ``foxy explain`` picks the key
by it and tries each in turn on a record that has none. A backend that does not
know the key refuses it, and the degrade ladder strips it as its newest rung.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from pathlib import Path

import pytest

from foxy_audit import client as client_module
from foxy_audit import dispatch, hashing, introspect


KEY_A = "ck_" + "a" * 40
KEY_B = "ck_" + "b" * 40
EVENT = "11111111-2222-4333-8444-555555555555"
PROMPT = "patient 4417 has a fever"


def as_1_19_0(payload: dict) -> dict:
    """``payload`` as 1.19.0 sent it, for the pins of the old payload (L40).

    1.20.0 adds ``event_metadata["commitment_key_id"]`` to every keyed row and
    nothing else. This checks the id is there, 16 hex characters, and takes it
    off, so a pin that held "nothing else changed" keeps holding exactly that.

    L56 (1.21.0) adds `egress_checked` to every record and `guard_mode` to a
    decorated one. 1.19.0 sent neither, so this checks each holds a value of its
    closed set and takes it off too. `egress_stopped` is left on: a pin that
    meets it saw a stop, which is not the old payload."""
    out = json.loads(json.dumps(payload))
    meta = out.get("event_metadata")
    if meta is not None:
        assert meta.pop("egress_checked") in ("compared", "nothing_to_compare"), meta
        if "guard_mode" in meta:
            assert meta.pop("guard_mode") in ("observe", "block", "redact"), meta
    if str(out.get("commitment_alg", "")).startswith("hmac-sha256"):
        assert re.fullmatch(r"[0-9a-f]{16}", meta.pop("commitment_key_id")), meta
    if meta is not None and not meta:
        del out["event_metadata"]
    return out


def _id(key: str) -> str:
    return hmac.new(key.encode("utf-8"), b"foxy-audit/commitment-key-id/v1",
                    hashlib.sha256).hexdigest()[:16]


@pytest.fixture(autouse=True)
def _clean_latch(monkeypatch):
    monkeypatch.setattr(dispatch, "_no_provenance", {})


def test_the_id_is_the_label_under_the_key_and_says_nothing_else():
    assert hashing.commitment_key_id(KEY_A) == _id(KEY_A)
    assert hashing.commitment_key_id(KEY_A) == hashing.commitment_key_id(KEY_A)
    assert hashing.commitment_key_id(KEY_A) != hashing.commitment_key_id(KEY_B)
    assert len(_id(KEY_A)) == 16 and int(_id(KEY_A), 16) >= 0
    assert KEY_A not in _id(KEY_A)


def _sent(tmp_path, monkeypatch, **kwargs):
    sent = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: sent.append(payload))
    foxy = client_module.FoxyClient(
        api_key="foxy_sk_test", endpoint="https://ledger.example.test",
        desktop_ping=False, spool_path=str(tmp_path / "spool.sqlite3"),
        client_id="c" * 32, commitment_key=KEY_A, **kwargs)
    return foxy, sent


def test_the_clean_path_carries_the_id_and_nothing_more(tmp_path, monkeypatch):
    foxy, sent = _sent(tmp_path, monkeypatch)
    foxy.log_interaction("hello", "world", "hipaa")
    # L56 (1.21.0) · beside the egress check's mark, which every record carries.
    assert sent[0]["event_metadata"] == {"commitment_key_id": _id(KEY_A), "egress_checked": "compared"}
    assert sent[0]["commitment_alg"].startswith("hmac-sha256")


def test_a_guarded_row_carries_it_beside_the_decision(tmp_path, monkeypatch):
    foxy, sent = _sent(tmp_path, monkeypatch)
    foxy.log_interaction("x", "", "hipaa", event_type="blocked", decision="blocked",
                         policy_rules=["pii.ssn"], blocked_reason="pii")
    meta = sent[0]["event_metadata"]
    assert meta["commitment_key_id"] == _id(KEY_A) and meta["decision"] == "blocked"


def test_a_callers_copy_is_replaced_by_the_sdks(tmp_path, monkeypatch):
    foxy, sent = _sent(tmp_path, monkeypatch)
    foxy.log_interaction("x", "y", "hipaa", metadata={"commitment_key_id": "f" * 16,
                                                      "request_id": "r1"})
    assert sent[0]["event_metadata"] == {"commitment_key_id": _id(KEY_A), "request_id": "r1",
                                         "egress_checked": "compared"}


def test_an_unkeyed_row_carries_no_id(monkeypatch):
    sent = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: sent.append(payload))
    receipts = []
    foxy = client_module.FoxyClient(api_key="", desktop_ping=False, commitment_key="",
                                    on_event=receipts.append)
    payloads = []
    monkeypatch.setattr(foxy, "_emit_receipt", lambda payload, submitted: payloads.append(payload))
    foxy.log_interaction("hello", "world", "hipaa")
    assert payloads[0]["commitment_alg"] == "sha256-legacy"
    # L56 (1.21.0) · the egress check's mark is its only metadata.
    assert payloads[0]["event_metadata"] == {"egress_checked": "compared"}


# ── the degrade ladder ─────────────────────────────────────────────────────
def test_the_key_id_rung_is_first_because_it_is_the_newest_key():
    """L56 (1.21.0) · the egress marks are newer still, so their rung is first and this one second."""
    assert dispatch._DEGRADE_LADDER[1][1] == ("commitment_key_id",)


def test_a_backend_that_does_not_know_the_id_still_gets_the_batch(tmp_path):
    """Production at 592ff8ca answers a 1.20.0 row with a 422; the row lands without the id."""
    # Here, not at the top: test_system_attribution imports `as_1_19_0` from this file.
    from test_system_attribution import _Response, _ack, _enqueue, _flush, _json, _receipts, _row
    seen = []

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        if any("commitment_key_id" in (e.get("event_metadata") or {}) for e in body):
            return _Response(422, text=_json([{
                "type": "value_error", "loc": ["body", 0],
                "msg": "Value error, event_metadata contains unsupported fields"}]))
        return _Response(202, payload=_ack(body))

    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://old-backend.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(1, {"commitment_key_id": _id(KEY_A)}))
    _flush(path, post)
    assert len(_receipts(path)) == 1
    assert len(seen) == 2 and seen[1][0]["event_metadata"] == {}
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_KEY_ID]
    assert (endpoint, dispatch._DEGRADED_KEY_ID) in dispatch._no_provenance


# ── foxy explain picks the key by id ───────────────────────────────────────
def _export(**meta) -> dict:
    row = {"seq": 1, "event_id": EVENT, "policy_tag": "hipaa",
           "commitment_alg": "hmac-sha256",
           "prompt_hash": hashing.commitment_hex(PROMPT, KEY_B)}
    if meta:
        row["event_metadata"] = meta
    return {"org_id": "o", "logs": [row]}


def _spy(monkeypatch):
    used = []
    real = hashing.commitment_hex

    def spy(value, key, salt=None):
        used.append(key)
        return real(value, key, salt)
    monkeypatch.setattr(introspect.hashing, "commitment_hex", spy)
    return used


def test_explain_uses_only_the_key_the_row_names(monkeypatch):
    export = _export(commitment_key_id=_id(KEY_B))
    used = _spy(monkeypatch)
    result = introspect.explain(PROMPT, event_id=EVENT, export=export,
                                commitment_key=[KEY_A, KEY_B])
    assert result.status != "hash_mismatch", result.message
    assert set(used) == {KEY_B}


@pytest.mark.parametrize("supplied", [[KEY_A], [], "", [""]])
def test_explain_says_none_of_the_keys_made_the_row(monkeypatch, supplied):
    """L40 rework 1 (R1) · the text was not checked, so this is not a mismatch: `key_not_supplied`."""
    export = _export(commitment_key_id=_id(KEY_B))
    used = _spy(monkeypatch)
    result = introspect.explain(PROMPT, event_id=EVENT, export=export,
                                commitment_key=supplied)
    assert result.status == "key_not_supplied", result.status
    assert "none of the keys" in result.message.lower()
    assert not result.ok
    assert used == []


def test_key_not_supplied_is_a_status_the_testbed_files_as_cannot():
    from foxy_testbed.core import FAMILY_CANNOT, family_of_status
    assert "key_not_supplied" in introspect.STATUSES
    assert family_of_status("key_not_supplied") == FAMILY_CANNOT


def test_explain_says_the_text_is_wrong_when_the_named_key_is_there(monkeypatch):
    result = introspect.explain("another prompt", event_id=EVENT,
                                export=_export(commitment_key_id=_id(KEY_B)),
                                commitment_key=[KEY_A, KEY_B])
    assert result.status == "hash_mismatch"
    assert "made this row" in result.message and "not the prompt" in result.message


def test_explain_tries_each_key_on_a_row_without_an_id(monkeypatch):
    export = _export()
    used = _spy(monkeypatch)
    result = introspect.explain(PROMPT, event_id=EVENT, export=export,
                                commitment_key=[KEY_A, KEY_B])
    assert result.status != "hash_mismatch", result.message
    assert used[:2] == [KEY_A, KEY_B]


# ── R7 (L40 rework 1) · a hand-set commitment key a person could guess ────────
STRONG = "k" * 32


@pytest.fixture
def warned(monkeypatch):
    monkeypatch.setattr(client_module, "_warned_key_short", [False], raising=False)
    monkeypatch.delenv("FOXY_COMMITMENT_KEY", raising=False)
    monkeypatch.delenv("FOXY_AUDIT_REQUIRED", raising=False)


def _build(tmp_path, **kwargs):
    return client_module.FoxyClient(
        api_key="foxy_sk_test", endpoint="https://ledger.example.test", desktop_ping=False,
        spool_path=str(tmp_path / "spool.sqlite3"), client_id="c" * 32, **kwargs)


def _says_short(caplog, level):
    return [r for r in caplog.records
            if r.levelno == level and "can be guessed" in r.getMessage()]


def test_a_short_hand_set_key_warns_once(tmp_path, caplog, warned):
    with caplog.at_level("WARNING", logger="foxy_audit"):
        _build(tmp_path, commitment_key="short-key")
        _build(tmp_path / "b", commitment_key="another-short")
    said = _says_short(caplog, logging.WARNING)
    assert len(said) == 1, [r.getMessage() for r in caplog.records]
    message = said[0].getMessage()
    assert "secrets.token_hex(32)" in message and "short-key" not in message


def test_the_environment_door_is_judged_too(tmp_path, caplog, warned, monkeypatch):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "short-key")
    with caplog.at_level("WARNING", logger="foxy_audit"):
        _build(tmp_path)
    assert len(_says_short(caplog, logging.WARNING)) == 1


def test_a_key_of_32_characters_or_more_is_silent(tmp_path, caplog, warned):
    with caplog.at_level("WARNING", logger="foxy_audit"):
        _build(tmp_path, commitment_key=STRONG)
    assert _says_short(caplog, logging.WARNING) == [] and _says_short(caplog, logging.ERROR) == []


def test_the_key_file_and_the_api_key_fallback_are_not_judged(tmp_path, caplog, warned):
    with caplog.at_level("WARNING", logger="foxy_audit"):
        _build(tmp_path)                                  # the key file, made here
    assert _says_short(caplog, logging.WARNING) == []


def test_audit_required_in_code_refuses_a_short_key(tmp_path, warned):
    with pytest.raises(ValueError) as caught:
        _build(tmp_path, commitment_key="short-key", audit_required=True)
    assert "secrets.token_hex(32)" in str(caught.value)
    assert "short-key" not in str(caught.value)


def test_audit_required_in_code_takes_a_strong_key(tmp_path, warned):
    _build(tmp_path, commitment_key=STRONG, audit_required=True)


def test_a_refused_short_key_leaves_nothing_on_disk(tmp_path, warned, monkeypatch):
    """L42 (#636) · the refusal runs before the client-id block, so no spool and no client id."""
    monkeypatch.delenv("FOXY_CLIENT_ID", raising=False)
    with pytest.raises(ValueError):
        client_module.FoxyClient(
            api_key="foxy_sk_test", endpoint="https://ledger.example.test", desktop_ping=False,
            spool_path=str(tmp_path / "spool" / "spool.sqlite3"), commitment_key="short-key",
            audit_required=True)
    assert sorted(tmp_path.rglob("*")) == []


def _refused_client(tmp_path, key_file, **kwargs):
    """L45 (#638) · a client with no client id given, whose key file holds no key, so it is refused."""
    spool = tmp_path / "spool" / "spool.sqlite3"
    key_file = key_file(spool)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text("not a key\n")
    with pytest.raises(OSError):
        client_module.FoxyClient(
            api_key="foxy_sk_test", endpoint="https://ledger.example.test", desktop_ping=False,
            spool_path=str(spool), **kwargs)
    return key_file


def test_a_refused_key_path_in_code_leaves_nothing_on_disk(tmp_path, warned, monkeypatch):
    """L45 (#638) · `commitment_key_path=` given in code that fails raises before the client-id block, as L42's
    short-key refusal does: no spool, no client id."""
    monkeypatch.delenv("FOXY_CLIENT_ID", raising=False)
    left = _refused_client(tmp_path, lambda spool: tmp_path / "keys" / "commitment.key",
                           commitment_key_path=str(tmp_path / "keys" / "commitment.key"))
    assert sorted(tmp_path.rglob("*")) == sorted([left.parent, left]), sorted(tmp_path.rglob("*"))


def test_a_refused_api_key_fallback_leaves_nothing_on_disk(tmp_path, warned, monkeypatch):
    """L45 (#638) · `audit_required=True` given in code refuses the API-key fallback (iris-b12) before the client-id
    block: the key file it found unusable is all there is."""
    monkeypatch.delenv("FOXY_CLIENT_ID", raising=False)
    monkeypatch.setattr(client_module, "_warned_key_fallback", set())
    left = _refused_client(tmp_path, lambda spool: Path(
        client_module.sidecar.default_key_path(str(spool))), audit_required=True)
    assert sorted(tmp_path.rglob("*")) == sorted([left.parent, left]), sorted(tmp_path.rglob("*"))


@pytest.mark.parametrize("door", ["none", "FOXY_AUDIT_REQUIRED", "audit_required=True"])
def test_the_api_key_fallback_is_not_judged(tmp_path, caplog, warned, monkeypatch, door):
    """L42 (#636) · a key file that can be neither read nor made: the API key stands in, and it is
    not judged as a hand-set key, though "foxy_sk_test" is short. In code, strict mode refuses
    the fallback itself (iris-b12), not the key's length."""
    monkeypatch.setattr(client_module, "_warned_key_fallback", set())

    def cannot(path):
        raise PermissionError(13, "denied", str(path))
    monkeypatch.setattr(client_module.sidecar, "load_or_create_key", cannot)
    if door == "FOXY_AUDIT_REQUIRED":
        monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "1")
    with caplog.at_level("WARNING", logger="foxy_audit"):
        if door == "audit_required=True":
            with pytest.raises(OSError) as caught:
                _build(tmp_path, audit_required=True)
            assert "can be neither read nor created" in str(caught.value)
        else:
            foxy = _build(tmp_path)
            assert foxy.cfg.commitment_key == "foxy_sk_test"
            assert any("can be neither read nor created" in r.getMessage() for r in caplog.records)
    assert _says_short(caplog, logging.WARNING) == [] and _says_short(caplog, logging.ERROR) == []


def test_the_environment_audit_door_logs_an_error_and_runs(tmp_path, caplog, warned, monkeypatch):
    monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "1")
    with caplog.at_level("WARNING", logger="foxy_audit"):
        foxy = _build(tmp_path, commitment_key="short-key")
    assert foxy.cfg.commitment_key == "short-key"
    assert len(_says_short(caplog, logging.ERROR)) == 1
