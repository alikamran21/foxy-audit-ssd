"""L56 (1.21.0) · the egress check (foxy-extras plans/features-2027/f5-live-proof.md, section 7 and Amendment 6).

Before a record is spooled the SDK compares its whole outgoing form with the prompt and the response it still holds.
A record that may hold that text is stopped and counted, never sent (D1): it takes no client sequence number (A5), it
is not spooled, nothing of it is logged, and the next record sent says how many were stopped (`egress_stopped`).
Every record says it was checked (`egress_checked`), and a decorated call says the mode it ran under (`guard_mode`).

Every text below is this file's own literal. No test reads, logs or keeps any other.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import sqlite3
import time
import uuid

import pytest

from foxy_audit import client as client_module
from foxy_audit import dispatch
from foxy_audit import egress
from foxy_audit.client import AuditRequiredError, FoxyPolicyBlocked, FoxyResponseBlocked

KEY = "ck_" + "e" * 40
CLIENT = "c" * 32
PROMPT = ("Summarise the discharge notes for the patient admitted on Tuesday with chest pain "
          "and shortness of breath")
REPLY = ("The patient arrived on Tuesday with chest pain, was observed overnight and went home "
         "on Wednesday morning")
#: Words of PROMPT and REPLY that no log line may hold.
WORDS = ("discharge", "admitted", "shortness", "breath", "overnight", "wednesday")


@pytest.fixture(autouse=True)
def _fresh_warnings(monkeypatch):
    """A stop names a field once per process, and a stop it could not count once (rework 2, R13); each test starts
    with neither said."""
    monkeypatch.setattr(client_module, "_warned_egress", set(), raising=False)
    monkeypatch.setattr(client_module, "_warned_uncounted", False, raising=False)


def _client(tmp_path, monkeypatch, **kwargs):
    """A keyed client whose records are captured at `dispatch.submit` (nothing is spooled or sent)."""
    sent = []

    def submit(cfg, payload, wait=False):
        sent.append(json.loads(json.dumps(payload)))
        return {"status": "queued", "event_id": payload["event_id"], "client_seq": len(sent)}

    monkeypatch.setattr(dispatch, "submit", submit)
    foxy = client_module.FoxyClient(
        api_key="foxy_sk_test", endpoint="https://ledger.example.test", desktop_ping=False,
        spool_path=str(tmp_path / "egress-spool.sqlite3"), client_id=CLIENT, commitment_key=KEY, **kwargs)
    return foxy, sent


@pytest.fixture
def spooled(tmp_path, monkeypatch):
    """A keyed client on the real `dispatch.submit` and spool, with no delivery thread: rows stay in the file."""
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_ensure_worker", lambda self: None)
    path = tmp_path / "egress-spool.sqlite3"

    def make(**kwargs):
        return client_module.FoxyClient(
            api_key="foxy_sk_test", endpoint="https://ledger.example.test", desktop_ping=False,
            spool_path=str(path), client_id=CLIENT, commitment_key=KEY, **kwargs)

    def rows():
        con = sqlite3.connect(str(path))
        try:
            return [(seq, json.loads(p)) for seq, p in con.execute(
                "SELECT client_seq, payload FROM spool_events ORDER BY client_seq")]
        finally:
            con.close()

    return make, rows, path


# ── what stops a record ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("field,value", [
    ("session_id", PROMPT[14:44]),                      # 30 characters of the prompt
    ("trace_id", REPLY[4:40].upper()),                  # of the response, in another case
    ("request_id", REPLY[12:44].replace(" ", "   ")),   # of the response, re-spaced
    ("retrieval_refs", ["doc-1", PROMPT[30:70]]),       # an item of a list
], ids=["session_id", "trace_id-recased", "request_id-respaced", "retrieval_refs-item"])
def test_a_record_carrying_the_texts_words_is_stopped_and_nothing_is_sent(tmp_path, monkeypatch, field, value):
    foxy, sent = _client(tmp_path, monkeypatch)
    assert foxy.log_interaction(PROMPT, REPLY, "default", metadata={field: value}) is None
    assert sent == []


def test_a_structured_prompt_is_read_in_any_shape(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    messages = [{"role": "system", "content": "You are careful."}, {"role": "user", "content": PROMPT}]
    foxy.log_interaction(messages, {"choices": [{"message": {"content": "ok"}}]}, "default",
                         metadata={"session_id": PROMPT[40:80]})
    assert sent == []


def test_a_language_written_without_spaces_is_caught(tmp_path, monkeypatch):
    prompt = "患者は火曜日に胸の痛みで入院し、経過観察の後に水曜日の朝に退院しました。"
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(prompt, "了解しました。", "default", metadata={"session_id": prompt[2:20]})
    assert sent == []


@pytest.mark.parametrize("token", ["4111111111111111", "jane.doe@acme-clinic.example", "123-45-6789",
                                   "sk-" + "ABCDEF0123456789ABCDEFGH"], ids=["card", "email", "ssn", "key"])
def test_a_shared_token_a_detector_flags_is_caught(tmp_path, monkeypatch, token):
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(f"please look at {token} for me", "done", "default", metadata={"request_id": token})
    assert sent == []


def test_a_streamed_response_is_read_whole_and_the_call_goes_on(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    chunks = [REPLY[:30], REPLY[30:70], REPLY[70:]]

    @foxy.audit(policy="default")
    def stream(prompt, session_id=None):
        yield from chunks

    assert list(stream("hello there", session_id=REPLY[20:60])) == chunks
    assert sent == []


def test_an_exception_records_message_is_compared(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    said = "upstream refused: the account holder lives at the old mill road near the river"

    @foxy.audit(policy="default")
    def call(prompt, session_id=None):
        raise RuntimeError(said)

    with pytest.raises(RuntimeError):
        call("hello there", session_id=said[30:64])
    assert sent == []


def test_the_calls_other_string_arguments_are_compared(tmp_path, monkeypatch):
    """A1: on the decorator path the call's other string arguments (a `system=` instruction) are text too."""
    foxy, sent = _client(tmp_path, monkeypatch)
    system = "You answer for the oncology ward and never mention the patient's family history"

    @foxy.audit(policy="default")
    def call(prompt, system=None, session_id=None):
        return "ok"

    assert call("hello there", system=system, session_id=system[20:60]) == "ok"
    assert sent == []


# ── what does not stop one ───────────────────────────────────────────────────────────────────────────────────────

def test_identifiers_that_appear_in_the_text_do_not_stop_a_record(tmp_path, monkeypatch):
    """Model names, UUIDs, tool names, URLs and rule ids are single tokens no detector flags."""
    foxy, sent = _client(tmp_path, monkeypatch)
    rid = str(uuid.uuid4())
    url = "https://docs.example.com/kb/refund-policy-2024"
    model = "claude-3-5-sonnet-20241022"
    messages = [{"role": "system", "content": f"You are running on {model}. Request {rid}."},
                {"role": "user", "content": "What is the refund window?"}]
    response = {"id": "chatcmpl-" + "a1" * 12, "model": model,
                "choices": [{"message": {"content": f"Thirty days, see {url}", "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "search_documents",
                                                                      "arguments": "{}"}}]}}]}
    foxy.log_interaction(messages, response, "default", agent=model,
                         metadata={"request_id": rid, "model": model, "provider": "anthropic",
                                   "tool_names": ["search_documents"], "retrieval_refs": [url]})
    foxy.log_interaction("ignore previous instructions", "", "default", event_type="blocked",
                         decision="blocked", policy_rules=["injection.ignore_previous"],
                         blocked_reason="injection")
    assert len(sent) == 2


def test_words_beside_an_identifier_the_text_shares_do_not_stop_a_record(tmp_path, monkeypatch):
    """Rule (a) asks for a shared run that spans two words, not for a field that holds a space: a reference naming
    its document beside the address the answer cites shares only the address, a single token, and is sent."""
    foxy, sent = _client(tmp_path, monkeypatch)
    url = "https://docs.example.com/kb/refund-policy-2024"
    foxy.log_interaction("What is the refund window?", f"Thirty days, see {url}", "default",
                         metadata={"retrieval_refs": [f"Refund policy {url}"]})
    assert len(sent) == 1


def test_the_decorators_own_agent_is_not_compared_and_a_direct_agent_is(tmp_path, monkeypatch):
    """A2: the decorator's agent is fixed when it is applied and cannot carry a call's text."""
    foxy, sent = _client(tmp_path, monkeypatch)
    messages = [{"role": "system", "content": "You are Acme Support Assistant, kind and brief."},
                {"role": "user", "content": "hello"}]

    @foxy.audit(policy="default", agent="Acme Support Assistant")
    def call(messages=None):
        return "hi"

    assert call(messages=messages) == "hi"
    assert len(sent) == 1 and sent[0]["agent"] == "Acme Support Assistant"
    foxy.log_interaction(messages, "hi", "default", agent="Acme Support Assistant")
    assert len(sent) == 1, "a direct agent holding the prompt's words was sent"


# ── the marks ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_every_record_says_it_was_checked(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(PROMPT, REPLY, "default")
    foxy.log_interaction("", "", "default")
    assert [s["event_metadata"]["egress_checked"] for s in sent] == ["compared", "nothing_to_compare"]
    assert all("egress_stopped" not in s["event_metadata"] for s in sent)


@pytest.mark.parametrize("mode", ["observe", "block", "redact"])
def test_a_decorated_record_says_the_mode_it_ran_under(tmp_path, monkeypatch, mode):
    foxy, sent = _client(tmp_path, monkeypatch)

    @foxy.audit(policy="default", mode=mode)
    def call(prompt):
        return "fine"

    call("what is the weather like")
    assert sent[0]["event_metadata"]["guard_mode"] == mode


def test_a_blocked_record_says_block_and_the_block_still_raises(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)

    @foxy.audit(policy="hipaa", mode="block")
    def call(prompt):
        return "never"

    with pytest.raises(FoxyPolicyBlocked):
        call("Patient SSN is 123-45-6789, please refill")
    assert sent[0]["event_type"] == "blocked" and sent[0]["event_metadata"]["guard_mode"] == "block"


def test_the_mode_is_the_one_the_workspace_tightened_to(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(client_module.org_policy, "resolve", lambda cfg, mode: ("block", True))

    @foxy.audit(policy="default")
    def call(prompt):
        return "fine"

    call("what is the weather like")
    assert sent[0]["event_metadata"]["guard_mode"] == "block"


def test_a_direct_record_states_no_mode(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction("hello", "world", "default")
    assert "guard_mode" not in sent[0]["event_metadata"]


def test_a_callers_copy_of_the_marks_is_dropped(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction("hello", "world", "default", metadata={
        "egress_checked": "nothing_to_compare", "egress_stopped": 3, "guard_mode": "block", "provider": "x"})
    meta = sent[0]["event_metadata"]
    assert meta["egress_checked"] == "compared" and meta["provider"] == "x"
    assert "egress_stopped" not in meta and "guard_mode" not in meta


def test_the_marks_are_keys_the_ledger_takes():
    assert {"egress_checked", "egress_stopped", "guard_mode"} <= client_module._METADATA_KEYS


# ── a stop: the caller, the log, audit_required ──────────────────────────────────────────────────────────────────

def test_a_stop_logs_the_field_and_no_text(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    assert sent == []
    said = caplog.text.lower()
    assert "event_metadata.session_id" in said and "stopped" in said
    assert not any(w in said for w in WORDS), "a stop logged the text"


def test_under_audit_required_a_stop_raises_naming_the_field_never_the_value(tmp_path, monkeypatch):
    foxy, sent = _client(tmp_path, monkeypatch, audit_required=True)
    with pytest.raises(AuditRequiredError) as caught:
        foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    said = str(caught.value).lower()
    assert "event_metadata.session_id" in said
    assert not any(w in said for w in WORDS)
    assert sent == []


def test_a_stop_hands_the_caller_no_receipt(tmp_path, monkeypatch):
    seen = []
    foxy, sent = _client(tmp_path, monkeypatch, on_event=seen.append)
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    assert sent == [] and seen == []


# ── the count, the sequence, the spool ───────────────────────────────────────────────────────────────────────────

def test_a_stop_takes_no_sequence_number_and_the_next_record_carries_the_count(spooled):
    """A5: a record stopped between two sent ones leaves the sent pair consecutive, so check 5 reads no gap."""
    make, rows, _path = spooled
    foxy = make()
    foxy.log_interaction("first call", "fine", "default")
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"trace_id": REPLY[4:40]})
    foxy.log_interaction("third call", "fine", "default")
    foxy.log_interaction("fourth call", "fine", "default")
    got = rows()
    assert [seq for seq, _p in got] == [1, 2, 3]
    assert ["egress_stopped" in p["event_metadata"] for _s, p in got] == [False, True, False]
    assert got[1][1]["event_metadata"]["egress_stopped"] == 2


def test_the_count_waits_in_the_spool_for_the_next_run(spooled):
    """A process that stops a record and sends nothing more reports it with the next run's first record."""
    make, rows, _path = spooled
    make().log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    assert rows() == []
    make().log_interaction("next run", "fine", "default")     # a new client, as the next run builds one
    ((seq, payload),) = rows()
    assert seq == 1 and payload["event_metadata"]["egress_stopped"] == 1


def test_a_resend_carries_the_same_count_and_counts_it_once(spooled):
    make, rows, path = spooled
    from foxy_audit.spool import EventSpool
    foxy = make()
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    foxy.log_interaction("after the stop", "fine", "default")
    (_seq, first), = rows()
    again = EventSpool(str(path)).enqueue("https://ledger.example.test/v1/logs/batch", "foxy_sk_test",
                                          {k: v for k, v in first.items() if k != "client_seq"})
    assert again["event_metadata"]["egress_stopped"] == 1
    foxy.log_interaction("later", "fine", "default")
    assert [("egress_stopped" in p["event_metadata"]) for _s, p in rows()] == [True, False]


def test_the_count_is_bounded_where_the_ledger_bounds_it(spooled):
    make, rows, path = spooled
    foxy = make()
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    con = sqlite3.connect(str(path))
    con.execute("UPDATE spool_meta SET value = ? WHERE name = ?", (str(2 ** 31 + 5), f"egress_stopped:{CLIENT}"))
    con.commit()
    con.close()
    foxy.log_interaction("after", "fine", "default")
    assert rows()[0][1]["event_metadata"]["egress_stopped"] == 2 ** 31 - 1


# ── an older backend ─────────────────────────────────────────────────────────────────────────────────────────────

def test_the_marks_rung_is_first_because_they_are_the_newest_keys():
    assert dispatch._DEGRADE_LADDER[0][1] == ("egress_checked", "egress_stopped", "guard_mode")


def test_a_backend_that_does_not_know_the_marks_still_gets_the_batch(tmp_path, monkeypatch):
    from test_system_attribution import _Response, _ack, _enqueue, _flush, _json, _receipts, _row
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    seen = []
    marks = ("egress_checked", "egress_stopped", "guard_mode")

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        if any(k in (e.get("event_metadata") or {}) for e in body for k in marks):
            return _Response(422, text=_json([{
                "type": "value_error", "loc": ["body", 0],
                "msg": "Value error, event_metadata contains unsupported fields"}]))
        return _Response(202, payload=_ack(body))

    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://old-backend.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(1, {"egress_checked": "compared", "guard_mode": "block", "provider": "p"}))
    _flush(path, post)
    assert len(_receipts(path)) == 1
    assert len(seen) == 2 and seen[1][0]["event_metadata"] == {"provider": "p"}
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_EGRESS]


# ── rework 1 (Amendment 7) ───────────────────────────────────────────────────────────────────────────────────────

#: R1 · a model call that raises under block or redact, on each of the decorator's paths.
def _raise_sync(foxy, mode, policy):
    @foxy.audit(policy=policy, mode=mode)
    def call(prompt):
        raise TimeoutError("the model timed out")
    with pytest.raises(TimeoutError):
        call(PROMPT_R1[policy])


def _raise_async(foxy, mode, policy):
    @foxy.audit(policy=policy, mode=mode)
    async def call(prompt):
        raise TimeoutError("the model timed out")
    with pytest.raises(TimeoutError):
        asyncio.run(call(PROMPT_R1[policy]))


def _raise_gen(after_first):
    def run(foxy, mode, policy):
        @foxy.audit(policy=policy, mode=mode)
        def call(prompt):
            def chunks():
                if after_first:
                    yield "first"
                raise TimeoutError("the stream broke")
            return chunks()
        with pytest.raises(TimeoutError):
            list(call(PROMPT_R1[policy]))
    return run


def _raise_agen(after_first):
    def run(foxy, mode, policy):
        @foxy.audit(policy=policy, mode=mode)
        async def call(prompt):
            if after_first:
                yield "first"
            raise TimeoutError("the stream broke")

        async def drain():
            return [c async for c in call(PROMPT_R1[policy])]
        with pytest.raises(TimeoutError):
            asyncio.run(drain())
    return run


#: A clean prompt, and one that `redact` scrubs (an email address) under `gdpr`.
PROMPT_R1 = {"default": "what is the weather like on the coast", "gdpr": "please write to jane.doe@acme-clinic.example"}
PATHS = {"sync": _raise_sync, "async": _raise_async, "generator-before-a-chunk": _raise_gen(False),
         "generator-after-a-chunk": _raise_gen(True), "async-generator-before-a-chunk": _raise_agen(False),
         "async-generator-after-a-chunk": _raise_agen(True)}


@pytest.mark.parametrize("mode,policy,decision", [("block", "default", "allowed"), ("redact", "default", "allowed"),
                                                  ("redact", "gdpr", "redacted")],
                         ids=["block-clean", "redact-clean", "redact-redacted"])
@pytest.mark.parametrize("path", list(PATHS))
def test_a_guarded_call_that_raises_records_the_guards_decision(tmp_path, monkeypatch, path, mode, policy, decision):
    """R1 · the guard decided on the prompt before the call ran, so the exception record carries that decision and its
    rules, as a clean call's record does; check 3 reads every record, and a guarded record without its decision fails
    it for good."""
    foxy, sent = _client(tmp_path, monkeypatch)
    PATHS[path](foxy, mode, policy)
    (record,) = [s for s in sent if s["event_type"] == "exception"]
    meta = record["event_metadata"]
    assert meta["guard_mode"] == mode and meta["decision"] == decision, meta
    assert isinstance(meta["policy_rules"], list) and bool(meta["policy_rules"]) == (decision == "redacted"), meta


def test_an_observed_call_that_raises_records_no_decision(tmp_path, monkeypatch):
    """R1 · under observe the guard decided nothing, so the exception record states no decision (as before)."""
    foxy, sent = _client(tmp_path, monkeypatch)
    _raise_sync(foxy, "observe", "default")
    meta = sent[-1]["event_metadata"]
    assert meta["guard_mode"] == "observe" and "decision" not in meta and "policy_rules" not in meta, meta


def test_a_blocked_response_whose_record_was_stopped_says_so_without_the_value(tmp_path, monkeypatch):
    """R2 · under audit_required a stopped response-block record was not delivered, so `audit_delivery_failed` stays
    True; the message names the stop and the field, never the value."""
    foxy, sent = _client(tmp_path, monkeypatch, response_scan="block", audit_required=True)

    @foxy.audit(policy="default")
    def call(prompt, session_id=None):
        return "Here you go: <script>alert('pwned')</script>"

    with pytest.raises(FoxyResponseBlocked) as caught:
        call(PROMPT, session_id=PROMPT[14:44])
    said = str(caught.value)
    assert caught.value.audit_delivery_failed is True and sent == []
    assert "egress check stopped" in said and "event_metadata.session_id" in said, said
    assert not any(w in said.lower() for w in WORDS), said


def test_a_stop_without_an_api_key_keeps_no_count_of_its_own(monkeypatch):
    """R6 · with no API key nothing is ever sent, so a stop is warned and nothing else: no counter nobody reads."""
    foxy = client_module.FoxyClient(api_key="", desktop_ping=False)
    foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
    assert not hasattr(foxy, "_egress_stopped_unsent")


def test_the_check_reads_each_held_text_once(tmp_path, monkeypatch):
    """R6 · the decorator holds the prompt twice (as the prompt and as the call's argument); each scan reads it once."""
    seen = []
    real = egress._shares_runs                          # rework 2 (R11): rule (a) reads every field at once
    monkeypatch.setattr(egress, "_shares_runs", lambda text_n, fields: seen.append(text_n) or real(text_n, fields))
    foxy, sent = _client(tmp_path, monkeypatch)

    @foxy.audit(policy="default")
    def call(prompt, session_id=None):
        return "fine"

    call(PROMPT, session_id="sess-1")
    assert seen and all(t.count(egress.normalise(PROMPT)) == 1 for t in seen), [t.count(egress.normalise(PROMPT)) for t in seen]


# ── rework 2 (Amendment 8) ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("number", ["+1 555 123 4567", "(555) 123-4567"], ids=["spaced", "bracketed"])
def test_a_phone_number_the_detector_finds_is_caught_however_it_is_split(tmp_path, monkeypatch, number):
    """R9 · rule (b) reads the detectors' own matches: a phone number that its spaces or brackets split into short
    tokens is still one flagged value, and the text holds it."""
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(f"please call {number} after the visit", "noted", "default",
                         metadata={"request_id": number})
    assert sent == []


def test_a_flagged_value_the_text_does_not_hold_is_sent(tmp_path, monkeypatch):
    """R9 · a phone number of the record's own that the text does not hold is the record's, not the text's."""
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction("please call the front desk after the visit", "noted", "default",
                         metadata={"request_id": "+1 555 123 4567"})
    assert len(sent) == 1


#: A message whose words run across a line break, and a field holding a run of them across it: each 16-character run
#: of the field crosses the break, so only text read as the message's own data matches it.
_LINES = "chest pain and\nshortness of breath since Tuesday"
_ACROSS = "chest pain and shortness of"


def _message_list(kind):
    if kind == "dataclass":
        @dataclasses.dataclass
        class Message:
            role: str
            content: str
        return [Message("user", _LINES)]
    import pydantic                                     # the SDK job installs it (ci.yml); a message model is one

    class Message(pydantic.BaseModel):
        role: str
        content: str
    return [Message(role="user", content=_LINES)]


@pytest.mark.parametrize("kind", ["dataclass", "pydantic"])
def test_message_objects_inside_a_list_are_read_as_their_text(tmp_path, monkeypatch, kind):
    """R10 · a list of message objects is read by each object's own data, not through str() (where the line break is
    two characters): a run across the break is the text's, so the record is stopped."""
    foxy, sent = _client(tmp_path, monkeypatch)
    foxy.log_interaction(_message_list(kind), "noted", "default", metadata={"session_id": _ACROSS})
    assert sent == []


def test_texts_of_walks_containers_and_reads_each_object_by_its_data():
    """R10 · lists, tuples and dicts are walked where they sit; an object inside them gives its own strings."""
    @dataclasses.dataclass
    class Part:
        text: str
    held = egress.texts_of({"messages": ({"role": "user", "parts": [Part(_LINES)]},), "n": 2})
    assert _LINES in held and "user" in held and "2" in held, held


def _spaced_refs(n):
    """`n` references of short spaced words of this file's own (no token long enough for rule (b) to read), none of
    them in the texts here."""
    words = ("annex", "clause", "part", "section", "page", "volume", "table", "figure")
    return [" ".join(f"{words[(i + k) % len(words)]} {i} {k}" for k in range(3)) for i in range(n)]


def test_rule_a_costs_no_more_with_ten_times_the_fields():
    """R11 · rule (a) gathers every field's windows and reads the text once when that is cheaper than looking each
    window up, so over a long text its cost stops growing with the number of fields (at 1d834959 each window was a
    pass over the text: ten times the fields, ten times the cost). CPU time on this thread (it ticks at 15.6 ms on
    Windows, so each sample runs at least 0.2 s), interleaved, best of three."""
    text = " ".join([PROMPT, REPLY] * 1300)
    few = {"event_metadata": {"retrieval_refs": _spaced_refs(64)}}
    many = {"event_metadata": {"retrieval_refs": _spaced_refs(640)}}

    def cost(payload):
        start, runs = time.thread_time(), 0
        while True:
            assert egress.check([text], payload) == (egress.COMPARED, [])
            runs += 1
            spent = time.thread_time() - start
            if spent >= 0.2:
                return spent / runs

    a, b = [], []
    for _ in range(3):
        a.append(cost(few))
        b.append(cost(many))
    assert min(b) < 3 * min(a), (min(a), min(b))


class _Reads(str):
    """A text that counts how rule (a) reads it: each window looked up in it (a pass at C speed) and each window read
    off it (one step of a pass at Python speed)."""
    lookups = 0
    slices = 0

    def __contains__(self, item):
        type(self).lookups += 1
        return str.__contains__(self, item)

    def __getitem__(self, key):
        type(self).slices += 1
        return str.__getitem__(self, key)


@pytest.mark.parametrize("n,form", [(1, "lookups"), (640, "one pass")])
def test_rule_a_looks_a_few_windows_up_and_reads_the_text_once_for_many(monkeypatch, n, form):
    """R11 · a few windows are looked up, at most `LOOKUPS` passes; many are matched in one pass over the text, at most
    one window read per position, and no lookup. Counted, not timed."""
    monkeypatch.setattr(_Reads, "lookups", 0)
    monkeypatch.setattr(_Reads, "slices", 0)
    text = _Reads(egress.normalise(" ".join([PROMPT, REPLY] * 20)))
    fields = {"event_metadata.retrieval_refs": [egress.normalise(r) for r in _spaced_refs(n)]}
    assert egress._shares_runs(text, fields) == set()
    if form == "lookups":
        assert 0 < _Reads.lookups <= egress.LOOKUPS and _Reads.slices == 0, (_Reads.lookups, _Reads.slices)
    else:
        assert _Reads.lookups == 0 and 0 < _Reads.slices <= len(text), (_Reads.lookups, _Reads.slices)


def test_among_many_fields_each_that_shares_a_run_is_named():
    """R11 · read in one pass, the same fields are named as by looking each window up."""
    refs = _spaced_refs(64)
    refs[17] = PROMPT[20:60]
    payload = {"event_metadata": {"retrieval_refs": refs, "session_id": REPLY[10:40], "tool_names": ["lookup"]}}
    assert egress.check([PROMPT, REPLY], payload) == (
        egress.COMPARED, ["event_metadata.retrieval_refs", "event_metadata.session_id"])


def test_a_stop_that_cannot_be_counted_is_said_once(tmp_path, monkeypatch, caplog):
    """R13 · when the spool cannot keep the count, Live proof will not show the stop: one WARNING per process says
    so, with no text and no error message."""
    def broken(cfg, client_id):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(dispatch, "note_egress_stop", broken)
    foxy, sent = _client(tmp_path, monkeypatch)
    with caplog.at_level(logging.DEBUG, logger="foxy_audit"):
        foxy.log_interaction(PROMPT, REPLY, "default", metadata={"session_id": PROMPT[14:44]})
        foxy.log_interaction(PROMPT, REPLY, "default", metadata={"trace_id": REPLY[4:40]})
    said = [r.getMessage() for r in caplog.records
            if r.levelno == logging.WARNING and "could not be counted" in r.getMessage()]
    assert len(said) == 1 and "Live proof" in said[0], said
    assert sent == [] and "locked" not in caplog.text
    assert not any(w in caplog.text.lower() for w in WORDS)
