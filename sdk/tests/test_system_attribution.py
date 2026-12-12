"""R3 — the SDK SENDS an AI-system attribution (`event_metadata["system_id"]`).

R1 built the inventory, R2 taught the wire to accept an attribution, and this is
the half that produces one. Six surfaces, and this file is organised by them:

  1. THE LADDER AND THE LATCH (dispatch.py) — the `system_id` rung goes FIRST
     because it is the newest key, and a refusal that NAMES an id is resolved
     PER SYSTEM and never latched. That split is #256, and it is the reason this
     phase is not one more rung.
  2. THE CALLER'S API (client.py) — client-level default, decorator override,
     and the spelling validated at every configure-time door.
  3. THE RESERVATION — `system_id` is SDK-managed, so a caller's `metadata=`
     copy is dropped like the guard's and the ruleset's.
  4. BYTE-IDENTITY OF THE UNAFFECTED PATH — proved against the FROZEN 1.13.0
     client, not asserted.
  5. OLD SPOOL ROWS — a spool written before this release flushes clean.
  6. (the backend half of the sixth surface lives in
     backend/tests/integration/test_system_id.py, where the refusals are made.)

Run with:  cd sdk && python -m pytest tests/test_system_attribution.py -q
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import sqlite3
import sys
import uuid
from pathlib import Path

import pytest

from foxy_audit import FoxyClient, FoxyPolicyBlocked
from foxy_audit import client as client_module
from foxy_audit import dispatch, hashing

#: Two canonical ids, so "the healthy one kept its attribution" is a statement
#: about a DIFFERENT system rather than about the same one twice.
LIVE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
RETIRED = "9c5b94b1-35ad-49bb-b118-8e8fc24abf80"
OTHER_RETIRED = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str, filename: str):
    """Import a frozen fixture inside the package namespace.

    Loaded as ``foxy_audit._<name>`` so its relative ``from . import dispatch,
    hashing, …`` resolves against the real package — which is exactly what is
    wanted here: the only module being compared across eras is this one.
    """
    full = f"foxy_audit._{name}"
    if full in sys.modules:
        return sys.modules[full]
    spec = importlib.util.spec_from_file_location(full, FIXTURES / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[full] = module
    spec.loader.exec_module(module)
    return module


from test_commitment_key_id import as_1_19_0  # noqa: E402  L40 (#477)
OLD_CLIENT = _load("client_1_13_0", "client_1_13_0.py")


# ───────────────────────────── the harness ───────────────────────────────────

class _Response:
    def __init__(self, status_code, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload if payload is not None else {"status": "accepted"}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("HTTP %s" % self.status_code)


def _ack(body) -> dict:
    """The backend's acknowledgement (`routers/logs.py`, `ingest_batch`): one receipt per event posted. Since #414
    only a reply whose receipts name an event delivers it."""
    return {"status": "pending", "count": len(body),
            "receipts": [{"event_id": event["event_id"], "status": "accepted"} for event in body]}


#: R2's OWN WORDING, copied from `routers/logs.py:_validate_system_attributions`
#: rather than paraphrased. The whole latch split turns on this message naming
#: the id, so a test that invented a friendlier sentence would be guarding a
#: message the backend does not send.
_RETIRED_DETAIL = (
    "event_metadata contains unsupported fields: system_id {id} names an AI "
    "system that has been RETIRED, and a retired system accepts no new events. "
    "Its existing evidence is untouched. Attribute this event to a system still "
    "in service, or declare a new one.")
#: The other semantic refusal — undeclared, or another tenant's. One branch on
#: purpose (an existence oracle otherwise), and it names the id too.
_UNDECLARED_DETAIL = (
    "event_metadata contains unsupported fields: system_id {id} names no AI "
    "system in this workspace. Declare it with POST /v1/systems, or send the "
    "event without an attribution.")
#: A CAPABILITY refusal — `schemas.py`'s allowlist message. ⚠ IT IS A LIST, and
#: that is the whole discriminator: it comes out of a pydantic validator as a
#: `RequestValidationError`, which is always a list of error objects, while the
#: ownership refusals above are `HTTPException(detail="…")` and serialise as a
#: bare string. Copied from what the running app actually emits.
_CAPABILITY_DETAIL = [{
    "type": "value_error", "loc": ["body", 0, "event_metadata"],
    "msg": "Value error, event_metadata contains unsupported fields"}]


def _echoing_capability_detail(event):
    """🔴 THE SAME REFUSAL FROM A BACKEND OLDER THAN 2026-08-25.

    FastAPI's STOCK `RequestValidationError` handler puts the rejected value in
    `input` — for a list body, the whole event — so a capability refusal about a
    completely unrelated unknown key comes back quoting our own live `system_id`
    verbatim. `main._validation_error_handler` strips that, and it only exists
    from `eeed428`; every older deployment echoes, the frozen production one
    included.

    So this is not an unlucky coincidence to be tolerated. It is what the
    MAJORITY of deployments in the field send, and the shape check is what
    stands between it and a receipt saying a healthy system was retired.
    """
    return [{
        "type": "value_error", "loc": ["body", 0, "event_metadata"],
        "msg": "Value error, event_metadata contains unsupported fields",
        "input": dict(event.get("event_metadata") or {}),
        "ctx": {"error": {}},
        "url": "https://errors.pydantic.dev/2.13/v/value_error"}]


def _backend(seen, refuse=None, capability=(), echo=False):
    """A backend that answers with REAL R2 shapes, at the HTTP boundary.

    ``refuse`` maps a system id to the message template that refuses it —
    SEMANTIC, `HTTPException`, so a bare-string `detail`, and only the FIRST
    offending id in the batch is named, because `_validate_system_attributions`
    raises on the first one it meets. ``capability`` names event_metadata keys
    this backend does not know at all, answered the way pydantic answers.
    ``echo`` makes it a pre-`eeed428` backend, which quotes the event back.
    """
    refuse = refuse or {}

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        for event in body:
            metadata = event.get("event_metadata") or {}
            for key in capability:
                if key in metadata:
                    detail = (_echoing_capability_detail(event) if echo
                              else _CAPABILITY_DETAIL)
                    return _Response(422, text=json.dumps({"detail": detail}))
        for event in body:
            metadata = event.get("event_metadata") or {}
            spelling = metadata.get("system_id")
            if spelling in refuse:
                return _Response(422, text=json.dumps(
                    {"detail": refuse[spelling].format(id=spelling)}))
        return _Response(202, payload=_ack(body))
    return post


def _json(detail):
    return json.dumps({"detail": detail})


def _row(seq, metadata):
    return {
        "event_id": "00000000-0000-4000-8000-%012d" % seq,
        "client_id": "c" * 32, "client_seq": seq,
        "event_type": "interaction", "commitment_alg": "hmac-sha256",
        "prompt_hash": "a" * 64, "response_hash": "b" * 64,
        "token_count": 3, "policy_tag": "hipaa", "pii_signals": [],
        "event_metadata": metadata,
    }


def _enqueue(path, endpoint, *payloads):
    from foxy_audit.spool import EventSpool
    spool = EventSpool(path)
    for payload in payloads:
        spool.enqueue(endpoint, "foxy_sk_test", payload)
    return spool


def _receipts(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return [json.loads(r["receipt"])
                for r in conn.execute(
                    "SELECT receipt, event_id FROM spool_receipts "
                    "ORDER BY event_id").fetchall()]
    finally:
        conn.close()


@pytest.fixture(autouse=True)
def _clean_latch(monkeypatch):
    """No latch may leak between tests — it is process-global by design."""
    monkeypatch.setattr(dispatch, "_no_provenance", {})


def _flush(path, post, times=1):
    """Flush ``path`` through a PRIVATE dispatcher whose ``_post`` is ``post``.

    ⚠ NOT `dispatch._DISPATCHER`, AND NOT A CLASS-LEVEL PATCH — this file
    learned the difference the hard way. Several tests here construct a real
    `FoxyClient` with an api_key, which calls `dispatch.resume` and starts the
    shared dispatcher's BACKGROUND THREAD. That thread loops on
    `self._flush_spool()` with no argument, so a class-level `_post` patch is
    live for it too: it would wander into another test's spool and append to
    that test's `seen`, or drain rows before the assertion counted them.

    The symptom is the worst kind — green in isolation, intermittently red in
    the suite, and the failing test is whichever one the thread happened to
    reach. A private instance starts no thread (only `submit`/`resume` do) and
    an INSTANCE attribute is invisible to every other dispatcher, so the two
    cannot meet. `_paths` is pinned to this spool so even an atexit flush of
    this instance cannot touch the developer's real one.
    """
    dispatcher = dispatch.AsyncDispatcher()
    dispatcher._post = post
    dispatcher._paths = {path}
    for _ in range(times):
        dispatcher._flush_spool({path})
    return dispatcher


def _payloads(tmp_path, module=client_module, **kwargs):
    """A client whose events are captured instead of dispatched."""
    sent = []
    client = module.FoxyClient(
        api_key="foxy_sk_test", endpoint="https://ledger.example.test",
        desktop_ping=False, spool_path=str(tmp_path / "spool.sqlite3"),
        client_id="c" * 32, **kwargs)
    return client, sent


def _capture(monkeypatch, sent):
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: sent.append(payload))


# ══ surface 1 · the ladder, and the latch ════════════════════════════════════

def test_the_system_id_rung_is_first_because_it_is_the_newest_key():
    """ORDER IS CORRECTNESS HERE, NOT TIDINESS.

    The ladder escalates on the assumption that the key sets a backend can
    refuse are NESTED — {} ⊂ {system_id} ⊂ {system_id, policy_tag_raw} ⊂ {…,
    ruleset_*} — which holds because the ingest allowlist has only ever grown.
    `system_id` is the NEWEST key, so it is the one the most backends refuse.

    Appended instead of prepended, a backend that refuses only `system_id` —
    every deployment older than R2, the frozen production one included — would
    have had the TYPED TAG stripped first: a POST spent on a rung that backend
    was happy to take, and then a latch recording a refusal that never happened.
    """
    # L40 (#477) · the commitment key id is newer still, so it went in first.
    # L56 (1.21.0) · and the egress marks newer than that.
    names = [name for name, _keys, _why in dispatch._DEGRADE_LADDER]
    assert names == [dispatch._DEGRADED_EGRESS, dispatch._DEGRADED_KEY_ID, dispatch._DEGRADED_SYSTEM_ID,
                     dispatch._DEGRADED_TYPED_TAG,
                     dispatch._DEGRADED_PROVENANCE], names


#: The ``event_metadata`` keys the production backend (``8e6a083``, frozen at
#: foxyaudit.tech) accepts WITHOUT any SDK rung existing for them — the fourteen
#: that predate the degrade ladder. That commit's allowlist is these plus
#: ``ruleset_version``/``ruleset_hash``, which have ridden the provenance rung
#: since 1.7.0 and so are held to the rule below like every later key.
#: FROZEN HERE ON PURPOSE: a guard that read the baseline out of git history
#: would pass on a shallow clone by reading nothing.
_PRODUCTION_BASELINE_KEYS = frozenset({
    "request_id", "trace_id", "session_id", "provider", "model", "id",
    "usage", "choice_count", "tool_names", "retrieval_refs", "client_seq_gap",
    "decision", "blocked_reason", "policy_rules",
})


def _the_backends_event_metadata_allowlist() -> set:
    """``backend/app/schemas.py``'s ``allowed = {...}``, READ, not restated.

    Comments are dropped BEFORE the closing brace is looked for: the block's
    own comments contain ``^[a-z0-9_]{1,32}$``, and a split on the first ``}``
    stops there and silently returns the allowlist as it stood before the
    typed tag — sixteen keys where the file holds eighteen.
    """
    import re

    schemas = Path(__file__).resolve().parents[2] / "backend" / "app" / "schemas.py"
    source = schemas.read_text(encoding="utf-8")
    block = source.split("allowed = {", 1)[1]
    code = []
    for line in block.splitlines():
        line = line.split("#", 1)[0]
        code.append(line)
        if "}" in line:
            break
    keys = set(re.findall(r'"([a-z0-9_]+)"', "\n".join(code)))
    # L56 rework 1 (R8) · `*EGRESS_KEYS` in the set: the module's own tuple, read the same way.
    for name in re.findall(r"\*([A-Z_]+)", "\n".join(code)):
        (tup,) = re.findall(r"^" + name + r" = \(([^)]*)\)", source, re.M)
        keys |= set(re.findall(r'"([a-z0-9_]+)"', tup))
    return keys


def test_every_allowlisted_key_beyond_production_has_a_degrade_rung():
    """#330. THE FIFTH KEY CANNOT SHIP WITHOUT A RUNG.

    ``payload: List[LogIngest]`` validates as one unit, so an SDK that sends an
    ``event_metadata`` key a backend does not allowlist loses the WHOLE BATCH to
    a 422 — on exactly the guarded events that matter. ``_DEGRADE_LADDER`` is
    the SDK's answer: strip the newest keys and re-POST. That answer covers a
    key only if someone added a rung for it, and nothing but this guard ties
    the two files together: the allowlist is the backend's, the ladder is the
    SDK's, and a key added to one without the other is invisible to both suites.

    So: every key the backend allows beyond the frozen production set MUST be
    a key some rung strips. Cross-component on purpose — it reads the other
    side's file, as ``test_explain_dates_only_what_it_can_date`` already does.
    """
    allowed = _the_backends_event_metadata_allowlist()
    assert "decision" in allowed and "system_id" in allowed, (
        "this guard is not reading the real allowlist: {0!r}".format(sorted(allowed)))
    assert _PRODUCTION_BASELINE_KEYS <= allowed, (
        "production accepts a key the tree no longer allowlists: "
        "{0!r}".format(sorted(_PRODUCTION_BASELINE_KEYS - allowed)))

    on_a_rung = set(dispatch._ALL_DEGRADE_KEYS)
    beyond_production = allowed - _PRODUCTION_BASELINE_KEYS
    assert beyond_production, "nothing beyond the baseline -- the ladder would be dead code"
    assert beyond_production <= on_a_rung, (
        "allowlisted at ingest with NO rung on the SDK's degrade ladder -- a "
        "backend older than the key refuses the whole batch and the SDK has "
        "nothing to strip: {0!r}".format(sorted(beyond_production - on_a_rung)))
    # And the converse: a rung for a key the backend never allowlists is a rung
    # that can never be the boundary — dead, and a sign the two files drifted.
    assert on_a_rung <= allowed, (
        "the ladder strips a key the backend does not allowlist: "
        "{0!r}".format(sorted(on_a_rung - allowed)))


def test_a_backend_that_cannot_hold_an_attribution_loses_only_that_rung(tmp_path):
    """A PRE-R2 BACKEND: strip `system_id`, keep everything else, latch once.

    This is the CAPABILITY branch, and it is 1.13.0's behaviour extended by one
    rung — the endpoint genuinely cannot hold the key, so remembering that is
    right and cheap. What must NOT happen is the typed tag or the ruleset keys
    going with it: that is the single-dimension latch S13 paid for, in a new
    coat.
    """
    seen = []
    post = _backend(seen, capability=("system_id",))
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://pre-r2.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(1, {"system_id": LIVE,
                                      "policy_tag_raw": "HIPAA",
                                      "ruleset_version": "2026.08.5"}))
    _flush(path, post)

    assert len(seen) == 2, "expected one rejected POST and exactly one retry"
    assert "system_id" in seen[0][0]["event_metadata"]
    assert "system_id" not in seen[1][0]["event_metadata"]
    # The other two rungs are untouched: this backend never refused them.
    assert seen[1][0]["event_metadata"]["policy_tag_raw"] == "HIPAA"
    assert seen[1][0]["event_metadata"]["ruleset_version"] == "2026.08.5"
    assert list(dispatch._no_provenance) == [
        (endpoint, dispatch._DEGRADED_SYSTEM_ID)], dispatch._no_provenance
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_SYSTEM_ID]


@pytest.mark.parametrize("detail", [_RETIRED_DETAIL, _UNDECLARED_DETAIL])
def test_one_retired_system_does_not_cost_the_estate_its_attribution(
        tmp_path, detail):
    """🔴 #256, AND THE REASON THIS PHASE HAS A DESIGN RATHER THAN A RUNG.

    R2 answers a retired or foreign system with the SAME "unsupported fields"
    phrase a capability refusal uses — it had to, because that phrase is the
    only one `_rejects_unsupported_fields` recognises and anything else
    re-queues the batch forever. Read as capability, ONE retired system would
    latch `system_id` off for the whole ENDPOINT for 900 seconds, healthy
    systems included, and those rows are chain-bound: the attribution would be
    permanently absent from the evidence, not merely delayed.

    So: three events, two from a live system and one from a retired one. The
    retired one loses its attribution. The other two keep theirs. And NOTHING
    IS LATCHED — the endpoint has not been shown to be incapable of anything.
    """
    seen = []
    post = _backend(seen, refuse={RETIRED: detail})
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://ledger.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE}),
             _row(2, {"system_id": RETIRED}),
             _row(3, {"system_id": LIVE}))
    _flush(path, post)

    assert len(seen) == 2, "one refusal, one targeted resend"
    resent = seen[1]
    assert [e["event_metadata"].get("system_id") for e in resent] == [
        LIVE, None, LIVE], resent
    assert not dispatch._no_provenance, (
        "a semantic refusal LATCHED: one retired system just disabled "
        "attribution for every system on this endpoint — %r"
        % (dispatch._no_provenance,))


def test_only_the_refused_row_says_it_lost_an_attribution(tmp_path):
    """A marker on a row it cannot be true of means nothing at all.

    The receipt is the only local record that an attribution was dropped, and
    the rows that kept theirs must not carry it. It is also a DIFFERENT marker
    from the rung's: "your system is retired" and "your backend cannot hold an
    attribution" have different remedies, and `_keys_phrase` already paid for
    the lesson that a message naming the wrong remedy sends an operator to the
    wrong control.
    """
    seen = []
    post = _backend(seen, refuse={RETIRED: _RETIRED_DETAIL})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://ledger.example.test/v1/logs/batch",
             _row(1, {"system_id": LIVE}),
             _row(2, {"system_id": RETIRED}))
    _flush(path, post)

    marks = [r.get("foxy_degraded") for r in _receipts(path)]
    assert marks == [None, [dispatch._DEGRADED_ATTRIBUTION]], marks
    assert dispatch._DEGRADED_ATTRIBUTION != dispatch._DEGRADED_SYSTEM_ID


def test_two_refused_systems_in_one_batch_both_resolve(tmp_path):
    """The router raises on the FIRST bad id it meets, so one pass is not enough.

    Without the loop, the second retired system's 422 falls through to the
    ladder — which strips `system_id` endpoint-wide and latches, delivering
    exactly the estate-wide outage the split exists to prevent, one batch later.
    """
    seen = []
    post = _backend(seen, refuse={ RETIRED: _RETIRED_DETAIL, OTHER_RETIRED: _UNDECLARED_DETAIL})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://ledger.example.test/v1/logs/batch",
             _row(1, {"system_id": RETIRED}),
             _row(2, {"system_id": LIVE}),
             _row(3, {"system_id": OTHER_RETIRED}))
    _flush(path, post)

    assert len(seen) == 3, "two refusals, and one resend each"
    assert [e["event_metadata"].get("system_id") for e in seen[-1]] == [
        None, LIVE, None]
    assert not dispatch._no_provenance
    marks = [r.get("foxy_degraded") for r in _receipts(path)]
    assert marks == [[dispatch._DEGRADED_ATTRIBUTION], None,
                     [dispatch._DEGRADED_ATTRIBUTION]], marks


def test_a_semantic_refusal_teaches_the_next_batch_nothing(tmp_path):
    """NOT LATCHING IS THE POINT, and this is what "not latched" has to mean.

    A retired system says nothing about the endpoint, so the very next batch
    must go out carrying its attributions in full. One wasted POST per batch
    that names a retired system is the correct price; fifteen minutes of
    unattributed evidence for every OTHER system is not.
    """
    seen = []
    post = _backend(seen, refuse={RETIRED: _RETIRED_DETAIL})
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://ledger.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(1, {"system_id": RETIRED}))
    _flush(path, post)
    _enqueue(path, endpoint, _row(2, {"system_id": LIVE}))
    _flush(path, post)

    assert seen[-1][0]["event_metadata"]["system_id"] == LIVE, (
        "the second batch was pre-stripped by a latch that must not exist")


def test_a_reworded_refusal_falls_back_to_the_capability_branch(tmp_path):
    """⚠ THE FAIL-SAFE, ASSERTED RATHER THAN HOPED FOR.

    The split reads a message R2 owns and may reword. The question is therefore
    not "will the wording hold" — it is "what happens when it does not", and the
    answer has to be a direction rather than a coin toss.

    A refusal that does NOT name a spelling this batch sent is treated as a
    capability refusal: strip endpoint-wide, latch, exactly as 1.13.0's ladder
    would. The attribution is lost for the retry window, which is bad — and it
    is precisely today's behaviour, so the worst case of a reworded message is
    never worse than the release before it.

    The other direction is guarded by construction rather than by wording:
    `_refused_attributions` only ever matches ids THIS BATCH PUT ON THE WIRE.
    """
    seen = []
    post = _backend(seen, refuse={
        RETIRED: "event_metadata contains unsupported fields: that AI system "
                 "has been retired"})
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://reworded.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE}), _row(2, {"system_id": RETIRED}))
    _flush(path, post)

    assert all("system_id" not in e["event_metadata"] for e in seen[-1])
    assert list(dispatch._no_provenance) == [
        (endpoint, dispatch._DEGRADED_SYSTEM_ID)], dispatch._no_provenance


def test_a_refusal_naming_an_id_this_batch_never_sent_is_not_ours_to_act_on():
    """The match is against what THIS BATCH SENT, never against a UUID shape.

    A body quoting an id this batch does not carry cannot be a refusal of this
    batch's attribution, so acting on it would strip nothing and spend a POST
    proving it. It falls to the ladder instead.
    """
    body = [_row(1, {"system_id": LIVE})]
    resp = _Response(422, text=_json(_RETIRED_DETAIL.format(id=RETIRED)))
    assert dispatch._refused_attributions(resp, body) == ()
    resp = _Response(422, text=_json(_RETIRED_DETAIL.format(id=LIVE)))
    assert dispatch._refused_attributions(resp, body) == (LIVE,)


def test_a_422_that_is_not_a_field_refusal_is_never_read_as_one():
    """THE CONTROL, and the reason the probe stays narrow.

    A bad hash must not look like "drop the attribution and retry" — retrying
    with fewer fields there is not a fix, it is a second way to be wrong. The
    id being quoted back changes nothing: the phrase gate runs first.
    """
    body = [_row(1, {"system_id": LIVE})]
    resp = _Response(422, text=_json("prompt_hash is not hexadecimal (%s)" % LIVE))
    assert dispatch._refused_attributions(resp, body) == ()
    assert dispatch._refused_attributions(
        _Response(500, text=_json(_RETIRED_DETAIL.format(id=LIVE))), body) == ()


# ══ surface 2 · the caller's API, and the spelling ═══════════════════════════

def test_the_client_attributes_every_event_it_records(tmp_path, monkeypatch):
    """CLIENT-LEVEL IS THE DEFAULT, because one process is usually one system.

    Set once, on the client or in `FOXY_SYSTEM_ID`, and every row this process
    writes says which declared system produced it — no decorator has to repeat
    it and none of them can forget to.
    """
    client, sent = _payloads(tmp_path, system_id=LIVE)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa")
    assert as_1_19_0(sent[-1])["event_metadata"] == {"system_id": LIVE}


def test_the_environment_configures_it_too(tmp_path, monkeypatch):
    """`FOXY_SYSTEM_ID`, because a DEPLOYMENT sets this, not a source file.

    The id comes out of the workspace, so the same code points at a different
    system in staging and in production. Code-only would force a rebuild to
    re-point it.
    """
    monkeypatch.setenv("FOXY_SYSTEM_ID", LIVE)
    client, sent = _payloads(tmp_path)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa")
    assert sent[-1]["event_metadata"]["system_id"] == LIVE


def test_the_decorator_overrides_the_client(tmp_path, monkeypatch):
    """⚠ THE OVERRIDE EARNS ITS KEEP; IT IS NOT SPECULATIVE FLEXIBILITY.

    The registry's own motivating case is one customer with SEVERAL AI products
    — a mortgage bot, a fraud screener, an internal helpdesk — and a monolith
    serving two of them from one process has no other way to say so short of
    building a second `FoxyClient`. `agent=` is a per-decorator argument for the
    identical reason and set the precedent, and the plan of record specifies
    this spelling.

    Client-level stays the DEFAULT: the override is for the process that hosts
    more than one system, not for the ordinary one that hosts exactly one.
    """
    client, sent = _payloads(tmp_path, system_id=LIVE)
    _capture(monkeypatch, sent)

    @client.audit(policy="hipaa", system_id=OTHER_RETIRED)
    def helpdesk(prompt):
        return "an answer"

    @client.audit(policy="hipaa")
    def mortgage_bot(prompt):
        return "an answer"

    helpdesk("a question")
    mortgage_bot("a question")
    assert [p["event_metadata"]["system_id"] for p in sent] == [
        OTHER_RETIRED, LIVE]


#: Every spelling of one id that `uuid.UUID` accepts and the ledger does not.
#: Five strings naming one system, and the value is CHAIN-BOUND — so five
#: spellings would be five chain hashes for one attribution.
NEAR_MISSES = (
    "{3f2504e0-4f89-41d3-9a0c-0305e82c3301}",       # braced
    "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301",
    "3F2504E0-4F89-41D3-9A0C-0305E82C3301",         # upper-case
    "3f2504e04f8941d39a0c0305e82c3301",             # undashed
)
NOT_IDS = ("not-a-uuid", "mortgage-bot", 12345, object())


@pytest.mark.parametrize("bad", NEAR_MISSES + NOT_IDS)
def test_a_spelling_the_ledger_would_refuse_is_never_sent(bad, tmp_path):
    """REFUSED AT EVERY CONFIGURE-TIME DOOR, and refused rather than repaired.

    ⚠ THE NEAR MISSES ARE THE POINT. `uuid.UUID` swallows braced, URN, undashed
    and upper-case forms, so "it parses as a UUID" is not the ledger's rule —
    `str(uuid.UUID(raw)) == raw` is, and this asks the same question the same
    way rather than writing a pattern that can drift from it.

    Repairing a near miss would be worse than refusing it, for the reason
    `_typed_tag` refuses a policy spelling it could have trimmed: the value is
    bound into a hash chain that by design cannot be edited afterwards, so
    sending an id the caller never typed puts a fabricated attribution in the
    evidence.
    """
    with pytest.raises(ValueError):
        FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                   spool_path=str(tmp_path / "spool.sqlite3"), system_id=bad)

    client, _sent = _payloads(tmp_path)
    with pytest.raises(ValueError):
        client.audit(policy="hipaa", system_id=bad)
    with pytest.raises(ValueError):
        client.log_interaction("a prompt", "a response", "hipaa", system_id=bad)


def test_an_empty_system_id_is_no_attribution_rather_than_a_bad_one(tmp_path,
                                                                    monkeypatch):
    """`""` IS "UNSET", NOT "MALFORMED", and the difference is a startup crash.

    `FOXY_SYSTEM_ID=` in a compose file, or an unset variable interpolated into
    one, is how "no attribution" is spelled in a deployment. Reading that as a
    typo would refuse to construct a client over the customer's decision NOT to
    attribute — the opposite of what the validation is for.
    """
    monkeypatch.setenv("FOXY_SYSTEM_ID", "   ")
    client, sent = _payloads(tmp_path)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa")
    assert "event_metadata" not in as_1_19_0(sent[-1])


@pytest.mark.parametrize("bad", NEAR_MISSES + ("not-a-uuid",))
def test_the_environment_is_judged_by_the_same_rule_but_never_raises(
        bad, tmp_path, monkeypatch, caplog):
    """⚠ R3b — THE SPLIT: SAME RULE, DIFFERENT ANSWER, AND IT IS A DECISION.

    FOXY_SYSTEM_ID is checked exactly as the kwarg is — it is the place a value
    is most likely to be pasted by hand, so leaving it unchecked would send the
    typo to the wire. What it does NOT do is raise.

    Deploy configuration is usually written by someone other than the author and
    usually first exercised in production. Raising would make this the only
    environment variable in the package able to stop a customer's process, over
    telemetry, from a library whose standing promise is that it never breaks the
    host — and on a compliance product, with the vendor's name on the outage.

    ⚠ THE COUNTER-ARGUMENT IS ANSWERED RATHER THAN DISMISSED. A silently
    unattributed process is undetectable downstream, so this is not silent: a
    `log.error` at startup, in the same place and instant the raise would have
    been, naming the variable and stating the consequence. What differs is only
    whether the service dies.
    """
    monkeypatch.setenv("FOXY_SYSTEM_ID", bad)
    with caplog.at_level("ERROR", logger="foxy_audit"):
        client = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                            endpoint="https://ledger.example.test",
                            spool_path=str(tmp_path / "spool.sqlite3"),
                            client_id="c" * 32)
    assert "FOXY_SYSTEM_ID" in caplog.text
    assert "NO AI-system attribution" in caplog.text
    assert bad not in caplog.text, "the refusal quoted the value back"
    # Disabled, not carried: the bad value must survive nowhere.
    assert client.cfg.system_id == ""

    sent = []
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: sent.append(payload))
    client.log_interaction("a prompt", "a response", "hipaa")
    assert "event_metadata" not in as_1_19_0(sent[-1])


def test_a_code_door_still_raises_where_the_environment_does_not(tmp_path,
                                                                 monkeypatch):
    """The other half of the split, side by side, so the asymmetry is visible.

    The SAME value: a raise from the kwarg, a logged error from the variable.
    """
    bad = "3F2504E0-4F89-41D3-9A0C-0305E82C3301"
    with pytest.raises(ValueError):
        FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                   spool_path=str(tmp_path / "a.sqlite3"), system_id=bad)

    monkeypatch.setenv("FOXY_SYSTEM_ID", bad)
    FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
               spool_path=str(tmp_path / "b.sqlite3"))


def test_a_kwarg_beats_a_broken_environment_without_consulting_it(tmp_path,
                                                                  monkeypatch):
    """`resolve` prefers the kwarg, so a bad variable beside a good kwarg is
    never reached — and must not be reported as if it were."""
    monkeypatch.setenv("FOXY_SYSTEM_ID", "not-a-uuid")
    client, sent = _payloads(tmp_path, system_id=LIVE)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa")
    assert sent[-1]["event_metadata"]["system_id"] == LIVE


def test_the_refusal_never_quotes_the_value_back():
    """Local, but a message reaches a log aggregator — and this is the argument
    a caller puts something unexpected in. The RULE is named; the value is not.
    """
    with pytest.raises(ValueError) as excinfo:
        client_module._checked_system_id("secret-looking-token", "@audit(...)")
    assert "secret-looking-token" not in str(excinfo.value)
    assert "GET /v1/systems" in str(excinfo.value)


def test_the_local_rule_is_the_ledgers_rule():
    """The SDK's check and `schemas._system_id_is_a_system_identifier` must
    agree, or a value that passes here 422s the batch anyway — which is the
    round trip, and the spooled retry loop, that validating locally avoids.

    Stated as the ledger's own predicate rather than as a pattern of our own.
    """
    for good in (LIVE, RETIRED, OTHER_RETIRED, str(uuid.uuid4())):
        assert client_module._checked_system_id(good, "x") == good
        assert str(uuid.UUID(good)) == good
    for bad in NEAR_MISSES:
        assert str(uuid.UUID(bad)) != bad, bad


def _drive_every_flavour(client, system_id):
    """Every wrapper flavour and every terminal event type, driven for real.

    ⚠ THE ATTRIBUTION GOES ON THE DECORATOR, NEVER ON THE CLIENT. The
    client-level value is picked up by `log_interaction`'s own fallback even if
    every threading site were missed, so a sweep configured that way cannot see
    the defect it exists to catch. An override can only arrive by being carried.
    """
    @client.audit(policy="hipaa", system_id=system_id)
    def sync_call(prompt):
        return "an answer"

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_call(prompt):
        return "an answer"

    @client.audit(policy="hipaa", system_id=system_id)
    def sync_stream(prompt):
        yield "a"
        yield "b"

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_stream(prompt):
        yield "a"
        yield "b"

    @client.audit(policy="hipaa", system_id=system_id)
    def raiser(prompt):
        raise RuntimeError("the host's own error")

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_raiser(prompt):
        raise RuntimeError("the host's own error")

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_stream_raiser(prompt):
        yield "a"
        raise RuntimeError("the host's own error")

    @client.audit(policy="hipaa", system_id=system_id)
    def sync_stream_raiser(prompt):
        yield "a"
        raise RuntimeError("the host's own error")

    @client.audit(policy="hipaa", mode="block", system_id=system_id)
    def blocked(prompt):
        return "never reached"

    sync_call("a clean question")
    asyncio.run(async_call("a clean question"))
    list(sync_stream("a clean question"))

    async def _drain(gen):
        return [chunk async for chunk in gen]
    asyncio.run(_drain(async_stream("a clean question")))

    for boom in (raiser, sync_stream_raiser):
        with pytest.raises(RuntimeError):
            result = boom("a clean question")
            if hasattr(result, "__iter__"):
                list(result)
    with pytest.raises(RuntimeError):
        asyncio.run(async_raiser("a clean question"))
    with pytest.raises(RuntimeError):
        asyncio.run(_drain(async_stream_raiser("a clean question")))
    with pytest.raises(FoxyPolicyBlocked):
        blocked("Patient MRN 4417829, email bob@example.com")


def _drive_every_response_block(client, system_id):
    """The four `_emit_response_block` sites: sync, async, and both streams."""
    from foxy_audit.client import FoxyResponseBlocked

    flagged = "<script>alert(1)</script>"

    @client.audit(policy="hipaa", system_id=system_id)
    def sync_call(prompt):
        return flagged

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_call(prompt):
        return flagged

    @client.audit(policy="hipaa", system_id=system_id)
    def sync_stream(prompt):
        yield flagged

    @client.audit(policy="hipaa", system_id=system_id)
    async def async_stream(prompt):
        yield flagged

    async def _drain(gen):
        return [chunk async for chunk in gen]

    with pytest.raises(FoxyResponseBlocked):
        sync_call("a clean question")
    with pytest.raises(FoxyResponseBlocked):
        asyncio.run(async_call("a clean question"))
    with pytest.raises(FoxyResponseBlocked):
        list(sync_stream("a clean question"))
    with pytest.raises(FoxyResponseBlocked):
        asyncio.run(_drain(async_stream("a clean question")))


@pytest.mark.parametrize("sweep,expected", [
    (_drive_every_flavour, {"interaction", "stream", "exception", "blocked"}),
    (_drive_every_response_block, {"response_blocked"}),
])
def test_every_wrapper_flavour_and_terminal_event_carries_it(
        tmp_path, monkeypatch, sweep, expected):
    """🔴 THE GUARD AGAINST A MISSED THREADING SITE, AND THERE ARE FIFTEEN.

    The decorator's override reaches `log_interaction` through `_emit_block`,
    `_record_host_exception`, `_record_async` and `_emit_response_block`, across
    four wrapper flavours. A test that drove only the plain synchronous path
    would be green while a BLOCKED event — the row an auditor cares about most —
    went out saying no system produced it.
    """
    client, sent = _payloads(tmp_path, response_scan="block")
    _capture(monkeypatch, sent)
    sweep(client, LIVE)

    assert sent, "the sweep recorded nothing at all"
    assert {p["event_type"] for p in sent} >= expected
    missing = sorted({p["event_type"] for p in sent
                      if (p.get("event_metadata") or {}).get("system_id") != LIVE})
    assert not missing, "these event types went out unattributed: %s" % missing


# ══ surface 3 · the reservation ══════════════════════════════════════════════

def test_a_callers_own_system_id_is_dropped(tmp_path, monkeypatch, caplog):
    """`system_id` IS SDK-MANAGED FROM 1.14.0, so a hand-set copy is reserved.

    A caller who can still set it by hand bypasses BOTH halves of this phase:
    the configure-time validation that keeps a malformed id off the wire, and
    the degrade logic that knows which rows carry which attribution. It also
    bypasses the override rule — `metadata=` is merged before the SDK's own
    value is set, so a caller's copy would have won over `@audit(system_id=)`.

    ⚠ A BEHAVIOUR CHANGE FOR ANYONE ALREADY DOING IT. In 1.13.0 the key was not
    reserved, so a hand-set value passed straight through and chained. Named in
    the release notes rather than left to be discovered.
    """
    client_module._warned_reserved.clear()
    client, sent = _payloads(tmp_path)
    _capture(monkeypatch, sent)
    with caplog.at_level("WARNING", logger="foxy_audit"):
        client.log_interaction("a prompt", "a response", "hipaa",
                               metadata={"system_id": RETIRED,
                                         "model": "gpt-5.6"})

    assert as_1_19_0(sent[-1])["event_metadata"] == {"model": "gpt-5.6"}
    assert "RESERVED" in caplog.text
    # ⚠ THE REMEDY HAS TO BE THE ONE THAT FITS THIS KEY. "Pass it through
    # decision / policy_rules / blocked_reason" is right for the guard's three
    # keys and nonsense here, and a message naming the wrong control is how an
    # operator ends up in the wrong place — the lesson `_keys_phrase` records.
    assert "FOXY_SYSTEM_ID" in caplog.text


def test_the_configured_attribution_wins_over_a_hand_set_one(tmp_path,
                                                             monkeypatch):
    """Dropped, then replaced — never merged. The SDK's value is the one that
    has provably been validated and is the one `dispatch` can degrade."""
    client, sent = _payloads(tmp_path, system_id=LIVE)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa",
                           metadata={"system_id": RETIRED})
    assert sent[-1]["event_metadata"]["system_id"] == LIVE


def test_the_reservation_covers_the_guarded_path_too(tmp_path, monkeypatch):
    """`_reserve_provenance` runs on BOTH branches into `event_metadata`.

    A blocked row builds its metadata through the decision branch rather than
    the plain-metadata one, and a key reserved on only one of them is reserved
    on neither in practice.
    """
    client, sent = _payloads(tmp_path, system_id=LIVE)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "", "hipaa", event_type="blocked",
                           decision="blocked", policy_rules=["phi.email"],
                           metadata={"system_id": RETIRED})
    assert sent[-1]["event_metadata"]["system_id"] == LIVE


# ══ surface 4 · byte-identity of the unaffected path ═════════════════════════

#: The events an ordinary customer produces, spanning every branch into
#: `event_metadata`: none at all, caller metadata, the guard's decision, the
#: ruleset that explains it, and the typed tag on the clean observe path.
#:
#: ⚠ `policy="HIPAA"` IS IN HERE ON PURPOSE. It is the branch S13 added, and it
#: is the one a new fourth branch is most likely to disturb, because it is the
#: only other place that reaches `event_metadata` by `setdefault`.
UNAFFECTED = (
    dict(prompt="Summarise last quarter's revenue.", response="Revenue rose.",
         policy="hipaa"),
    dict(prompt="Summarise last quarter's revenue.", response="Revenue rose.",
         policy="HIPAA"),
    dict(prompt="a prompt", response="a response", policy="hipaa",
         agent="gpt-5.6"),
    dict(prompt="a prompt", response="a response", policy="hipaa",
         metadata={"model": "gpt-5.6", "trace_id": "t-1"}),
    dict(prompt="Patient MRN 4417829", response="", policy="hipaa",
         event_type="blocked", decision="blocked",
         policy_rules=["phi.email"], signals=["email"],
         blocked_reason="phi"),
    dict(prompt="a prompt", response="a response", policy="gdpr",
         event_type="stream", decision="allowed", policy_rules=[]),
)


def _one_payload(module, tmp_path, monkeypatch, call, **client_kw):
    """One event, built by ``module``'s client, with every nondeterminism pinned.

    `event_id` is a fresh uuid4 and `client_id` comes out of the spool, so
    neither can be compared across two runs unless both are held still. Pinned
    rather than filtered out: a phase that added a key would not be caught by a
    comparison that had learnt to ignore fields.

    #460 · and the commitment key is named, the same on both. 1.18.0 keys a
    client that names none with its own key file where 1.13.0 used the API key,
    so the two commitments differ by design (the owner's decision, tested in
    test_commitment_key.py). What this rail holds is everything else: no field
    added, none moved, for an event that carries no attribution.
    """
    sent = []
    monkeypatch.setattr(uuid, "uuid4",
                        lambda: uuid.UUID("00000000-0000-4000-8000-000000000001"))
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: sent.append(payload))
    client = module.FoxyClient(
        api_key="foxy_sk_test", endpoint="https://ledger.example.test",
        desktop_ping=False, spool_path=str(tmp_path / "spool.sqlite3"),
        client_id="c" * 32, commitment_key="a-commitment-key-of-the-tests-own", **client_kw)
    client.log_interaction(**call)
    assert len(sent) == 1
    return sent[0]


def test_the_frozen_1_13_0_client_is_actually_the_pre_change_code():
    """INERT CONTROL, first, because the comparison below is vacuous without it.

    A bad copy, a stale fixture, or an import that silently resolved to the live
    module would leave the byte-identity proof passing while proving nothing.
    The frozen client must NOT know this phase exists.
    """
    assert OLD_CLIENT is not client_module, "the fixture resolved to the live module"
    assert not hasattr(OLD_CLIENT, "_checked_system_id")
    assert "system_id" not in OLD_CLIENT.FoxyClient.audit.__code__.co_varnames
    assert "system_id" not in OLD_CLIENT.FoxyClient.log_interaction.__code__.co_varnames
    # …and the live one must, or this is a comparison of two identical things.
    assert "system_id" in client_module.FoxyClient.audit.__code__.co_varnames


@pytest.mark.parametrize("call", UNAFFECTED, ids=range(len(UNAFFECTED)))
def test_an_unconfigured_sdk_sends_the_1_13_0_payload_byte_for_byte(
        call, tmp_path, monkeypatch):
    """⚠ THE SAFETY RAIL OF THE WHOLE PLAN, PROVED RATHER THAN ASSERTED.

    "Nothing breaks for anyone who does not pass a `system_id`" is the property
    that lets this feature ship at all — and `event_metadata` has been chain
    material since V2, so a key appearing on a row that did not need it changes
    that row's chain hash for no reason at all.

    So the payload is built TWICE — once by the frozen 1.13.0 client, once by
    today's with nothing configured — serialised through the SDK's own
    `canonical_json`, and compared as BYTES and as a SHA-256 digest. Not
    key-by-key: a comparison that walks keys cannot see a reordering, and
    `canonical_json` sorts, so equal digests are equal chain material.
    """
    old = _one_payload(OLD_CLIENT, tmp_path / "old", monkeypatch, dict(call))
    # L40 (#477) · 1.20.0 adds the commitment key id to every keyed row and
    # nothing else: the rest is still the 1.13.0 payload, byte for byte.
    new = as_1_19_0(_one_payload(client_module, tmp_path / "new", monkeypatch, dict(call)))

    old_bytes = hashing.canonical_json(old).encode("utf-8")
    new_bytes = hashing.canonical_json(new).encode("utf-8")
    assert hashlib.sha256(new_bytes).hexdigest() == \
        hashlib.sha256(old_bytes).hexdigest(), (
            "1.14.0 changed the payload of an event that carries no "
            "attribution:\n  1.13.0: %s\n  1.14.0: %s" % (old_bytes, new_bytes))
    assert new_bytes == old_bytes


@pytest.mark.parametrize("call", UNAFFECTED, ids=range(len(UNAFFECTED)))
def test_a_deep_client_sends_the_1_13_0_payload_byte_for_byte(call, tmp_path, monkeypatch):
    """L59 (CMP-3) · `FOXY_INSPECT=deep` watches the program and changes no record: the same rail as above, with
    the Inspector on. Its hook stays in this process for the rest of the run, as it would in a customer's."""
    old = _one_payload(OLD_CLIENT, tmp_path / "old", monkeypatch, dict(call))
    new = as_1_19_0(_one_payload(client_module, tmp_path / "new", monkeypatch, dict(call), inspect="deep"))
    assert hashing.canonical_json(new).encode("utf-8") == hashing.canonical_json(old).encode("utf-8")


def test_the_proof_can_fail(tmp_path, monkeypatch):
    """The comparison above is only worth its assertion if it can go red.

    An SDK that IS configured must produce a different payload — one extra key
    and a different digest. Without this, a harness that quietly compared
    something other than the payload would pass both ways.
    """
    call = dict(prompt="a prompt", response="a response", policy="hipaa")
    old = _one_payload(OLD_CLIENT, tmp_path / "old", monkeypatch, dict(call))
    new = _one_payload(client_module, tmp_path / "new", monkeypatch,
                       dict(call, system_id=LIVE))
    assert new != old
    assert as_1_19_0(new)["event_metadata"] == {"system_id": LIVE}
    assert hashing.canonical_json(new) != hashing.canonical_json(old)


def test_an_unattributed_event_carries_no_key_rather_than_a_null(tmp_path,
                                                                 monkeypatch):
    """ABSENT, NEVER `null` — and the backend can tell the difference.

    `schemas._system_id_is_a_system_identifier` asks whether the KEY is present
    rather than whether `.get` came back None, so `{"system_id": null}` is a
    422 on the whole batch: a row claiming the field while holding nothing.
    """
    client, sent = _payloads(tmp_path)
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa",
                           metadata={"model": "gpt-5.6"})
    assert "system_id" not in sent[-1]["event_metadata"]
    client.log_interaction("a prompt", "a response", "hipaa")
    assert "event_metadata" not in as_1_19_0(sent[-1])


# ══ surface 5 · spool rows written by another release ════════════════════════

def test_a_spool_written_by_1_13_0_flushes_clean(tmp_path):
    """THE UPGRADE. Rows already in the spool have no attribution, and must not
    acquire one, be rejected for lacking one, or be treated as degraded.

    The attribution is decided when the event is RECORDED, not when it is
    delivered — so a row spooled yesterday describes yesterday's configuration
    and this release must leave it exactly as it found it.
    """
    seen = []
    post = _backend(seen)
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://ledger.example.test/v1/logs/batch",
             _row(1, {"model": "gpt-5.6"}),
             _row(2, {"policy_tag_raw": "HIPAA"}))
    _flush(path, post)

    assert len(seen) == 1, "an unattributed batch cost an extra POST"
    assert seen[0][0]["event_metadata"] == {"model": "gpt-5.6"}
    assert all(r.get("foxy_degraded") is None for r in _receipts(path))
    assert not dispatch._no_provenance


def test_an_upgraded_spool_mixes_attributed_and_unattributed_rows(tmp_path):
    """The realistic upgrade: yesterday's rows beside today's, in ONE batch.

    `_flush_spool` groups by (endpoint, api_key), not by shape, so the first
    batch after an upgrade genuinely carries both. A row with no
    `event_metadata` at all must survive the semantic pass untouched — the
    branch `_drop_attribution` guards with `isinstance(metadata, dict)`.
    """
    seen = []
    post = _backend(seen, refuse={RETIRED: _RETIRED_DETAIL})
    path = str(tmp_path / "spool.sqlite3")
    old_row = _row(1, {"model": "gpt-5.6"})
    del old_row["event_metadata"]
    _enqueue(path, "https://ledger.example.test/v1/logs/batch",
             old_row, _row(2, {"system_id": RETIRED}), _row(3, {"system_id": LIVE}))
    _flush(path, post)

    assert "event_metadata" not in seen[-1][0]
    assert "system_id" not in seen[-1][1]["event_metadata"]
    assert seen[-1][2]["event_metadata"]["system_id"] == LIVE
    marks = [r.get("foxy_degraded") for r in _receipts(path)]
    assert marks == [None, [dispatch._DEGRADED_ATTRIBUTION], None], marks


def test_a_stripped_resend_never_expects_the_attribution_back(tmp_path):
    """WHAT R2 DECIDED, AND WHAT THE RETRY MUST THEREFORE NOT ASSUME.

    R2's duplicate rule lets a stored-without / resent-with event return 202
    while silently keeping NO attribution
    (`test_an_attribution_arriving_late_is_a_duplicate_too`). So once a row has
    been resent without its attribution, the attribution is gone from the
    evidence for good — it is not merely delayed, and no later retry recovers
    it.

    The retry is designed for that: a stripped row is acked, its receipt says
    what it lost, and nothing re-queues it in the hope of a second chance. This
    drives the whole path and asserts the row LEAVES the spool.
    """
    seen = []
    post = _backend(seen, refuse={RETIRED: _RETIRED_DETAIL})
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://ledger.example.test/v1/logs/batch"
    spool = _enqueue(path, endpoint, _row(1, {"system_id": RETIRED}))
    _flush(path, post, times=2)

    assert len(seen) == 2, "the acked row was re-POSTed: it never left the spool"
    assert spool.due(10) == []
    receipt = _receipts(path)[0]
    assert receipt["foxy_degraded"] == [dispatch._DEGRADED_ATTRIBUTION]


# ══ surface 1b · the discriminator is STRUCTURAL, not a sentence ═════════════

def test_a_capability_refusal_that_quotes_our_id_is_still_a_capability_refusal(
        tmp_path):
    """🔴 R3b. THE ECHO IS THE DEFAULT, NOT AN UNLUCKY COINCIDENCE.

    FastAPI's stock `RequestValidationError` handler puts the rejected value in
    `input` — for a list body, the whole event — so a capability refusal about a
    completely unrelated unknown key comes back carrying our own live
    `system_id`. `main._validation_error_handler` strips it, and that handler
    only exists from 2026-08-25: every older deployment echoes, the frozen
    production one included.

    R3 matched on "is one of this batch's spellings in the body", so against
    that population it took the SEMANTIC branch on every batch — and the harm
    was never lost evidence or a false latch. It was a FALSE RECEIPT: a row
    stamped `system_id_refused` and an operator warning saying "retired or not
    declared" about a live, healthy system, for as long as that backend ran.

    The `detail` SHAPE is what separates them, and it is a property of how each
    is raised rather than of how either is worded.
    """
    seen = []
    post = _backend(seen, capability=("system_id",), echo=True)
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://pre-eeed428.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE}), _row(2, {"system_id": RETIRED}))
    _flush(path, post)

    # The body quoted LIVE straight back at us. It is still not about LIVE.
    assert LIVE in seen[0][0]["event_metadata"]["system_id"]
    assert all("system_id" not in e["event_metadata"] for e in seen[-1])
    assert list(dispatch._no_provenance) == [
        (endpoint, dispatch._DEGRADED_SYSTEM_ID)], dispatch._no_provenance
    marks = [r.get("foxy_degraded") for r in _receipts(path)]
    assert marks == [[dispatch._DEGRADED_SYSTEM_ID],
                     [dispatch._DEGRADED_SYSTEM_ID]], marks
    assert all(dispatch._DEGRADED_ATTRIBUTION not in (m or []) for m in marks), (
        "a healthy system was recorded as retired-or-undeclared")


def test_the_detail_shape_is_the_discriminator(tmp_path):
    """Both layers, at the unit, over the shapes the running app really emits.

    ⚠ THE STRINGS HERE WERE READ OFF THE APP, not composed. A test that invented
    its own idea of either shape would agree with itself forever.
    """
    body = [_row(1, {"system_id": LIVE})]

    # HTTPException -> a bare string. Semantic, and ours to act on.
    for template in (_RETIRED_DETAIL, _UNDECLARED_DETAIL):
        resp = _Response(422, text=_json(template.format(id=LIVE)))
        assert dispatch._refused_attributions(resp, body) == (LIVE,), template

    # RequestValidationError -> always a list. Never ours, however it is worded
    # and whatever it quotes.
    for detail in (
        _CAPABILITY_DETAIL,
        _echoing_capability_detail(body[0]),
        [{"type": "value_error", "loc": ["body", 0],
          "msg": "Value error, event_metadata contains unsupported fields: "
                 "system_id is not an AI system id"}],
        [{"type": "value_error", "loc": ["body", 0],
          "msg": "Value error, event_metadata contains unsupported fields: "
                 "policy_tag_raw is not a spelling of policy_tag"}],
    ):
        resp = _Response(422, text=_json(detail))
        assert dispatch._refused_attributions(resp, body) == (), detail


#: ⚠ EVERY ONE OF THESE CARRIES THE PHRASE, AND THAT IS NOT DECORATION.
#: `_rejects_unsupported_fields` gates on "unsupported fields" being in the body
#: BEFORE the shape is ever looked at — so a fail-safe case without the phrase
#: returns () at the first line and proves nothing about the shape check. The
#: first cut of this list had exactly that defect: seven cases, all green, none
#: of them reaching the code they were named for. Found by a mutant that deleted
#: the shape gate and SURVIVED, then diagnosed rather than waved through.
_PHRASE = "event_metadata contains unsupported fields"
UNREADABLE = (
    # not JSON at all -> json.loads raises -> the except branch
    _PHRASE,
    "<html>422: %s: system_id %s has been RETIRED</html>" % (_PHRASE, LIVE),
    # JSON, but `detail` is not a string. ⚠ THE FIRST TWO ARE THE ONES THAT
    # BITE: `in` over a dict tests its KEYS and over a list tests its ELEMENTS,
    # so these are the shapes where membership WOULD match if the shape gate
    # were gone. Not shapes FastAPI produces — a self-hosted error handler, or a
    # proxy — which is exactly what "a shape we do not recognise" means.
    '{"detail": {"%s": "retired"}, "note": "%s"}' % (LIVE, _PHRASE),
    '{"detail": ["%s"], "note": "%s"}' % (LIVE, _PHRASE),
    '{"detail": null, "error": "%s"}' % _PHRASE,
    '{"detail": {"system_id": "%s"}, "note": "%s"}' % (LIVE, _PHRASE),
    # JSON, but not an object at the top -> `.get` raises -> the except branch
    '["%s", "%s"]' % (LIVE, _PHRASE),
    # an object with no `detail` at all
    '{"message": "%s: system_id %s"}' % (_PHRASE, LIVE),
)


@pytest.mark.parametrize("text", UNREADABLE)
def test_every_way_of_being_unsure_lands_on_the_capability_branch(text):
    """⚠ THE FAIL-SAFE, AND IT IS THE SAME DIRECTION IT ALWAYS WAS.

    Unreadable, unparseable, or a shape this SDK does not recognise — every one
    returns `()` and falls through to the ladder, which strips endpoint-wide and
    latches exactly as 1.13.0 did. The worst case of not understanding a body is
    the previous release's behaviour, never something new.
    """
    body = [_row(1, {"system_id": LIVE})]
    assert dispatch._refused_attributions(_Response(422, text=text), body) == ()


def test_these_bodies_all_get_PAST_the_phrase_gate():
    """THE CONTROL FOR THE LIST ABOVE, and the reason it exists.

    `_rejects_unsupported_fields` runs first. A case it rejects never reaches
    the shape check, so it would pass the test above no matter what the shape
    check did — a guard green from birth. This asserts every case is actually
    delivered to the code it is named for.
    """
    for text in UNREADABLE:
        assert dispatch._rejects_unsupported_fields(_Response(422, text=text)), text


def test_a_body_whose_text_cannot_be_read_is_not_ours_either():
    """A response object that raises on `.text` — a truncated stream, a proxy
    that closed. The `except` there is not decoration."""
    class _Broken:
        status_code = 422

        @property
        def text(self):
            raise RuntimeError("the connection went away")

    assert dispatch._refused_attributions(_Broken(), [_row(1, {"system_id": LIVE})]) == ()


def test_a_value_refusal_strips_its_own_rung_and_latches_nothing(tmp_path):
    """#259 · fixed. A VALUE refusal wears the capability phrase as its prefix
    and names its key after the colon; it used to walk the whole ladder —
    `system_id` stripped first, never refused, then `policy_tag_raw`, and BOTH
    latched for 900 s against a backend that accepts them. Reproduced at
    d57926a: three POSTs, keys per POST [system_id+policy_tag_raw],
    [policy_tag_raw], [], both rungs latched.

    Now: the refused key's rung is stripped for THIS batch only, the batch
    lands in two POSTs, `system_id` is never touched, and nothing latches.
    Still unreachable from this SDK (`client._typed_tag` and
    `client._checked_system_id` refuse every value refusal locally), so the
    only producer that reaches it is a hand-edited spool — which now costs it
    one key on one batch rather than every event's attribution for 15 minutes.
    """
    seen = []

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        # The backend knows every key. It refuses one VALUE.
        for event in body:
            if (event.get("event_metadata") or {}).get("policy_tag_raw") == "PCI":
                return _Response(422, text=_json([{
                    "type": "value_error", "loc": ["body", 0],
                    "msg": "Value error, event_metadata contains unsupported "
                           "fields: policy_tag_raw is not a spelling of "
                           "policy_tag"}]))
        return _Response(202, payload=_ack(body))

    post = post
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://value-error.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE, "policy_tag_raw": "PCI"}))
    _flush(path, post)

    # The batch LANDS — still the part that matters.
    assert seen[-1], "the batch never got through"
    assert len(_receipts(path)) == 1
    # Two POSTs: the refusal, then the resend without the refused key only.
    # `system_id` rides through untouched on the second.
    assert len(seen) == 2, [sorted((e[0].get("event_metadata") or {}) for e in seen)]
    assert seen[0][0]["event_metadata"] == {"system_id": LIVE, "policy_tag_raw": "PCI"}
    assert seen[1][0]["event_metadata"] == {"system_id": LIVE}
    # …and NOTHING is latched: this backend refused a value, not a key.
    assert (endpoint, dispatch._DEGRADED_SYSTEM_ID) not in dispatch._no_provenance
    assert (endpoint, dispatch._DEGRADED_TYPED_TAG) not in dispatch._no_provenance
    # …but the RECEIPT says what the row lost. The first cut stripped the key
    # and wrote a clean receipt: attribution gone on-chain, local evidence
    # silent (review of 17defba). The marker names the rung, and only that
    # rung — `system_id` rode through and must not be marked.
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_TYPED_TAG]


def test_a_value_refusal_of_system_id_strips_only_that_rung(tmp_path):
    """The other value refusal the backend can send, and the other rung."""
    seen = []

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        for event in body:
            if "system_id" in (event.get("event_metadata") or {}):
                return _Response(422, text=_json([{
                    "type": "value_error", "loc": ["body", 0],
                    "msg": "Value error, event_metadata contains unsupported "
                           "fields: system_id is not an AI system id"}]))
        return _Response(202, payload=_ack(body))

    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://value-error-2.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE, "policy_tag_raw": "hipaa"}))
    _flush(path, post)

    assert len(_receipts(path)) == 1
    assert len(seen) == 2
    assert seen[1][0]["event_metadata"] == {"policy_tag_raw": "hipaa"}
    assert not [key for key in dispatch._no_provenance if key[0] == endpoint]
    # The receipt names the rung this row lost — the reviewer's exact
    # reproduction: this 422 used to land with {'receipts': [], 'status':
    # 'accepted'} and no marker.
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_SYSTEM_ID]


def test_a_422_carrying_a_capability_refusal_AND_a_value_refusal_lands(tmp_path):
    """#259 review · one 422 can carry both: this backend has never heard of
    `system_id` (a bare capability refusal, rung 1) AND refuses the value of
    `policy_tag_raw` (rung 2). The first cut answered the value refusal from
    inside the rung loop and skipped rung 1 because the value refusal did not
    name it — 2 POSTs, 0 receipts, re-queued forever (reproduced at 01882cc).
    Value refusals are now resolved before the ladder, independent of rung
    position; the ladder then answers the capability refusal that remains.
    The batch lands; `system_id` latches (the backend does not know it);
    `policy_tag_raw` does not (it refused a value, not the key)."""
    seen = []

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        errors = []
        for index, event in enumerate(body):
            meta = event.get("event_metadata") or {}
            if "system_id" in meta:
                errors.append({"type": "value_error", "loc": ["body", index],
                               "msg": "Value error, event_metadata contains "
                                      "unsupported fields"})
            if meta.get("policy_tag_raw") == "PCI":
                errors.append({"type": "value_error", "loc": ["body", index],
                               "msg": "Value error, event_metadata contains "
                                      "unsupported fields: policy_tag_raw is "
                                      "not a spelling of policy_tag"})
        if errors:
            return _Response(422, text=_json(errors))
        return _Response(202, payload=_ack(body))

    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://combined-422.example.test/v1/logs/batch"
    _enqueue(path, endpoint,
             _row(1, {"system_id": LIVE, "policy_tag_raw": "PCI"}))
    _flush(path, post)

    assert len(_receipts(path)) == 1, "the batch never landed"
    assert [sorted(e[0].get("event_metadata") or {}) for e in seen] == [
        ["policy_tag_raw", "system_id"],   # refused twice over
        ["system_id"],                     # the value refusal answered first
        [],                                # then the capability ladder
    ]
    assert (endpoint, dispatch._DEGRADED_SYSTEM_ID) in dispatch._no_provenance
    assert (endpoint, dispatch._DEGRADED_TYPED_TAG) not in dispatch._no_provenance
    # Both losses are in the receipt: the value-refused rung and the
    # capability-refused one, in ladder order.
    assert _receipts(path)[0]["foxy_degraded"] == [dispatch._DEGRADED_SYSTEM_ID,
                                                   dispatch._DEGRADED_TYPED_TAG]


def test_a_capability_refusal_still_walks_the_ladder_and_latches(tmp_path):
    """CONTROL. The bare phrase — no colon, no key — is a backend that does not
    know the key, and that path is unchanged: strip, resend, latch."""
    seen = []

    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        for event in body:
            if "system_id" in (event.get("event_metadata") or {}):
                return _Response(422, text=_json([{
                    "type": "value_error", "loc": ["body", 0],
                    "msg": "Value error, event_metadata contains unsupported fields"}]))
        return _Response(202, payload=_ack(body))

    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://old-backend.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(1, {"system_id": LIVE}))
    _flush(path, post)

    assert len(_receipts(path)) == 1
    assert (endpoint, dispatch._DEGRADED_SYSTEM_ID) in dispatch._no_provenance


@pytest.mark.parametrize("blank", ["", "   ", "\t"])
def test_an_empty_value_is_unset_at_a_CODE_door_too(blank, tmp_path,
                                                    monkeypatch):
    """⚠ "" IS "UNSET", NOT "MALFORMED", AND THAT HOLDS AT EVERY DOOR.

    `FOXY_SYSTEM_ID=` in a compose file is the obvious case, but the same value
    reaches CODE constantly — `system_id=os.environ.get("SYS_ID", "")`,
    `system_id=config.get("system")`, a form field nobody filled in. Reading it
    as a typo would raise on the caller's decision NOT to attribute, which is
    the opposite of what the validation is for.

    ⚠ FOUND BY RE-AIMING A SURVIVING MUTANT. Deleting the empty-string branch
    survived the suite, because `resolve` strips, the environment door tests
    truthiness, and `log_interaction` folds `"" or None` — so nothing then
    reached the branch. It is reachable from all three code doors, and the
    survivor was a missing test rather than dead code. Diagnosed, not waved
    through.
    """
    client = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                        endpoint="https://ledger.example.test",
                        spool_path=str(tmp_path / "spool.sqlite3"),
                        client_id="c" * 32, system_id=blank)
    assert client.cfg.system_id == ""

    sent = []
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: sent.append(payload))

    @client.audit(policy="hipaa", system_id=blank)
    def ask(prompt):
        return "an answer"

    ask("a clean question")
    client.log_interaction("a prompt", "a response", "hipaa", system_id=blank)
    assert all("event_metadata" not in as_1_19_0(p) for p in sent), sent


def test_an_explicit_blank_kwarg_also_overrules_the_environment(tmp_path,
                                                                monkeypatch):
    """`resolve` prefers the kwarg, and a blank one is still a kwarg.

    "Attribute nothing from this client, whatever the deployment says" has to be
    expressible, and it is the same precedence every other setting follows.
    """
    monkeypatch.setenv("FOXY_SYSTEM_ID", LIVE)
    client, sent = _payloads(tmp_path, system_id="")
    _capture(monkeypatch, sent)
    client.log_interaction("a prompt", "a response", "hipaa")
    assert "event_metadata" not in as_1_19_0(sent[-1])
