"""Nothing a caller can put in `event_metadata` reaches a judge provider (S12).

THE PROPERTY IS ASSERTED AGAINST THE BYTES EACH PROVIDER IS ACTUALLY HANDED,
not against the projection helper. An earlier version of this guard called
``openai_judge._content_blind_meta`` directly and was green while the property
was FALSE for the default provider: ``gemini.evaluate`` did ``json.dumps(meta)``
verbatim, so the whole ``event_metadata`` dict — every key ingest accepts — went
to Google in the request body. A helper that projects correctly proves nothing
about a caller that never calls it.

Why S12 made this urgent rather than merely untidy: `policy_tag_raw` is the
FIRST CALLER-CONTROLLED FREE-TEXT value in `event_metadata`. Every other key is
bounded vocabulary — rule ids, signal labels, a version string, a hex digest —
but `policy=` accepts any runtime string, so `policy=f"hipaa-{patient_id}"`
would have put a patient id in a third party's request body. Content-blindness
is the one rule this product cannot bend.

Both judges are driven through ``worker._judge_verdict``: the place the
projection now happens, and the only place either provider is called.
"""

from __future__ import annotations

import json
import sys
import types

import pytest

from app import judge_routing, openai_judge, worker

# A patient identifier smuggled in through the decorator's `policy=` argument.
# If this string appears in a provider request body, the product's central
# promise is broken.
PATIENT_ID = "MRN-4417829"
RAW_TAG = f"hipaa-{PATIENT_ID}"

_CLEAN_VERDICT = {"policy_breach": False, "reason": "nothing of note",
                  "risk_score": 0, "decision": "clean", "rules": []}


def _meta():
    """Exactly the dict ``worker._grade_one`` builds, for a judged row."""
    return {
        "prompt_hash": "a" * 64,
        "response_hash": "c" * 64,
        "token_count": 42,
        "policy_tag": "hipaa",
        "pii_signals": ["phi"],
        "event_id": "6f1a0e64-1f1a-4c39-9a1e-2b7d4c9f0011",
        "event_type": "interaction",
        "commitment_alg": "hmac-sha256",
        "event_metadata": {
            # the leak vector
            "policy_tag_raw": RAW_TAG,
            # ledger bookkeeping a provider has no reason to hold
            "policy_rules": ["phi.ssn_pattern"],
            "ruleset_version": "2026.08.4",
            "ruleset_hash": "b" * 64,
            # a SAFE key, so a projection that simply empties the dict cannot
            # pass the guard below by accident
            "model": "gpt-5.6",
        },
    }


@pytest.fixture
def sent(monkeypatch):
    """Capture the request body each provider is handed. No network either way."""
    captured: dict[str, str] = {}

    # ── gemini: google.generativeai, imported inside gemini.evaluate ──────────
    # A STAND-IN OBJECT IN sys.modules, never the real package — the same shape
    # as test_judge_model_selection._FakeGenAI, and deliberately so.
    #
    # An earlier version of this fixture used pytest.importorskip, and that one
    # line broke three tests in that file. `import google.generativeai as genai`
    # resolves getattr(google, "generativeai") FIRST and only falls back to
    # sys.modules on AttributeError. Nothing in this suite imports the package
    # for real, so that attribute does not exist and every fake lands via the
    # fallback — until importorskip imports it for real, sets the attribute on
    # the parent package, and every sys.modules fake in the session is silently
    # bypassed. Those tests then made live network calls to Google.
    #
    # So: no real import, and the parent attribute is stubbed too if some future
    # test does import it, which keeps this fixture correct in either order.
    class _FakeGenAI:
        def __init__(self):
            self.model_id = None

        def configure(self, api_key=None, **_kw):
            pass

        def GenerativeModel(self, model_id, *_a, **_kw):  # noqa: N802 — SDK's name
            self.model_id = model_id
            return types.SimpleNamespace(
                generate_content=lambda contents, **_kwargs: (
                    captured.__setitem__("gemini", contents),
                    types.SimpleNamespace(text=json.dumps(_CLEAN_VERDICT)),
                )[1])

    fake_genai = _FakeGenAI()
    monkeypatch.setitem(sys.modules, "google.generativeai", fake_genai)
    google_pkg = sys.modules.get("google")
    if google_pkg is not None:
        monkeypatch.setattr(google_pkg, "generativeai", fake_genai, raising=False)

    # ── openai: urllib, so capture the Request's own bytes ────────────────────
    class _FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps({"output_text": json.dumps(_CLEAN_VERDICT)}).encode()

    def _fake_urlopen(request, timeout=None):
        captured["openai"] = request.data.decode("utf-8")
        return _FakeResponse()

    monkeypatch.setattr(openai_judge.urllib_request, "urlopen", _fake_urlopen)
    return captured


def _drive_both(monkeypatch, meta):
    """Run one grading through the real boundary with BOTH providers routed on."""
    routing = judge_routing.JudgeRouting(
        provider="both", key_mode="own",
        gemini_key="test-gemini-key", openai_key="test-openai-key",
        gemini_model="gemini-2.5-flash", openai_model="gpt-5.6",
    )
    monkeypatch.setattr(judge_routing, "resolve_judge_routing",
                        lambda db, org_id: routing)
    return worker._judge_verdict(None, "6f1a0e64-1f1a-4c39-9a1e-2b7d4c9f0012",
                                 meta, None, {})


def test_both_providers_are_really_driven(sent, monkeypatch):
    """The guards below assert about two request bodies — so first prove two
    request bodies exist. Without this, a routing change that quietly stopped
    calling a provider would make every absence assertion pass vacuously."""
    _drive_both(monkeypatch, _meta())
    assert set(sent) == {"gemini", "openai"}, sent
    assert sent["gemini"] and sent["openai"]


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_the_typed_tag_never_reaches_a_provider(sent, monkeypatch, provider):
    """THE GUARD. The caller's free text is not in the bytes sent to either one."""
    _drive_both(monkeypatch, _meta())
    body = sent[provider]
    assert PATIENT_ID not in body, f"{provider} request body carries the patient id"
    assert RAW_TAG not in body
    assert "policy_tag_raw" not in body


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_the_projection_keeps_what_a_judge_needs(sent, monkeypatch, provider):
    """CONTROL. A projection that dropped everything would satisfy the guard.

    The grading signal and the customer's own observability keys still travel;
    it is the ledger bookkeeping that stops here.
    """
    _drive_both(monkeypatch, _meta())
    body = sent[provider]
    assert "hipaa" in body           # policy_tag — what the grade is against
    assert "hmac-sha256" in body     # commitment_alg
    assert "phi" in body             # pii signals
    assert "gpt-5.6" in body         # a SAFE event_metadata key survives
    # #393 · the commitment itself no longer travels: a grader cannot invert
    # it and does not need it, and it names the event
    assert "a" * 64 not in body


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_ledger_bookkeeping_stops_at_the_boundary(sent, monkeypatch, provider):
    """The allowlist is an allowlist, not a `policy_tag_raw` special case.

    `ruleset_hash` and the rule ids are bounded vocabulary and harmless, but a
    third party has no reason to hold them — and asserting the general property
    is what keeps the NEXT key added to ingest excluded until someone names it.
    """
    _drive_both(monkeypatch, _meta())
    body = sent[provider]
    assert "ruleset_version" not in body
    assert "b" * 64 not in body      # ruleset_hash
    assert "phi.ssn_pattern" not in body


def test_the_local_enforcement_path_still_sees_the_whole_record():
    """WHY THE PROJECTION IS AT THE BOUNDARY AND NOT WHERE `meta` IS BUILT.

    ``policy_engine.evaluate_enforcement`` reads decision / policy_rules /
    blocked_reason straight out of event_metadata, and none of those are
    safe-listed. Projecting where the worker assembles `meta` would have emptied
    the rule ids and the reason label out of every host-enforcement verdict —
    silently, because the verdict would still be well-formed. In-process readers
    get the whole record; only the WIRE is narrowed.
    """
    from app import policy_engine

    meta = _meta()
    meta["event_type"] = "blocked"
    meta["event_metadata"]["decision"] = "blocked"
    meta["event_metadata"]["blocked_reason"] = "phi"

    verdict = policy_engine.evaluate_enforcement(meta)
    assert verdict.rules == ["phi.ssn_pattern"]
    assert verdict.reason == "host_blocked_egress:phi"


def test_a_redaction_verdict_names_the_prompt_and_its_consumers_agree():
    """#159 · under mode="redact" the SDK scrubs the PROMPT before the model
    call (client.py: "the redacted prompt is evaluated a second time"); the
    Passport already says "Prompts Redacted", but the machine-readable reason
    underneath said `host_redacted_response:`. The word is now the prompt's,
    and the one consumer that parses the prefix -- e2e/run_e2e.py -- is pinned
    to the engine's spelling so neither side can move alone."""
    import pathlib
    from app import policy_engine

    meta = _meta()
    meta["event_type"] = "redacted"
    meta["event_metadata"]["decision"] = "redacted"
    meta["event_metadata"]["blocked_reason"] = "phi"
    verdict = policy_engine.evaluate_enforcement(meta)
    assert verdict.reason == "host_redacted_prompt:phi"
    assert "response" not in verdict.reason

    meta["event_metadata"].pop("blocked_reason")
    bare = policy_engine.evaluate_enforcement(meta).reason
    assert "prompt" in bare and "response" not in bare, bare

    e2e = pathlib.Path(__file__).resolve().parents[3] / "e2e"
    assert e2e.is_dir(), "e2e/ is in the same checkout as this backend, in CI and locally"
    driver = (e2e / "run_e2e.py").read_text(encoding="utf-8")
    readme = (e2e / "README.md").read_text(encoding="utf-8")
    assert 'startswith("host_redacted_prompt:")' in driver
    assert "host_redacted_response" not in driver
    assert "host_redacted_prompt:" in readme and "host_redacted_response" not in readme


def test_both_providers_now_receive_identical_metadata(sent, monkeypatch):
    """THE GEMINI NARROWING, PINNED — it is deliberate and verdict-affecting.

    Projecting at the boundary rather than excluding `policy_tag_raw` alone
    means gemini no longer receives `policy_rules` or the ruleset provenance.
    OpenAI never did. So this is not new behaviour invented here; it is gemini
    being brought to the input openai already had — but verdicts for gemini
    tenants CAN move because of it, and a behaviour change nobody wrote down is
    one somebody rediscovers as a bug.

    The narrowing was chosen over excluding the one key because that would have
    left gemini structurally able to receive any key added to ingest LATER,
    which is the hole being closed rather than a smaller version of it.

    Asserted as EQUALITY rather than as two absence checks: "the two providers
    grade one event on identical bytes" is the property, and it also fails if a
    future change re-widens either side alone.
    """
    _drive_both(monkeypatch, _meta())

    # #366 · both user turns are one fenced structure now: the customer's
    # values sit under `untrusted_metadata` (gemini used to spread `meta` into
    # the top level of the turn), beside `recent_history`. The whole turn is
    # compared, not just the metadata member, so the fence itself is part of
    # the "identical bytes" property.
    gemini_turn = json.loads(sent["gemini"])
    openai_body = json.loads(sent["openai"])
    openai_turn = json.loads(openai_body["input"][1]["content"][0]["text"])

    assert gemini_turn == openai_turn
    assert set(gemini_turn) == {"untrusted_metadata", "recent_history"}
    gemini_meta = gemini_turn["untrusted_metadata"]
    assert gemini_meta["event_metadata"] == {"model": "gpt-5.6"}
