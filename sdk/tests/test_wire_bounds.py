"""#461 · a value the ledger refuses is answered before it is sent.

The batch route validates `List[LogIngest]` as one unit, and a 422 the degrade ladder has no move for re-queues the
whole batch. So one row carrying `agent="gpt-4o [Azure]"`, a tag that does not fold, an `event_type` or `client_id`
outside its charset, or a metadata value over its bounds was retried for ever, at most five minutes apart, and took
the rows due beside it back with it each time. Measured at the base, 2026-10-05, with the real spool and dispatcher
against the backend's own `LogIngest`: over six simulated hours at one good row every 30 s, the refused row was still
pending after 118 attempts, and 17 of 720 good rows had shared its batch and landed 5 to 15 s late.

The answers follow R3b, as `system_id`'s do. A code door (`@audit(...)`, `FoxyClient(...)`, an explicit
`log_interaction` argument) raises a `ValueError`; `FOXY_CLIENT_ID` logs an error and is set aside; caller metadata
the ledger would refuse is dropped and warned once per key. That the SDK's copies of the ledger's rules are the
ledger's own is backend/tests/test_sdk_bounds_meet_log_ingest.py.
"""
from __future__ import annotations

import logging

import pytest

from test_commitment_key_id import as_1_19_0  # noqa: E402  L40 (#477): the pins of the old payload

from foxy_audit import client as client_module
from foxy_audit import dispatch, hashing, ruleset
from foxy_audit.client import FoxyClient


def _client(tmp_path, **kwargs):
    kwargs.setdefault("client_id", "c" * 32)
    return FoxyClient(api_key="foxy_sk_test", endpoint="https://ledger.example.test",
                      desktop_ping=False, spool_path=str(tmp_path / "spool.sqlite3"), **kwargs)


@pytest.fixture
def sent(monkeypatch):
    """Every payload `log_interaction` hands to the dispatcher, captured instead of spooled."""
    captured = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: captured.append(payload))
    return captured


@pytest.fixture(autouse=True)
def _fresh_warnings():
    before = set(client_module._warned_bounds)
    client_module._warned_bounds.clear()
    yield
    client_module._warned_bounds.clear()
    client_module._warned_bounds.update(before)


# ── the code doors raise ─────────────────────────────────────────────────────

@pytest.mark.parametrize("agent", ["gpt-4o [Azure]", "a" * 129, "gpt-4o\n", "gpt\t4o", "modèle", "<b>", "a;b", 42])
def test_an_agent_the_ledger_refuses_raises_at_decoration(tmp_path, agent):
    with pytest.raises(ValueError) as excinfo:
        _client(tmp_path).audit(agent=agent)
    assert "@audit(agent=...)" in str(excinfo.value)


@pytest.mark.parametrize("agent", ["gpt-4o", "azure/gpt-4o", "claude-3:opus v2", "a" * 128,
                                   # iris-b11 · the ledger now takes ( ) and +, so natural names just work
                                   "gpt-4o (Azure)", "gpt-4o+tools", "claude (eu) + rag"])
def test_an_agent_the_ledger_takes_is_sent_as_typed(tmp_path, sent, agent):
    client = _client(tmp_path)

    @client.audit(agent=agent)
    def ask(prompt):
        return "an answer"

    ask("a prompt")
    assert sent[-1]["agent"] == agent


def test_an_empty_agent_is_still_no_agent(tmp_path, sent):
    _client(tmp_path).log_interaction("a prompt", "an answer", "default", agent="")
    assert "agent" not in sent[-1]


@pytest.mark.parametrize("kwargs, where", [
    ({"agent": "gpt-4o [Azure]"}, "agent"),
    ({"event_type": "Interaction"}, "event_type"),
    ({"event_type": "x" * 33}, "event_type"),
    ({"event_type": "interaction\n"}, "event_type"),
    ({"policy": "hipaa!"}, "policy"),
    ({"policy": "pci-dss"}, "policy"),
    ({"policy": "x" * 33}, "policy"),
    ({"policy": 7}, "policy"),
])
def test_log_interaction_refuses_what_the_ledger_refuses_and_sends_nothing(tmp_path, sent, kwargs, where):
    """A direct caller's bad literal is answered where they wrote it, before anything is hashed or spooled."""
    args = {"policy": "default", **kwargs}
    policy = args.pop("policy")
    with pytest.raises(ValueError) as excinfo:
        _client(tmp_path).log_interaction("a prompt", "an answer", policy, **args)
    assert f"log_interaction({where}=...)" in str(excinfo.value)
    assert sent == []


def test_a_tag_that_folds_is_still_taken(tmp_path, sent):
    _client(tmp_path).log_interaction("a prompt", "an answer", "  HIPAA ")
    assert sent[-1]["policy_tag"] == "hipaa"


def test_the_decorator_still_falls_back_rather_than_raising_on_a_bad_tag(tmp_path, sent):
    """`policy` has a default to fall back to, so the decorator keeps doing so; only `log_interaction` raises."""
    client = _client(tmp_path)

    @client.audit(policy="pci-dss")
    def ask(prompt):
        return "an answer"

    ask("a prompt")
    assert sent[-1]["policy_tag"] == "default"


@pytest.mark.parametrize("client_id", ["has space", "a" * 129, "slash/no", "tab\there"])
def test_a_client_id_the_ledger_refuses_raises_from_the_constructor(tmp_path, monkeypatch, client_id):
    monkeypatch.delenv("FOXY_CLIENT_ID", raising=False)
    with pytest.raises(ValueError) as excinfo:
        _client(tmp_path, client_id=client_id)
    assert "FoxyClient(client_id=...)" in str(excinfo.value)


def test_a_bad_foxy_client_id_is_logged_and_set_aside(tmp_path, monkeypatch, caplog, sent):
    """The env door never raises: the error is logged, and the spool's own identity is used."""
    monkeypatch.setenv("FOXY_CLIENT_ID", "my laptop (dev)")
    with caplog.at_level(logging.ERROR, logger="foxy_audit"):
        client = _client(tmp_path, client_id=None)
    assert "FOXY_CLIENT_ID is not usable" in caplog.text
    assert client.cfg.client_id and client_module._CLIENT_ID_RE.fullmatch(client.cfg.client_id)
    assert client.cfg.client_id != "my laptop (dev)"
    client.log_interaction("a prompt", "an answer", "default")
    assert sent[-1]["client_id"] == client.cfg.client_id


def test_a_good_foxy_client_id_is_used_stripped(tmp_path, monkeypatch, sent):
    monkeypatch.setenv("FOXY_CLIENT_ID", "  build-agent-7:eu \n")
    client = _client(tmp_path, client_id=None)
    client.log_interaction("a prompt", "an answer", "default")
    assert sent[-1]["client_id"] == "build-agent-7:eu"


# ── what is dropped, and said ────────────────────────────────────────────────

def test_metadata_the_ledger_refuses_is_dropped_once_per_key_and_said(tmp_path, sent, caplog):
    metadata = {"trace_id": "t-1", "request_id": "r" * 257, "retrieval_refs": [str(i) for i in range(65)],
                "customer_tier": "gold", "session_id": "s" * 256, "tool_names": ["x"] * 64}
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path)
        client.log_interaction("a prompt", "an answer", "default", metadata=metadata)
        client.log_interaction("a prompt", "an answer", "default", metadata=metadata)
    assert as_1_19_0(sent[0])["event_metadata"] == {"trace_id": "t-1", "session_id": "s" * 256, "tool_names": ["x"] * 64}
    assert sent[1]["event_metadata"] == sent[0]["event_metadata"]
    for key in ("request_id", "retrieval_refs", "customer_tier"):
        assert caplog.text.count(f"event_metadata[{key!r}]") == 1, key
    assert "r" * 257 not in caplog.text, "the dropped value was quoted back"


def test_the_decorators_own_lists_are_capped_at_the_ledgers_count():
    """`tool_names` / `retrieval_refs` from the call's kwargs, as the response adapter already caps tool_names."""
    meta = client_module._metadata({"retrieval_refs": [f"doc-{i}" for i in range(100)], "tool_names": ("a", "b")})
    assert meta["retrieval_refs"] == [f"doc-{i}" for i in range(64)]
    assert meta["tool_names"] == ["a", "b"]


def test_token_count_is_held_at_the_ledgers_ceiling(tmp_path, sent, monkeypatch):
    monkeypatch.setattr(hashing, "estimate_tokens", lambda *parts: 12_345_678)
    _client(tmp_path).log_interaction("a prompt", "an answer", "default")
    assert sent[-1]["token_count"] == 10_000_000


def test_the_guards_own_metadata_passes_untouched(tmp_path, sent, caplog):
    """Nothing the SDK writes itself is dropped: the guard's keys and provenance are all on the allowlist."""
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        _client(tmp_path).log_interaction("a prompt", "an answer", "default", decision="blocked",
                                          policy_rules=["injection.dan"], blocked_reason="prompt_injection",
                                          metadata={"request_id": "r-1"})
    meta = sent[-1]["event_metadata"]
    assert meta["decision"] == "blocked" and meta["policy_rules"] == ["injection.dan"]
    assert meta["request_id"] == "r-1" and set(ruleset.provenance()) <= set(meta)
    assert "was dropped" not in caplog.text


def test_every_rule_id_one_row_could_carry_fits_the_ledgers_list_cap():
    """`policy_rules` is a list the ledger caps at 64 items. Every id the live code can emit is far inside it today
    (47, and the phi and pii families never fire together); a ruleset that outgrows it must be noticed here, not
    as a batch the ledger refuses."""
    assert len(ruleset.live_rule_ids()) <= client_module._METADATA_MAX_ITEMS
