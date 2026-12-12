"""`scripts/verify_chain.py` — the first thing a new engineer runs to "check the chain".

#59: since the V2 capture format landed it called `compute_chain_hash` with no
`chain_version` and none of the capture fields, so it computed a V1 hash for
every V2+ row and printed CHAIN BROKEN at seq 1 of every intact chain. It had no
test, which is why it rotted silently — and a tamper-evidence product whose
own checker cries tamper on every row teaches people to ignore the word.

These run the script's `main()` in-process against the test database: an intact
chain must say so row by row, and a row rewritten in psql must be the one it
names. The oracle is `/v1/verify`, asserted alongside, so the script and the
API can never disagree about the same rows without this failing.
"""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import sys

import pytest
from sqlalchemy import text

from app.db import engine

_SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "verify_chain.py"


@pytest.fixture(scope="module")
def verify_chain():
    spec = importlib.util.spec_from_file_location("verify_chain_script", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _rows(n):
    return [{"prompt_hash": _h(f"p{i}"), "response_hash": _h(f"r{i}"),
             "token_count": 10 * i + 5, "policy_tag": "chat", "agent": "gpt-x"}
            for i in range(1, n + 1)]


def _run(verify_chain, monkeypatch, capsys, api_key: str) -> str:
    monkeypatch.setattr(sys, "argv", ["verify_chain.py", "--api-key", api_key])
    verify_chain.main()
    return capsys.readouterr().out


def test_an_intact_chain_is_reported_intact_row_by_row(make_org, client, verify_chain,
                                                       monkeypatch, capsys):
    org = make_org(access="demo")
    assert client.post("/v1/logs/batch", json=_rows(3), headers=org["auth"]).status_code == 202
    assert client.get("/v1/verify", headers=org["auth"]).json()["ok"] is True

    out = _run(verify_chain, monkeypatch, capsys, org["api_key"])
    assert "Verifying 3 rows" in out, out
    assert out.count("PASS") == 3 and "FAIL" not in out, out
    assert out.rstrip().endswith("CHAIN INTACT"), out


def test_a_rewritten_row_is_the_one_the_script_names(make_org, client, verify_chain,
                                                     monkeypatch, capsys):
    org = make_org(access="demo")
    client.post("/v1/logs/batch", json=_rows(3), headers=org["auth"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET token_count = 999 WHERE org_id = :o AND seq = 2"),
                     {"o": org["org_id"]})
    assert client.get("/v1/verify", headers=org["auth"]).json()["first_broken_seq"] == 2

    out = _run(verify_chain, monkeypatch, capsys, org["api_key"])
    lines = [ln for ln in out.splitlines() if ln.strip().startswith("seq")]
    assert [ln.split()[2] for ln in lines] == ["PASS", "FAIL"], out
    assert lines[1].split()[1] == "2", out
    assert out.rstrip().endswith("CHAIN BROKEN"), out


def test_a_rewritten_prev_hash_is_named_as_the_api_names_it(make_org, client, verify_chain,
                                                           monkeypatch, capsys):
    """A3 round 2. The script recomputed each row's hash from the RUNNING prev
    but never compared the row's STORED prev_hash to it, nor the seq to the one
    expected -- the two checks validate_chain and /v1/verify make first. So a
    row whose prev_hash was rewritten (its own chain_hash intact, since that
    was computed from the true predecessor) printed CHAIN INTACT while the API
    said first_broken_seq=2. Both checks now run, in validate_chain's order."""
    org = make_org(access="demo")
    client.post("/v1/logs/batch", json=_rows(3), headers=org["auth"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET prev_hash = :h WHERE org_id = :o AND seq = 2"),
                     {"o": org["org_id"], "h": _h("not-the-predecessor")})
    assert client.get("/v1/verify", headers=org["auth"]).json()["first_broken_seq"] == 2

    out = _run(verify_chain, monkeypatch, capsys, org["api_key"])
    lines = [ln for ln in out.splitlines() if ln.strip().startswith("seq")]
    assert [ln.split()[2] for ln in lines] == ["PASS", "FAIL"], out
    assert "previous hash mismatch at seq 2" in out, out
    assert out.rstrip().endswith("CHAIN BROKEN"), out


def test_a_sequence_gap_is_named_as_the_api_names_it(make_org, client, verify_chain,
                                                    monkeypatch, capsys):
    """The other check the script skipped: a deleted row leaves seq 1 then seq
    3, and the API reports the gap at 3. The script must too, rather than
    hashing seq 3 against seq 1's hash and calling the mismatch a rewrite."""
    org = make_org(access="demo")
    client.post("/v1/logs/batch", json=_rows(3), headers=org["auth"])
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_logs WHERE org_id = :o AND seq = 2"),
                     {"o": org["org_id"]})
    assert client.get("/v1/verify", headers=org["auth"]).json()["first_broken_seq"] == 3

    out = _run(verify_chain, monkeypatch, capsys, org["api_key"])
    assert "sequence gap before seq 3" in out, out
    assert out.rstrip().endswith("CHAIN BROKEN"), out
