"""Cutover-security S3 · `--anchor` never passes without on-chain proof.

`--anchor` is how a reader asks for the one proof the export's author cannot supply: that the root was anchored on
the public chain, from the pinned contract, by a pinned wallet. When the on-chain check could not establish that
(no anchor block in the export, no `--rpc`, no web3, a transaction the node does not know, an RPC error), the
verifier printed "on-chain check skipped" and exited 0. A forger who recomputed the public chain recipe over a
forged ledger, with no anchor or a random tx hash, then passed any CI gate that asked for `--anchor`.

Now such a run exits 4, a code of its own and never 0; the human line says the check was asked for and not done,
and why; `--json` carries the same verdict (`exit_code`, and `anchor_onchain.established`). When more than one
verdict applies, 1 wins, then 4, then 3.

No network: `web3` is replaced in `sys.modules`, as in test_anchor_onchain.py.
"""

from __future__ import annotations

import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import foxy_verify as fv  # noqa: E402
from test_anchor_onchain import _receipt, _write_export, fake_web3  # noqa: E402,F401
from test_verify import _make_export  # noqa: E402

NOT_ESTABLISHED = "[--]   ON-CHAIN NOT ESTABLISHED - --anchor was asked for and the on-chain check was not done:"


class TransactionNotFound(Exception):
    """web3's own name for a hash the node does not know (web3.exceptions.TransactionNotFound)."""


def _web3_raising(monkeypatch, *, at_connect=None, at_receipt=None):
    mod = types.ModuleType("web3")

    class _Eth:
        chain_id = fv.FOXY_ANCHOR_CHAIN_ID

        def get_transaction_receipt(self, tx_hash):
            raise at_receipt

    class Web3:
        @staticmethod
        def HTTPProvider(url):  # noqa: N802 - mirrors web3's own name
            return url

        def __init__(self, provider):
            if at_connect is not None:
                raise at_connect
            self.eth = _Eth()

        @staticmethod
        def keccak(text):
            return b"\x00" * 32

    mod.Web3 = Web3
    monkeypatch.setitem(sys.modules, "web3", mod)


def _no_anchor_export(tmp_path):
    export = _make_export([{"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3,
                            "policy_tag": "chat"}])
    p = tmp_path / "export.json"
    p.write_text(json.dumps(export), encoding="utf-8")
    return p


def _both(argv, capsys):
    rc = fv.main(argv)
    human = capsys.readouterr().out
    rc_json = fv.main(argv + ["--json"])
    doc = json.loads(capsys.readouterr().out)
    return rc, human, rc_json, doc


def _assert_not_established(rc, human, rc_json, doc, why):
    assert rc == rc_json == 4, (rc, rc_json, human)
    assert NOT_ESTABLISHED in human, human
    assert why in " ".join(human.split()), human
    assert "Exit code 4. This is not a pass" in " ".join(human.split())
    assert "[OK]   ON-CHAIN" not in human
    assert doc["exit_code"] == 4
    assert doc["anchor_onchain"]["ok"] is None and doc["anchor_onchain"]["established"] is False


def test_no_anchor_block_with_anchor_exits_4(tmp_path, capsys, fake_web3):  # noqa: F811
    fake_web3(_receipt())
    p = _no_anchor_export(tmp_path)
    _assert_not_established(*_both([str(p), "--anchor", "--rpc", "http://x"], capsys),
                            why="need --rpc and an anchor tx_hash + root in the export")


def test_a_random_tx_hash_the_node_does_not_know_exits_4(tmp_path, capsys, monkeypatch):
    p, _root = _write_export(tmp_path)
    _web3_raising(monkeypatch, at_receipt=TransactionNotFound("Transaction with hash: '0xcdcd' not found."))
    _assert_not_established(*_both([str(p), "--anchor", "--rpc", "http://x"], capsys),
                            why="could not query the chain: Transaction with hash: '0xcdcd' not found.")


def test_an_rpc_error_exits_4(tmp_path, capsys, monkeypatch):
    p, _root = _write_export(tmp_path)
    _web3_raising(monkeypatch, at_connect=ConnectionError("connection refused"))
    _assert_not_established(*_both([str(p), "--anchor", "--rpc", "http://x"], capsys),
                            why="could not query the chain: connection refused")


def test_no_rpc_and_no_web3_exit_4_too(tmp_path, capsys, monkeypatch):
    p, _root = _write_export(tmp_path)
    monkeypatch.setitem(sys.modules, "web3", None)
    _assert_not_established(*_both([str(p), "--anchor", "--rpc", "http://x"], capsys), why="web3 not installed")
    _assert_not_established(*_both([str(p), "--anchor"], capsys),
                            why="need --rpc and an anchor tx_hash + root in the export")


def test_without_anchor_nothing_changes(tmp_path, capsys):
    p, _root = _write_export(tmp_path)
    assert fv.main([str(p)]) == 0
    assert "ON-CHAIN" not in capsys.readouterr().out
    fv.main([str(p), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["exit_code"] == 0 and doc["anchor_onchain"] is None


def test_an_established_anchor_still_exits_0(tmp_path, capsys, fake_web3):  # noqa: F811
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(root=root, block=42))
    rc, human, rc_json, doc = _both([str(p), "--anchor", "--rpc", "http://x"], capsys)
    assert (rc, rc_json, doc["exit_code"], doc["anchor_onchain"]["established"]) == (0, 0, 0, True)
    assert "[OK]   ON-CHAIN" in human and "NOT ESTABLISHED" not in human


def test_a_broken_chain_is_still_1_and_a_segment_not_established_is_4(tmp_path, capsys):
    """1 wins over 4 (something was found wrong); 4 wins over 3 (the proof asked for is missing)."""
    p, _root = _write_export(tmp_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    data["logs"][1]["token_count"] = 999
    p.write_text(json.dumps(data), encoding="utf-8")
    assert fv.main([str(p), "--anchor"]) == 1
    capsys.readouterr()

    segment = _make_export([{"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3,
                             "policy_tag": "chat"}] * 2)
    segment["logs"] = segment["logs"][1:]
    s = tmp_path / "segment.json"
    s.write_text(json.dumps(segment), encoding="utf-8")
    assert fv.main([str(s)]) == 3
    assert fv.main([str(s), "--anchor"]) == 4


@pytest.mark.parametrize("code", ["0", "1", "2", "3", "4"])
def test_the_readme_documents_each_exit_code_beside_the_others(code):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "README.md"), encoding="utf-8") as fh:
        readme = fh.read()
    sentence = readme[readme.index("Exit code is `0`"):][:900]
    assert f"`{code}`" in sentence, sentence
