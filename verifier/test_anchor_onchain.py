"""The on-chain anchor check must not trust the export it is verifying (#365).

`AnchorRegistry.anchor()` has no access control and emits
`Anchored(address indexed submitter, bytes32 indexed root, uint256 blockNumber)`
for anyone who calls it. So an attacker who tampers an export can anchor the
forged root from their own wallet - or from their own contract - and paste that
tx hash into the export. The check is only worth anything if the contract, the
submitter and the chain it matches against come from somewhere the export's
author does not control: the pins in this script, or the operator's own flags.

No network. `web3` is replaced in `sys.modules` by a fake whose
`eth.get_transaction_receipt` returns a canned receipt and whose `eth.chain_id`
is canned, so every case runs anywhere `pytest verifier/` runs."""

from __future__ import annotations

import json
import os
import re
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import foxy_verify as fv  # noqa: E402
from test_verify import _make_export  # noqa: E402

# keccak256("Anchored(address,bytes32,uint256)") - topic[0] of every Anchored
# event. Computed with web3.Web3.keccak on 2026-09-19; the fake below returns it
# from `keccak` so the canned receipts are shaped exactly like the real ones.
ANCHORED_TOPIC0 = bytes.fromhex(
    "1d1327335aacd87689a1ef329445a912ce77b21a52483865e0b20678e2c0a624")

PIN_CONTRACT = "0x4D4F3359cA43874f9e7e9E158f6E7209dD984F4E"
PIN_SUBMITTER = "0x835CFaf3Fc3656918762C5d84C8FED82A8144570"
SEPOLIA = 11155111

ATTACKER_WALLET = "0x00000000000000000000000000000000DeaDBeeF"
#: D6 · a second pinned wallet for the mechanism tests. Not a real address; the real set is pinned in foxy_verify.py.
OTHER_WALLET = "0x" + "22" * 20
#: D6 · the anchoring wallet since the cut-over (MAIN, 2026-10-06), at any block.
NEW_WALLET = "0xdE3229028d0061F929f1A6A22B89fd19af50c2AF"
#: D6 · the first wallet's last anchor (tx 0xa2f1a75a...d98a, 2026-09-18 21:41 UTC): its highest accepted block.
OLD_BOUND = 11733374
#: The pinned set since the rotation: the new wallet at any block, the first wallet up to its last anchor.
PINNED = ((NEW_WALLET, None), (PIN_SUBMITTER, OLD_BOUND))
ATTACKER_CONTRACT = "0x1111111111111111111111111111111111111111"
ROOT = "ab" * 32
TX = "0x" + "cd" * 32


def _topic_address(addr):
    """An indexed `address` topic is the 20-byte address left-padded to 32."""
    return bytes(12) + bytes.fromhex(addr.removeprefix("0x"))


_SAME = object()


def _receipt(contract=PIN_CONTRACT, submitter=PIN_SUBMITTER, root=ROOT, block=7, tx_from=_SAME):
    """`tx_from`: the transaction's sender, the receipt's `from`; by default the wallet the event names (it called
    the registry itself), None for a receipt without one."""
    receipt = {"blockNumber": block, "logs": [{
        "address": contract,
        "topics": [ANCHORED_TOPIC0, _topic_address(submitter), bytes.fromhex(root)],
        "data": b"\x00" * 32}]}
    if tx_from is not None:
        receipt["from"] = submitter if tx_from is _SAME else tx_from
    return receipt


class _FakeWeb3Module:
    """Builds a `web3` module whose Web3 class serves one canned receipt."""

    def __init__(self, receipt, chain_id=SEPOLIA):
        mod = types.ModuleType("web3")
        calls = self.calls = []

        class _Eth:
            def __init__(self):
                self.chain_id = chain_id

            def get_transaction_receipt(self, tx_hash):
                calls.append(tx_hash)
                return receipt

        class Web3:
            @staticmethod
            def HTTPProvider(url):  # noqa: N802 - mirrors web3's own name
                return ("provider", url)

            def __init__(self, provider):
                self.eth = _Eth()

            @staticmethod
            def keccak(text):
                assert text == "Anchored(address,bytes32,uint256)"
                return ANCHORED_TOPIC0

        mod.Web3 = Web3
        self.module = mod


@pytest.fixture
def fake_web3(monkeypatch):
    def install(receipt, chain_id=SEPOLIA):
        fake = _FakeWeb3Module(receipt, chain_id)
        monkeypatch.setitem(sys.modules, "web3", fake.module)
        return fake
    return install


def _check(receipt_fake, **overrides):
    kw = dict(rpc="http://rpc.invalid", tx_hash=TX, expected_root=ROOT,
              contract=PIN_CONTRACT, submitters=PINNED, chain_id=SEPOLIA)
    kw.update(overrides)
    return fv.check_anchor_onchain(**kw)


# --- the pins ---------------------------------------------------------------

def test_the_pins_are_the_published_production_values():
    """The whole fix rests on these three constants being the published ones. D6 · the wallets are a set, each
    with an optional highest accepted block: the new wallet, and the first one up to its last anchor."""
    assert fv.FOXY_ANCHOR_CONTRACT == PIN_CONTRACT
    assert fv.FOXY_ANCHOR_SUBMITTERS == PINNED
    assert fv.FOXY_ANCHOR_CHAIN_ID == SEPOLIA


def test_the_check_has_no_optional_trust_parameters():
    """contract / submitter / chain_id are required - there is no default that
    silently skips one of the four comparisons."""
    import inspect
    sig = inspect.signature(fv.check_anchor_onchain)
    for name in ("contract", "submitters", "chain_id"):
        assert sig.parameters[name].default is inspect.Parameter.empty, name


# --- the four comparisons ---------------------------------------------------

def test_a_genuine_receipt_from_the_pinned_contract_and_submitter_confirms(fake_web3):
    fake = fake_web3(_receipt())
    r = _check(fake)
    assert r["ok"] is True, r
    assert r["block_number"] == 7
    assert fake.calls == [TX]


def test_the_same_root_from_a_different_submitter_is_forged(fake_web3):
    """The attack from the triage: anyone can call anchor(root) on the real
    contract. Same contract, same root, wrong wallet -> not confirmed, and the
    detail names the wallet that actually submitted it."""
    fake_web3(_receipt(submitter=ATTACKER_WALLET))
    r = _check(fake_web3)
    assert r["ok"] is False, r
    assert "submitter" in r["detail"]
    assert ATTACKER_WALLET.lower() in r["detail"].lower()
    assert PIN_SUBMITTER.lower() in r["detail"].lower()


def test_the_same_submitter_on_a_different_contract_is_forged(fake_web3):
    """A look-alike contract emitting the same event from a wallet the attacker
    happens to control - the address must match the pin too."""
    fake_web3(_receipt(contract=ATTACKER_CONTRACT))
    r = _check(fake_web3)
    assert r["ok"] is False, r
    assert "contract" in r["detail"]
    assert ATTACKER_CONTRACT.lower() in r["detail"].lower()


def test_a_receipt_on_the_wrong_chain_is_forged(fake_web3):
    """A private fork can carry the same contract and submitter addresses; the
    chain id is the one thing it cannot copy."""
    fake_web3(_receipt(), chain_id=1337)
    r = _check(fake_web3)
    assert r["ok"] is False, r
    assert "1337" in r["detail"] and str(SEPOLIA) in r["detail"]


def test_a_different_root_is_not_confirmed(fake_web3):
    fake_web3(_receipt(root="ee" * 32))
    r = _check(fake_web3)
    assert r["ok"] is False, r
    assert "root" in r["detail"]


def test_a_transaction_with_no_anchored_event_is_not_confirmed(fake_web3):
    fake_web3({"blockNumber": 1, "logs": []})
    r = _check(fake_web3)
    assert r["ok"] is False, r
    assert "no Anchored event" in r["detail"]


# --- the export cannot redirect the check -----------------------------------

def test_the_exports_own_contract_field_cannot_redirect_the_check(fake_web3):
    """The export says its contract is the attacker's; the receipt is genuine.
    The export's field is ignored (the pin wins) and the disagreement is noted
    so an auditor sees that the export lied about where it was anchored."""
    fake_web3(_receipt())
    r = _check(fake_web3, export_contract=ATTACKER_CONTRACT)
    assert r["ok"] is True, r
    assert ATTACKER_CONTRACT.lower() in r["detail"].lower()
    assert "ignored" in r["detail"]


def test_an_export_pointing_at_a_forged_contract_still_fails(fake_web3):
    """The pre-fix hole: `--contract` fell back to the export's own field, so
    an export naming the attacker's contract matched the attacker's receipt.
    Now the receipt is checked against the pin regardless."""
    fake_web3(_receipt(contract=ATTACKER_CONTRACT, submitter=ATTACKER_WALLET))
    r = _check(fake_web3, export_contract=ATTACKER_CONTRACT)
    assert r["ok"] is False, r


def test_a_self_hosted_submitter_override_is_honoured(fake_web3):
    """An operator running their own AnchorRegistry passes their own addresses;
    a receipt from those confirms."""
    fake_web3(_receipt(contract=ATTACKER_CONTRACT, submitter=ATTACKER_WALLET))
    r = _check(fake_web3, contract=ATTACKER_CONTRACT, submitters=((ATTACKER_WALLET, None),))
    assert r["ok"] is True, r


def test_addresses_compare_case_insensitively(fake_web3):
    """Checksummed vs lower-case must not read as a mismatch."""
    fake_web3(_receipt(contract=PIN_CONTRACT.lower(), submitter=PIN_SUBMITTER.upper()
                       .replace("0X", "0x")))
    assert _check(fake_web3)["ok"] is True


# --- could-not-run stays None, never False ---------------------------------

def test_missing_web3_is_could_not_run_not_forged(monkeypatch):
    monkeypatch.setitem(sys.modules, "web3", None)   # `import web3` -> ImportError
    r = _check(None)
    assert r["ok"] is None
    assert "web3" in r["detail"]


def test_an_rpc_error_is_could_not_run_not_forged(monkeypatch):
    mod = types.ModuleType("web3")

    class Web3:
        @staticmethod
        def HTTPProvider(url):  # noqa: N802
            return url

        def __init__(self, provider):
            raise ConnectionError("boom")

    mod.Web3 = Web3
    monkeypatch.setitem(sys.modules, "web3", mod)
    r = _check(None)
    assert r["ok"] is None
    assert "boom" in r["detail"]


def test_no_rpc_is_could_not_run(fake_web3):
    fake_web3(_receipt())
    assert _check(fake_web3, rpc=None)["ok"] is None


# --- main(): flags override pins, the export never does ---------------------

def _write_export(tmp_path, contract=None, block_number=None):
    export = _make_export([
        {"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3,
         "policy_tag": "chat"},
        {"prompt_hash": "c" * 64, "response_hash": "d" * 64, "token_count": 4,
         "policy_tag": "chat"},
    ], anchor_at=2)
    export["anchor"].update(chain="sepolia", tx_hash=TX, contract=contract)
    if block_number is not None:
        export["anchor"]["block_number"] = block_number
    p = tmp_path / "export.json"
    p.write_text(json.dumps(export), encoding="utf-8")
    return p, export["anchor"]["root_hash"]


def test_main_exits_1_on_a_forged_receipt(fake_web3, tmp_path, capsys):
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=ATTACKER_WALLET, root=root))
    rc = fv.main([str(p), "--anchor", "--rpc", "http://x"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "[FAIL] ON-CHAIN" in out
    assert "[OK]   ON-CHAIN" not in out


def test_main_never_falls_back_to_the_exports_contract(fake_web3, tmp_path):
    """No --contract flag, export names the attacker's contract, receipt is from
    the attacker's contract: still 1. Before the fix this was 0."""
    p, root = _write_export(tmp_path, contract=ATTACKER_CONTRACT)
    fake_web3(_receipt(contract=ATTACKER_CONTRACT, submitter=ATTACKER_WALLET, root=root))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == 1


def test_main_confirms_a_genuine_receipt_and_names_the_pins(fake_web3, tmp_path, capsys):
    p, root = _write_export(tmp_path, contract=PIN_CONTRACT)
    fake_web3(_receipt(root=root))
    rc = fv.main([str(p), "--anchor", "--rpc", "http://x"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[OK]   ON-CHAIN" in out
    assert PIN_CONTRACT in out and PIN_SUBMITTER in out and str(SEPOLIA) in out
    assert "pinned" in out


def test_main_honours_the_three_override_flags_and_says_so(fake_web3, tmp_path, capsys):
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(contract=ATTACKER_CONTRACT, submitter=ATTACKER_WALLET, root=root),
              chain_id=1337)
    rc = fv.main([str(p), "--anchor", "--rpc", "http://x",
                  "--contract", ATTACKER_CONTRACT, "--submitter", ATTACKER_WALLET,
                  "--chain-id", "1337"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "--contract" in out and "--submitter" in out and "--chain-id" in out


def test_a_chain_id_failure_does_not_print_comparisons_that_never_ran(
        fake_web3, tmp_path, capsys):
    """The chain-id check runs before the receipt is fetched, so on that failure
    the verdict must not claim the contract and submitter were checked."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(root=root), chain_id=1337)
    rc = fv.main([str(p), "--anchor", "--rpc", "http://x"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "[FAIL] ON-CHAIN: chain:" in out
    assert "checked against chain id  11155111" in out
    assert "checked against contract" not in out
    assert "checked against submitter" not in out
    assert "receipt not fetched" in out


def test_a_chain_id_failure_keeps_the_json_shape(fake_web3, tmp_path, capsys):
    """Human output narrows; the JSON still carries all three values it would
    have used, so a machine reader sees the same keys on every outcome."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(root=root), chain_id=1337)
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json"])
    live = json.loads(capsys.readouterr().out)["anchor_onchain"]
    assert live["ok"] is False
    assert set(("contract", "submitter", "submitters", "chain_id", "source", "detail")) <= set(live)


def test_a_receipt_failure_still_prints_all_three_comparisons(fake_web3, tmp_path, capsys):
    """Contrast: once a receipt was fetched, all three values were compared and
    all three are listed."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=ATTACKER_WALLET, root=root))
    fv.main([str(p), "--anchor", "--rpc", "http://x"])
    out = capsys.readouterr().out
    assert "checked against contract" in out
    assert "checked against submitter" in out
    assert "checked against chain id" in out
    assert "receipt not fetched" not in out


def test_json_output_names_what_was_checked_against(fake_web3, tmp_path, capsys):
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(root=root))
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json"])
    doc = json.loads(capsys.readouterr().out)
    live = doc["anchor_onchain"]
    assert live["ok"] is True
    assert live["contract"] == PIN_CONTRACT
    assert live["submitters"] == [{"address": NEW_WALLET, "highest_block": None},
                                  {"address": PIN_SUBMITTER, "highest_block": OLD_BOUND}]
    assert live["sent_by"] == PIN_SUBMITTER
    assert live["chain_id"] == SEPOLIA


def test_help_lists_the_three_override_flags(capsys):
    with pytest.raises(SystemExit) as e:
        fv.main(["--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--contract", "--submitter", "--chain-id"):
        assert flag in out, flag
    assert "defaults to the export" not in out


# --- D6 · a set of anchoring wallets, each with a highest accepted block ----
#
# The anchoring wallet is rotated at the cut-over (D6). The new wallet anchors from then on, at any block; the old
# one keeps verifying the anchors it made, up to its last, and nothing after it, so whoever still holds the old key
# cannot anchor a forged root that this script then confirms. The bound is compared with the block the RPC's receipt
# names, never with the export's own `anchor.block_number`, which is the thing under suspicion.

ROTATED = ((OTHER_WALLET, None), (PIN_SUBMITTER, 100))


@pytest.mark.parametrize("sender, block", [(OTHER_WALLET, 10 ** 9), (PIN_SUBMITTER, 99), (PIN_SUBMITTER, 100)],
                         ids=["unbounded-wallet-any-block", "bounded-wallet-below", "bounded-wallet-at-its-bound"])
def test_each_pinned_wallet_confirms_within_its_bound(fake_web3, sender, block):
    fake_web3(_receipt(submitter=sender, block=block))
    r = _check(fake_web3, submitters=ROTATED)
    assert r["ok"] is True, r
    assert r["sent_by"] == sender and r["block_number"] == block


def test_a_bounded_wallet_past_its_bound_is_not_confirmed(fake_web3):
    """The old key can still call anchor(); an anchor it makes after its last real one does not confirm, and the
    detail says which wallet, which block and which bound."""
    fake_web3(_receipt(submitter=PIN_SUBMITTER, block=101))
    r = _check(fake_web3, submitters=ROTATED)
    assert r["ok"] is False, r
    assert "submitter" in r["detail"] and PIN_SUBMITTER.lower() in r["detail"].lower()
    assert "block 101" in r["detail"] and "block 100" in r["detail"], r["detail"]


def test_a_bounded_wallet_on_a_receipt_with_no_block_is_not_confirmed(fake_web3):
    fake_web3(_receipt(submitter=PIN_SUBMITTER, block=None))
    r = _check(fake_web3, submitters=ROTATED)
    assert r["ok"] is False, r
    assert "no block" in r["detail"], r["detail"]


def test_a_wallet_outside_the_set_is_named_beside_every_pinned_one(fake_web3):
    fake_web3(_receipt(submitter=ATTACKER_WALLET))
    r = _check(fake_web3, submitters=ROTATED)
    assert r["ok"] is False, r
    for addr in (ATTACKER_WALLET, OTHER_WALLET, PIN_SUBMITTER):
        assert addr.lower() in r["detail"].lower(), (addr, r["detail"])
    assert "up to block 100" in r["detail"], r["detail"]


def test_the_bound_reads_the_receipts_block_never_the_exports(fake_web3, tmp_path, monkeypatch):
    """An export claiming a block inside the bound, for an anchor the chain put past it, is not confirmed; one
    claiming a block past the bound, for an anchor inside it, is."""
    monkeypatch.setattr(fv, "FOXY_ANCHOR_SUBMITTERS", ROTATED)
    p, root = _write_export(tmp_path, block_number=50)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=101))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == 1
    p, root = _write_export(tmp_path, block_number=5000)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=99))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == 0


def test_the_submitter_flag_is_one_wallet_at_any_block(fake_web3, tmp_path, monkeypatch):
    """--submitter replaces the pinned set with the one address given, with no bound; a pinned wallet is not
    accepted beside it."""
    monkeypatch.setattr(fv, "FOXY_ANCHOR_SUBMITTERS", ROTATED)
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=ATTACKER_WALLET, root=root, block=10 ** 9))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", "--submitter", ATTACKER_WALLET]) == 0
    fake_web3(_receipt(submitter=OTHER_WALLET, root=root))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", "--submitter", ATTACKER_WALLET]) == 1


def test_the_verdict_lists_every_pinned_wallet_with_its_bound(fake_web3, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fv, "FOXY_ANCHOR_SUBMITTERS", ROTATED)
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=OTHER_WALLET, root=root))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == 0
    out = capsys.readouterr().out
    (line,) = [ln for ln in out.splitlines() if "checked against submitter" in ln]
    assert OTHER_WALLET in line and f"{PIN_SUBMITTER} up to block 100" in line and "pinned" in line, line


def test_the_json_names_the_set_and_the_wallet_that_sent_it(fake_web3, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fv, "FOXY_ANCHOR_SUBMITTERS", ROTATED)
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=42))
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json"])
    live = json.loads(capsys.readouterr().out)["anchor_onchain"]
    assert live["ok"] is True, live
    assert live["submitters"] == [{"address": OTHER_WALLET, "highest_block": None},
                                  {"address": PIN_SUBMITTER, "highest_block": 100}], live
    assert live["sent_by"] == PIN_SUBMITTER and live["source"]["submitters"] == "pinned", live


def test_the_readme_and_the_bundles_instructions_name_the_pins_that_exist():
    """verifier/README.md and the export bundle's VERIFY.txt (backend/app/export_bundle.py) tell a reader which
    constants to look up in this script: each FOXY_ANCHOR_* they name exists here, and the README's table lists every
    pinned wallet with its bound."""
    root = Path(__file__).resolve().parents[1]
    readme = (root / "verifier" / "README.md").read_text(encoding="utf-8")
    bundle = (root / "backend" / "app" / "export_bundle.py").read_text(encoding="utf-8")
    pins = {name for name in dir(fv) if name.startswith("FOXY_ANCHOR_")}
    for label, text in (("README.md", readme), ("export_bundle.py", bundle)):
        named = set(re.findall(r"FOXY_ANCHOR_[A-Z_]*[A-Z]", text))
        assert named and named <= pins, (label, named - pins)
    (row,) = [ln for ln in readme.splitlines() if ln.startswith("| `FOXY_ANCHOR_SUBMITTERS`")]
    for address, bound in fv.FOXY_ANCHOR_SUBMITTERS:
        assert f"`{address}`" + ("" if bound is None else f" up to block {bound}") in row, (address, row)
        if bound is None:
            assert f"`{address}` up to block" not in row, f"the README bounds {address}, and the pin does not"


# --- D6 · the published set: the new wallet, and the first one up to its last anchor ----
#
# MAIN's values (2026-10-06): the new wallet at any block; the first wallet up to block 11733374, its last anchor.
# Driven through main() with no flag, so the PINNED values are what is checked, not a set passed in.


@pytest.mark.parametrize("sender, block, rc", [
    (PIN_SUBMITTER, OLD_BOUND, 0),
    (PIN_SUBMITTER, OLD_BOUND + 1, 1),
    (NEW_WALLET, 1, 0),
    (NEW_WALLET, OLD_BOUND + 1, 0),
    (NEW_WALLET, 10 ** 12, 0),
], ids=["old-wallet-at-its-last-anchor", "old-wallet-one-block-later", "new-wallet-early", "new-wallet-after-the-bound",
        "new-wallet-far-later"])
def test_the_published_wallets_and_the_old_ones_last_block(fake_web3, tmp_path, capsys, sender, block, rc):
    p, root = _write_export(tmp_path, contract=PIN_CONTRACT)
    fake_web3(_receipt(submitter=sender, root=root, block=block))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == rc
    out = capsys.readouterr().out
    assert ("[OK]   ON-CHAIN" in out) == (rc == 0), out

# --- rework 1 -----------------------------------------------------------------


@pytest.mark.parametrize("flag", [PIN_SUBMITTER, PIN_SUBMITTER.lower()], ids=["as-pinned", "lower-case"])
def test_the_submitter_flag_keeps_a_pinned_wallets_bound(fake_web3, tmp_path, flag):
    """A-R3 · --submitter with a pinned wallet's address is that wallet with its pinned bound, so the old key cannot
    be waved through by naming it; any other address stays unbounded (test_the_submitter_flag_is_one_wallet_...)."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=OLD_BOUND + 1))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", "--submitter", flag]) == 1
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=OLD_BOUND))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", "--submitter", flag]) == 0


def _live(fake_web3, tmp_path, capsys, sender, *flags, block=42):
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=sender, root=root, block=block))
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json", *flags])
    return json.loads(capsys.readouterr().out)["anchor_onchain"]


def test_the_json_keeps_its_old_submitter_key_on_success(fake_web3, tmp_path, capsys):
    """A-R4 · a script written before the set read `anchor_onchain.submitter` (an address) and `source.submitter`
    ("pinned" or "--submitter"). Both stay, as strings with those meanings, beside `submitters`."""
    live = _live(fake_web3, tmp_path, capsys, PIN_SUBMITTER)
    assert live["ok"] is True, live
    assert live["submitter"] == live["sent_by"] == PIN_SUBMITTER, live
    assert [s["address"] for s in live["submitters"]] == [NEW_WALLET, PIN_SUBMITTER]
    assert live["source"]["submitter"] == live["source"]["submitters"] == "pinned", live["source"]


def test_the_json_keeps_its_old_submitter_key_on_a_refusal(fake_web3, tmp_path, capsys):
    """Not confirmed (rework 2 A2-R4): `submitter` is who sent the anchor, read off the receipt, not a wallet the
    check expected, which would tell a script the wrong thing."""
    pinned = _live(fake_web3, tmp_path, capsys, ATTACKER_WALLET)
    assert pinned["ok"] is False and pinned["submitter"].lower() == ATTACKER_WALLET.lower(), pinned
    flagged = _live(fake_web3, tmp_path, capsys, OTHER_WALLET, "--submitter", ATTACKER_WALLET)
    assert flagged["ok"] is False and flagged["submitter"].lower() == OTHER_WALLET.lower(), flagged
    assert flagged["source"]["submitter"] == flagged["source"]["submitters"] == "--submitter", flagged["source"]


def test_the_readme_says_which_json_key_is_which():
    readme = (Path(__file__).resolve().parents[1] / "verifier" / "README.md").read_text(encoding="utf-8")
    for key in ("`anchor_onchain.submitters`", "`anchor_onchain.submitter`", "`sent_by`", "`source.submitter`"):
        assert key in readme, key


# --- rework 2 -----------------------------------------------------------------


def test_an_old_wallet_anchor_past_its_bound_reports_the_old_wallet(fake_web3, tmp_path, capsys):
    """A2-R4 · refused, and `submitter` names the wallet that sent it, as the set spells it."""
    live = _live(fake_web3, tmp_path, capsys, PIN_SUBMITTER, block=OLD_BOUND + 1)
    assert live["ok"] is False, live
    assert live["submitter"] == PIN_SUBMITTER, live


def test_with_no_receipt_the_old_key_falls_back_to_the_first_pinned_wallet(fake_web3, tmp_path, capsys):
    """A2-R4 · a chain-id failure stops before any receipt is read: no sender is known."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(root=root), chain_id=1337)
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json"])
    live = json.loads(capsys.readouterr().out)["anchor_onchain"]
    assert live["ok"] is False and live["submitter"] == NEW_WALLET, live


def test_a_receipt_with_no_anchored_event_reports_the_transactions_sender(fake_web3):
    receipt = {"blockNumber": 1, "logs": [], "from": ATTACKER_WALLET}
    fake_web3(receipt)
    r = _check(fake_web3)
    assert r["ok"] is False and r["submitter"] == ATTACKER_WALLET, r


@pytest.mark.parametrize("flags, chain_id", [
    (["--chain-id", "1337"], 1337),
    (["--contract", ATTACKER_CONTRACT], SEPOLIA),
    (["--chain-id", "1337", "--submitter", PIN_SUBMITTER], 1337),
    (["--contract", ATTACKER_CONTRACT, "--submitter", PIN_SUBMITTER], SEPOLIA),
], ids=["another-chain", "another-contract", "another-chain-flagged", "another-contract-flagged"])
def test_the_pinned_bounds_apply_only_on_the_pinned_chain_and_contract(fake_web3, tmp_path, capsys, flags, chain_id):
    """A2-R3 · block 11733374 is a Sepolia block for the pinned AnchorRegistry. Pointed elsewhere, the old wallet's
    anchor past that number is not held to it, and the verdict says why."""
    contract = ATTACKER_CONTRACT if "--contract" in flags else PIN_CONTRACT
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(contract=contract, submitter=PIN_SUBMITTER, root=root, block=OLD_BOUND + 1), chain_id=chain_id)
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", *flags]) == 0
    out = " ".join(capsys.readouterr().out.split())         # the verdict wraps its lines
    assert "bounds are for the pinned AnchorRegistry on Sepolia" in out, out


@pytest.mark.parametrize("flags", [
    [],
    ["--chain-id", str(SEPOLIA), "--contract", PIN_CONTRACT.lower()],
    ["--chain-id", str(SEPOLIA), "--contract", PIN_CONTRACT, "--submitter", PIN_SUBMITTER],
], ids=["the-pins", "the-pins-named", "the-pins-named-flagged"])
def test_on_the_pinned_chain_and_contract_the_bound_still_holds(fake_web3, tmp_path, capsys, flags):
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root, block=OLD_BOUND + 1))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", *flags]) == 1
    assert "bounds are for the pinned AnchorRegistry on Sepolia" not in " ".join(capsys.readouterr().out.split())


def test_the_json_says_whether_the_pinned_bounds_applied(fake_web3, tmp_path, capsys):
    on = _live(fake_web3, tmp_path, capsys, PIN_SUBMITTER)
    assert on["pinned_bounds_applied"] is True, on
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=PIN_SUBMITTER, root=root), chain_id=1337)
    fv.main([str(p), "--anchor", "--rpc", "http://x", "--json", "--chain-id", "1337"])
    off = json.loads(capsys.readouterr().out)["anchor_onchain"]
    assert off["pinned_bounds_applied"] is False, off
    assert all(s["highest_block"] is None for s in off["submitters"]), off


# --- rework 3 -----------------------------------------------------------------


def test_a_forged_anchor_from_an_unpinned_contract_reports_the_forgers_address(fake_web3):
    """A3-R1 · the forger's own contract emits Anchored(<the new Foxy wallet>, root): an event's topics name whoever
    the emitting contract likes. Refused (not the pinned contract), and `submitter` is the transaction's `from`, the
    forger, never the wallet the forged topic names."""
    fake_web3(_receipt(contract=ATTACKER_CONTRACT, submitter=NEW_WALLET, tx_from=ATTACKER_WALLET))
    r = _check(fake_web3)
    assert r["ok"] is False and r["submitter"] == ATTACKER_WALLET, r


def test_a_topic_with_non_zero_padding_never_reaches_submitter(fake_web3):
    """A3-R1 · a 32-byte topic that is not a padded address used to surface as a 66-character "address"."""
    receipt = _receipt(tx_from=OTHER_WALLET)
    receipt["logs"][0]["topics"][1] = b"\x01" * 12 + bytes.fromhex(PIN_SUBMITTER[2:])
    fake_web3(receipt)
    r = _check(fake_web3)
    assert r["ok"] is False and r["submitter"] == OTHER_WALLET and len(r["submitter"]) == 42, r


def test_submitter_is_the_receipts_from_spelled_as_the_set_spells_it(fake_web3):
    fake_web3(_receipt(tx_from=PIN_SUBMITTER.lower()))
    r = _check(fake_web3)
    assert r["ok"] is True and r["submitter"] == PIN_SUBMITTER, r


@pytest.mark.parametrize("tx_from", [None, ""], ids=["no-from", "empty-from"])
def test_a_refused_receipt_without_a_from_names_no_submitter(fake_web3, tx_from):
    """Rework 4 A4-R8 · the sender is unknown, and is never stood in for by a Foxy wallet."""
    fake_web3(_receipt(submitter=ATTACKER_WALLET, tx_from=tx_from))
    r = _check(fake_web3)
    assert r["ok"] is False and r["submitter"] is None, r


@pytest.mark.parametrize("tx_from", [None, ""], ids=["no-from", "empty-from"])
def test_an_accepted_receipt_without_a_from_names_the_accepted_wallet(fake_web3, tx_from):
    """Rework 4 A4-R8 · on success the pinned checks accepted one wallet: that one, as `sent_by`."""
    fake_web3(_receipt(submitter=PIN_SUBMITTER, tx_from=tx_from))
    r = _check(fake_web3)
    assert r["ok"] is True and r["submitter"] == r["sent_by"] == PIN_SUBMITTER, r


def test_the_bound_note_names_only_a_bounded_wallet_actually_held_against(fake_web3, tmp_path, capsys):
    """A3-R4 · off the pinned chain, `--submitter` with an unpinned address held nothing bounded: no note."""
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(submitter=ATTACKER_WALLET, root=root, block=OLD_BOUND + 1), chain_id=1337)
    assert fv.main([str(p), "--anchor", "--rpc", "http://x", "--chain-id", "1337", "--submitter", ATTACKER_WALLET]) == 0
    assert "no block bound applied" not in " ".join(capsys.readouterr().out.split())


# --- rework 4 · the refusal line names the signer (A4-R7) -----------------------------------------------------


def test_the_refusal_line_names_the_transactions_sender_and_the_events_claim(fake_web3):
    """A4-R7 · a relayer (`from`) sends an event naming an unpinned wallet: the line says who sent the transaction,
    from the receipt, and gives the topic only as what the event claims, as a 40-hex address."""
    fake_web3(_receipt(submitter=ATTACKER_WALLET, tx_from=OTHER_WALLET))
    detail = _check(fake_web3)["detail"]
    assert f"the transaction was sent by {OTHER_WALLET}" in detail, detail
    assert f"the event names 0x{ATTACKER_WALLET[2:].lower()} as its submitter" in detail, detail


def test_a_malformed_submitter_topic_is_called_malformed(fake_web3):
    """A4-R7 · a topic with non-zero padding is not an address: it is called malformed, never printed as one."""
    import re as _re
    receipt = _receipt(tx_from=OTHER_WALLET)
    receipt["logs"][0]["topics"][1] = b"\x01" * 12 + bytes.fromhex(PIN_SUBMITTER[2:])
    fake_web3(receipt)
    detail = _check(fake_web3)["detail"]
    assert "malformed" in detail and f"sent by {OTHER_WALLET}" in detail, detail
    assert not _re.search(r"0x[0-9a-f]{64}", detail), detail


def test_a_refusal_line_with_no_from_says_the_sender_is_unknown(fake_web3):
    fake_web3(_receipt(submitter=ATTACKER_WALLET, tx_from=None))
    detail = _check(fake_web3)["detail"]
    assert "the receipt names no sender" in detail and "the transaction was sent by" not in detail, detail


def test_the_readme_says_what_a_receipt_without_a_from_gives():
    readme = " ".join((Path(__file__).resolve().parents[1] / "verifier" / "README.md").read_text(encoding="utf-8").split())
    assert "a receipt without a `from` gives `null` on a refusal" in readme.lower(), readme[:200]

