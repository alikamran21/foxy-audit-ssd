"""Cutover-security S2 · the new anchoring wallet can be confirmed independently.

The pins' own evidence (the contract's deployer, the 20 Anchored logs) vouches for the first wallet only. What ties
the new wallet to it on the chain is the transfer that funded it, read from Blockscout's API v2 on 2026-10-07:

* 0x4777...1154, first wallet to new wallet, block 11856743, 2026-10-06 15:28:12 UTC, status ok, result success.
  Cited.
* 0x96d9...3506, the same two wallets, block 11856696, status error, "Out of gas". Never cited: a failed transfer
  moved nothing and proves nothing.

Every place a reader is told how to check the pins says so (the README, the export bundle's VERIFY.txt, and the pin
comment in both copies of the script), and says plainly that the script has no public copy outside the bundles.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FUNDED = "0x4777276b7ad3fd403c1244573da22c538e5f12785e94f61cc01a997000bd1154"
FAILED = "0x96d9ff91f6ad013ca6a3d58f72c71afbd8024b581cbe951abc420dbf2b563506"
OLD_WALLET = "0x835CFaf3Fc3656918762C5d84C8FED82A8144570"
NEW_WALLET = "0xdE3229028d0061F929f1A6A22B89fd19af50c2AF"

PLACES = {
    "README.md": ROOT / "verifier" / "README.md",
    "VERIFY.txt": ROOT / "backend" / "app" / "export_bundle.py",
    "verifier/foxy_verify.py": ROOT / "verifier" / "foxy_verify.py",
    "bundled foxy_verify.py": ROOT / "backend" / "app" / "bundled" / "foxy_verify.py",
}


def _flat(path: Path) -> str:
    return " ".join(re.sub(r"(?m)^\s*#", " ", path.read_text(encoding="utf-8")).split())


@pytest.mark.parametrize("place", sorted(PLACES))
def test_each_place_cites_the_successful_funding_transfer_and_its_block(place):
    text = _flat(PLACES[place])
    assert FUNDED in text, place
    assert "11856743" in text and "success" in text, place
    assert FAILED not in text, f"{place} cites the transfer that failed for lack of gas"


@pytest.mark.parametrize("place", ["README.md", "VERIFY.txt"])
def test_the_reader_is_told_which_wallet_funded_which(place):
    text = _flat(PLACES[place])
    funding = text[text.index(FUNDED) - 400:text.index(FUNDED) + 400]
    assert OLD_WALLET in funding and NEW_WALLET in funding, funding


@pytest.mark.parametrize("place", sorted(PLACES))
def test_each_place_says_there_is_no_public_copy_to_compare_with(place):
    text = _flat(PLACES[place]).lower()
    assert "published only inside" in text and ("no public copy" in text or "nowhere public" in text), place


# -- rework 1 · SR3: the pin check confirms the pins, not the program --------------------------------------------

#: Words that would claim a check of the pins catches a doctored program. A verifier altered to pass a forgery can
#: keep the real pins and change its logic, so no sentence about such a copy may say it is caught.
_DETECTION = ("has to pin", "neither has that history", "would be caught", "is caught", "catches", "catch a",
              "cannot keep", "must pin")


@pytest.mark.parametrize("place", sorted(PLACES))
def test_the_pin_check_is_said_to_confirm_the_pins_not_the_program(place):
    text = _flat(PLACES[place]).lower().replace("**", "")          # read through Markdown emphasis
    assert "not the program" in text or "not prove the program" in text, place
    assert "can keep" in text and "pins" in text, f"{place} does not say a doctored copy can keep the real pins"
    assert "sha256" in text and "channel" in text, f"{place} does not say how to trust the program itself"


@pytest.mark.parametrize("place", sorted(PLACES))
def test_no_sentence_says_a_swapped_or_altered_verifier_is_caught_by_its_pins(place):
    sentences = re.split(r"(?<=[.:;])\s+", _flat(PLACES[place]).lower())
    claims = [s for s in sentences if ("swapped" in s or "altered" in s) and any(w in s for w in _DETECTION)]
    assert claims == [], f"{place}: {claims}"
