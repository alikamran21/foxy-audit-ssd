#!/usr/bin/env python3
"""Foxy Audit — independent ledger verifier (Phase 6 · 6D).

Re-verifies a Foxy Audit log export. It re-implements the hash-chain recipe
here from scratch (stdlib only, zero Foxy imports), recomputes every row from
genesis, and reports the first tampered sequence, so you can run it yourself
rather than take our word for it. Its independence from Foxy is that you can
read it: offline, everything it checks is in this file. With --anchor the
on-chain verdict also rests on the web3 package you installed and on the
answers of the RPC node you name. A copy you have not read, or checked against
a sha256 Foxy gives you separately, is only as trustworthy as whoever handed it
to you.

LICENCE — DRAFT, NOT LEGALLY REVIEWED. This script is NOT open-source
software. It is proprietary to Foxy Audit Contributors and is licensed to you,
the holder of a Foxy Audit export, under a limited grant: you MAY run it, keep
your copy for as long as you keep the evidence it checks, and pass it on
together with an export to your own auditors, regulators or advisers, who may
run it on the same terms. You MAY read it — reading it is the point. You MAY
modify your copy to make it run in your own environment, and running it as part
of a paid audit engagement is permitted use. You may NOT redistribute it apart
from an export, sell it, or publish a modified version. No warranty. Full terms
sit beside this file under whichever name it travels with: LICENSE.txt in the
same foxy-audit-export.zip, verifier/LICENSE in the source tree this was cut
from, or backend/app/bundled/LICENSE.txt beside the vendored copy the backend
ships. These words were written by engineers to close a gap, not by counsel;
they are expected to be reviewed and may be reworded.

    python foxy_verify.py foxy-audit-logs.json
    python foxy_verify.py page1.json page2.json page3.json        # a paged export
    python foxy_verify.py foxy-audit-logs.json --anchor --rpc https://1rpc.io/sepolia
    python foxy_verify.py export.json --anchor --rpc … --contract 0x… --submitter 0x… --chain-id N
                                                              # a self-hosted AnchorRegistry
    python foxy_verify.py foxy-evidence-pack-FROM-TO.zip      # an evidence pack (L63), verified alone
    python foxy_verify.py foxy-evidence-pack-FROM-TO.zip --anchor --rpc https://1rpc.io/sepolia

An evidence pack (GET /v1/proof/evidence-pack) is a zip told from an export by its
manifest.json (`foxy.evidence_pack.v1`): one workspace's Live proof for a run of UTC
days. Every result's and receipt's hash and every staff action's leaf recomputes
from its fields; each list's root from its list, unless the list is past its
retention (its day began longer ago than 400 days, staff actions 365, at the earlier
of the pack's made_at and this computer's clock), when the sealed root stands and the
pack carries none of its items; each
day's digest from its roots, counts and the digest before it; the days are whole and
linked from the pack's starting point. With --anchor, the newest confirmed
publication's transaction must be an Anchored event from the pinned contract and
wallets with that day's digest as its root. The same exit codes: 0, 1 (the first
day that does not verify is named), 2 (not a pack) and 4.

Input: the JSON you download from the dashboard (GET /v1/logs/export?format=json):

    {
      "org_id": "…", "count": N,
      "anchor": { "root_hash": "…", "last_seq": K, "tx_hash": "0x…",
                  "chain": "sepolia", "contract": "0x…" },   # optional
      "logs": [ { "seq": 1, "prompt_hash": "…", "response_hash": "…",
                  "token_count": 10, "policy_tag": "chat", "agent": "gpt-4o"|null,
                  "prev_hash": "…", "chain_hash": "…",
                  # chain_version 4 and later:
                  "verdict_hash": "…", "local_verdict": {…} }, … ]
    }

From chain_version 5 `occurred_at` is hashed as the UTC INSTANT it names, so an
export verifies identically whatever timezone the exporting database session sat
in. Versions 1-4 hash that timestamp's text verbatim, offset included, and are
left exactly as they were written: a historical row must keep verifying forever.

The GDPR bundle from GET /v1/account/export carries the same rows under "ledger"
instead of "logs"; both keys are read. ANY OTHER FILE IS REFUSED — see
find_chain_section below for why the refusal is the point and the alias is not.

A ledger too large for one response is exported in PAGES, each carrying a `page`
block that names the seq range it holds, the chain hash it continues from, and
whether more rows remain. Pass every page file in one command, in any order, and
they are verified as a single chain: the pages must join at both the sequence and
the hash, so one dropped from the middle cannot pass. A file with no `page` block
is read as one page starting wherever its first row does, so an export downloaded
before paging existed verifies exactly as it did then.

Exit code 0 = the whole ledger is intact from genesis, 1 = tampering / anchor /
commitment mismatch, 2 = NOTHING WAS VERIFIED (unreadable file, or no chain in
it), 3 = every row given was intact but they are only a SEGMENT of the ledger —
pages are missing, or the export began somewhere other than seq 1. 3 is not a
pass: it means nothing was found wrong in what you supplied and the rest was
never seen. 4 = --anchor was asked for and the on-chain check could not
establish the anchor (no anchor in the export, no --rpc, no web3, the
transaction not found, an RPC error); nothing was found wrong, and that is not
a pass either. When more than one applies, 1 wins, then 4, then 3. `--json` for
machine output; it carries the same code as `exit_code`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone

# ─── the published anchoring identity — what --anchor matches AGAINST ─────────
# `--anchor` confirms the export's root against the PUBLIC chain, and that is
# only worth anything if the contract, the wallet and the chain it matches are
# things the export's author cannot choose. `AnchorRegistry.anchor()` has no
# access control: anyone can emit Anchored(their_wallet, any_root, n), from the
# real contract or a look-alike, paste the tx hash into a tampered export, and a
# check that took the contract from the export's own `anchor.contract` field
# printed "confirmed" (#365). So the three values are pinned HERE, in the script
# you obtained separately from the export (the repo, the pip wheel, the copy in
# the export bundle), and nothing in an export can override them. A self-hosted
# deployment passes its own with --contract / --submitter / --chain-id.
#
# These are Foxy Audit's published production values on Sepolia (chain 11155111):
# the AnchorRegistry, and the wallet that deployed it (block 11193737, 2026-07-03).
# anchor() has no access control, so "the only address that has ever emitted
# Anchored" is a claim one call from any wallet can falsify; what was observed is
# that it is the only submitter: read on Sepolia Blockscout on 2026-10-06, the
# contract had emitted 20 Anchored logs, every one from that wallet, the first at
# block 11193745 (2026-07-03) and the last at block 11733374 (2026-09-18).
#
# D6 (2026-10-06) · the wallets are a SET, each with the highest block an
# anchor from it is accepted at, or None for no bound. When the anchoring key is
# replaced, the new wallet joins with no bound and the old one stays, bounded at
# its last real anchor: the anchors it made keep verifying, and one made with
# the old key after that block does not, so whoever still holds it cannot anchor
# a forged root this script confirms. The bound is held against the block the
# RPC's receipt names, never against the export's own `anchor.block_number`.
FOXY_ANCHOR_CONTRACT = "0x4D4F3359cA43874f9e7e9E158f6E7209dD984F4E"   # AnchorRegistry
#
# The set since the cut-over (D6): the new wallet, at any block; the first
# wallet, which deployed the contract, up to block 11733374, its last anchor
# (tx 0xa2f1a75a6a2d4211258fd49d2a70044ac6385166b87af47941425ae67fd7d98a,
# 2026-09-18 21:41 UTC; read from Sepolia 2026-10-06).
#
# S2 (cutover-security) · the deploy and the Anchored history vouch for the
# first wallet only. The new one is tied to it on the chain by the transfer
# that funded it, first wallet to new wallet, in block 11856743, tx
# 0x4777276b7ad3fd403c1244573da22c538e5f12785e94f61cc01a997000bd1154,
# 2026-10-06 15:28:12 UTC, status success (read from Blockscout's API v2 on
# 2026-10-07). Rework 1 SR3: a reader can check these pins against that
# history, and that confirms the pins, NOT the program: a copy altered to pass
# a forgery can keep them and change its logic. The program itself is trusted
# by getting it from Foxy through a trusted channel, or by its sha256, given by
# Foxy separately. This script is published only inside export bundles; there
# is no public copy elsewhere.
FOXY_ANCHOR_SUBMITTERS = (                                             # anchoring wallets
    ("0xdE3229028d0061F929f1A6A22B89fd19af50c2AF", None),             # since the cut-over
    ("0x835CFaf3Fc3656918762C5d84C8FED82A8144570", 11733374),         # deployed the contract
)
FOXY_ANCHOR_CHAIN_ID = 11155111                                        # Sepolia

# ─── the chain recipe — an INDEPENDENT copy of backend/app/chain.py ───────────
# Keep this byte-for-byte identical to the backend, INCLUDING the rule that
# `agent` is appended only when present (so pre-agent rows hash unchanged). If the
# backend recipe ever changes, this must change with it — verifier/test_verify.py
# cross-checks the two on every run.

GENESIS_HASH = "0" * 64


def normalize_occurred_at(value):
    """One canonical UTC text for one instant — the V5 rendering of `occurred_at`.

    ⚠ THE TWO SIDES OF THIS RECIPE START FROM DIFFERENT THINGS. The backend
    folds the `datetime` its database hands back; this file folds the STRING
    that datetime was exported as, which carries whatever UTC offset the
    exporting session's `TimeZone` rendered it in. So the string is PARSED back
    into an instant and re-rendered, never patched textually — the two must land
    on identical bytes from opposite starting points.

    A value with no offset names no instant, and is read as UTC — the same
    reading ingest applies before storing it.

    Anything that parses as neither is folded UNCHANGED, and unchanged means the
    original text rather than the `Z`-swapped one. Refusing it here would turn an
    unreadable field into a hash mismatch, and this tool reports a hash mismatch
    as TAMPERING.
    """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            # `Z` is parsed natively only from Python 3.11; this file promises 3.9.
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace("z", "+00:00"))
        except ValueError:
            return value
    elif hasattr(value, "isoformat"):
        return value.isoformat()          # a date — no instant to normalise
    else:
        return value
    if dt.utcoffset() is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def compute_chain_hash(*, org_id, prompt_hash, response_hash, token_count,
                       policy_tag, seq, prev_hash, agent=None, chain_version=1,
                       event_id=None, client_id=None, client_seq=None,
                       event_type=None, commitment_alg=None, event_metadata=None,
                       pii_signals=None, occurred_at=None, verdict_hash=None):
    if chain_version >= 2:
        event = {
            "org_id": str(org_id), "event_id": str(event_id) if event_id else None,
            "client_id": client_id, "client_seq": client_seq,
            "event_type": event_type or "interaction",
            "commitment_alg": commitment_alg or "sha256-legacy",
            "prompt_hash": prompt_hash, "response_hash": response_hash,
            "token_count": token_count, "policy_tag": policy_tag, "agent": agent,
            "pii_signals": pii_signals, "event_metadata": event_metadata,
            # ⚠ V5 IS THE ONE VERSION THAT RE-RENDERS AN EXISTING FIELD RATHER
            # THAN ADDING ONE. V2/V3/V4 each appended a key, so every earlier
            # payload stayed byte-identical for free; V5 changes how this line
            # reads, so the version test lives ON the line. Below V5 the raw
            # exported text is folded — offset and all, which is exactly why a
            # pre-V5 row read back in a non-UTC session hashes differently from
            # the one that was written (register #272). Those rows are frozen
            # and keep that behaviour; from V5 the INSTANT is folded instead.
            "occurred_at": (normalize_occurred_at(occurred_at)
                            if chain_version >= 5 else occurred_at),
            "seq": seq,
        }
        if chain_version >= 3:
            event["chain_version"] = chain_version
        # V4 binds the digest of the row's LOCAL, deterministic verdict (the one
        # decided at ingest). The later, asynchronous grade is NOT bound — see
        # verdict_hash_hex below for what that means for a reader.
        if chain_version >= 4:
            event["verdict_hash"] = verdict_hash
        # V5 adds no key — see the `occurred_at` line above for where it bites.
        blob = json.dumps(event, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256((blob + prev_hash).encode("utf-8")).hexdigest()
    data_blob = f"{org_id}|{prompt_hash}|{response_hash}|{token_count}|{policy_tag}|{seq}"
    if agent:
        data_blob += f"|agent={agent}"
    return hashlib.sha256((data_blob + prev_hash).encode("utf-8")).hexdigest()


# ─── what counts as a chain, and what is refused ──────────────────────────────

#: The keys a Foxy export may carry its chain under, in the order they are tried.
#: `logs` is what GET /v1/logs/export?format=json writes and what this tool is
#: documented against; `ledger` is the same rows inside the GDPR bundle from
#: GET /v1/account/export, which a customer will reasonably point this at.
CHAIN_SECTION_KEYS = ("logs", "ledger")

#: The fields a recompute reads with no default. A row missing any of them cannot
#: be verified at all — and saying so is the only honest answer, because guessing
#: a value would produce a hash mismatch, which this tool reports as TAMPERING.
#: Accusing an export of tampering when the truth is "you gave me the wrong file"
#: is the same class of lie as #269 itself, pointed the other way.
REQUIRED_ROW_FIELDS = ("seq", "prompt_hash", "response_hash", "token_count",
                       "policy_tag", "chain_hash")


def find_chain_section(data):
    """Name the key holding this file's chain, or None if it holds no chain at all.

    ⚠ THIS FUNCTION EXISTS BECAUSE THE ABSENCE OF IT WAS A LIE. Until register
    #269 every call site read `data.get("logs", [])`, so a JSON file with no
    `logs` key verified clean, printed `[OK] chain intact - 0 rows verified from
    genesis`, and exited 0. The verifier reported SUCCESS over a file it had
    never read.

    On this tool that is the worst possible failure. Everything Foxy sells rests
    on "export your evidence and check it yourself, without trusting us" — so a
    false `[OK]` tells a customer, an auditor or a regulator that a chain is
    intact when nothing whatsoever was checked. A crash would have been safer.

    ⚠ AND THE ALIAS IS NOT THE FIX. Accepting `ledger` removes the specific
    collision that made it easy to hit (the DSAR bundle names its chain section
    `ledger`, so running this on the file you were just handed produced exactly
    that false pass). The FIX is that anything which is neither shape is REFUSED:
    a new key, a truncated download, a wrong file, a hand-edited export with the
    chain deleted. "0 rows verified" and "verified 0 rows because I could not
    find any" are different statements, and only one of them is honest.
    """
    if not isinstance(data, dict):
        return None
    for key in CHAIN_SECTION_KEYS:
        if isinstance(data.get(key), list):
            return key
    return None


def chain_rows(data):
    """The chain rows this file carries — empty when it carries no chain section."""
    key = find_chain_section(data)
    return data[key] if key else []


def _refusal(detail, section=None):
    """Nothing was verified, and the result says so instead of reporting a pass.

    `ok` is False so no caller can mistake it for a verified chain, and `refused`
    separates it from `ok=False` meaning TAMPERING FOUND — which is a finding
    about the evidence, not about the file being the wrong one.
    """
    return {"ok": False, "refused": True, "count": 0, "first_broken_seq": None,
            "detail": detail, "head": None, "head_seq": None, "section": section}


#: Named in every refusal, because "this is not a chain" is only half an answer:
#: the reader needs to know which artefact IS one.
VERIFIABLE_ARTEFACTS = (
    "Verifiable exports: GET /v1/logs/export?format=json (rows under \"logs\"), "
    "the identical file inside ?format=bundle, or the GDPR bundle from "
    "GET /v1/account/export (rows under \"ledger\"); and, whole as downloaded, "
    "an evidence pack from GET /v1/proof/evidence-pack."
)


# ─── verification ─────────────────────────────────────────────────────────────

def _row_hash(org_id, row, prev_hash):
    return compute_chain_hash(
        org_id=org_id, prompt_hash=row["prompt_hash"], response_hash=row["response_hash"],
        token_count=row["token_count"], policy_tag=row["policy_tag"], seq=row["seq"],
        prev_hash=prev_hash, agent=row.get("agent"), chain_version=row.get("chain_version", 1),
        event_id=row.get("event_id"), client_id=row.get("client_id"),
        client_seq=row.get("client_seq"), event_type=row.get("event_type"),
        commitment_alg=row.get("commitment_alg"), event_metadata=row.get("event_metadata"),
        pii_signals=row.get("pii_signals"), occurred_at=row.get("occurred_at"),
        verdict_hash=row.get("verdict_hash"))


def verdict_hash_hex(verdict):
    """Re-derive the digest a V4 row binds, from the verdict body it exported.

    The chain binds `verdict_hash`, not the verdict itself, so the chain recompute
    alone would still pass if someone rewrote `local_verdict` and left the digest
    in place. Comparing this against the stored `verdict_hash` closes that: the
    verdict body is tamper-evident too.

    `local_verdict` is the LOCAL, deterministic verdict — decided by policy rules
    at ingest. `gemini_verdict` is the row's later, advisory grade; it is not
    hashed and this tool does not check it.

    ⚠ NEITHER COLUMN NAME IS EVIDENCE THAT A MODEL PRODUCED THE VERDICT IN IT.
    `gemini_verdict` is named for the first provider this product shipped with; a
    verdict stored there may have been produced with no model called at all. Read
    `graded_by` on the verdict body — "ai", "rules", "host_enforcement" or "none"
    — and treat its absence as "not recorded", never as "no AI". On
    `local_verdict` that field is inside the bytes this digest covers, so the
    authorship claim on a V4 row is tamper-evident like everything else here.
    """
    canonical = json.dumps(verdict, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def commitment_hex(value, key, salt=None):
    """Match the SDK's HMAC commitment for customer-held known content.

    `salt` mirrors the SDK's optional per-event salt, mixed in CANONICALLY —
    HMAC(key, {"s": salt, "v": <canonical value>}) — never by concatenation.
    Omitting it reproduces the pre-salt digest byte for byte, which is what keeps
    every row written before salting existed verifiable forever.

    The salt never reaches Foxy. It lives only in the customer's own sidecar, so
    this check is the ONLY thing that needs it: `verify_export` below recomputes
    the chain from stored field values and never re-derives a hash from plaintext.
    """
    canonical = json.dumps(value, ensure_ascii=True, sort_keys=True,
                           separators=(",", ":"), default=str)
    if salt:
        canonical = json.dumps({"s": str(salt), "v": canonical},
                               ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hmac.new(str(key).encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _is_salted(row):
    return str(row.get("commitment_alg") or "").endswith("-salted")


def verify_known_events(data, known_events, key):
    """Check commitments using a customer-owned sidecar without sending content to Foxy.

    Sidecar entries are keyed by event_id and hold {"prompt", "response"} plus, for
    a salted row, the "salt" the SDK recorded locally when the event was created.

    A salted row whose sidecar entry has NO salt is reported as `unprovable`, not
    as a mismatch and not as a pass: without the salt this tool cannot recompute
    the commitment at all, and calling that "tampered" would be a false accusation
    while calling it "verified" would be a lie. Same convention as the on-chain
    check — could-not-run is its own answer.
    """
    checked = 0
    unprovable = []
    for row in chain_rows(data):
        event_id = row.get("event_id")
        known = known_events.get(str(event_id)) if event_id else None
        if not known:
            continue
        # An unsalted row hashes unsalted even if the sidecar carries a salt.
        salt = known.get("salt") if _is_salted(row) else None
        if _is_salted(row) and not salt:
            unprovable.append(str(event_id))
            continue
        if commitment_hex(known.get("prompt", ""), key, salt) != row.get("prompt_hash"):
            return {"ok": False, "event_id": str(event_id), "field": "prompt_hash",
                    "checked": checked, "unprovable": unprovable}
        if commitment_hex(known.get("response", ""), key, salt) != row.get("response_hash"):
            return {"ok": False, "event_id": str(event_id), "field": "response_hash",
                    "checked": checked, "unprovable": unprovable}
        checked += 1
    return {"ok": True, "checked": checked, "unprovable": unprovable}


#: The key an export carries its page/completeness statement under. Absent from
#: every export written before paging existed, and that is handled rather than
#: rejected: such a file is read as a single page starting wherever its first row
#: does, which is exactly how this tool read it then. An export downloaded years
#: ago still verifies, and verifies to the same verdict.
PAGE_KEY = "page"


def page_meta(data):
    """This file's declared bounds, normalised. Never None, never raises.

    ⚠ THE SEED IS THE WHOLE POINT. A recompute has to start from SOMETHING, and
    until paging this tool always started from genesis — which is correct for a
    file whose first row is seq 1 and WRONG for any other. A date-ranged export
    (`?date_from=`) has always been able to start at seq 501, and recomputing
    row 501 against genesis produced a hash mismatch, which this tool reports as
    TAMPERING. An honest export was called forged because of where it began.

    So the seed is: genesis when the file starts at seq 1; the `prev_chain_hash`
    the page block declares; and otherwise the first row's own `prev_hash`,
    which is used but NOT believed — a file seeded that way can never be
    reported complete, because nothing in it proves what came before it.
    """
    rows = [r for r in chain_rows(data) if isinstance(r, dict) and "seq" in r]
    ordered = sorted(rows, key=lambda r: r["seq"])
    first = ordered[0]["seq"] if ordered else None
    last = ordered[-1]["seq"] if ordered else None
    raw = data.get(PAGE_KEY) if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        raw = {}
    from_seq = raw.get("from_seq", first)
    to_seq = raw.get("to_seq", last)
    if from_seq == 1:
        seed, seed_proven = GENESIS_HASH, True
    elif raw.get("prev_chain_hash"):
        seed, seed_proven = raw["prev_chain_hash"], False
    else:
        seed, seed_proven = (ordered[0].get("prev_hash") if ordered else None), False
    return {"from_seq": from_seq, "to_seq": to_seq, "seed": seed,
            "seed_proven": seed_proven, "first_row_seq": first,
            "last_row_seq": last, "declared": bool(raw),
            "complete": bool(raw.get("complete", True))}


def _page_refusals(data, label, section):
    """The per-file refusals, unchanged from when there was only ever one file —
    only the wording now names WHICH file, because "entry 4" on its own is
    useless once an export arrives as 300 of them."""
    where = f"{label}: " if label else ""
    if not data[section]:
        return _refusal(
            f'nothing was verified: {where}the "{section}" section is present but empty, '
            "so there is no chain to recompute. An export with no rows proves "
            "nothing about a ledger; it is not an intact chain. "
            + VERIFIABLE_ARTEFACTS, section=section)
    for n, row in enumerate(data[section], 1):
        if not isinstance(row, dict):
            return _refusal(
                f'nothing was verified: {where}"{section}" entry {n} is a '
                f"{type(row).__name__}, not a row object. " + VERIFIABLE_ARTEFACTS,
                section=section)
        missing = [f for f in REQUIRED_ROW_FIELDS if f not in row]
        if missing:
            return _refusal(
                f'nothing was verified: {where}"{section}" entry {n} is missing the '
                f"field(s) a recompute needs: {', '.join(missing)}. This file "
                "carries a chain section but not the columns the hash is taken "
                "over, so no row in it can be checked. " + VERIFIABLE_ARTEFACTS,
                section=section)
        # Rework 1 SR6 · rows are ordered and joined by `seq`, so a `seq` that is not a whole number (a string, a
        # float, true) cannot be placed in a chain. It used to raise a TypeError midway (exit 1, read as tampering).
        if not _whole(row["seq"]):
            return _refusal(
                f'nothing was verified: {where}"{section}" entry {n} has a seq that is a '
                f'{type(row["seq"]).__name__}, not a whole number, so the rows cannot be '
                "put in order. " + VERIFIABLE_ARTEFACTS, section=section)
    # Rework 1 SR6 · the anchor block is the export's own, and the checks below compare its `last_seq` with row
    # numbers. Anything but an object used to raise midway (exit 1).
    anchor = data.get("anchor")
    if anchor is not None and not isinstance(anchor, dict):
        return _refusal(
            f'nothing was verified: {where}the "anchor" block is a {_json_type(anchor)}, '
            "not an object, so its receipt cannot be read. " + VERIFIABLE_ARTEFACTS, section=section)
    # Rework 2 SR9 · and every field the anchor checks read has its type, or nothing is verified. SR13 · root_hash
    # and last_seq must be there; a field that may be null may also be left out, and absent reads as null.
    if isinstance(anchor, dict):
        for field, kind in ANCHOR_FIELDS.items():
            if field not in anchor and not kind.endswith(" or null"):
                return _refusal(
                    f'nothing was verified: {where}the "anchor" block has no {field}, so its receipt '
                    "cannot be checked. " + VERIFIABLE_ARTEFACTS, section=section)
            if not _is(kind, anchor.get(field)):
                return _refusal(
                    f"nothing was verified: {where}the anchor's {field} is a {_json_type(anchor[field])}, "
                    f"not {kind}, so its receipt cannot be checked. " + VERIFIABLE_ARTEFACTS, section=section)
    return None


#: Rework 2 SR9 · every field the anchor checks read from an export's `anchor` block (`check_anchor_offline`, and
#: --anchor's), and what it must be. A field of the wrong type did not come from Foxy's export as written: it is
#: refused (exit 2), and the refusal names the field. SR13 · root_hash and last_seq must be there (a missing
#: `last_seq` used to raise KeyError). The four that may be null may also be left out, and absent reads as null:
#: the export has written all six since 2026-07-06, null where it has no value, but Foxy's own offline demo and
#: the example at the top of this file leave some out.
ANCHOR_FIELDS = {
    "root_hash": "text",
    "last_seq": "a whole number",
    "chain": "text or null",
    "tx_hash": "text or null",
    "block_number": "a whole number or null",
    "contract": "text or null",
}


def _is(kind, value):
    if value is None:
        return kind.endswith(" or null")
    if kind.startswith("text"):
        return isinstance(value, str)
    return _whole(value)


def _json_type(value):
    """A value's type as JSON names it, for a refusal a reader can act on."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    return {int: "whole number", float: "fraction", str: "str", list: "list", dict: "object"}.get(
        type(value), type(value).__name__)


def _whole(value):
    """A JSON integer, and not a boolean (`true` is an int to Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _broken(detail, seq, count, section):
    """A finding about the evidence: something was recomputed and did not match.
    Never `refused` — that is the wrong-file answer — and never `complete`,
    because a chain that broke was not verified to its end."""
    return {"ok": False, "refused": False, "count": count, "first_broken_seq": seq,
            "detail": detail, "section": section, "head": None, "head_seq": None,
            "complete": False, "from_seq": None, "to_seq": None, "pages": 1,
            "seed": None, "incomplete_reason": None}


def verify_export(data):
    """Verify ONE export file — the single-file entry point every existing caller
    uses, kept exactly as it was. The work happens in verify_pages."""
    return verify_pages([data])


def verify_pages(pages, labels=None):
    """Recompute the chain across one or more export files and compare each row's
    stored hash.

    Returns {ok, refused, count, first_broken_seq, detail, section, head,
    head_seq, complete, from_seq, to_seq, pages, seed, incomplete_reason}.

    FOUR outcomes, not two, and `ok` alone no longer tells a reader what they
    have. `refused=True` means no chain was recomputed at all and must never
    print [OK]. `ok=False` means a row did not match — tampering. `ok=True` with
    `complete=True` is the whole ledger from genesis. `ok=True` with
    `complete=False` is a SEGMENT: every row in it is intact, and it proves
    nothing about the rows outside it.

    ⚠ THAT FOURTH OUTCOME IS THE POINT. A ledger too large for one response now
    arrives in pages, and reporting page 1 of 300 as "chain intact - 10000 rows
    verified from genesis" would be a completeness claim over 0.3% of the
    evidence — the exact shape of #252, re-made by the tool that exists to check
    it. A segment gets its own wording and its own exit code (3), so no reader
    and no CI job can mistake one for the whole ledger.
    """
    labels = list(labels or [None] * len(pages))
    if not pages:
        return _refusal("nothing was verified: no export file was given. "
                        + VERIFIABLE_ARTEFACTS)

    metas = []
    for data, label in zip(pages, labels):
        section = find_chain_section(data)
        if section is None:
            keys = sorted(data) if isinstance(data, dict) else []
            saw = (", ".join(keys[:12]) + ("..." if len(keys) > 12 else "")) if keys else (
                "a JSON " + type(data).__name__ + ", not an object")
            where = f"{label}: " if label else ""
            return _refusal(
                f"nothing was verified: {where}this file has no chain section. Looked for "
                + " and ".join(f'"{k}"' for k in CHAIN_SECTION_KEYS)
                + f"; the file carries {saw}. " + VERIFIABLE_ARTEFACTS)
        bad = _page_refusals(data, label, section)
        if bad is not None:
            return bad
        metas.append((data, label, section, page_meta(data)))

    metas.sort(key=lambda m: m[3]["first_row_seq"])
    section = metas[0][2]
    total = sum(len(m[0][m[2]]) for m in metas)

    # A page whose declared bounds disagree with the rows inside it has been
    # edited: one of the two was rewritten and they no longer describe the same
    # file. Trimming rows off the front of a page and leaving the block alone is
    # the cheapest possible forgery, and it is caught here rather than by luck.
    for data, label, sec, meta in metas:
        where = f"{label}" if label else "this file"
        if meta["declared"]:
            if meta["from_seq"] != meta["first_row_seq"]:
                return _broken(
                    f'{where} declares it starts at seq {meta["from_seq"]} but its '
                    f'first row is seq {meta["first_row_seq"]}',
                    meta["first_row_seq"], total, sec)
            if meta["to_seq"] != meta["last_row_seq"]:
                return _broken(
                    f'{where} declares it ends at seq {meta["to_seq"]} but its '
                    f'last row is seq {meta["last_row_seq"]}',
                    meta["last_row_seq"], total, sec)

    # Pages must belong to the same workspace. org_id is the FIRST field of the
    # hashed event, so two workspaces' pages concatenated would otherwise fail as
    # tampering with no hint of the real cause.
    org_ids = {str(m[0].get("org_id")) for m in metas}
    if len(org_ids) > 1:
        return _broken(
            "these files are not pages of one export: they carry "
            f"{len(org_ids)} different org_id values ({', '.join(sorted(org_ids))})",
            None, total, section)

    # ...and they must join. Page k+1 starts where page k stopped, and says so
    # itself: its declared prev_chain_hash is checked against the hash page k
    # actually ended on, so a page dropped from the middle of a 300-page export
    # cannot pass as a join.
    for (a_data, a_label, a_sec, a), (b_data, b_label, b_sec, b) in zip(metas, metas[1:]):
        if b["first_row_seq"] != a["last_row_seq"] + 1:
            return _broken(
                f'page files do not join: one ends at seq {a["last_row_seq"]} and the '
                f'next starts at seq {b["first_row_seq"]}'
                + (f" ({b_label})" if b_label else ""),
                b["first_row_seq"], total, section)
        a_last = max(a_data[a_sec], key=lambda r: r["seq"])["chain_hash"]
        if b["declared"] and b["seed"] != a_last:
            return _broken(
                f'page files do not join at seq {b["first_row_seq"]}: that page '
                f'declares it continues from {b["seed"]}, but the page before it '
                f"ends on {a_last}",
                b["first_row_seq"], total, section)

    org_id = metas[0][0].get("org_id")
    head_meta = metas[0][3]
    prev = head_meta["seed"]
    if prev is None:
        return _refusal(
            "nothing was verified: this export starts at seq "
            f'{head_meta["first_row_seq"]}, not at the start of the ledger, and '
            "carries neither a page block naming the chain hash it continues "
            "from nor a prev_hash on its first row. There is nothing to "
            "recompute the first row against. " + VERIFIABLE_ARTEFACTS,
            section=section)

    rows = sorted((r for m in metas for r in m[0][m[2]]), key=lambda r: r["seq"])
    expected_seq = head_meta["first_row_seq"]
    for row in rows:
        if row["seq"] != expected_seq:
            return _broken(f"sequence gap before seq {row['seq']}", row["seq"], len(rows), section)
        # ⚠ THE DEFAULT IS GENESIS, NOT `prev`, AND THAT IS LOAD-BEARING.
        # Defaulting to `prev` makes the comparison compare a value with
        # itself, so a ledger could drop prev_hash from every row and still
        # verify. Genesis is only ever the right answer for the first row of
        # the whole chain, so every other missing prev_hash fails here.
        if row.get("prev_hash", GENESIS_HASH) != prev:
            return _broken(f"previous hash mismatch at seq {row['seq']}", row["seq"], len(rows), section)
        expected = _row_hash(org_id, row, prev)
        if expected != row.get("chain_hash"):
            return _broken(f"chain hash mismatch at seq {row['seq']}", row["seq"], len(rows), section)
        # The chain binds the verdict's DIGEST; this binds the digest to the body.
        # Without it, `local_verdict` could be rewritten and the chain still pass.
        if row.get("local_verdict") is not None:
            if verdict_hash_hex(row["local_verdict"]) != row.get("verdict_hash"):
                return _broken(
                    f"local verdict does not match its bound hash at seq {row['seq']}",
                    row["seq"], len(rows), section)
        prev = row["chain_hash"]
        expected_seq += 1

    # ⚠ `first_row_seq`, NOT the DECLARED `from_seq`. The bounds check above
    # already refuses a page whose block and rows disagree, and this reads the
    # rows anyway: a completeness verdict must not rest on a number the file
    # asserts about itself when the rows are right there to be counted.
    from_genesis = (head_meta["first_row_seq"] == 1
                    and head_meta["seed"] == GENESIS_HASH)
    last_page_complete = metas[-1][3]["complete"]
    complete = from_genesis and last_page_complete
    reason = None
    if not from_genesis:
        reason = (
            f'this export starts at seq {head_meta["first_row_seq"]}, not at the '
            f'start of the ledger. Rows 1-{head_meta["first_row_seq"] - 1} are not '
            "in it and nothing here proves anything about them; the hash it "
            "continues from is read out of the file itself, not verified.")
    elif not last_page_complete:
        reason = (
            f'the ledger continues past seq {rows[-1]["seq"]}: the last file given '
            "says it is not the final page. Fetch the remaining pages (each "
            'page names the next one in page.next) and pass them all to this '
            "command at once.")

    # The first page that HAS a receipt, not `pages[0]` — the caller may hand
    # the files over in any order, and the receipt is per-workspace anyway.
    anchor = next((p.get("anchor") for p in pages if p.get("anchor")), None) or {}
    # Only an export that CLAIMS to be whole can "stop before" the checkpoint. On
    # an admittedly partial one, stopping short is what partial MEANS, and
    # reporting it as a failure would accuse an honest page of tampering.
    if complete and rows and anchor.get("last_seq", 0) > rows[-1]["seq"]:
        return _broken("export stops before the anchored checkpoint", None, len(rows), section)

    # `rows` cannot be empty here: an empty section was refused above, so the
    # head is always a real recomputed hash rather than GENESIS standing in for
    # one. That substitution was how "0 rows verified" acquired a head at all.
    return {"ok": True, "refused": False, "count": len(rows), "first_broken_seq": None,
            "detail": "chain intact" if complete else "segment intact",
            "section": section, "head": prev, "head_seq": rows[-1]["seq"],
            "complete": complete, "from_seq": rows[0]["seq"], "to_seq": rows[-1]["seq"],
            "pages": len(metas), "seed": head_meta["seed"],
            "incomplete_reason": reason}


def merge_pages(pages):
    """One dict shaped like a single export, holding every page's rows — what the
    anchor checks read. The anchor receipt and org_id come from the first page;
    they are per-workspace, not per-page, and verify_pages has already refused a
    set that mixes workspaces."""
    if len(pages) == 1:
        return pages[0]
    rows = sorted((r for p in pages for r in chain_rows(p)), key=lambda r: r["seq"])
    anchor = next((p.get("anchor") for p in pages if p.get("anchor")), None)
    return {"org_id": pages[0].get("org_id"), "anchor": anchor,
            "page": pages[0].get("page"), "logs": rows}


def recompute_head_upto(data, upto_seq):
    """Independently recompute the chain head at ``upto_seq`` from genesis."""
    org_id = data.get("org_id")
    prev, last = GENESIS_HASH, None
    for row in sorted(chain_rows(data), key=lambda r: r["seq"]):
        if row["seq"] > upto_seq:
            break
        prev = _row_hash(org_id, row, prev)
        last = prev
    return last


def check_anchor_offline(data, _verify_result=None):
    """Compare the export's embedded anchor receipt to an INDEPENDENT recompute of
    the chain head at the anchored seq. Returns None if there's no receipt.

    NOTE: the receipt is Foxy-provided, so this proves the export's chain matches
    what Foxy says it anchored — for proof against the PUBLIC chain, use --anchor.

    ⚠ THREE ANSWERS, BECAUSE OTHERWISE TWO DIFFERENT THINGS PRINT AS TAMPERING.
    Recomputing the head at the anchored seq needs every row from genesis up to
    it, and a paged or date-ranged export need not carry them. Run regardless,
    this check seeds at genesis, recomputes a head over rows that do not start
    there, finds it unequal to the receipt and prints "anchor receipt DOES NOT
    MATCH" — an accusation of forgery against an honest page. So `matches` is
    None and `checked` is False when the rows the check needs are simply not in
    the file. Not-checked is a third answer and it is the honest one.
    """
    a = data.get("anchor")
    if not a:
        return None
    meta = page_meta(data)
    common = {"root_hash": a.get("root_hash"), "last_seq": a.get("last_seq"),
              "chain": a.get("chain"), "tx_hash": a.get("tx_hash"),
              "block_number": a.get("block_number"), "contract": a.get("contract")}
    if not (meta["from_seq"] == 1 and meta["seed"] == GENESIS_HASH):
        return {**common, "matches": None, "checked": False, "recomputed": None,
                "detail": (f'not checked: this export starts at seq {meta["first_row_seq"]}, '
                           "so the head at the anchored seq cannot be recomputed from "
                           "genesis out of this file")}
    if a.get("last_seq", 0) > (meta["last_row_seq"] or 0):
        return {**common, "matches": None, "checked": False, "recomputed": None,
                "detail": (f'not checked: the anchored checkpoint is at seq {a.get("last_seq")}, '
                           f'past the last row given (seq {meta["last_row_seq"]}). Pass the '
                           "remaining pages of this export to check it")}
    recomputed = recompute_head_upto(data, a["last_seq"])
    return {**common, "matches": recomputed == a.get("root_hash"),
            "checked": True, "recomputed": recomputed, "detail": None}


# ─── optional live on-chain check (lazy web3) ─────────────────────────────────

def _norm_hex(s):
    return str(s).lower().removeprefix("0x")


def _topic_address(topic_hex):
    """An indexed `address` topic is the 20-byte address left-padded to 32 bytes
    (24 hex zeros in front). Return the address part, or None when the padding is
    not zeros — no real address topic looks like that, and it must not match."""
    if len(topic_hex) != 64 or topic_hex[:24] != "0" * 24:
        return None
    return topic_hex[24:]


def _spelled(address, submitters):
    """The receipt's `from` as the set spells it when it is one of the set, else as the RPC returned it."""
    return next((a for a, _ in submitters if _norm_hex(a) == _norm_hex(address)), address)


def _wallets(submitters):
    """The anchoring wallets on one line: `0xA; 0xB up to block N`."""
    return "; ".join(address if bound is None else f"{address} up to block {bound}"
                     for address, bound in submitters)


def check_anchor_onchain(rpc, tx_hash, expected_root, contract, submitters, chain_id,
                         export_contract=None):
    """Confirm the anchoring tx really emitted Anchored(submitter, root) from the
    AnchorRegistry `contract`, on the chain whose id is `chain_id`.

    `submitters` is the set of anchoring wallets, (address, highest accepted
    block or None) pairs: FOXY_ANCHOR_SUBMITTERS, or one address with no bound
    from --submitter. `contract`, `submitters` and `chain_id` are the pins above
    or the operator's flags, NEVER anything read from the export, which is the
    thing under suspicion. All three are required: there is no default that
    quietly skips a comparison. `export_contract` is the export's own `anchor.contract` field; it
    is not matched against, only reported when it disagrees with the pin, because
    an export that names a contract other than the one it was checked on is worth
    a sentence in the verdict.

    Four things must hold, and a False says which did not: (a) the RPC is the
    expected chain, (b) the event came from the pinned contract, (c) it was sent
    by a pinned wallet (topics[1]), at or below that wallet's highest accepted
    block when it has one, read from the RPC's receipt - and (d) it carries the
    export's root (topics[2]). Best-effort and network-dependent: `ok` is None
    when the check could not run at all (no rpc, no web3, RPC error), which is not the same as
    False, a receipt that was read and does not vouch for this export.
    """
    # Rework 1 A-R4 · `submitter` stays for scripts written before the set. Rework 3 A3-R1: once a receipt is read
    # it is the transaction's sender, the receipt's `from`, on success and on a refusal alike; an event's topics
    # feed the checks below and never this key (a forger's contract can name any wallet in them). With no receipt
    # at all, the set's first wallet. Rework 4 A4-R8: a receipt without a `from` (or an empty one) gives None on a
    # refusal, never a Foxy wallet, and on success the wallet the pinned checks accepted (as `sent_by`).
    against = {"contract": contract, "submitter": submitters[0][0],
               "submitters": [{"address": a, "highest_block": b} for a, b in submitters],
               "chain_id": chain_id}
    if not rpc or not tx_hash or not expected_root:
        return {"ok": None, **against,
                "detail": "need --rpc and an anchor tx_hash + root in the export"}
    try:
        from web3 import Web3
    except ImportError:
        return {"ok": None, **against,
                "detail": "web3 not installed: `pip install web3` to use --anchor"}
    try:
        w3 = Web3(Web3.HTTPProvider(rpc))
        got_chain = int(w3.eth.chain_id)
        if got_chain != int(chain_id):
            return {"ok": False, **against,
                    "detail": (f"chain: the RPC answers for chain id {got_chain}, not "
                               f"{chain_id} - a receipt on another network proves nothing "
                               "about this one")}
        receipt = w3.eth.get_transaction_receipt(tx_hash)
        sig = _norm_hex(w3.keccak(text="Anchored(address,bytes32,uint256)").hex())
    except Exception as exc:  # noqa: BLE001 — any RPC/tx error → couldn't verify
        return {"ok": None, **against, "detail": f"could not query the chain: {exc}"}

    note = ""
    if export_contract and _norm_hex(export_contract) != _norm_hex(contract):
        note = (f" - note: the export's own anchor.contract field says {export_contract}; "
                f"that field was ignored and the receipt was checked against {contract}, "
                "which the export cannot choose")

    sent = receipt.get("from")
    sender_of_tx = _spelled(sent, submitters) if sent else None
    # Rework 4 A4-R7 · the refusal line says who sent the transaction, from the receipt, like the JSON key.
    by = f"the transaction was sent by {sender_of_tx}" if sent else "the receipt names no sender"
    anchored = []
    for lg in receipt["logs"]:
        topics = [_norm_hex(t.hex() if hasattr(t, "hex") else t) for t in lg["topics"]]
        if len(topics) >= 3 and topics[0] == sig:
            anchored.append((lg, topics))
    if not anchored:
        return {"ok": False, **against, "submitter": sender_of_tx,
                "detail": "no Anchored event in that transaction" + note}

    # The receipt's own block, never the export's: the export is under suspicion.
    block = receipt.get("blockNumber")
    closest = None
    for lg, topics in anchored:
        wrong = []
        if _norm_hex(lg["address"]) != _norm_hex(contract):
            wrong.append(f"contract: the event was emitted by {lg['address']}, "
                         f"not the AnchorRegistry {contract}")
        sender = _topic_address(topics[1])
        pinned = next(((a, b) for a, b in submitters if _norm_hex(a) == sender), None)
        # Rework 4 A4-R7 · the topic is only what the event claims, as a 40-hex address; one with non-zero padding
        # is not an address at all, and is called malformed.
        if pinned is None and sender is None:
            wrong.append(f"submitter: {by}; the event's submitter topic is malformed (not a padded address), "
                         "so it names no anchoring wallet")
        elif pinned is None:
            wrong.append(f"submitter: {by}; the event names 0x{sender} as its submitter, which is not "
                         + ("the anchoring wallet " if len(submitters) == 1 else "an anchoring wallet: ")
                         + _wallets(submitters))
        elif pinned[1] is not None and not isinstance(block, int):
            wrong.append(f"submitter: {by}; the event names {pinned[0]} as its submitter, whose anchors are "
                         f"accepted up to block {pinned[1]}, and the receipt names no block")
        elif pinned[1] is not None and block > pinned[1]:
            wrong.append(f"submitter: {by}; the event names {pinned[0]} as its submitter, at block {block}, "
                         f"after block {pinned[1]}, the last at which that wallet's anchors are accepted")
        if topics[2] != _norm_hex(expected_root):
            wrong.append(f"root: it anchors 0x{topics[2]}, not this export's {expected_root}")
        if not wrong:
            return {"ok": True, **against, "address": lg["address"],
                    "submitter": sender_of_tx if sent else pinned[0],
                    "sent_by": pinned[0], "block_number": block,
                    "detail": "Anchored(submitter, root) event confirmed on-chain, from "
                              "the expected contract and submitter" + note}
        if closest is None or len(wrong) < len(closest):
            closest = wrong
    return {"ok": False, **against, "submitter": sender_of_tx,
            "detail": ("an Anchored event is in that transaction but it does not vouch "
                       "for this export - " + "; ".join(closest) + note)}


# ─── the evidence pack (L63) ──────────────────────────────────────────────────
# A pack is a zip whose manifest.json says `foxy.evidence_pack.v1`: one workspace's
# Live proof for a run of UTC days, each day sealed by a digest that names the day
# before it. Everything below is recomputed here from the pack alone, with this
# file's own canonical JSON (held to the backend's by a test over a shared corpus):
# sorted keys, separators "," and ":", UTF-8 without ASCII escaping, no floats.

PACK_FORMAT = "foxy.evidence_pack.v1"
DIGEST_FORMAT = "foxy.proof_digest.v1"
PACK_LISTS = ("results", "platform", "receipts", "staff")
#: A list whose day began longer ago than this, at the earlier of the pack's
#: `made_at` and the verifier's own clock (`made_at` is not sealed, so a pack cannot
#: widen its own retention), is checked by its sealed root: the pack carries none of
#: its items (Foxy no longer holds them all). Staff actions by this period alone,
#: even where a row lives longer.
PACK_RETENTION_DAYS = {"results": 400, "platform": 400, "receipts": 400, "staff": 365}
_PACK_FILES = {"results": "results.json", "platform": "platform_results.json",
               "receipts": "deletion_receipts.json", "staff": "staff_access.json"}


def _plain_json(value):
    """Refuse what canonical JSON would not write one way: floats, and every type JSON does not have."""
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        raise TypeError("no floats in canonical JSON")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("canonical keys are text")
            _plain_json(v)
        return
    if isinstance(value, (list, tuple)):
        for v in value:
            _plain_json(v)
        return
    raise TypeError(type(value).__name__ + " is not canonical JSON")


def canonical_json(obj):
    """Sorted keys, separators `,` and `:`, UTF-8 text without ASCII escaping, no floats."""
    _plain_json(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _pack_sha(obj):
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def pack_evidence_hash(item, workspace):
    """A Live proof result's evidence_hash: the check, the workspace (None on the platform), the result, the three
    times and the evidence."""
    return _pack_sha({"check": item["check"], "workspace": workspace, "result": item["result"],
                      "ran_at": item["ran_at"], "period_start": item["period_start"],
                      "period_end": item["period_end"], "evidence": item["evidence"]})


def pack_receipt_hash(fields):
    return _pack_sha({k: fields[k] for k in ("kind", "day", "removed", "period_days", "cutoff", "purged_at")})


def pack_staff_leaf(item):
    return _pack_sha({"seq": item["seq"], "action": item["action"], "at": item["at"],
                      "staff_chain_hash": item["staff_chain_hash"]})


def pack_list_root(leaves):
    return _pack_sha(list(leaves))


def pack_digest(*, workspace, day, prev, roots, counts):
    return _pack_sha({"format": DIGEST_FORMAT, "workspace": workspace, "day": day, "prev": prev,
                      "roots": {k: roots[k] for k in PACK_LISTS}, "counts": {k: counts[k] for k in PACK_LISTS}})


def _pack_time(text):
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(timezone.utc)


def _clock():
    """The verifier's own clock, in UTC."""
    return datetime.now(timezone.utc)


def _past_retention(name, day, at):
    start = datetime.fromisoformat(day + "T00:00:00+00:00")
    return (at - start).total_seconds() > PACK_RETENTION_DAYS[name] * 86400


def read_pack(path):
    """The pack's JSON members, or a refusal dict when the file is not a readable pack (exit 2: nothing verified)."""
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "manifest.json" not in names:
                raise KeyError("manifest.json")
            manifest = json.loads(z.read("manifest.json").decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("format") != PACK_FORMAT:
                raise KeyError("format")
            pack = {"manifest": manifest, "digests": json.loads(z.read("digests.json").decode("utf-8"))}
            for name, member in _PACK_FILES.items():
                pack[name] = json.loads(z.read(member).decode("utf-8"))
            return pack
    except (OSError, ValueError, RecursionError, zipfile.BadZipFile) as exc:
        return _refusal("nothing was verified: could not read the evidence pack: " + type(exc).__name__ + ": "
                        + str(exc))
    except KeyError as exc:
        return _refusal("nothing was verified: this zip is not a Foxy Audit evidence pack (no manifest.json saying "
                        + PACK_FORMAT + ", or a member missing: " + str(exc) + "). A verification bundle "
                        "(foxy-audit-export.zip) holds foxy-audit-logs.json: unzip it and pass that file. "
                        + VERIFIABLE_ARTEFACTS)


def verify_pack(pack):
    """Check a pack (`read_pack`'s answer). `ok` False names the first day that does not verify."""
    m, dg = pack["manifest"], pack["digests"]
    problems = {}

    def bad(day, why):
        problems.setdefault(str(day), []).append(why)

    try:
        workspace = str(m["workspace"]["id"])
        made_at = _pack_time(m["made_at"])
        first, last = str(m["period"]["from"]), str(m["period"]["to"])
        days = sorted(dg["days"], key=lambda d: str(d["day"]))
        start = dg.get("starting_point")
    except (KeyError, TypeError, ValueError) as exc:
        return _refusal("nothing was verified: the pack's manifest or digests cannot be read: " + type(exc).__name__)
    items = {}
    for name, file_items in ((n, pack[n]) for n in PACK_LISTS):
        for item in file_items if isinstance(file_items, list) else []:
            try:
                if name in ("results", "platform"):
                    leaf, when, label = item["evidence_hash"], item["ran_at"], item["check"]
                    if pack_evidence_hash(item, workspace if name == "results" else None) != leaf:
                        bad(when[:10], "a " + str(label) + " result's evidence_hash does not recompute")
                    day = when[:10]
                elif name == "receipts":
                    leaf, when, label, day = item["receipt_hash"], item["purged_at"], item["kind"], item["day"]
                    if pack_receipt_hash(item) != leaf:
                        bad(day, "a " + str(label) + " receipt's hash does not recompute")
                else:
                    leaf, when, label = item["leaf"], item["at"], item["action"]
                    day = when[:10]
                    if pack_staff_leaf(item) != leaf:
                        bad(day, "a staff action's leaf does not recompute from its seq, action, time and hash")
            except (KeyError, TypeError, ValueError):
                bad(str(item.get("ran_at") or item.get("day") or item.get("at") or "?")[:10] if isinstance(item, dict)
                    else "?", "an item of " + name + " cannot be read or is not canonical")
                continue
            items.setdefault(str(day), {}).setdefault(name, []).append((str(when), str(label), str(leaf)))
    present = [str(d["day"]) for d in days]
    try:
        cur, expected = date.fromisoformat(first), []
        while cur <= date.fromisoformat(last):
            expected.append(cur.isoformat())
            cur += timedelta(days=1)
    except ValueError:
        return _refusal("nothing was verified: the pack's period cannot be read")
    for day in expected:
        if day not in present:
            bad(day, "the days are not whole: no digest seals " + day)
    for day in present:
        if day not in expected:
            bad(day, "a digest outside the pack's period")
    for day in items:
        if day not in present:
            bad(day, "items of a day no digest in the pack seals")
    prev = start.get("digest") if isinstance(start, dict) else None
    by_root, newest = 0, None
    judged_at = min(made_at, _clock())             # made_at is not sealed: never later than this clock
    for d in days:
        day = str(d["day"])
        try:
            if d.get("prev") != prev:
                bad(day, "its prev does not name the digest of the day before")
            if pack_digest(workspace=workspace, day=day, prev=d.get("prev"), roots=d["roots"],
                           counts=d["counts"]) != d["digest"]:
                bad(day, "its digest does not recompute from its roots, counts and prev")
            for name in PACK_LISTS:
                got = items.get(day, {}).get(name, [])
                if _past_retention(name, day, judged_at):
                    by_root += 1
                    if got:
                        bad(day, "the pack carries " + name + " items for a list past its retention")
                    continue
                leaves = [leaf for _w, _n, leaf in sorted(got)]
                if pack_list_root(leaves) != d["roots"][name] or len(leaves) != d["counts"][name]:
                    bad(day, "its " + name + " do not give the day's sealed " + name + " root")
        except (KeyError, TypeError, ValueError):
            bad(day, "its digest cannot be read or is not canonical")
        pub = d.get("publication")
        if isinstance(pub, dict):
            if pub.get("digest") != d.get("digest"):
                bad(day, "its publication names another digest")
            elif pub.get("status") == "confirmed":
                newest = d
        prev = d.get("digest")
    first_failed = min(problems) if problems else None
    after = 0
    if newest is not None:
        after = sum(1 for d in days if str(d["day"]) > str(newest["day"]))
    return {"ok": not problems, "refused": False, "format": PACK_FORMAT, "workspace": workspace, "days": len(days),
            "first_day": present[0] if present else None, "last_day": present[-1] if present else None,
            "first_failed_day": first_failed,
            "detail": (("day " + first_failed + ": " + "; ".join(problems[first_failed])) if first_failed else
                       "every result's and receipt's hash, every list's root and every day's digest recomputed, "
                       "and the days are whole and linked from the starting point"),
            "problems": [day + ": " + "; ".join(w) for day, w in sorted(problems.items())][:20],
            "lists_by_root": by_root, "made_at": m.get("made_at"),
            "newest_published_day": str(newest["day"]) if newest else None,
            "newest_published_tx": newest["publication"].get("tx_hash") if newest else None,
            "newest_published_digest": newest["digest"] if newest else None,
            "days_after_newest_publication": after}


def _print_pack(result, anchor_live):
    e = _esc
    if result["ok"]:
        _say("[OK] evidence pack: " + e(result["days"]) + " days from " + e(result["first_day"]) + " to "
             + e(result["last_day"]) + " verify")
        _say("     " + _wrap(e(result["detail"]), indent=" " * 5))
    else:
        _say("[FAIL] evidence pack: day " + e(result["first_failed_day"]) + " does not verify")
        for line in result["problems"]:
            _say("       " + _wrap(e(line), indent=" " * 7))
    if result["lists_by_root"]:
        _say("[i]  " + e(result["lists_by_root"]) + " day-list(s) past their retention checked by their sealed root")
    if result["newest_published_day"]:
        _say("[i]  newest published digest: day " + e(result["newest_published_day"]) + " (tx "
             + e(result["newest_published_tx"]) + "); " + e(result["days_after_newest_publication"])
             + " day(s) after it not published yet")
    else:
        _say("[i]  no digest in this pack has been published to the public chain")
    if anchor_live is not None:
        mark = "[OK]" if anchor_live.get("ok") is True else ("[FAIL]" if anchor_live.get("ok") is False else "[?]")
        _say(mark + " on-chain: " + _wrap(e(anchor_live.get("detail", "")), indent=" " * 5))


def _is_zip(path):
    try:
        return zipfile.is_zipfile(path)
    except OSError:
        return False


def _pack_main(args):
    """Pack mode: one zip, no sidecar. The same exit codes as an export: 0, 1, 2 and 4."""
    def refuse(result):
        if args.json:
            print(json.dumps({"chain": result, "pack": None, "anchor_onchain": None, "exit_code": 2}, indent=2))
        else:
            _print_refusal(result)
        return 2
    if len(args.export) != 1 or args.events or args.commitment_key:
        return refuse(_refusal("nothing was verified: an evidence pack is verified alone: pass the pack's file and "
                               "nothing else (no other export, no --events or --commitment-key)"))
    pack = read_pack(args.export[0])
    if pack.get("refused"):
        return refuse(pack)
    result = verify_pack(pack)
    if result.get("refused"):
        return refuse(result)
    anchor_live = None
    if args.anchor:
        contract = args.contract or FOXY_ANCHOR_CONTRACT
        chain_id = args.chain_id if args.chain_id is not None else FOXY_ANCHOR_CHAIN_ID
        bounds_apply = (int(chain_id) == FOXY_ANCHOR_CHAIN_ID
                        and _norm_hex(contract) == _norm_hex(FOXY_ANCHOR_CONTRACT))
        bounds = {_norm_hex(addr): bound for addr, bound in FOXY_ANCHOR_SUBMITTERS} if bounds_apply else {}
        submitters = (((args.submitter, bounds.get(_norm_hex(args.submitter))),) if args.submitter
                      else tuple((addr, bounds.get(_norm_hex(addr))) for addr, _ in FOXY_ANCHOR_SUBMITTERS))
        anchor_live = check_anchor_onchain(args.rpc, result["newest_published_tx"], result["newest_published_digest"],
                                           contract=contract, submitters=submitters, chain_id=chain_id)
        if not result["newest_published_tx"]:
            anchor_live["detail"] = "no digest in this pack has a confirmed publication to check on chain"
        anchor_live["established"] = anchor_live.get("ok") is True
    if not result["ok"] or (anchor_live is not None and anchor_live.get("ok") is False):
        code = 1
    elif anchor_live is not None and anchor_live.get("ok") is not True:
        code = 4
    else:
        code = 0
    if args.json:
        print(json.dumps({"pack": result, "anchor_onchain": anchor_live, "exit_code": code}, indent=2))
    else:
        _print_pack(result, anchor_live)
    return code


# ─── CLI ──────────────────────────────────────────────────────────────────────

def _esc(value):
    """S4 (cutover-security) · a value as the human verdict may print it. Everything in an export is under
    suspicion, and so is what an RPC answers: printed raw, an ESC sequence in `anchor.root_hash` could move the
    cursor, erase a [FAIL] line and print an [OK] of its own. So every character a terminal would act on rather
    than show is written out visibly: the C0 and C1 controls (ESC, CR, backspace, the rest), DEL, and whatever
    else `str.isprintable` refuses (format characters such as bidi overrides, line and paragraph separators), as
    \\xNN, \\uNNNN or \\UNNNNNNNN. Printable ASCII, a backslash included, is left as it is.

    Rework 1 SR6 · every other non-ASCII character is written out the same way. The human verdict is plain ASCII
    end to end, so it prints whole on any console, a piped Windows stdout in cp1252 included: one `é` in an
    export's field used to raise UnicodeEncodeError partway through the verdict. `--json` needs none of this:
    json.dumps escapes every control and non-ASCII character itself, so the machine output is unchanged."""
    text = str(value)
    if text.isascii() and text.isprintable():
        return text
    return "".join(ch if ch.isascii() and ch.isprintable() else
                   (f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else
                    f"\\u{ord(ch):04x}" if ord(ch) < 0x10000 else f"\\U{ord(ch):08x}")
                   for ch in text)


def _say(text):
    """Every line of the human verdict goes out through here. The values in it were escaped with `_esc` before
    they were placed; this escapes each line again, whole, so a value that missed it still cannot reach the
    terminal raw. The line breaks this script puts in itself (`_wrap`'s) are the only ones kept."""
    print("\n".join(_esc(line) for line in str(text).split("\n")))


def _load_sidecar(path):
    """Read a known-event sidecar in either shape.

    * one JSON object keyed by event_id — what a customer hand-writes; or
    * JSON Lines, `{"event_id": …, "salt": …}` per line, which is what the SDK
      appends. It can only append: it knows the salt when the event happens and
      never rewrites the file.

    Lines merge per event_id, later wins, so a customer can append their own
    `{"event_id": …, "prompt": …, "response": …}` line beside the SDK's salt line
    instead of editing one big object.
    """
    with open(path, encoding="utf-8") as f:
        text = f.read()
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        loaded = None
    # A top-level "event_id" means this is a single JSONL line, not an id → entry map.
    if isinstance(loaded, dict) and "event_id" not in loaded:
        return loaded
    merged = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        entry = json.loads(line)
        event_id = str(entry.get("event_id") or "")
        if not event_id:
            raise ValueError(f"sidecar line {n} has no event_id")
        merged.setdefault(event_id, {}).update(
            {k: v for k, v in entry.items() if k != "event_id"})
    return merged


def _wrap(text, width=72, indent=" " * 10):
    """Fold a refusal onto the console without pulling in `textwrap`-free tricks.

    stdlib only, like everything here; `textwrap` is stdlib, but this keeps the
    output's exact shape obvious to anyone reading the file to check it.
    """
    line, out = "", []
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            out.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        out.append(line)
    return ("\n" + indent).join(out)


def _print_refusal(result):
    """The one thing this tool must never do quietly.

    A refusal is not a pass with a caveat and not an accusation of tampering, so
    it gets its own marker and its own exit code (2). `[OK]` appears nowhere in
    it — the string itself is what a reader skims for, and printing it beside
    "0 rows" is exactly the lie #269 was.
    """
    _say("[REFUSED] " + _wrap(_esc(result["detail"])))


def _print_human(result, anchor_off, anchor_live, commitments=None):
    # ASCII-only markers so the tool never crashes on a non-UTF-8 console (Windows
    # cp1252, cp437, …) — it must run for anyone, anywhere.
    # S4 (cutover-security) · every value below is escaped (`_esc`) before it is placed, and every line leaves
    # through `_say`.
    e = _esc
    if result.get("refused"):
        _print_refusal(result)
        return
    if result["ok"] and result.get("complete", True):
        _say(f"[OK]   chain intact - {e(result['count'])} rows verified from genesis")
        if result["count"]:
            _say(f"       head @ seq {e(result['head_seq'])} = {e(result['head'])}")
    elif result["ok"]:
        # ⚠ NOT "[OK] chain intact". Every row given was recomputed and matched,
        # and that is worth saying — but this file is a SEGMENT of a ledger, and
        # a reader who skims for [OK] must not carry away a completeness claim
        # the evidence does not support. The word, the rows it names and the
        # exit code (3) all say segment.
        pages = result.get("pages", 1)
        _say(f"[OK]   segment intact - {e(result['count'])} rows verified, "
             f"seq {e(result['from_seq'])}-{e(result['to_seq'])}"
             + (f" across {e(pages)} page files" if pages > 1 else ""))
        _say(f"       head @ seq {e(result['head_seq'])} = {e(result['head'])}")
        _say("[--]   INCOMPLETE - this is NOT the whole ledger:")
        _say("       " + _wrap(e(result.get("incomplete_reason") or
                                 "this export does not cover the ledger end to end."),
                               indent="       "))
    else:
        _say(f"[FAIL] CHAIN BROKEN at seq {e(result['first_broken_seq'])} - {e(result['detail'])}")

    if anchor_off is None:
        _say("[--]   no anchor receipt in this export")
    elif anchor_off.get("matches") is None:
        _say(f"[--]   anchor receipt {_wrap(e(anchor_off['detail']), indent='       ')}")
    elif anchor_off["matches"]:
        _say(f"[OK]   anchor receipt matches the chain @ seq {e(anchor_off['last_seq'])}")
        _say(f"       root {e(anchor_off['root_hash'])} (chain={e(anchor_off['chain'])})")
    else:
        _say(f"[FAIL] anchor receipt DOES NOT MATCH the chain @ seq {e(anchor_off['last_seq'])}")
        _say(f"       receipt {e(anchor_off['root_hash'])} vs recomputed {e(anchor_off['recomputed'])}")

    if anchor_live is not None:
        if anchor_live.get("ok") is True:
            _say("[OK]   ON-CHAIN: " + _wrap(
                f"{e(anchor_live['detail'])} (block {e(anchor_live.get('block_number'))})",
                indent="       "))
        elif anchor_live.get("ok") is False:
            _say("[FAIL] ON-CHAIN: " + _wrap(e(anchor_live["detail"]), indent="       "))
        else:
            # S3 (cutover-security) · asked for and not done is not a skip. `--anchor` is how a reader asks for
            # proof the export's own author cannot supply, so an anchor that could not be established gets an exit
            # code of its own (4), never 0, and this line says so, and why.
            _say("[--]   ON-CHAIN NOT ESTABLISHED - --anchor was asked for and the on-chain check was not done:")
            _say("       " + _wrap(e(anchor_live["detail"]), indent="       "))
            _say("       " + _wrap("Exit code 4. This is not a pass: nothing on the public chain vouched for "
                                   "this export's anchor.", indent="       "))
        # Say what the receipt was held against and where those values came
        # from — an auditor must be able to see they were not read off the
        # export. `source` is filled in by main(); pins unless a flag was given.
        # Only comparisons that RAN are listed: a chain-id failure returns
        # before any receipt is fetched (its detail starts "chain:"), so naming
        # the contract and submitter there would describe checks never made.
        if anchor_live.get("ok") is not None:
            src = anchor_live.get("source") or {}
            chain_only = (anchor_live.get("ok") is False
                          and str(anchor_live.get("detail", "")).startswith("chain:"))
            rows = [("chain_id", "chain id ")] if chain_only else [
                ("contract", "contract "), ("submitters", "submitter"), ("chain_id", "chain id ")]
            for key, label in rows:
                origin = src.get(key, "pinned")
                origin = "pinned in this script" if origin == "pinned" else f"from {origin}"
                value = anchor_live[key]
                if key == "submitters":
                    value = _wallets((s["address"], s["highest_block"]) for s in value)
                _say(f"       checked against {label} {e(value)}  ({e(origin)})")
            if chain_only:
                _say("       receipt not fetched - the contract and submitter were not compared")
            elif anchor_live.get("pinned_bounds_applied") is False and any(
                    _norm_hex(s["address"]) == _norm_hex(addr)
                    for s in anchor_live["submitters"] for addr, bound in FOXY_ANCHOR_SUBMITTERS
                    if bound is not None):
                _say("       " + _wrap(
                    "no block bound applied: the pinned bounds are for the pinned AnchorRegistry on Sepolia "
                    f"(chain {FOXY_ANCHOR_CHAIN_ID}), and this check ran on another chain or contract",
                    indent="       "))

    # The known-content check used to set the exit code while printing NOTHING
    # here, so a mismatch looked like a clean run that mysteriously returned 1.
    if commitments is not None:
        if commitments.get("detail"):
            _say(f"[FAIL] known-content check: {e(commitments['detail'])}")
        elif commitments["ok"]:
            _say(f"[OK]   {e(commitments['checked'])} known event(s) match their commitments")
        else:
            _say(f"[FAIL] {e(commitments['field'])} does NOT match the known content "
                 f"for event {e(commitments['event_id'])}")
        skipped = len(commitments.get("unprovable") or [])
        if skipped:
            _say(f"[--]   {skipped} salted event(s) not checked - no salt in the sidecar, "
                 f"so the commitment cannot be recomputed (--json lists them)")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Verify a Foxy Audit log export by recomputing its hash chain. Standard library "
                    "only, so offline this script is all there is to read before you trust its verdict. "
                    "With --anchor the on-chain verdict also rests on the installed web3 package and on "
                    "the answers of the RPC node you name.")
    ap.add_argument("export", nargs="+",
                    help="path to the downloaded foxy-audit-logs.json. A ledger too "
                         "large for one response arrives in pages: pass every page "
                         "file, in any order, and they are verified as one chain. "
                         "An evidence pack (a .zip) is passed alone")
    ap.add_argument("--anchor", action="store_true",
                    help="also confirm the anchor root live on the public chain (needs web3 + --rpc)")
    ap.add_argument("--rpc",
                    help="EVM RPC URL for --anchor, e.g. https://1rpc.io/sepolia (the node "
                         "must still index the anchoring transaction; some public nodes "
                         "drop old ones)")
    ap.add_argument("--contract",
                    help="AnchorRegistry address the receipt must come from. Default: the "
                         f"pinned Foxy contract {FOXY_ANCHOR_CONTRACT}. Never read from "
                         "the export")
    ap.add_argument("--submitter",
                    help="wallet the Anchored event must have been sent by; it replaces "
                         "the pinned set, at any block, or up to its bound when it is a "
                         "pinned wallet. Default: the pinned Foxy anchoring wallets "
                         f"{_wallets(FOXY_ANCHOR_SUBMITTERS)}. Never read from the export")
    ap.add_argument("--chain-id", type=int,
                    help="chain id the --rpc must answer for. Default: "
                         f"{FOXY_ANCHOR_CHAIN_ID} (Sepolia). Never read from the export")
    ap.add_argument("--commitment-key", help="customer-owned HMAC key for a known-event sidecar")
    ap.add_argument("--events",
                    help="known-event sidecar: a JSON object keyed by event_id, or the "
                         "JSONL file the SDK appends salts to. Entries hold prompt/response "
                         "and, for a salted row, the salt (which never leaves your machine)")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = ap.parse_args(argv)

    # L63 · a zip is an evidence pack (or refused as one): told from an export by its manifest, verified alone.
    if any(_is_zip(path) for path in args.export):
        return _pack_main(args)

    pages = []
    for path in args.export:
        # Rework 1 SR6 · ValueError covers JSONDecodeError and UnicodeDecodeError (a file that is not UTF-8), and
        # RecursionError a JSON nested too deep to parse. Each used to escape as a traceback with exit 1, which
        # reads as "something was found wrong"; nothing was verified, so it is 2, with --json as well.
        try:
            with open(path, encoding="utf-8") as f:
                pages.append(json.load(f))
        except (OSError, ValueError, RecursionError) as exc:
            detail = f"nothing was verified: could not read {path} as an export: {type(exc).__name__}: {exc}"
            if args.json:
                print(json.dumps({"chain": _refusal(detail), "anchor_offline": None, "anchor_onchain": None,
                                  "commitments": None, "exit_code": 2}, indent=2))
            else:
                print("could not read export: " + _esc(f"{type(exc).__name__}: {exc}"), file=sys.stderr)
            return 2

    result = verify_pages(pages, labels=args.export)
    # ⚠ A REFUSAL STOPS HERE, AND STOPPING IS PART OF THE ANSWER. Running the
    # anchor and known-content checks over a file with no chain would print two
    # more lines of verdict about evidence nobody recomputed — and the offline
    # anchor check, handed no rows, compares a receipt against None and reports
    # a MISMATCH, which reads as tampering. Exit 2 = nothing was verified, kept
    # distinct from 1 = something was verified and was wrong.
    if result.get("refused"):
        if args.json:
            print(json.dumps({"chain": result, "anchor_offline": None,
                              "anchor_onchain": None, "commitments": None,
                              "exit_code": 2}, indent=2))
        else:
            _print_refusal(result)
        return 2
    data = merge_pages(pages)
    commitment_result = None
    if args.commitment_key and args.events:
        try:
            commitment_result = verify_known_events(
                data, _load_sidecar(args.events), args.commitment_key)
        except (OSError, ValueError) as exc:   # ValueError covers JSONDecodeError
            commitment_result = {"ok": False, "detail": f"could not read known-event sidecar: {exc}"}
    anchor_off = check_anchor_offline(data, result)
    anchor_live = None
    if args.anchor:
        a = data.get("anchor") or {}
        # ⚠ The contract, submitter and chain id come from the pins or the
        # flags — never from `a`, the export's own anchor block, which is the
        # thing being checked. Its `contract` field is passed only to be
        # reported if it disagrees.
        contract = args.contract or FOXY_ANCHOR_CONTRACT
        chain_id = args.chain_id if args.chain_id is not None else FOXY_ANCHOR_CHAIN_ID
        # Rework 2 A2-R3 · the pinned bounds are blocks of the pinned AnchorRegistry on Sepolia, so
        # they apply there only; pointed at another chain or contract, every wallet is unbounded.
        # Rework 1 A-R3 · there, a pinned wallet named with --submitter keeps its pinned bound:
        # naming the old wallet must not accept its key past its last anchor.
        bounds_apply = (int(chain_id) == FOXY_ANCHOR_CHAIN_ID
                        and _norm_hex(contract) == _norm_hex(FOXY_ANCHOR_CONTRACT))
        bounds = {_norm_hex(addr): bound for addr, bound in FOXY_ANCHOR_SUBMITTERS} if bounds_apply else {}
        anchor_live = check_anchor_onchain(
            args.rpc, a.get("tx_hash"), a.get("root_hash"),
            contract=contract,
            submitters=(((args.submitter, bounds.get(_norm_hex(args.submitter))),) if args.submitter
                        else tuple((addr, bounds.get(_norm_hex(addr))) for addr, _ in FOXY_ANCHOR_SUBMITTERS)),
            chain_id=chain_id,
            export_contract=a.get("contract"))
        anchor_live["pinned_bounds_applied"] = bounds_apply
        # S3 · True only when a receipt was read and vouched for the anchor. `ok` None (the check could not run)
        # is False here, as it is in the exit code.
        anchor_live["established"] = anchor_live.get("ok") is True
        anchor_live["source"] = {
            "contract": "--contract" if args.contract else "pinned",
            "submitter": "--submitter" if args.submitter else "pinned",
            "submitters": "--submitter" if args.submitter else "pinned",
            "chain_id": "--chain-id" if args.chain_id is not None else "pinned"}

    code = _exit_code(result, anchor_off, anchor_live, commitment_result)
    if args.json:
        print(json.dumps({"chain": result, "anchor_offline": anchor_off,
                          "anchor_onchain": anchor_live,
                          "commitments": commitment_result,
                          "exit_code": code}, indent=2))
    else:
        _print_human(result, anchor_off, anchor_live, commitment_result)
    return code


def _exit_code(result, anchor_off, anchor_live, commitment_result):
    """The verdict as a number, the same for the human output and `--json` (`exit_code`)."""
    bad = ((not result["ok"])
           or (commitment_result is not None and not commitment_result["ok"])
           or (anchor_off is not None and anchor_off.get("matches") is False)
           or (anchor_live is not None and anchor_live.get("ok") is False))
    if bad:
        return 1
    # S3 (cutover-security) · 4, NOT 0, when --anchor was asked for and the on-chain check could not establish
    # the anchor: no anchor in the export, no --rpc, no web3, the transaction not found, an RPC error. Each used to
    # print a "skipped" line and exit 0, so a forger who recomputed the public chain recipe over a forged ledger
    # passed a CI gate that asked for --anchor. Before 3: the proof the reader explicitly asked for is missing.
    if anchor_live is not None and anchor_live.get("ok") is not True:
        return 4
    # ⚠ 3, NOT 0. Nothing was found wrong, and that is not the same as the whole
    # ledger being intact. A CI job that treats a segment as a pass is asserting
    # completeness over rows it never saw, so a segment gets an exit code no
    # `if [ $? -eq 0 ]` can swallow by accident.
    return 0 if result.get("complete", True) else 3


if __name__ == "__main__":
    sys.exit(main())
