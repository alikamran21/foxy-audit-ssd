# Foxy Audit — independent verifier

Re-verify a Foxy Audit log export yourself. A single, dependency-free Python script that
re-implements the hash-chain recipe from scratch and recomputes your entire ledger from
genesis, reporting the first tampered row (if any).

**What makes it independent of Foxy is that you can read it.** It uses the Python standard
library and nothing else, so offline everything it checks is in this one file. With `--anchor`
the on-chain verdict also rests on the `web3` package you installed and on the answers of the
RPC node you name. Read it, or get it from Foxy through a channel you trust and compare its
sha256 (see *What checking the pins proves*, below), before you rely on its verdict: a copy
you have done neither with is only as trustworthy as whoever handed it to you.

> **Licence — DRAFT, NOT LEGALLY REVIEWED.** This tool is **not open source.** It is
> proprietary to Foxy Audit Contributors and licensed to anyone holding a Foxy Audit
> export under a limited grant: **run it, read it, keep it** for as long as you keep the
> evidence it checks, **modify your copy to run it** in your own environment, and
> **pass it on with an export** to your auditors, regulators or advisers, who get the
> same grant. You may not redistribute it detached from an export,
> sell it, or publish a modified version. Full terms: [`LICENSE`](LICENSE).
>
> It was MIT until 2026-09-12 ([#318](../LICENSE)). The trade was taken knowingly: an
> auditor can still run and hand on this verifier, which is what an audit needs, but it
> can no longer outlive Foxy Audit in someone else's hands.

If Foxy — or anyone with database access — altered a historical interaction, the
recomputed chain hash for that row no longer matches the stored one, and every row after
it breaks too (avalanche effect). This tool proves that using only the public recipe
below and the export you downloaded — nothing else, no network, no Foxy code.

## Requirements

Python 3.9+ (standard library only). `web3` is optional — needed **only** for the live
`--anchor` on-chain check.

## Usage

1. In the dashboard, **Ledger → Export → JSON** (or `GET /v1/logs/export?format=json`) to
   download `foxy-audit-logs.json`.
2. Run:

```bash
python foxy_verify.py foxy-audit-logs.json
```

```
[OK]   chain intact - 512 rows verified from genesis
       head @ seq 512 = a3f9c17e…
[OK]   anchor receipt matches the chain @ seq 512
       root a3f9c17e… (chain=sepolia)
```

(ASCII markers on purpose — `[OK]`, `[FAIL]`, `[--]`, `[REFUSED]` — so the script
never crashes on a console that cannot print a glyph. What you see is what it prints.)

Exit code is `0` when the whole ledger is intact, `1` when tampering or an anchor
mismatch is found, `2` when **nothing was verified**, `3` when every row you gave it
was intact but they are only **part** of the ledger, and `4` when you asked for
`--anchor` and the on-chain check could not establish the anchor (see *Live on-chain
check* below). When more than one applies, `1` wins, then `4`, then `3`. So it drops
straight into CI. Add `--json` for machine-readable output; it carries the same number
as `exit_code`.

### If your export came in pages

A ledger too large to return in one response is exported in pages. Each file carries a
`page` block naming the seq range it holds, the chain hash it continues from, whether
more rows remain, and the URL of the next page. Download until `page.complete` is
`true`, then hand the whole set over in **one** command, in any order:

```bash
python foxy_verify.py page1.json page2.json page3.json
```

The pages must join at **both** the sequence and the hash — page 2 has to start one seq
after page 1 ends *and* declare the hash page 1 actually ended on — so a page quietly
dropped out of the middle cannot pass as a join.

Given fewer than all of them you get `[OK] segment intact` and exit `3`, never `chain
intact` and never `0`:

```
[OK]   segment intact - 10000 rows verified, seq 1-10000
       head @ seq 10000 = 91b02d4f…
[--]   INCOMPLETE - this is NOT the whole ledger:
       the ledger continues past seq 10000 …
```

**Exit `3` is not a pass.** It means nothing was found wrong in what you supplied and
the rest was never looked at. The same wording appears for an export you deliberately
narrowed with a date range: it starts partway into the ledger, so it can prove its own
rows and nothing before them.

### What it will not do

**It will never report success over a file it did not read.** A file with no chain in it,
an empty chain section, or rows missing the columns the hash is taken over is a
`[REFUSED]` and exit `2`, naming what the file actually contained and which export *is*
verifiable. *"0 rows verified"* and *"verified 0 rows because there were none to find"*
are different statements and only one of them is honest, so this tool never prints `[OK]`
for the second.

It reads the chain under `logs` (what `GET /v1/logs/export` writes) or under `ledger`
(what the GDPR bundle from `GET /v1/account/export` writes), so either file you are
handed can be checked. Anything else is refused rather than passed.

### Live on-chain check (optional)

The offline check confirms the export's chain matches the anchor receipt **Foxy
included**. To confirm against the **public chain** instead of Foxy's word, verify the
anchoring transaction really emitted the root:

```bash
pip install web3
python foxy_verify.py foxy-audit-logs.json --anchor --rpc https://1rpc.io/sepolia
```

This fetches the anchor transaction named in the export and confirms that it emitted
`Anchored(submitter, root)` **from the `AnchorRegistry` contract, sent by one of Foxy's
anchoring wallets, on the chain you expect**. All four must hold: the RPC answers for the
pinned chain id, the event's emitting address is the pinned contract, its `submitter` topic
is a pinned wallet (at or below that wallet's highest accepted block, when it has one), and
its `root` topic is the export's `root_hash`. A `[FAIL]` names which of the
four did not hold. It only applies to EVM-anchored orgs (a stub-anchored export has no
on-chain transaction to check).

Any Sepolia RPC works as long as it still indexes the anchoring transaction. Some public
nodes drop older receipts and answer "not found". The tool reports that, like every other
way the check can fail to run (no anchor in the export, no `--rpc`, no `web3`, an RPC
error), as **not established**, with the reason and exit code `4`:

```
[--]   ON-CHAIN NOT ESTABLISHED - --anchor was asked for and the on-chain check was not done:
       could not query the chain: Transaction with hash: '0x…' not found.
       Exit code 4. This is not a pass: nothing on the public chain vouched for this
       export's anchor.
```

It is not a finding against the export, and it is not a pass either: you asked for proof
from the public chain and none was read. Try another endpoint. With `--json`,
`anchor_onchain.established` is `false` and `exit_code` is `4`. (Before 2026-10-07 this
printed "on-chain check skipped" and exited `0`, so a CI gate that asked for `--anchor`
passed an export with no anchor at all.)

**What it checks against is pinned in this script, not read from the export.** The
`AnchorRegistry` contract has no access control: anyone can call `anchor(root)` from any
wallet, or deploy a look-alike contract that emits the same event, and so anyone who
tampers an export can anchor the forged root themselves and paste that transaction's hash
into the export. A check that took the contract address from the export's own `anchor`
block — as this one did before 2026-09-19 — would confirm exactly that forgery. So the
three values the receipt must match are constants near the top of `foxy_verify.py`, which
you obtained separately from the export and which nothing in an export can override:

| Pin | Value |
|-----|-------|
| `FOXY_ANCHOR_CONTRACT` (AnchorRegistry, Sepolia) | `0x4D4F3359cA43874f9e7e9E158f6E7209dD984F4E` |
| `FOXY_ANCHOR_SUBMITTERS` (the anchoring wallets, each with its highest accepted block) | `0xdE3229028d0061F929f1A6A22B89fd19af50c2AF`, at any block; `0x835CFaf3Fc3656918762C5d84C8FED82A8144570` up to block 11733374 |
| `FOXY_ANCHOR_CHAIN_ID` | `11155111` (Sepolia) |

You can confirm them yourself on any Sepolia explorer: the first wallet deployed the contract
(block 11193737, 2026-07-03), and read on 2026-10-06 it was the only address to have emitted
`Anchored` on it (20 events, the last at block 11733374).

Those facts vouch for the first wallet only. The second, `0xdE3229028d0061F929f1A6A22B89fd19af50c2AF`, deployed
nothing and had anchored nothing before the cut-over. What ties it to the first wallet on the
chain is the transfer that funded it: transaction
`0x4777276b7ad3fd403c1244573da22c538e5f12785e94f61cc01a997000bd1154`, sent by
`0x835CFaf3Fc3656918762C5d84C8FED82A8144570` to `0xdE3229028d0061F929f1A6A22B89fd19af50c2AF` in block
11856743 (2026-10-06 15:28:12 UTC), status success (read from Blockscout's API v2 on
2026-10-07, `https://eth-sepolia.blockscout.com/api/v2/transactions/<hash>`). Only the
holder of the first wallet's key could have sent it. It shows that holder funded this address
for anchoring; it does not by itself prove who holds the new key, which is what the pinned set
in this script asserts.

**What checking the pins proves, and what it does not.** Comparing the copy you hold with the
chain confirms its pins: its `FOXY_ANCHOR_CONTRACT` should be the contract with the deploy and
the `Anchored` history above, and its `FOXY_ANCHOR_SUBMITTERS` the wallet that deployed it and
the wallet that wallet funded. It does **not** prove the program is genuine. A verifier altered
to pass a forgery can keep the real pins and change its logic, and no check of the pins will
show that.

To trust the program itself, get this script from Foxy through a channel you already trust, or
compare its sha256 with a value Foxy gives you separately from the export:

```bash
python -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" foxy_verify.py
```

**Where else this script is published: nowhere public, today.** It is published only inside
each export bundle. Foxy's source repositories are private, and the `foxy-audit` package on
PyPI does not carry the verifier, so there is no public copy to compare yours with. The verdict prints the three values it held the
receipt against and whether each came from the pin or from a flag. If the export's own
`anchor.contract` field names a different address, that is reported — and ignored.

The wallets are a set. When the anchoring key is replaced, the new wallet joins at any block,
and the old one stays with the block of its last anchor as its bound: the anchors it made keep
verifying, and one sent with the old key after that block does not. The bound is compared with
the block in the receipt your RPC returns, never with the export's own `block_number`.
The first wallet, `0x835CFaf3Fc3656918762C5d84C8FED82A8144570`, made its last anchor at block 11733374 (2026-09-18 21:41 UTC,
transaction `0xa2f1a75a6a2d4211258fd49d2a70044ac6385166b87af47941425ae67fd7d98a`), and anchors since the cut-over come from
`0xdE3229028d0061F929f1A6A22B89fd19af50c2AF`.

A self-hosted deployment running its own `AnchorRegistry` overrides the pins on the
command line (`--submitter` names one wallet in place of the set: at any block, or, for a
pinned wallet, up to its bound); none of the three ever falls back to the export:

```bash
python foxy_verify.py export.json --anchor --rpc https://your-rpc \
    --contract 0xYourRegistry --submitter 0xYourAnchoringWallet --chain-id 1
```

With `--json`, `anchor_onchain.submitters` lists the wallets the receipt was held against, each
with its `highest_block` (`null`: any block), and on success `sent_by` names the pinned wallet the
`Anchored` event names. `anchor_onchain.submitter` is kept for scripts written before the set:
whenever a receipt was read it is the transaction's sender, the receipt's `from` (spelled as the
set spells it when it is one of the set, otherwise as the RPC returned it), on success and on a
refusal alike. An event's topics feed the checks only, never this key: a forger's contract can
name any wallet in them. A receipt without a `from` gives `null` on a refusal (the sender is
unknown) and, on success, the wallet the pinned checks accepted (the same as `sent_by`). With no
receipt at all, it is the first wallet of the set. A refusal's human "submitter:" line says the
same: who sent the transaction ("the receipt names no sender" when the receipt has no `from`), then
the wallet the event names as its submitter, as an address,
or that the event's submitter topic is malformed. `source.submitters` and `source.submitter` both
say where the set came from, `pinned` or `--submitter`.

The block bounds are blocks of the pinned `AnchorRegistry` on Sepolia, so they apply only when
the check runs there. With `--chain-id` or `--contract` pointing elsewhere, every wallet is
accepted at any block, `anchor_onchain.pinned_bounds_applied` is `false`, and the verdict says
so when a bounded pinned wallet was among the wallets the receipt was held against.

## An evidence pack (L63)

A workspace admin downloads an evidence pack from the dashboard's Proof page
(`GET /v1/proof/evidence-pack`): a zip of Live proof's results for a run of UTC days, with
their evidence and hashes, the deletion receipts, the staff access shown to the workspace,
record speed, each day's sealed digest, and this verifier. Pass the zip alone, as downloaded:

```
python foxy_verify.py foxy-evidence-pack-FROM-TO.zip
python foxy_verify.py foxy-evidence-pack-FROM-TO.zip --anchor --rpc https://1rpc.io/sepolia
```

It is told from an export by its `manifest.json` (`foxy.evidence_pack.v1`). Every result's and
receipt's hash and every staff action's leaf recomputes from its fields; each list's root from
its list, unless the list is past its retention (its day began longer ago than 400 days, staff
actions 365, at the earlier of the pack's `made_at` and your computer's clock: `made_at` is not
sealed, so a pack cannot widen its own retention), when the sealed root stands and the pack
carries none of its items; each day's digest from its roots, counts and the digest before it; the days are whole
and linked from the starting point. With `--anchor`, the newest confirmed publication's
transaction must be an `Anchored` event from the pinned contract and wallets, with that day's
digest as its root. Exit codes are an export's: 0, 1 (the first day that does not verify is
named), 2 (not a pack) and 4. Days after the newest publication, and lists checked by their
root, are reported, not failed. A copy of this script from before evidence packs existed answers
a pack with an error, not a verdict: use the copy inside the pack.

## The recipe (versioned, and frozen at every version)

Each row declares its own `chain_version`, and **each version is frozen forever**: what
a version hashes, and how, never changes once rows have been written under it. An
export downloaded years ago still verifies with today's script.

**Rows the backend writes today carry `chain_version` 5.** If you reimplement the
recipe, start from the version the rows in your export declare — every row carries it —
not from the first one listed below; `verifier/test_verify.py` pins this sentence to
the version ingest actually writes, so it cannot drift on its own.

Versions 2, 3 and 4 each only **added** a field, which left every earlier payload
byte-identical for free. Version 5 is the first that changes how an **existing** field
(`occurred_at`) is rendered — so it is frozen the same way, one version at a time, and
a row written at version 4 still hashes exactly as version 4 always did.

`chain_version` 1 — the original pipe-delimited blob:

```
Hₙ = SHA256( "org_id|prompt_hash|response_hash|token_count|policy_tag|seq"  [+ "|agent=<agent>"]  +  Hₙ₋₁ )
H₀ = "0" × 64   (genesis)
```

The `|agent=<agent>` segment is appended **only when the row has an agent**, so rows
logged before agent attribution hash identically.

`chain_version` 2 and up — canonical JSON of the event, then the same construction:

```
Hₙ = SHA256( json(event, sort_keys, separators=(",",":"), ensure_ascii)  +  Hₙ₋₁ )
```

| Version | Adds to the event |
|---------|-------------------|
| 2 | `event_id`, `client_id`, `client_seq`, `event_type`, `commitment_alg`, `event_metadata`, `pii_signals`, `occurred_at` |
| 3 | `chain_version` itself (so the declared format is bound too) |
| 4 | `verdict_hash` — `SHA256(json(local_verdict))` |
| 5 | *adds nothing.* `occurred_at` is hashed as the **UTC instant** it names — `datetime.fromisoformat(...)`, converted to UTC, re-rendered with `isoformat()` — instead of as the text it arrived in. A value with no offset is read as UTC; a value that is not a timestamp at all is hashed unchanged |

### Why version 5 exists

PostgreSQL returns a `timestamptz` rendered in the reading session's own timezone, so
up to version 4 the same stored row hashed differently depending on where it was read.
An untouched export could be reported as **tampered** for no reason but the reader's
clock. From version 5 the instant is hashed rather than its rendering, so re-rendering
`occurred_at` into another offset — which is all a different session does — cannot
change the result. Moving the moment still breaks the chain, as it must.

⚠ If you reimplement this: parse the timestamp back into an instant and re-render it,
rather than editing the text. The two sides of this recipe start from different things
— the writer holds a `datetime`, you hold the string it was exported as — and only a
parse makes them agree.

Only the SHA-256 hashes of your prompt/response are ever stored — never the raw text.

### Which verdict version 4 binds

`local_verdict` is the **deterministic** verdict, decided by policy rules on the row's
metadata at the moment it was recorded. That is what `verdict_hash` covers, and editing
it afterwards breaks the chain.

`gemini_verdict` is the row's later grade. It is not bound, and cannot be: the chain hash
is fixed when the row is written, and grading happens asynchronously afterwards. Binding
it would mean re-hashing rows after the fact — which would invalidate every row after
them. So the chain covers what the system *decided*; the later grade sits beside it,
labelled, and this script does not check it.

### Who graded a row — read `graded_by`, do not assume

⚠ **`gemini_verdict` is named for the first provider this product shipped with. The name
is not evidence that a model produced what is in it** — a verdict stored there may have
been reached with no model called at all. Every verdict says which:

| `graded_by` | What it means |
|---|---|
| `"ai"` | a model answered; `judge_provider` / `judge_model` name it. Where `reason` starts `metadata_rules_override:`, the model answered clean on an event whose own metadata matched a deterministic rule and the rule outranked it — still a model-graded row |
| `"rules"` | the deterministic metadata engine graded the row and **no model's answer was used**. That is one of two things, and the row says which: a judge could not be reached, and `evaluator_unavailable_reason` says why (`no_api_key`, `no_byok_key`, `byok_key_undecryptable`, or the failure type); or a judge WAS called and answered incoherently, the engine's breach overruled the refused answer, `reason` starts `metadata_rules_override:` and names the quarantine, and `judge_provider` / `judge_model` still name the model that was called and billed. Since 2026-09-21 a rules row may also carry `fail_closed: true`: the deployment's `JUDGE_FAIL_CLOSED` switch was on, so a rules-clean grade was lifted to `decision: human_review` for a person to look at (`rules: []`, `risk_score: 0`, `policy_breach: false` — no rule fired), `reason` starts `fail_closed:`, and `evaluator_unavailable_reason` still says why no model ran |
| `"host_enforcement"` | the row is a prompt your own host blocked or redacted before it left. Nothing was sent, so there was no model response to grade |
| `"none"` | nothing graded the row — either no evaluator ran, or one answered and its answer was refused as self-contradictory |
| *absent* | the row predates the field. It records **no claim** about who graded it, and nothing was written in afterwards to invent one |

On `local_verdict` this field sits inside the bytes `verdict_hash` covers, so on a
`chain_version` 4 row an authorship claim cannot be edited without this script noticing.

## Optional: prove *which* text a commitment covers

Chain verification never needs your prompts — it recomputes from the stored field values
alone. Separately, and only if you want it, you can prove that a given row commits to a
specific piece of text you still hold:

```bash
python foxy_verify.py foxy-audit-logs.json --commitment-key "$FOXY_COMMITMENT_KEY" \
                                           --events my-sidecar.jsonl
```

The sidecar is **yours** — it never goes to Foxy, and Foxy has no copy. Two shapes work:

* a JSON object keyed by `event_id`, values holding `prompt` / `response` / `salt`; or
* JSON Lines, one `{"event_id": …, …}` per line, merged per event, later lines winning.
  This is the shape the SDK appends to when `FOXY_SALT_SIDECAR` is set.

### Salted commitments

A commitment is `HMAC-SHA-256(your key, canonical_json(text))`. With `FOXY_SALT_SIDECAR`
set, the SDK also mixes a fresh 128-bit per-event salt into that HMAC — canonically,
`HMAC(key, {"s": salt, "v": <canonical text>})`, never by concatenation — and records the
salt in your sidecar. Those rows declare `commitment_alg: "hmac-sha256-salted"`; rows
written without a salt keep `"hmac-sha256"` and hash exactly as they always did.

**The trade, stated plainly.** The salt exists only in your sidecar. Lose it and you lose
the ability to demonstrate which text those commitments cover — this script reports them
as *not checked* rather than passing or failing them. You do **not** lose chain
verification: tamper-evidence is recomputed from stored fields and never needs the salt.

## Trust model

| Check | When | Proves |
|-------|------|--------|
| Chain integrity | always | no historical row was altered (pure recompute) |
| Verdict binding | `chain_version` ≥ 4 | the row's local verdict is the one that was recorded — the digest is in the chain, and the verdict body still matches it |
| Known content (`--commitment-key --events`) | opt-in, needs your sidecar | a row's commitment covers the exact text you hold — and, for salted rows, only with the salt your SDK recorded locally |
| Anchor, offline | if a receipt is present | the export's chain matches the anchored root Foxy recorded |
| Anchor, on-chain (`--anchor`) | opt-in | that root was anchored on the public chain by one of Foxy's pinned wallets, within its bound, from the pinned contract: independent of the export, and of Foxy once you trust the program itself (read it, or check its sha256) |

`verifier/test_verify.py` cross-checks this script's recipe against the backend's real
`chain.py` on every run, so the two can never silently drift.
