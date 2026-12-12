"""The verification bundle — the evidence and the tool that checks it, in one ZIP.

The Compliance Passport tells a third party to run the standalone verifier, and
until now there was no honest way for that third party to obtain it: no route
served it, the SDK wheel does not carry it, and there is no public repository
URL. `GET /v1/logs/export?format=bundle` closes that: whoever holds the evidence
holds the tool.

    foxy-audit-export.zip
    |- foxy-audit-logs.json   the format=json body, byte-for-byte
    |- foxy_verify.py         the standalone verifier (stdlib only, no network)
    |- VERIFY.txt             the two commands, lifted from verifier/README.md,
                              plus a summary of the licence it runs under
    `- LICENSE.txt            verifier/LICENSE verbatim -- the FULL terms

⚠ WHY LICENSE.txt IS A MEMBER AND NOT A POINTER. The first cut of the use
grant said "full terms: verifier/LICENSE in the Foxy Audit repository". That
repository is PRIVATE (see .github/workflows/ci.yml) and has no public URL --
this module's own docstring is where that was first written down. So the
sentence directed the person BOUND BY the terms to a place they cannot open,
which is the same defect as shipping no licence at all, one step removed.
Keeping a third copy of the text in sync is a real cost; it does not outweigh
the recipient being unable to read what binds them. The copy is drift-guarded
exactly like the verifier is.

Built in memory with `zipfile` + `io.BytesIO` — both standard library, no new
dependency and no file on disk, which is what ExportJob's docstring promises
("the server keeps NO file archive; a re-download re-runs the producer").

⚠ WHY THE VERIFIER IS VENDORED HERE. `backend/Dockerfile` does `COPY . .` from
the `backend/` build context, and the real verifier lives at the repo ROOT
(`verifier/foxy_verify.py`) — so it never reaches the image. The alternative was
a runtime mount (the pattern `deploy/docker-compose.prod.yml` uses for
`foxy-dashboard/`), but a missing mount only announces itself in production,
whereas a stale copy is caught deterministically by
`tests/integration/test_export_bundle.py::test_the_vendored_verifier_has_not_drifted`,
which asserts `app/bundled/foxy_verify.py` is byte-identical to
`verifier/foxy_verify.py`. If you edit one, edit both — that test is the guard.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

BUNDLE_FILENAME = "foxy-audit-export.zip"
LOGS_MEMBER = "foxy-audit-logs.json"
VERIFIER_MEMBER = "foxy_verify.py"
INSTRUCTIONS_MEMBER = "VERIFY.txt"
LICENCE_MEMBER = "LICENSE.txt"

_BUNDLED = Path(__file__).resolve().parent / "bundled"
VERIFIER_PATH = _BUNDLED / VERIFIER_MEMBER
LICENCE_PATH = _BUNDLED / LICENCE_MEMBER


class VerifierUnavailable(RuntimeError):
    """A required vendored file could not be read, so no bundle can be produced.

    Deliberately fatal, and it covers the LICENCE as well as the verifier. A
    bundle that silently omits the tool it exists to deliver is worse than a
    download that refuses: the auditor discovers the gap later, having already
    been told the archive is self-sufficient. A bundle that ships the tool with
    no licence is the same failure wearing a different hat -- the recipient gets
    a file they have no stated right to run, and nothing announces it.
    """


# Lifted from verifier/README.md rather than written afresh — the same two
# commands described a third time is a third thing to keep in sync. ASCII only:
# this is a .txt an auditor may open in whatever editor their bank issued them.
VERIFY_TXT = """\
Foxy Audit - verify this export yourself
========================================

This archive contains the evidence AND the tool that checks it. Verification
does not require our servers to be reachable. It does rest on the verifier
itself: trust it by reading it (one file, standard library only), or by
comparing its sha256 with a value Foxy gives you separately (the command is
below, under the anchor's pins).

  foxy-audit-logs.json   the ledger export you requested
  foxy_verify.py         the standalone verifier
  VERIFY.txt             this file
  LICENSE.txt            the full terms you may use the verifier under

Requirements: Python 3.9+ (standard library only). `web3` is optional - needed
only for the live --anchor on-chain check below.


What you are allowed to do with the verifier
--------------------------------------------

DRAFT - NOT LEGALLY REVIEWED. These words were written by engineers to state a
grant that was previously unstated. They are flagged for legal review and may be
reworded; the intent below is the one that was decided.

foxy_verify.py is NOT open-source software. It is proprietary to Foxy Audit
Contributors and licensed to you, as a holder of this export, under a limited
grant. You MAY:

  - RUN it, on any machine, as often as you like, for any purpose - including a
    commercial audit you are being paid to perform;
  - READ it. That is the point: a verifier you may not read cannot be checked,
    and a verifier that cannot be checked proves nothing;
  - KEEP your copy for as long as you keep the evidence it checks. You do not
    have to come back to us for it, and it does not stop working if we do;
  - PASS IT ON, together with an export, to your auditors, regulators, insurers
    or counsel. They receive this same grant on the same terms.

You may modify your copy to run it in your own environment. You may NOT
redistribute the verifier detached from a Foxy Audit export, sell it, or publish
it or a modified version of it for general availability.

THE FULL TERMS ARE IN THIS ARCHIVE, as LICENSE.txt. Read that rather than this
summary if the two ever seem to differ - LICENSE.txt governs. The same summary
is also in the header of foxy_verify.py itself, so if these files are ever
separated the script still states its own terms and still names LICENSE.txt.


Run it
------

  python foxy_verify.py foxy-audit-logs.json

  [OK] chain intact - 512 rows verified from genesis
       head @ seq 512 = a3f9c17e...
  [OK] anchor receipt matches the chain @ seq 512
       root a3f9c17e... (chain=sepolia)

Exit code is 0 when the whole ledger is intact, 1 when tampering or an anchor
mismatch is found, 2 when NOTHING WAS VERIFIED, 3 when every row you gave it
was intact but they are only PART of the ledger, and 4 when you asked for
--anchor and the on-chain check could not establish the anchor (see Live
on-chain check below). When more than one applies, 1 wins, then 4, then 3. So
it drops straight into CI. Add --json for machine-readable output; it carries
the same number as exit_code.


If your export came in pages
---------------------------

A ledger too large to return in one response is exported in pages. Open the JSON
and look at "page": it names the seq range that file holds, the chain hash it
continues from, whether more rows remain, and the URL of the next page. Keep
downloading until page.complete is true, then hand the whole set to the verifier
in ONE command, in any order:

  python foxy_verify.py page1.json page2.json page3.json

  [OK] chain intact - 25000 rows verified from genesis

Download the pages as JSON (?format=json): each one arrives named for the seq
range it holds, so 300 of them land side by side in one folder. This ZIP is
always called foxy-audit-export.zip, because the Compliance Passport names it in
writing - so take the verifier out of ONE bundle and point it at the JSON pages.

The pages have to join at BOTH the sequence and the hash - page 2 must start one
seq after page 1 ends AND declare the hash page 1 actually ended on - so a page
quietly dropped out of the middle cannot pass as a join.

Given fewer than all of them, you get this instead:

  [OK] segment intact - 10000 rows verified, seq 1-10000
       head @ seq 10000 = 91b02d4f...
  [--] INCOMPLETE - this is NOT the whole ledger:
       the ledger continues past seq 10000: the last file given says it is
       not the final page. Fetch the remaining pages ...

and exit code 3. That is not a pass. It means nothing was found wrong in what
you supplied and the rest was never looked at. "chain intact" is said only over
a set of pages that runs from seq 1 to the end of the ledger.

The same wording appears for an export you deliberately narrowed with a date
range: it starts partway into the ledger, so it can prove its own rows and
nothing before them.

It will never report success over a file it did not read. A file with no chain
in it, an empty chain section, or rows missing the columns the hash is taken
over is a [REFUSED] and exit 2, naming what the file actually contained and
which export is verifiable. "0 rows verified" and "verified 0 rows because there
were none to find" are different statements, and only one of them is honest.


Live on-chain check (optional)
------------------------------

The offline check confirms the export's chain matches the anchor receipt Foxy
included. To confirm against the PUBLIC chain instead of Foxy's word, verify the
anchoring transaction really emitted the root:

  pip install web3
  python foxy_verify.py foxy-audit-logs.json --anchor --rpc https://1rpc.io/sepolia

This fetches the anchor transaction named in the export and checks four things:
the RPC answers for the expected chain id, the Anchored event was emitted by the
AnchorRegistry contract, it was sent by one of Foxy's anchoring wallets (at or
below that wallet's highest accepted block, when it has one, as the receipt
says), and it carries this export's root_hash. A [FAIL] names which one did not
hold.

The contract, the wallets and the chain id it checks against are PINNED inside
foxy_verify.py (FOXY_ANCHOR_CONTRACT, FOXY_ANCHOR_SUBMITTERS, FOXY_ANCHOR_CHAIN_ID)
and nothing in the export can override them. That is the point: anyone can call
the registry from any wallet, so a check that trusted the export's own anchor
block would confirm a forgery. The verdict prints the three values it used and
whether each came from the pin or from a flag; if the export's own anchor.contract
field names something else, that is reported and ignored. Confirm the pins
against any Sepolia explorer - the wallet deployed the contract (block 11193737,
2026-07-03), and read on 2026-10-06 it was the only address to have emitted Anchored
on it (20 events, the last on 2026-09-18). The wallets are a set: when the anchoring key is replaced, the
old wallet stays with the block of its last anchor as its bound, so the anchors it
made keep verifying and one sent with the old key after that block does not. That
first wallet is accepted up to block 11733374, its last anchor (2026-09-18); anchors
since the cut-over come from 0xdE3229028d0061F929f1A6A22B89fd19af50c2AF.

What ties that second wallet to the first on the chain is the transfer that
funded it: transaction
0x4777276b7ad3fd403c1244573da22c538e5f12785e94f61cc01a997000bd1154
from 0x835CFaf3Fc3656918762C5d84C8FED82A8144570
to 0xdE3229028d0061F929f1A6A22B89fd19af50c2AF, block 11856743
(2026-10-06 15:28:12 UTC), status success, read from Blockscout on 2026-10-07.
Only the holder of the first wallet's key could have sent it.

Checking the pins this script holds against the chain confirms the pins:
FOXY_ANCHOR_CONTRACT should be the contract with the history above, and
FOXY_ANCHOR_SUBMITTERS the wallet that deployed it and the wallet it funded. It
does NOT prove the program is genuine. A verifier altered to pass a forgery can
keep the real pins and change its logic, and no check of the pins will show
that. To trust the program itself, get foxy_verify.py from Foxy through a
channel you already trust, or compare its sha256 with a value Foxy gives you
separately from this export:

  python -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" foxy_verify.py

This script is published only inside export bundles like this one: there is no
public copy elsewhere to compare it with.

A self-hosted AnchorRegistry overrides the pins on the command line, and none of
the three ever falls back to the export:

  --contract 0x...   --submitter 0x...   --chain-id N

(--submitter names one wallet in place of the set: at any block, or a pinned
wallet up to its bound. The bounds are Sepolia blocks of the pinned registry, so
another --chain-id or --contract applies none of them.)

Use any Sepolia RPC that still indexes the anchoring transaction; some public
nodes drop older receipts and answer "not found". That, and every other way the
check can fail to run (no anchor in the export, no --rpc, no web3, an RPC
error), is reported as ON-CHAIN NOT ESTABLISHED, with the reason, and exit code
4: not a finding against the export, and not a pass either. Try another RPC. It
only applies to EVM-anchored organisations (a stub-anchored export has no
on-chain transaction to check).


What this proves
----------------

The verifier re-implements the hash-chain recipe from scratch - it imports
nothing from Foxy - and recomputes your entire ledger from genesis, reporting
the first tampered row (if any).

Each row declares its own chain_version, and every version is frozen forever:
what a version hashes, and how, never changes once rows exist under it, so an
export you downloaded years ago still verifies with this script. Version 1
hashes a pipe-delimited string; version 2 onward hashes canonical JSON of the
event:

  Hn = SHA256( "org_id|prompt_hash|response_hash|token_count|policy_tag|seq"
               [+ "|agent=<agent>"]  +  Hn-1 )              # version 1
  Hn = SHA256( canonical_json(event)  +  Hn-1 )             # version 2+
  H0 = "0" x 64   (genesis)

The |agent=<agent> segment is appended only when the row has an agent, so rows
logged before agent attribution hash identically. Version 2 added the capture
fields (event_id, client ids, event_type, metadata, pii_signals, occurred_at),
version 3 bound chain_version itself, and version 4 bound verdict_hash. Version
5 adds nothing: it hashes occurred_at as the UTC INSTANT it names rather than as
the text it arrived in, because PostgreSQL renders a timestamp in the reading
session's own timezone and an untouched export could otherwise be reported as
tampered for no reason but the reader's clock. Rows written at versions 1-4 are
unchanged and still hash their timestamp text verbatim.

If Foxy - or anyone with database access - altered a historical interaction, the
recomputed chain hash for that row no longer matches the stored one, and every
row after it breaks too (avalanche effect). Only the SHA-256 hashes of your
prompts and responses are ever stored - never the raw text.

WHICH VERDICT VERSION 4 BINDS. local_verdict is the deterministic verdict decided
by policy rules on the row's metadata at the moment it was recorded; that is what
verdict_hash covers, and editing it afterwards breaks the chain. gemini_verdict
is the row's later, asynchronous grade - not bound, and it cannot be, because the
chain hash is fixed when the row is written and grading happens afterwards. The
chain covers what the system DECIDED; the later grade sits beside it, labelled,
and this script does not check it.

WHO GRADED EACH ROW - read graded_by, do not assume. gemini_verdict is named for
the first provider this product shipped with; it is NOT evidence that a model
produced it, and a row it holds may have been graded with no model involved at
all. Every verdict says which:

  graded_by = "ai"                a model answered, and judge_provider /
                                  judge_model name it. Where reason starts
                                  metadata_rules_override: the model answered
                                  clean on an event whose own metadata matched
                                  a deterministic rule, and the rule outranked
                                  it; the row is still a model-graded row
  graded_by = "rules"             the deterministic metadata engine graded this
                                  row and no model's answer was used. When that
                                  is because a judge could not be reached,
                                  evaluator_unavailable_reason says why; when a
                                  judge answered incoherently and the engine's
                                  breach overruled the refused answer, reason
                                  starts metadata_rules_override: and names
                                  the quarantine, and judge_provider names the
                                  model that was called. Since 2026-09-21 a
                                  rules row may also carry fail_closed = true:
                                  the deployment's JUDGE_FAIL_CLOSED switch was
                                  on, so a rules-clean grade was lifted to
                                  decision human_review for a person to look
                                  at (rules = [], risk_score 0, policy_breach
                                  false: no rule fired), reason starts
                                  fail_closed:, and evaluator_unavailable_reason
                                  still says why no model ran
  graded_by = "host_enforcement"  the row is a prompt your own host blocked or
                                  redacted before it left. Nothing was sent, so
                                  there was no model response to grade
  graded_by = "none"              nothing graded this row - either no evaluator
                                  ran, or one answered and its answer was refused
                                  as self-contradictory
  absent                          the row predates this field. It records no
                                  claim about who graded it, and nothing has been
                                  written in after the fact to invent one

On local_verdict this field is inside what verdict_hash binds, so an authorship
claim on a chain_version 4 row cannot be edited without this script noticing.

  Check                       When                        Proves
  --------------------------  --------------------------  ------------------------
  Chain integrity             always                      no historical row was
                                                          altered (pure recompute)
  Verdict binding             chain_version 4 or later    the row's local verdict
                                                          is the one recorded
  Anchor, offline             if a receipt is present     the export's chain
                                                          matches the anchored
                                                          root Foxy recorded
  Anchor, on-chain (--anchor) opt-in                      that root was anchored
                                                          on the public chain by
                                                          a pinned wallet, from
                                                          the pinned contract -
                                                          independent of the
                                                          export, and of Foxy
                                                          once the program is
                                                          trusted (read it, or
                                                          check its sha256)
"""


def _vendored(path: Path) -> bytes:
    """Read a vendored file, or refuse the whole bundle.

    Same posture for the licence as for the verifier: absent or blank is fatal,
    because both failures are silent from the recipient's side.
    """
    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise VerifierUnavailable(str(exc)) from exc
    if not blob.strip():
        raise VerifierUnavailable(f"{path} is empty")
    return blob


def build(logs_json: bytes) -> bytes:
    """Return the ZIP bytes for `logs_json` (the format=json body, verbatim).

    Raises VerifierUnavailable if the vendored verifier or licence is missing
    or empty.
    """
    verifier = _vendored(VERIFIER_PATH)
    licence = _vendored(LICENCE_PATH)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(LOGS_MEMBER, logs_json)
        z.writestr(VERIFIER_MEMBER, verifier)
        z.writestr(INSTRUCTIONS_MEMBER, VERIFY_TXT.encode("utf-8"))
        z.writestr(LICENCE_MEMBER, licence)
    return buf.getvalue()
