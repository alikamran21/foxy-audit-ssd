"""L63 · the evidence pack (foxy-extras `plans/features-2027/f5-live-proof.md`, section 10.4, 3 and Amendment 13, 2 and 9).

One zip a workspace admin hands to an auditor, for the sealed days asked for (up to the 400 kept):

    foxy-evidence-pack-<from>-<to>.zip
    |- manifest.json            the format, the workspace, the period, when it was made, the counts, what is sealed
    |- results.json             the workspace's results of those days, as `GET /v1/proof` shows each
    |- platform_results.json    the platform's results of those days
    |- deletion_receipts.json   the receipts, each with its `receipt_hash`
    |- staff_access.json        the listed staff actions as the Proof page shows each, with the sealed seq, action,
    |                           time and staff-chain hash, and the leaf over them
    |- digests.json             each day's digest, roots, counts, `made_at` and publication (never its detail), and
    |                           the digest of the day before the period, the starting point
    |- record_speed.json        computed when downloaded, not sealed, and it says so
    |- foxy_verify.py           the bundled verifier, byte for byte; its pack mode checks all of the above
    |- VERIFY.txt               how to run it
    `- LICENSE.txt              the verifier's terms (they cover the pack: the owner's D13.3)

Built in the request and streamed a list at a time into the zip (`yield_per`, one day's rows sorted at a time), so a
full 400 days (about 86,400 results, 8 MB zipped) stays near 125 MB of memory on the PC (Step 0's measurement). A
list past its retention (`proof_digest.past_retention`, at `now`) carries none of its items: its sealed root stands,
and the verifier says how many such lists there are. No file is kept (`ExportJob`). Content-blind: results' evidence
holds numbers, receipts kinds and counts, staff access no person.
"""

from __future__ import annotations

import io
import json
import zipfile
from datetime import date, datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from . import proof, proof_digest as pd
from .export_bundle import LICENCE_MEMBER, LICENCE_PATH, VERIFIER_MEMBER, VERIFIER_PATH, _vendored
from .models import ProofDigest

PACK_FORMAT = "foxy.evidence_pack.v1"
#: The sealed days a download covers when none are asked for, and the most it may cover.
DAYS_DEFAULT = 30
DAYS_MAX = 400
FILENAME = "foxy-evidence-pack-{first}-{last}.zip"
FILENAME_EXAMPLE = "foxy-evidence-pack-FROM-TO.zip"
INSTRUCTIONS_MEMBER = "VERIFY.txt"
#: Read in chunks of this many rows (a server-side cursor), so the request holds one chunk and one day at a time.
CHUNK = 2000

SEALED = ["results", "platform", "receipts", "staff", "digests"]
NOT_SEALED = ["record_speed", "staff_who_and_role", "workspace_name", "made_at"]
NOTES = {
    "results": "results.json: each result's evidence_hash recomputes from its fields and the workspace's id; each "
               "day's list of hashes, in order of time, check and hash, gives the day's results root.",
    "platform": "platform_results.json: the same for the platform's results, with no workspace.",
    "receipts": "deletion_receipts.json: each receipt_hash is the SHA-256 of the canonical JSON of its kind, day, "
                "removed, period_days, cutoff and purged_at.",
    "staff": "staff_access.json: each leaf is the SHA-256 of the canonical JSON of seq, action, at and "
             "staff_chain_hash. Who and their role are shown, not sealed: they are worked out from Foxy's staff "
             "records, which change.",
    "digests": "digests.json: each digest is the SHA-256 of the canonical JSON of the format, the workspace, the day, "
               "the previous day's digest and the four roots and counts. The newest published digest seals every "
               "earlier one through prev.",
    "retention": "A list whose day began longer ago than its retention (results, platform and receipts 400 days, staff "
                 "365) is checked by its sealed root: the pack carries none of its items.",
    "record_speed": "record_speed.json is computed when the pack is downloaded and is not sealed.",
}

VERIFY_TXT = """\
Foxy Audit - verify this evidence pack yourself
===============================================

This archive is an evidence pack: Live proof's results for the days named in
manifest.json, with their evidence and hashes, the deletion receipts, the Foxy
staff access shown to this workspace, record speed, each day's sealed digest,
and the verifier that checks them. Checking it needs no Foxy account and no
network.

Run the copy of the verifier inside this pack: an older copy (from an export
made before evidence packs existed) answers a pack with an error, not a verdict.
Python 3.9 or later, standard library only:

  python foxy_verify.py foxy-evidence-pack-FROM-TO.zip

(use the pack's own file name). Exit 0: every result's and receipt's hash,
every list's root and every day's digest recomputed, and the days are whole and
linked from the starting point. Exit 1: something did not, and the first such
day is named. Exit 2: nothing was verified (the file is not an evidence pack).
A list whose day began longer ago than its retention (400 days; staff actions
365) is checked by its sealed root, and the verifier says how many.

To also check that the newest published digest is on the public chain (needs
`pip install web3` and an RPC address of your choosing):

  python foxy_verify.py foxy-evidence-pack-FROM-TO.zip --anchor --rpc https://1rpc.io/sepolia

Exit 4: the on-chain check could not be made (no RPC, no web3, or no published
digest in the pack). Days after the newest publication are reported, not
failed: they are sealed in the chain of digests and wait for the next one.

Sealed: the results, the platform's results, the receipts, each staff action's
seq, action, time and staff-chain hash, and the digests. Not sealed: record
speed (computed when downloaded), who did a staff action and their role, and
the workspace's name.

Trust the verifier by reading it (one file, standard library only), or by
comparing its sha256 with a value Foxy gives you separately:

  python -c "import hashlib;print(hashlib.sha256(open('foxy_verify.py','rb').read()).hexdigest())"

The terms you may use the verifier under are in LICENSE.txt; they cover an
evidence pack as they cover a log export.
"""


def sealed_range(db: Session, org_id) -> tuple[date, date] | None:
    """The workspace's first and newest sealed day, or None before its first digest."""
    first, last = db.execute(text("SELECT min(day), max(day) FROM proof_digests WHERE org_id = :o"),
                             {"o": org_id}).one()
    return None if first is None else (first, last)


def _publication(row: ProofDigest) -> dict | None:
    """A digest's publication as the pack shows it: never its detail (Amendment 13, 9)."""
    if row.published_status is None:
        return None
    return {"digest": row.digest, "chain": row.published_chain, "contract": row.published_contract,
            "tx_hash": row.published_tx, "block_number": row.published_block, "status": row.published_status,
            "attempted_at": proof.shown_time(row.published_attempted_at),
            "confirmed_at": proof.shown_time(row.published_confirmed_at)}


def _dump(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class _ListWriter:
    """A JSON array written into one zip member an item at a time."""

    def __init__(self, z: zipfile.ZipFile, name: str):
        self.f, self.n = z.open(name, "w"), 0
        self.f.write(b"[")

    def add(self, item) -> None:
        self.f.write((b"," if self.n else b"") + _dump(item))
        self.n += 1

    def close(self) -> None:
        self.f.write(b"]")
        self.f.close()


def _results(db, z, name, table, org_id, first, last, now, workspace):
    """One results list, streamed a day at a time, each day sorted in Live proof's order, days past retention left
    out. Returns the count written."""
    who = "org_id = :o AND " if workspace else ""
    params = {"lo": pd.day_start(first), "hi": pd.day_start(last) + timedelta(days=1)}
    if workspace:
        params["o"] = org_id
    rows = db.execute(text(f"SELECT check_name, result, ran_at, period_start, period_end, evidence, evidence_hash "
                           f"FROM {table} WHERE {who}ran_at >= :lo AND ran_at < :hi ORDER BY ran_at")
                      .execution_options(yield_per=CHUNK), params)
    out, day, batch = _ListWriter(z, name), None, []
    list_name = "results" if workspace else "platform"

    def flush():
        if batch and not pd.past_retention(list_name, day, now):
            for item in sorted(batch, key=lambda i: (i["ran_at"], i["check"], i["evidence_hash"])):
                out.add(item)

    for r in rows:
        item = {"check": r.check_name, "result": r.result, "ran_at": proof.shown_time(r.ran_at),
                "period_start": proof.shown_time(r.period_start), "period_end": proof.shown_time(r.period_end),
                "evidence": r.evidence, "evidence_hash": r.evidence_hash}
        d = date.fromisoformat(item["ran_at"][:10])
        if d != day:
            flush()
            day, batch = d, []
        batch.append(item)
    flush()
    out.close()
    return out.n


def build(db: Session, org_id, *, name: str | None, first: date, last: date, now: datetime,
          requested: tuple = (None, None), speed: dict | None = None) -> bytes:
    """The pack of the sealed days `first` to `last` as zip bytes. `speed` is record speed for the period, computed
    by the caller (the route), or None (check 16, which verifies only what is sealed)."""
    from .staff_access import LISTED, _role_books, role_at
    now = proof._second(now)
    verifier, licence = _vendored(VERIFIER_PATH), _vendored(LICENCE_PATH)
    lo, hi = pd.day_start(first), pd.day_start(last) + timedelta(days=1)
    buf = io.BytesIO()
    counts = {"days": 0}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        counts["results"] = _results(db, z, "results.json", "proof_checks", org_id, first, last, now, True)
        counts["platform"] = _results(db, z, "platform_results.json", "platform_proof_checks", org_id, first, last,
                                      now, False)

        receipts = []
        for r in db.execute(text("SELECT kind, day, removed, period_days, cutoff, purged_at FROM deletion_receipts "
                                 "WHERE org_id = :o AND day >= :f AND day <= :l"), {"o": org_id, "f": first, "l": last}):
            if pd.past_retention("receipts", r.day, now):
                continue
            f = pd.receipt_fields(kind=r.kind, day=r.day, removed=r.removed, period_days=r.period_days,
                                  cutoff=r.cutoff, purged_at=r.purged_at)
            receipts.append(dict(f, receipt_hash=pd.receipt_hash(f)))
        receipts.sort(key=lambda i: (i["day"], i["purged_at"], i["kind"], i["receipt_hash"]))
        z.writestr("deletion_receipts.json", _dump(receipts))
        counts["receipts"] = len(receipts)

        rows = [r for r in db.execute(text(
            "SELECT seq, action, created_at, chain_hash, staff_user_id FROM admin_actions WHERE target_org_id = :o "
            "AND action = ANY(:listed) AND created_at >= :lo AND created_at < :hi"),
            {"o": org_id, "listed": list(LISTED), "lo": lo, "hi": hi})
            if not pd.past_retention("staff", date.fromisoformat(proof.shown_time(r.created_at)[:10]), now)]
        books = _role_books(db, (r.staff_user_id for r in rows))
        staff = []
        for r in rows:
            at, role = proof.shown_time(r.created_at), role_at(books, r.staff_user_id, r.created_at)
            what, target = LISTED[r.action]
            staff.append({"who": f"Foxy staff ({role})" if role else "Foxy staff", "role": role, "action": r.action,
                          "what": what, "target": target, "at": at, "seq": r.seq, "staff_chain_hash": r.chain_hash,
                          "leaf": pd.staff_leaf(seq=r.seq, action=r.action, at=at, staff_chain_hash=r.chain_hash)})
        staff.sort(key=lambda i: (i["at"], i["action"], i["leaf"]))
        z.writestr("staff_access.json", _dump(staff))
        counts["staff"] = len(staff)

        start = db.execute(select(ProofDigest).where(ProofDigest.org_id == org_id,
                                                     ProofDigest.day == first - timedelta(days=1))).scalar_one_or_none()
        days, by_root = [], 0
        for row in db.execute(select(ProofDigest).where(ProofDigest.org_id == org_id, ProofDigest.day >= first,
                                                        ProofDigest.day <= last).order_by(ProofDigest.day)).scalars():
            roots, cnt = pd.stored_roots(row)
            past = [k for k in pd.LISTS if pd.past_retention(k, row.day, now)]
            by_root += len(past)
            days.append({"day": row.day.isoformat(), "prev": row.prev, "digest": row.digest, "roots": roots,
                         "counts": cnt, "made_at": proof.shown_time(row.made_at), "checked_by_root": past,
                         "publication": _publication(row)})
        z.writestr("digests.json", _dump({"starting_point": None if start is None else
                                          {"day": start.day.isoformat(), "digest": start.digest}, "days": days}))
        counts["days"] = len(days)

        if speed is not None:
            z.writestr("record_speed.json", _dump(dict(speed, sealed=False, note=NOTES["record_speed"])))
        manifest = {"format": PACK_FORMAT, "workspace": {"id": str(org_id), "name": name},
                    "period": {"from": first.isoformat(), "to": last.isoformat(),
                               "requested_from": requested[0], "requested_to": requested[1]},
                    "made_at": proof.shown_time(now), "counts": counts, "lists_by_root": by_root,
                    "retention_days": dict(pd.RETENTION_DAYS), "sealed": SEALED, "not_sealed": NOT_SEALED,
                    "notes": NOTES}
        z.writestr("manifest.json", _dump(manifest))
        z.writestr(VERIFIER_MEMBER, verifier)
        z.writestr(INSTRUCTIONS_MEMBER, VERIFY_TXT.encode("ascii"))
        z.writestr(LICENCE_MEMBER, licence)
    return buf.getvalue()
