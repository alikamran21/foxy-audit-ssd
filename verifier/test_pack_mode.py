"""L63 · the verifier's pack mode (f5-live-proof.md, section 10.4, 4 and Amendment 13, 7).

`foxy_verify.py PACK.zip` is told from an export by the zip's `manifest.json` (`foxy.evidence_pack.v1`). Every
result's and receipt's hash and every staff item's leaf recomputes from its fields; each list's root recomputes from
its items unless the list is past its retention (its day's start older than its period at the earlier of the pack's
`made_at` and the verifier's own clock, rework 1: results, platform and receipts 400 days, staff 365), when the pack
carries none of its items and the sealed root
stands; each day's digest recomputes from its roots, counts and `prev`; the days are whole and linked from the
starting point. Offline, each publication names its day's digest; with `--anchor`, the newest confirmed publication's
transaction is an `Anchored` event from the pinned contract and wallets, with that digest as its root.

Exit codes as for an export: 0 verified, 1 something was wrong (the first day named), 2 nothing was verified (not a
pack, or a pack with other files or a known-event sidecar), 4 `--anchor` could not be established. Days after the
newest publication, and lists checked by their root, are reported, never failed.

The packs here are built with plain `json` and `hashlib`, not with the verifier's own functions."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import foxy_verify as fv  # noqa: E402
from test_anchor_onchain import PIN_CONTRACT, PIN_SUBMITTER, _FakeWeb3Module, _receipt  # noqa: E402

WS = "6c63aa00-0000-4000-8000-000000000063"
TX = "0x" + "ee" * 32


def _cj(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _h(o):
    return hashlib.sha256(_cj(o).encode("utf-8")).hexdigest()


def _z(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _result(check, ran_at, workspace, n):
    doc = {"check": check, "workspace": workspace, "result": "pass", "ran_at": _z(ran_at), "period_start": None,
           "period_end": None, "evidence": {"n": n, "label": "".join(map(chr, (0xFC, 0x6E)))}}
    item = {k: v for k, v in doc.items() if k != "workspace"}
    item["evidence_hash"] = _h(doc)
    return item


def _receipt_item(day, kind, removed, at):
    f = {"kind": kind, "day": day.isoformat(), "removed": removed, "period_days": 30,
         "cutoff": _z(at - timedelta(days=30)), "purged_at": _z(at)}
    return dict(f, receipt_hash=_h(f))


def _staff_item(seq, action, at, chain):
    leaf = _h({"seq": seq, "action": action, "at": _z(at), "staff_chain_hash": chain})
    return {"who": "Foxy staff (operator)", "role": "operator", "action": action, "what": "Set the workspace's plan",
            "target": "workspace", "at": _z(at), "seq": seq, "staff_chain_hash": chain, "leaf": leaf}


def _key(item, t):
    return (item[t], item.get("check") or item.get("kind") or item.get("action"),
            item.get("evidence_hash") or item.get("receipt_hash") or item.get("leaf"))


def make_pack(days=3, *, first=date(2026, 11, 10), made_at=None, published=("last",), staff_on=(0,),
              receipts_on=(1,), starting_point=None, mutate=None, retention_items=False):
    """A whole pack of `days` days from `first`, each with two results, one platform result, and on some days a
    receipt or a staff action. `published`: which days carry a confirmed publication ("last", or indexes)."""
    made_at = made_at or datetime(first.year, first.month, first.day, 3, tzinfo=timezone.utc) + timedelta(days=days + 1)
    results, platform, receipts, staff, digests = [], [], [], [], []
    prev = starting_point["digest"] if starting_point else None
    for i in range(days):
        d = first + timedelta(days=i)
        start = datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
        lists = {"results": [], "platform": [], "receipts": [], "staff": []}
        day_results = [_result("chain", start + timedelta(hours=5), WS, i), _result("anchor", start + timedelta(hours=5), WS, i)]
        day_platform = [_result("retention", start + timedelta(hours=5), None, i)]
        day_receipts = [_receipt_item(d, "login_events", 3 + i, start + timedelta(hours=23))] if i in receipts_on else []
        day_staff = [_staff_item(10 + i, "org.plan.set", start + timedelta(hours=14), f"{i:02d}" * 32)] \
            if i in staff_on else []
        for name, items, t, leaf in (("results", day_results, "ran_at", "evidence_hash"),
                                     ("platform", day_platform, "ran_at", "evidence_hash"),
                                     ("receipts", day_receipts, "purged_at", "receipt_hash"),
                                     ("staff", day_staff, "at", "leaf")):
            items.sort(key=lambda it: _key(it, t))
            lists[name] = [it[leaf] for it in items]
        results += day_results
        platform += day_platform
        receipts += day_receipts
        staff += day_staff
        roots = {k: _h(v) for k, v in lists.items()}
        counts = {k: len(v) for k, v in lists.items()}
        digest = _h({"format": "foxy.proof_digest.v1", "workspace": WS, "day": d.isoformat(), "prev": prev,
                     "roots": roots, "counts": counts})
        pub = None
        if (published == ("last",) and i == days - 1) or (published != ("last",) and i in published):
            pub = {"digest": digest, "chain": "sepolia", "contract": PIN_CONTRACT, "tx_hash": TX,
                   "block_number": 7, "status": "confirmed", "attempted_at": _z(start + timedelta(days=1, hours=2)),
                   "confirmed_at": _z(start + timedelta(days=1, hours=2))}
        digests.append({"day": d.isoformat(), "prev": prev, "digest": digest, "roots": roots, "counts": counts,
                        "made_at": _z(start + timedelta(days=1, hours=1)), "publication": pub})
        prev = digest
    last = first + timedelta(days=days - 1)
    manifest = {"format": "foxy.evidence_pack.v1", "workspace": {"id": WS, "name": "Measure"},
                "period": {"from": first.isoformat(), "to": last.isoformat()}, "made_at": _z(made_at),
                "counts": {"days": days, "results": len(results), "platform": len(platform),
                           "receipts": len(receipts), "staff": len(staff)}}
    members = {"manifest.json": manifest, "results.json": results, "platform_results.json": platform,
               "deletion_receipts.json": receipts, "staff_access.json": staff,
               "digests.json": {"starting_point": starting_point, "days": digests},
               "record_speed.json": {"sealed": False, "items": []}}
    if mutate:
        mutate(members)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, value in members.items():
            z.writestr(name, json.dumps(value, ensure_ascii=False))
        z.writestr("foxy_verify.py", "# the copy inside\n")
    return buf.getvalue()


def _run(tmp_path, data, *extra, name="foxy-evidence-pack.zip"):
    path = tmp_path / name
    path.write_bytes(data)
    out = io.StringIO()
    old = sys.stdout
    sys.stdout = out
    try:
        code = fv.main([str(path), "--json", *extra])
    finally:
        sys.stdout = old
    return code, json.loads(out.getvalue())


def test_a_whole_pack_verifies(tmp_path):
    code, out = _run(tmp_path, make_pack(5))
    assert code == 0 and out["exit_code"] == 0, out
    p = out["pack"]
    assert p["ok"] is True and p["days"] == 5 and p["first_day"] == "2026-11-10" and p["last_day"] == "2026-11-14", p
    assert p["newest_published_day"] == "2026-11-14" and p["days_after_newest_publication"] == 0, p
    assert p["lists_by_root"] == 0 and p["first_failed_day"] is None, p


def test_the_human_verdict_names_the_days_and_the_publication(tmp_path, capsys):
    path = tmp_path / "p.zip"
    path.write_bytes(make_pack(3))
    assert fv.main([str(path)]) == 0
    text = capsys.readouterr().out
    assert "[OK]" in text and "evidence pack" in text and "2026-11-10" in text and "2026-11-12" in text, text


@pytest.mark.parametrize("what, day", [
    ("evidence", "2026-11-11"), ("receipt", "2026-11-11"), ("staff", "2026-11-10"), ("dropped_result", "2026-11-12"),
    ("root", "2026-11-11"), ("digest", "2026-11-11"), ("prev", "2026-11-12"), ("count", "2026-11-12"),
])
def test_a_changed_or_dropped_item_or_digest_fails_naming_the_first_day(tmp_path, what, day):
    def mutate(m):
        days = m["digests.json"]["days"]
        if what == "evidence":
            next(r for r in m["results.json"] if r["ran_at"].startswith("2026-11-11"))["evidence"]["n"] = 99
        elif what == "receipt":
            m["deletion_receipts.json"][0]["removed"] += 1
        elif what == "staff":
            m["staff_access.json"][0]["action"] = "org.suspend"
        elif what == "dropped_result":
            m["results.json"].remove(next(r for r in m["results.json"] if r["ran_at"].startswith("2026-11-12")))
        elif what == "root":
            days[1]["roots"]["platform"] = "0" * 64
        elif what == "digest":
            days[1]["digest"] = "0" * 64
        elif what == "prev":
            days[2]["prev"] = "1" * 64
        elif what == "count":
            days[2]["counts"]["results"] = 3
    code, out = _run(tmp_path, make_pack(3, mutate=mutate))
    assert code == 1 and out["pack"]["ok"] is False, out
    assert out["pack"]["first_failed_day"] == day, out["pack"]


def test_a_hole_in_the_days_or_a_day_outside_the_period_fails(tmp_path):
    def hole(m):
        del m["digests.json"]["days"][1]
    code, out = _run(tmp_path, make_pack(3, mutate=hole))
    assert code == 1 and "2026-11-11" in out["pack"]["detail"], out["pack"]

    def outside(m):
        m["manifest.json"]["period"]["to"] = "2026-11-13"
    code, out = _run(tmp_path, make_pack(3, mutate=outside))
    assert code == 1, out


def test_the_first_day_links_to_the_starting_point(tmp_path):
    start = {"day": "2026-11-09", "digest": "ab" * 32}
    assert _run(tmp_path, make_pack(2, starting_point=start))[0] == 0

    def wrong(m):
        m["digests.json"]["starting_point"]["digest"] = "cd" * 32
    code, out = _run(tmp_path, make_pack(2, starting_point=start, mutate=wrong))
    assert code == 1 and out["pack"]["first_failed_day"] == "2026-11-10", out["pack"]


def test_a_list_past_its_retention_stands_on_its_root_and_says_so(tmp_path, monkeypatch):
    """Staff at 365 days: a made_at 365 days and three hours after the first day's start puts that day's staff list
    (and no other list) past its retention; the pack carries none of its items and the sealed root stands."""
    first = date(2026, 11, 10)
    made = datetime(2027, 11, 10, 3, tzinfo=timezone.utc)
    monkeypatch.setattr(fv, "_clock", lambda: made + timedelta(hours=1), raising=False)   # verified after it was made

    def drop_old_staff(m):
        m["staff_access.json"] = [s for s in m["staff_access.json"] if not s["at"].startswith("2026-11-10")]
    code, out = _run(tmp_path, make_pack(3, first=first, made_at=made, mutate=drop_old_staff))
    assert code == 0, out
    assert out["pack"]["lists_by_root"] == 1, out["pack"]

    code, out = _run(tmp_path, make_pack(3, first=first, made_at=made))           # the item is still there
    assert code == 1 and out["pack"]["first_failed_day"] == "2026-11-10", out["pack"]


def _emptied_and_dated(years):
    """A true pack's manifest moved `years` ahead and its four item files emptied: what a pack edited to stand on its
    sealed roots alone looks like (`made_at` is not sealed)."""
    def mutate(m):
        made = datetime.fromisoformat(m["manifest.json"]["made_at"].replace("Z", "+00:00"))
        m["manifest.json"]["made_at"] = _z(made.replace(year=made.year + years))
        for name in ("results.json", "platform_results.json", "deletion_receipts.json", "staff_access.json"):
            m[name] = []
    return mutate


def test_a_pack_cannot_widen_its_own_retention(tmp_path, monkeypatch):
    """Rework 1, 1 (Amendment 15): retention is judged at the earlier of the pack's `made_at` and the verifier's own
    clock, so a `made_at` moved ten years ahead puts no list past its retention and the emptied files fail."""
    monkeypatch.setattr(fv, "_clock", lambda: datetime(2026, 11, 15, 3, tzinfo=timezone.utc), raising=False)
    code, out = _run(tmp_path, make_pack(3, mutate=_emptied_and_dated(10)))
    assert code == 1 and out["exit_code"] == 1, out
    p = out["pack"]
    assert p["ok"] is False and p["first_failed_day"] == "2026-11-10" and p["lists_by_root"] == 0, p
    assert p["made_at"].startswith("2036-"), p


def test_a_true_pack_verified_years_later_is_judged_at_its_made_at(tmp_path, monkeypatch):
    """Rework 1, 1: the verifier's clock two years on does not put a true pack's lists past retention; the earlier of
    the two is its `made_at`. A guard: it holds what `made_at` alone already gave."""
    monkeypatch.setattr(fv, "_clock", lambda: datetime(2028, 11, 15, 3, tzinfo=timezone.utc), raising=False)
    code, out = _run(tmp_path, make_pack(3))
    assert code == 0, out
    assert out["pack"]["lists_by_root"] == 0 and out["pack"]["made_at"] == "2026-11-14T03:00:00Z", out["pack"]


def test_days_after_the_newest_publication_are_reported_not_failed(tmp_path):
    code, out = _run(tmp_path, make_pack(4, published=(1,)))
    assert code == 0, out
    assert out["pack"]["newest_published_day"] == "2026-11-11" and out["pack"]["days_after_newest_publication"] == 2


def test_a_publication_must_name_its_days_digest(tmp_path):
    def wrong(m):
        m["digests.json"]["days"][-1]["publication"]["digest"] = "9" * 64
    code, out = _run(tmp_path, make_pack(2, mutate=wrong))
    assert code == 1 and out["pack"]["first_failed_day"] == "2026-11-11", out["pack"]


def test_a_float_in_the_evidence_is_a_mismatch_not_a_crash(tmp_path):
    def flt(m):
        m["results.json"][0]["evidence"]["n"] = 0.5
    code, out = _run(tmp_path, make_pack(2, mutate=flt))
    assert code == 1 and out["pack"]["first_failed_day"] == "2026-11-10", out["pack"]


def test_not_a_pack_is_refused_with_two(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("foxy-audit-logs.json", "{}")
    code, out = _run(tmp_path, buf.getvalue(), name="foxy-audit-export.zip")
    assert code == 2 and "foxy-audit-logs.json" in out["chain"]["detail"], out

    def wrong_format(m):
        m["manifest.json"]["format"] = "foxy.evidence_pack.v9"
    code, out = _run(tmp_path, make_pack(2, mutate=wrong_format))
    assert code == 2, out


def test_a_pack_is_verified_alone(tmp_path):
    pack = tmp_path / "p.zip"
    pack.write_bytes(make_pack(2))
    other = tmp_path / "e.json"
    other.write_text("{}", encoding="utf-8")
    side = tmp_path / "events.json"
    side.write_text("{}", encoding="utf-8")
    for argv in ([str(pack), str(other)], [str(pack), "--commitment-key", "k", "--events", str(side)]):
        out = io.StringIO()
        old, sys.stdout = sys.stdout, out
        try:
            code = fv.main(argv + ["--json"])
        finally:
            sys.stdout = old
        assert code == 2, argv
        assert "evidence pack is verified alone" in json.loads(out.getvalue())["chain"]["detail"], out.getvalue()


def test_anchor_without_an_rpc_is_four(tmp_path):
    code, out = _run(tmp_path, make_pack(2), "--anchor")
    assert code == 4 and out["anchor_onchain"]["ok"] is None, out


def test_anchor_without_a_publication_is_four(tmp_path):
    code, out = _run(tmp_path, make_pack(2, published=()), "--anchor", "--rpc", "http://rpc.invalid")
    assert code == 4, out


def _newest_digest(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return json.loads(z.read("digests.json"))["days"][-1]["digest"]


def test_anchor_confirms_the_newest_publication_on_chain(tmp_path, monkeypatch):
    data = make_pack(3)
    fake = _FakeWeb3Module(_receipt(root=_newest_digest(data)))
    monkeypatch.setitem(sys.modules, "web3", fake.module)
    code, out = _run(tmp_path, data, "--anchor", "--rpc", "http://rpc.invalid")
    assert code == 0 and out["anchor_onchain"]["ok"] is True, out
    assert TX in json.dumps(fake.calls), fake.calls


def test_anchor_refuses_a_transaction_that_anchors_another_root(tmp_path, monkeypatch):
    fake = _FakeWeb3Module(_receipt(root="ab" * 32))
    monkeypatch.setitem(sys.modules, "web3", fake.module)
    code, out = _run(tmp_path, make_pack(3), "--anchor", "--rpc", "http://rpc.invalid")
    assert code == 1 and out["anchor_onchain"]["ok"] is False, out


def test_an_export_still_verifies_as_before(tmp_path):
    from test_verify import _SPECS, _make_export
    path = tmp_path / "export.json"
    path.write_text(json.dumps(_make_export(_SPECS)), encoding="utf-8")
    assert fv.main([str(path)]) == 0


def test_the_refusal_names_the_pack_among_the_verifiable_artefacts():
    assert "evidence pack" in fv.VERIFIABLE_ARTEFACTS and "/v1/proof/evidence-pack" in fv.VERIFIABLE_ARTEFACTS


def test_the_licence_covers_the_pack():
    """The owner's D13.3: the grant reads "a Foxy Audit log export or evidence pack"; nothing else in it changes, and
    the vendored copy is the same text."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for path in (root / "verifier" / "LICENSE", root / "backend" / "app" / "bundled" / "LICENSE.txt"):
        text = path.read_text(encoding="utf-8")
        assert "If you hold a Foxy Audit log export or evidence pack -- whether you are" in text, path
        assert text.isascii() and "DRAFT" in text.upper(), path
