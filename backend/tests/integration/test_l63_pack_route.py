"""L63 · `GET /v1/proof/evidence-pack` (f5-live-proof.md, section 10.4, 3 and Amendment 13, 2, 6, 7 and 9).

A workspace admin's download: a zip of the sealed days asked for (by default the last 30; at most 400), built in the
request and streamed into the zip a list at a time. It holds `manifest.json`, the workspace's and the platform's
results, the deletion receipts, the staff access (shown fields plus the sealed seq, action, time and staff-chain hash),
the day digests from the starting point with each publication (never its `detail`), record speed (computed when
downloaded, not sealed), and the verifier with `VERIFY.txt` and `LICENSE.txt`. Two a minute per address; a member gets
403, the SDK key nothing; a locked workspace's admin still gets it (`/v1/proof` is GET-exempt). After a pack is built
the route records it in export history (`evidence_pack`, with the period) and in the account's actions.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import zipfile
from datetime import timedelta
from pathlib import Path

from sqlalchemy import text

from app.db import engine
from tests.integration.l54_helpers import seed_chain
from tests.integration.l63_helpers import add_receipt, add_result, add_staff_action, at, digests, make, today

BACKEND = Path(__file__).resolve().parents[2]
MEMBERS = {"manifest.json", "results.json", "platform_results.json", "deletion_receipts.json", "staff_access.json",
           "digests.json", "record_speed.json", "foxy_verify.py", "VERIFY.txt", "LICENSE.txt"}


def _sealed(org, days=3):
    d0 = today() - timedelta(days=days)
    for i in range(days):
        add_result(org["org_id"], "chain", at(d0 + timedelta(days=i)))
        add_result(None, "retention", at(d0 + timedelta(days=i), 6))
    make(at(today(), 1, 30))
    return d0


def _admin(login, org):
    return login(org["admin_email"], org["admin_password"], with_step_up=False)


def _zip(r):
    z = zipfile.ZipFile(io.BytesIO(r.content))
    return z, {n: z.read(n) for n in z.namelist()}


def test_an_admin_downloads_the_last_thirty_sealed_days(make_org, login):
    org = make_org(access="demo")
    d0 = _sealed(org, 33)
    r = _admin(login, org).get("/v1/proof/evidence-pack")
    assert r.status_code == 200, r.text
    first, last = today() - timedelta(days=30), today() - timedelta(days=1)
    assert r.headers["content-type"] == "application/zip"
    assert r.headers["content-disposition"] == \
        f'attachment; filename="foxy-evidence-pack-{first.isoformat()}-{last.isoformat()}.zip"'
    assert r.headers["cache-control"] == "no-store"
    z, files = _zip(r)
    assert set(files) == MEMBERS, set(files)
    m = json.loads(files["manifest.json"])
    assert m["format"] == "foxy.evidence_pack.v1" and m["workspace"]["id"] == org["org_id"], m
    assert m["period"] == {"from": first.isoformat(), "to": last.isoformat(), "requested_from": None,
                           "requested_to": None}, m["period"]
    assert m["counts"]["days"] == 30 and m["counts"]["results"] == 30 and m["counts"]["platform"] == 30, m
    assert "record_speed" in m["not_sealed"] and "results" in m["sealed"], m
    dg = json.loads(files["digests.json"])
    assert dg["starting_point"] == {"day": (first - timedelta(days=1)).isoformat(),
                                    "digest": digests(org["org_id"])[2]["digest"]}, dg["starting_point"]
    assert [d["day"] for d in dg["days"]][0] == first.isoformat() and len(dg["days"]) == 30
    assert json.loads(files["record_speed.json"])["sealed"] is False
    assert d0 < first
    assert files["foxy_verify.py"] == (BACKEND / "app" / "bundled" / "foxy_verify.py").read_bytes()
    assert files["LICENSE.txt"] == (BACKEND / "app" / "bundled" / "LICENSE.txt").read_bytes()


def test_the_bundled_verifier_verifies_the_download(make_org, login, make_staff, tmp_path):
    org = make_org(access="demo")
    d0 = _sealed(org, 4)
    staff = make_staff()
    add_staff_action(staff["id"], org["org_id"], "org.plan.set", at(d0 + timedelta(days=1), 14))
    add_receipt(org["org_id"], "login_events", at(d0 + timedelta(days=2), 23, 50))
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM proof_digests WHERE org_id = :o"), {"o": org["org_id"]})
    make(at(today(), 1, 30))
    r = _admin(login, org).get("/v1/proof/evidence-pack", params={"from": d0.isoformat()})
    pack = tmp_path / "pack.zip"
    pack.write_bytes(r.content)
    out = subprocess.run([sys.executable, "-I", str(BACKEND / "app" / "bundled" / "foxy_verify.py"), str(pack),
                          "--json"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    result = json.loads(out.stdout)["pack"]
    assert result["days"] == 4 and result["ok"] is True, result
    _z, files = _zip(r)
    (item,) = json.loads(files["staff_access.json"])
    assert set(item) == {"who", "role", "action", "what", "target", "at", "seq", "staff_chain_hash", "leaf"}, item
    assert item["who"].startswith("Foxy staff") and "@" not in json.dumps(item), item


def test_from_and_to_are_held_to_the_sealed_days_and_four_hundred(make_org, login):
    org = make_org(access="demo")
    d0 = _sealed(org, 5)
    c = _admin(login, org)
    r = c.get("/v1/proof/evidence-pack", params={"from": (d0 - timedelta(days=10)).isoformat(),
                                                 "to": (today() + timedelta(days=3)).isoformat()})
    assert r.status_code == 200, r.text
    m = json.loads(_zip(r)[1]["manifest.json"])
    assert m["period"]["from"] == d0.isoformat() and m["period"]["to"] == (today() - timedelta(days=1)).isoformat()
    assert m["period"]["requested_from"] == (d0 - timedelta(days=10)).isoformat(), m["period"]
    from app.routers import logs as _logs
    _logs.limiter.reset()
    for params in ({"from": "2026-13-01"}, {"from": d0.isoformat(), "to": (d0 - timedelta(days=1)).isoformat()},
                   {"from": (today() - timedelta(days=401)).isoformat(), "to": today().isoformat()}):
        _logs.limiter.reset()
        assert c.get("/v1/proof/evidence-pack", params=params).status_code == 422, params
    _logs.limiter.reset()
    r = c.get("/v1/proof/evidence-pack", params={"to": (d0 - timedelta(days=3)).isoformat()})
    assert r.status_code == 422 and d0.isoformat() in r.text, r.text


def test_nothing_sealed_yet_is_a_404_and_records_no_export(make_org, login):
    org = make_org(access="demo")
    r = _admin(login, org).get("/v1/proof/evidence-pack")
    assert r.status_code == 404 and "sealed" in r.json()["detail"], r.text
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM export_jobs WHERE org_id = :o"),
                            {"o": org["org_id"]}).scalar() == 0


def test_the_route_records_the_export_after_building(make_org, login):
    org = make_org(access="demo")
    d0 = _sealed(org, 2)
    c = _admin(login, org)
    assert c.get("/v1/proof/evidence-pack").status_code == 200
    with engine.connect() as conn:
        job = conn.execute(text("SELECT type, params, requested_by FROM export_jobs WHERE org_id = :o"),
                           {"o": org["org_id"]}).one()
        action = conn.execute(text("SELECT action, target FROM account_actions WHERE org_id = :o "
                                   "AND action = 'export.create'"), {"o": org["org_id"]}).one()
    assert job.type == "evidence_pack" and job.requested_by == org["admin_email"], job
    # Rework 1, 2 (Amendment 15): the period under the keys every export uses, so the history shows it, not "all time"
    period = {"date_from": d0.isoformat(), "date_to": (today() - timedelta(days=1)).isoformat()}
    assert job.params == period, job.params
    assert tuple(action) == ("export.create", "evidence_pack")
    listed = c.get("/v1/exports").json()["items"][0]
    assert listed["type"] == "evidence_pack" and listed["params"] == period, listed
    assert c.post("/v1/exports", json={"type": "evidence_pack"}).status_code == 422, "only the route records one"


def test_a_member_and_the_sdk_key_get_nothing_and_a_locked_admin_still_does(make_org, login, add_user, client):
    org = make_org(access="demo")
    _sealed(org, 2)
    add_user(org["org_id"], "member@test.dev", "pass12345678")
    assert login("member@test.dev", "pass12345678", with_step_up=False).get(
        "/v1/proof/evidence-pack").status_code == 403
    assert client.get("/v1/proof/evidence-pack", headers=org["auth"]).status_code == 401
    locked = make_org()
    _sealed(locked, 2)
    assert _admin(login, locked).get("/v1/proof/evidence-pack").status_code == 200


def test_two_a_minute(make_org, login):
    org = make_org(access="demo")
    _sealed(org, 1)
    c = _admin(login, org)
    codes = [c.get("/v1/proof/evidence-pack").status_code for _ in range(3)]
    assert codes == [200, 200, 429], codes


def test_a_publication_shows_its_receipt_and_never_its_detail(make_org, login):
    org = make_org(access="demo")
    _sealed(org, 2)
    with engine.begin() as conn:
        conn.execute(text("UPDATE proof_digests SET published_status = 'confirmed', published_chain = 'sepolia', "
                          "published_contract = '0xC', published_tx = '0xT', published_block = 9, "
                          "published_attempted_at = now(), published_confirmed_at = now(), "
                          "published_detail = 'internal words' WHERE org_id = :o"), {"o": org["org_id"]})
    _z, files = _zip(_admin(login, org).get("/v1/proof/evidence-pack"))
    pub = json.loads(files["digests.json"])["days"][-1]["publication"]
    assert set(pub) == {"digest", "chain", "contract", "tx_hash", "block_number", "status", "attempted_at",
                        "confirmed_at"}, pub
    assert pub["tx_hash"] == "0xT" and b"internal words" not in b"".join(files.values())


def test_a_list_past_its_retention_carries_no_items(make_org, login, make_staff):
    """Staff 365 days by period alone: a staff action 370 days ago is in its day's sealed root, not in the pack."""
    org = make_org(access="demo")
    staff = make_staff()
    old = today() - timedelta(days=370)
    add_result(org["org_id"], "chain", at(old))
    add_staff_action(staff["id"], org["org_id"], "org.plan.set", at(old, 14))
    make(at(today(), 1, 30))
    from app.routers import logs as _logs
    _logs.limiter.reset()
    r = _admin(login, org).get("/v1/proof/evidence-pack", params={"from": old.isoformat(),
                                                                  "to": (old + timedelta(days=9)).isoformat()})
    _z, files = _zip(r)
    assert json.loads(files["staff_access.json"]) == []
    first = json.loads(files["digests.json"])["days"][0]
    assert first["counts"]["staff"] == 1 and len(json.loads(files["results.json"])) == 1


def test_the_pack_holds_no_records_content_or_hashes(make_org, login):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 3)
    _sealed(org, 2)
    with engine.connect() as conn:
        hashes = {h for row in conn.execute(text("SELECT prompt_hash, response_hash FROM audit_logs WHERE org_id = :o"),
                                            {"o": org["org_id"]}) for h in row}
    _z, files = _zip(_admin(login, org).get("/v1/proof/evidence-pack"))
    blob = b"".join(v for k, v in files.items() if k.endswith(".json")).decode("utf-8")
    assert not [h for h in hashes if h in blob]
