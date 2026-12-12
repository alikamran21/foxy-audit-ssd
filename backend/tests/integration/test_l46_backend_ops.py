"""L46 · the backend lane's integration half (foxy-extras plans/l46-backend-ops.md and its amendment 1).

- #485 · the address: uvicorn's own `ProxyHeadersMiddleware`, trusting exactly what prod's compose file trusts, in
  front of the app. Through the gateway the client nginx named is the address, as before; from a neighbour on the
  network (the census found the Alibaba stack's containers there) the header is ignored. The staff chain's row for a
  request through nginx records the same address it did before.
- #644 · the avatar's flag: the first Passport render imported weasyprint, which sets Pillow's process-wide
  LOAD_TRUNCATED_IMAGES, and could land between `upload_avatar`'s reset and its `load()`. The renderer puts it back
  right after the import. Run in a fresh interpreter, where the import really happens.
- #640 · the anchor check names each case as the chain check does; one walk serves both answers with `?verify=1`;
  a second Set plan racing the first for one reference answers 409, not a 500 from the UNIQUE.
- #629 · the worker announces a breach by the one breach rule (`verdicts.is_breach`), not by the flag alone.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import event, select, text
from sqlalchemy.exc import IntegrityError
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app import admin_audit, admin_chain, ip_allow, org_notifications, policy_engine, user_notifications, worker
from app import anchor as anchor_mod
from app import webhook_delivery
from app.config import get_settings
from app.db import SessionLocal, engine
from app.main import app
from app.models import AdminAction, Invoice, Organization
from app.routers import admin_orgs
from test_admin_chain_anchor import _clear, _record, _staff_id

BACKEND = Path(__file__).resolve().parents[2]
PROD_COMPOSE = BACKEND.parent / "deploy" / "docker-compose.prod.yml"
CLIENT = "198.51.100.7"       # the address nginx writes in X-Forwarded-For (documentation range)
NEIGHBOUR = "172.22.0.7"      # where the census found the Alibaba backend on foxy-prod_default


def prod_trust() -> str:
    """What prod's foxy-backend passes to `--forwarded-allow-ips`, read from the compose file itself."""
    command = yaml.safe_load(PROD_COMPOSE.read_text(encoding="utf-8"))["services"]["foxy-backend"]["command"]
    tokens = shlex.split(command) if isinstance(command, str) else [str(t) for t in command]
    values = [t.split("=", 1)[1] for t in tokens if t.startswith("--forwarded-allow-ips=")]
    assert len(values) == 1, tokens
    return values[0]


# ── #485 · the address uvicorn resolved, through the trust prod runs ─────────

def _who(request):
    return JSONResponse({"ip": ip_allow.client_ip(request), "audit": admin_audit.client_ip(request)})


WHO = Starlette(routes=[Route("/who", _who)])


def _as_peer(peer: str, target=WHO) -> TestClient:
    return TestClient(ProxyHeadersMiddleware(target, trusted_hosts=prod_trust()), client=(peer, 41000))


def test_through_the_gateway_the_client_nginx_named_is_the_address():
    gateway = prod_trust()
    r = _as_peer(gateway).get("/who", headers={"X-Forwarded-For": CLIENT})
    assert r.json() == {"ip": CLIENT, "audit": CLIENT}, r.json()


def test_a_neighbour_on_the_network_cannot_name_an_address():
    r = _as_peer(NEIGHBOUR).get("/who", headers={"X-Forwarded-For": CLIENT})
    assert r.json() == {"ip": NEIGHBOUR, "audit": NEIGHBOUR}, "a header from an untrusted peer was believed"


def test_a_staff_row_through_nginx_records_the_address_it_always_did(make_org, make_staff, step_up):
    """The address is part of the staff chain's hash: for a request through nginx it must read as before."""
    org = make_org(access="pro")
    staff = make_staff("superadmin")
    c = _as_peer(prod_trust(), app)
    c.headers.update({"X-Forwarded-For": CLIENT})
    assert c.post("/admin/v1/auth/login", json={"email": staff["email"], "password": staff["password"]}).status_code \
        == 200
    c.headers.update({"X-CSRF-Token": c.cookies.get("foxy_csrf")})
    step_up(c)
    assert c.post(f"/admin/v1/organizations/{org['org_id']}/plan", json={"plan": "max"}).status_code == 200
    with SessionLocal() as db:
        ip = db.execute(select(AdminAction.ip).where(AdminAction.action == "org.plan.set")
                        .order_by(AdminAction.created_at.desc()).limit(1)).scalar_one()
    assert ip == CLIENT, ip


# ── #644 · the renderer leaves Pillow strict ─────────────────────────────────

def test_the_renderer_leaves_pillow_strict_after_its_import():
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(BACKEND), os.environ.get("PYTHONPATH", "")]))
    probe = subprocess.run([sys.executable, "-c", "import weasyprint"], capture_output=True, text=True,
                           cwd=BACKEND, env=env, timeout=120)
    if probe.returncode:
        pytest.skip("weasyprint does not import here (set WEASYPRINT_DLL_DIRECTORIES on Windows): "
                    + (probe.stderr.strip().splitlines() or ["?"])[-1])
    code = textwrap.dedent("""
        import sys
        from PIL import ImageFile
        from app.routers import passport
        assert "weasyprint" not in sys.modules, "weasyprint was imported before the render path ran"
        ImageFile.LOAD_TRUNCATED_IMAGES = False
        passport._renderer()
        assert "weasyprint.images" in sys.modules, "the render path did not import weasyprint"
        print("FLAG", ImageFile.LOAD_TRUNCATED_IMAGES)
    """)
    run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=BACKEND, env=env,
                         timeout=120)
    assert run.returncode == 0, run.stderr[-2000:]
    assert "FLAG False" in run.stdout, run.stdout


# ── #640 · the anchor check's names ──────────────────────────────────────────

@pytest.fixture
def chain():
    _clear()
    _forget_record()
    yield _staff_id()
    _clear()
    _forget_record()


def _forget_record():
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM platform_config WHERE key = :k"), {"k": admin_chain.ADMIN_CHAIN_PURGED_KEY})


def _anchor() -> int:
    with SessionLocal() as db:
        a = anchor_mod.anchor_admin(db, get_settings(), force=True)
        assert a is not None and a.status == "confirmed", a
        return a.last_seq


def _sql(statement: str, **params):
    with engine.begin() as conn:
        conn.execute(text(statement), params)


def _verdicts() -> tuple[dict, dict]:
    with SessionLocal() as db:
        return admin_chain.verify_admin_chain(db), admin_chain.verify_admin_anchor(db)


def test_the_anchored_entry_deleted_with_later_rows_left_reads_missing_at_that_entry(chain):
    _record(5, chain)
    assert _anchor() == 5
    _record(2, chain)
    _sql("DELETE FROM admin_actions WHERE seq = 5")
    walked, anchored = _verdicts()
    assert (walked["kind"], walked["first_broken_seq"]) == ("missing", 5), walked
    assert (anchored["ok"], anchored["kind"], anchored.get("first_broken_seq")) == (False, "missing", 5), anchored


def test_the_whole_anchored_range_deleted_with_later_rows_left_reads_missing_from_its_start(chain):
    _record(3, chain)
    assert _anchor() == 3
    _record(2, chain)
    _sql("DELETE FROM admin_actions WHERE seq <= 3")
    walked, anchored = _verdicts()
    assert (walked["kind"], walked["first_broken_seq"]) == ("missing", 1), walked
    assert (anchored["ok"], anchored["kind"], anchored.get("first_broken_seq")) == (False, "missing", 1), anchored


def test_a_range_rewritten_with_recomputed_hashes_reads_modified(chain):
    """A range rewritten with every hash recomputed walks clean and disagrees with the published root. To the data
    that is the same as a re-genesis, so it is not told apart: the range changed (`root_mismatch` is retired)."""
    _record(4, chain)
    assert _anchor() == 4
    _sql("DELETE FROM admin_actions WHERE seq IS NOT NULL")
    _record(4, chain)
    walked, anchored = _verdicts()
    assert walked["ok"] is True, "the rewrite is internally perfect: that is why only the anchor sees it"
    assert (anchored["ok"], anchored["kind"]) == (False, "modified"), anchored


def test_a_receipt_this_chain_never_produced_reads_modified(chain):
    """The other case `root_mismatch` was worded for (a foreign receipt): a clean walk against a root it does not
    recompute to. Nothing in the data tells it from the rewrite above, so it has the same name."""
    _record(3, chain)
    assert _anchor() == 3
    _sql("UPDATE admin_chain_anchors SET root_hash = :r", r="ab" * 32)
    _, anchored = _verdicts()
    assert (anchored["ok"], anchored["kind"]) == (False, "modified"), anchored


def test_root_mismatch_is_no_verdict_any_more():
    src = (BACKEND / "app" / "admin_chain.py").read_text(encoding="utf-8")
    assert "root_mismatch" not in src, "a retired verdict name is still in admin_chain.py"


def test_a_record_contradicted_by_a_row_names_the_row_as_the_chain_check_does(chain):
    _record(4, chain)
    assert _anchor() == 4
    with SessionLocal() as db:
        second = db.execute(text("SELECT chain_hash FROM admin_actions WHERE seq = 2")).scalar_one()
    _sql("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb))",
         k=admin_chain.ADMIN_CHAIN_PURGED_KEY, v=json.dumps({"seq": 2, "chain_hash": second}))
    walked, anchored = _verdicts()
    assert (walked["kind"], walked["first_broken_seq"]) == ("out_of_order", 1), walked
    assert (anchored["kind"], anchored.get("first_broken_seq")) == ("out_of_order", 1), anchored


def test_the_broken_range_starts_where_the_walk_started(chain, monkeypatch):
    """The range is named from the purge record the walk read in its own statement. `_ends` is made to read no
    record, as a read taken before a purge committed would, and the words must not follow it."""
    _record(6, chain)
    assert _anchor() == 6
    with SessionLocal() as db:
        second = db.execute(text("SELECT chain_hash FROM admin_actions WHERE seq = 2")).scalar_one()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq <= 2"))
        conn.execute(text("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb))"),
                     {"k": admin_chain.ADMIN_CHAIN_PURGED_KEY, "v": json.dumps({"seq": 2, "chain_hash": second})})
    _sql("UPDATE admin_actions SET ip = '10.0.0.1' WHERE seq = 4")
    real = admin_chain._ends
    monkeypatch.setattr(admin_chain, "_ends", lambda db: (*real(db)[:2], None))
    _, anchored = _verdicts()
    assert (anchored["kind"], anchored.get("first_broken_seq")) == ("modified", 4), anchored
    assert "the anchored range 3..6 " in anchored["detail"], anchored["detail"]


def test_verify_walks_the_chain_once_and_serves_both_answers(chain, make_staff, staff_login, monkeypatch):
    _record(4, chain)
    assert _anchor() == 4
    _record(2, chain)
    staff = make_staff("viewer")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    walks = []
    real = admin_chain.walk_admin_chain
    monkeypatch.setattr(admin_chain, "walk_admin_chain", lambda *a, **k: walks.append(a[1:] or k) or real(*a, **k))
    body = c.get("/admin/v1/audit/chain?verify=1").json()
    assert len(walks) == 1, f"the chain was walked {len(walks)} times"
    monkeypatch.setattr(admin_chain, "walk_admin_chain", real)
    walked, anchored = _verdicts()
    assert body.pop("anchor") == anchored
    assert body == walked


def test_verify_reads_the_coverage_and_the_anchor_once(chain, make_staff, staff_login, monkeypatch):
    """L46 rework 1 · R1 · one `?verify=1` counted the chain three times and read the anchor twice; one read each now,
    handed to both verifiers."""
    _record(4, chain)
    assert _anchor() == 4
    _record(2, chain)
    staff = make_staff("viewer")
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    reads = {"coverage": 0, "anchor": 0}
    real_cov, real_anchor = admin_chain.admin_chain_coverage, anchor_mod.latest_confirmed_admin_anchor

    def count(key, real):
        return lambda db: reads.__setitem__(key, reads[key] + 1) or real(db)

    monkeypatch.setattr(admin_chain, "admin_chain_coverage", count("coverage", real_cov))
    monkeypatch.setattr(anchor_mod, "latest_confirmed_admin_anchor", count("anchor", real_anchor))
    body = c.get("/admin/v1/audit/chain?verify=1").json()
    assert reads == {"coverage": 1, "anchor": 1}, reads
    monkeypatch.setattr(admin_chain, "admin_chain_coverage", real_cov)
    monkeypatch.setattr(anchor_mod, "latest_confirmed_admin_anchor", real_anchor)
    walked, anchored = _verdicts()
    assert body.pop("anchor") == anchored
    assert body == walked


def test_an_anchored_entry_the_purge_took_never_names_an_entry_past_the_head(chain, monkeypatch):
    """L46 rework 1 · R2 · the anchored entry was purged, so one walk over the chain passes the anchor without marking
    it and ends at the head. Read off that walk, the anchor check named the entry after the head as missing when its
    second read of the purge record disagreed with the first (a purge committed between the two, forced here). The
    anchor check walks to its own entry instead, as before L46."""
    _record(3, chain)
    assert _anchor() == 3
    _record(3, chain)
    _sql("UPDATE admin_chain_anchors SET anchored_at = now() - interval '3650 days'")   # older than any window
    with SessionLocal() as db:
        fourth = db.execute(text("SELECT chain_hash FROM admin_actions WHERE seq = 4")).scalar_one()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq <= 4"))
        conn.execute(text("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb))"),
                     {"k": admin_chain.ADMIN_CHAIN_PURGED_KEY, "v": json.dumps({"seq": 4, "chain_hash": fourth})})
    real, calls = admin_chain._ends, []

    def ends(db):
        calls.append(1)
        first, last, purged = real(db)
        return (first, last, purged) if len(calls) == 1 else (first, last, None)

    monkeypatch.setattr(admin_chain, "_ends", ends)
    with SessionLocal() as db:
        _, anchored = admin_chain.verify_chain_and_anchor(db)
    assert len(calls) == 2, "the forced disagreement was never read"
    assert anchored["ok"] is False and (anchored.get("first_broken_seq") or 0) <= anchored["head_seq"], anchored


# ── #640 · a Set plan racing another for one reference ───────────────────────

@pytest.fixture
def boss(make_staff, staff_login):
    s = make_staff("superadmin")
    return staff_login(s["email"], s["password"])


def _competitor(org_id: str, ref: str) -> None:
    """The other workspace's request, committing its receipt in its own transaction."""
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO invoices (id, org_id, provider, provider_ref, currency, status, created_at)"
                          " VALUES (:i, :o, :p, :r, 'usd', 'paid', now())"),
                     {"i": uuid.uuid4(), "o": uuid.UUID(org_id), "p": admin_orgs.SET_PLAN_PROVIDER, "r": ref})


def _unchanged(org: dict, ref: str, plans_before: int, winner: dict) -> None:
    with SessionLocal() as db:
        assert db.get(Organization, uuid.UUID(org["org_id"])).plan_tier == "pro", "the plan moved"
        assert len(db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all()) \
            == plans_before, "an action was recorded for a refused change"
        rows = db.execute(select(Invoice.org_id).where(Invoice.provider_ref == ref)).scalars().all()
    assert rows == [uuid.UUID(winner["org_id"])], rows


def _plans() -> int:
    with SessionLocal() as db:
        return len(db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all())


def test_a_reference_another_set_plan_inserts_first_answers_409(make_org, boss):
    """Both requests pass the up-front check and `record_payment`'s read; the other one's receipt commits just before
    this one inserts (forced: on this insert's own flush), so this insert meets the UNIQUE."""
    a, b = make_org(access="pro"), make_org(access="pro")
    ref = f"L46-{uuid.uuid4().hex[:10]}"
    before = _plans()
    fired = []

    def first_in(mapper, connection, target):
        if not fired and target.provider_ref == ref:
            fired.append(True)
            _competitor(a["org_id"], ref)

    event.listen(Invoice, "before_insert", first_in)
    try:
        try:
            r = boss.post(f"/admin/v1/organizations/{b['org_id']}/plan", json={"plan": "max", "payment_reference": ref})
        except IntegrityError:
            pytest.fail("the UNIQUE escaped as a 500")
    finally:
        event.remove(Invoice, "before_insert", first_in)
    assert fired, "the overlap was never forced"
    assert (r.status_code, r.json().get("detail")) == (409, admin_orgs.TAKEN_REFERENCE_DETAIL), r.text
    _unchanged(b, ref, before, a)


def test_a_reference_another_set_plan_commits_after_the_check_answers_409(make_org, boss, monkeypatch):
    """The other receipt commits after the up-front check and before `record_payment` reads: the read sees it."""
    a, b = make_org(access="pro"), make_org(access="pro")
    ref = f"L46-{uuid.uuid4().hex[:10]}"
    before = _plans()
    real = admin_orgs._refuse_a_taken_reference

    def check_then_lose(db, org, reference):
        real(db, org, reference)
        _competitor(a["org_id"], ref)

    monkeypatch.setattr(admin_orgs, "_refuse_a_taken_reference", check_then_lose)
    r = boss.post(f"/admin/v1/organizations/{b['org_id']}/plan", json={"plan": "max", "payment_reference": ref})
    assert (r.status_code, r.json().get("detail")) == (409, admin_orgs.TAKEN_REFERENCE_DETAIL), r.text
    _unchanged(b, ref, before, a)


# ── #629 · the worker's notices follow the one breach rule ───────────────────

def _spy(monkeypatch) -> dict:
    seen = {"notice": 0, "alert": 0, "webhook": []}
    monkeypatch.setattr(org_notifications, "enqueue_breach_notice",
                        lambda *a, **k: seen.__setitem__("notice", seen["notice"] + 1))
    monkeypatch.setattr(user_notifications, "enqueue_breach_alert",
                        lambda *a, **k: seen.__setitem__("alert", seen["alert"] + 1))
    monkeypatch.setattr(webhook_delivery, "enqueue_grading",
                        lambda org_id, *, is_breach, payload: seen["webhook"].append(is_breach))
    return seen


def _grade_one_row() -> None:
    with SessionLocal() as db:
        rows = worker._claim_batch(db, 10, 300)
        assert rows, "expected a pending row to grade"
        worker._grade_one(db, rows[0])


def _event(**extra) -> dict:
    return {"event_id": str(uuid.uuid4()), "prompt_hash": "a" * 64, "response_hash": "c" * 64, "token_count": 10,
            "policy_tag": "chat", **extra}


def test_a_row_the_rule_does_not_count_sends_no_breach_notice(make_org, client, monkeypatch):
    """An enforcement row the host blocked is never a breach by the rule, whatever its verdict's flag says. Forced
    here: enforcement rows grade with the flag False today, so this is the guard for the day one does not."""
    org = make_org(access="demo")
    blocked = _event(event_type="blocked", pii_signals=["phi"],
                     event_metadata={"decision": "blocked", "blocked_reason": "phi", "policy_rules": ["phi.ssn"]})
    assert client.post("/v1/logs/batch", json=[blocked], headers=org["auth"]).status_code == 202
    real = policy_engine.evaluate_enforcement
    monkeypatch.setattr(policy_engine, "evaluate_enforcement",
                        lambda meta: real(meta).model_copy(update={"policy_breach": True}))
    seen = _spy(monkeypatch)
    _grade_one_row()
    assert (seen["notice"], seen["alert"], seen["webhook"]) == (0, 0, [False]), seen


def test_a_breach_the_rule_counts_is_announced(make_org, client, monkeypatch):
    """The pin, green before the fix too: every breach the rule counts carries the flag, so none was left unsent."""
    org = make_org(access="demo")
    assert client.post("/v1/logs/batch", json=[_event(pii_signals=["email"])], headers=org["auth"]).status_code == 202
    seen = _spy(monkeypatch)
    _grade_one_row()
    assert (seen["notice"], seen["alert"], seen["webhook"]) == (1, 1, [True]), seen
