"""L57 · Paddle receipts, refunded and test (the owner, 2026-11-10; foxy-extras `plans/l57-paddle-receipts.md` and its
Amendment 1; #655).

* A · D1 · migration 0098: `invoices.status` may read `refunded`; the downgrade refuses while a receipt is refunded.
* B · D2, D3 · an approved FULL refund marks its transaction's Paddle receipt `refunded`: through the webhook, through
  staff Replay (before the unchanged cancel, in one transaction), and, when the refund arrived first, when the receipt
  is written. One workspace rule for all of them: marked unless the adjustment's workspace is known and is not the
  receipt's (Amendment 1, i).
* C · D4 · `python -m app.refund_receipts`: a dry run lists, `--apply` marks, a second `--apply` marks nothing.
* D · a refunded receipt is in neither revenue total; the customer's `/v1/invoices` says `refunded`.
* E · D5 · staff void a Paddle receipt only when this deployment is on Paddle live with a live key and Paddle live
  answers 404 `not_found` for its transaction; the staff chain records "not in live" and Paddle's request id. No row
  lock is held while Paddle answers (Amendment 1, a).

Paddle is faked at `paddle._request` (as `test_paddle.py` and L52 do): the routes, `paddle.get_transaction` and the
webhook all run for real. No network.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import urllib.error
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app import paddle, refund_receipts
from app.db import SessionLocal, engine
from app.models import AdminAction, Invoice, PaymentEvent
from app.routers import admin_orgs

from test_admin_payment_events import _staff
from test_l49_paddle import _http_error, _plant, _subscriber
from test_l52_paddle import REASON, _now_cancel, _refund, _row, _uid
from test_paddle import _configure, _envelope, _post, _txn_completed
from test_worker_paused_reason_migration import _head, _scalar

BACKEND = Path(__file__).resolve().parents[2]
_LANE_DB = "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa"
#: a key with the live prefix, built so no literal key sits in the source
LIVE_KEY = paddle.LIVE_KEY_PREFIX + "apikey_l57_test_only"
REQUEST_ID = "6f1c9a52-1b8e-4c1f-9b1e-2f6a7c3d8e90"
NOT_FOUND = {"error": {"type": "request_error", "code": "not_found", "detail": "Entity txn_l57 not found.",
                       "documentation_url": "https://developer.paddle.com/errors/shared/not_found"},
             "meta": {"request_id": REQUEST_ID}}


# ── helpers ──────────────────────────────────────────────────────────────────

def _receipt(org_id, txn: str | None = None, *, status: str = "paid", cents: int | None = 4900,
             provider: str = "paddle") -> tuple[str, str]:
    """A receipt as `_record_paddle_payment` writes it (or Set plan, for `manual`). Returns (id, reference)."""
    txn = txn or "txn_l57_" + _uid()
    with SessionLocal() as db:
        inv = Invoice(org_id=uuid.UUID(str(org_id)), provider=provider, provider_ref=txn, amount_cents=cents,
                      currency="usd", status=status)
        db.add(inv)
        db.commit()
        return str(inv.id), txn


def _status(inv_id: str) -> str:
    with SessionLocal() as db:
        return db.get(Invoice, uuid.UUID(inv_id)).status


def _statuses(txn: str) -> list[str]:
    with SessionLocal() as db:
        return list(db.execute(select(Invoice.status).where(Invoice.provider_ref == txn)).scalars().all())


def _refund_of(txn: str, sub: str | None = None, **kw) -> dict:
    """L52's adjustment entity, naming this transaction."""
    return {**_refund(sub, **kw), "transaction_id": txn}


def _refund_sub(make_org):
    sub, ctm = "sub_l57_" + _uid(), "ctm_l57_" + _uid()
    return _subscriber(make_org, sub=sub, customer=ctm), sub, ctm


def _stored(data: dict, *, status: str = "processed", org_id=None, event_type: str = "adjustment.updated") -> str:
    """An `adjustment.*` row as the webhook left it, with its workspace. Returns the row's id."""
    envelope = json.loads(_envelope(event_type, data))
    with SessionLocal() as db:
        row = PaymentEvent(provider="paddle", provider_event_id=envelope["event_id"], type=event_type,
                           payload=envelope, status=status,
                           org_id=uuid.UUID(str(org_id)) if org_id else None)
        db.add(row)
        db.commit()
        return str(row.id)


def _renewal(org_id, txn: str, sub: str, ctm: str) -> dict:
    """A renewal's `transaction.completed`: the path that writes a receipt and changes no plan."""
    return {**_txn_completed(org_id, customer=ctm, subscription=sub), "id": txn, "origin": "subscription_recurring",
            "details": {"totals": {"grand_total": "4900"}}, "currency_code": "USD"}


def _voids() -> list[AdminAction]:
    with SessionLocal() as db:
        rows = db.execute(select(AdminAction).where(AdminAction.action == "invoice.void")).scalars().all()
        for r in rows:
            db.expunge(r)
        return list(rows)


def _void(c, org_id: str, inv: str, reason: str = "a sandbox test receipt"):
    return c.post(f"/admin/v1/organizations/{org_id}/invoices/{inv}/void", json={"reason": reason})


def _listed(c, org_id: str) -> dict:
    return {x["id"]: x for x in c.get(f"/admin/v1/organizations/{org_id}/invoices").json()}


def _live(monkeypatch, key: str | None = None) -> None:
    _configure(monkeypatch, api_key=LIVE_KEY if key is None else key)


@pytest.fixture
def boss(make_staff, staff_login):
    s = make_staff("superadmin")
    return staff_login(s["email"], s["password"])


# ── A · D1 · migration 0098 ──────────────────────────────────────────────────

def _run(*args) -> subprocess.CompletedProcess:
    """A backend command as the deploy runs it, on this test's database; bounded, so a lock never hangs the suite."""
    env = dict(os.environ)
    env.setdefault("DATABASE_URL", _LANE_DB)
    return subprocess.run([sys.executable, "-m", *args], cwd=BACKEND, capture_output=True, text=True, env=env,
                          timeout=180)


def _alembic(*args) -> subprocess.CompletedProcess:
    return _run("alembic", *args)


@pytest.fixture
def at_the_tip():
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the lane database is not at the tip"
    yield
    with SessionLocal() as db:
        db.execute(text("DELETE FROM invoices WHERE status = 'refunded'"))
        db.commit()
    if _scalar("SELECT version_num FROM alembic_version") != _head():
        assert _alembic("upgrade", "head").returncode == 0


def _check() -> str:
    return _scalar("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ck_invoice_status'")


def test_0098_lets_a_receipt_read_refunded_and_still_refuses_a_word_nobody_defined(make_org, at_the_tip):
    org = make_org(access="pro")
    inv, _ = _receipt(org["org_id"], status="refunded")
    assert _status(inv) == "refunded"
    assert "'refunded'" in _check() and "'uncollectible'" in _check(), _check()
    with pytest.raises(IntegrityError):
        _receipt(org["org_id"], status="returned")


def test_the_downgrade_refuses_while_a_receipt_is_refunded_and_changes_nothing(make_org, at_the_tip):
    org = make_org(access="pro")
    inv, _ = _receipt(org["org_id"], status="refunded")
    done = _alembic("downgrade", "0097")
    assert done.returncode != 0, done.stdout + done.stderr
    assert "0098's downgrade stopped: 1 receipt(s) are refunded" in done.stderr, done.stderr
    assert "would count refunded money as paid. Nothing was changed." in done.stderr, done.stderr
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the refused downgrade moved alembic"
    assert "'refunded'" in _check(), "the refused downgrade changed the check"
    assert _status(inv) == "refunded"


def test_the_downgrade_runs_when_no_receipt_is_refunded(make_org, at_the_tip):
    org = make_org(access="pro")
    _receipt(org["org_id"], status="void")
    done = _alembic("downgrade", "0097")
    assert done.returncode == 0, done.stdout + done.stderr
    assert _scalar("SELECT version_num FROM alembic_version") == "0097"
    assert "'refunded'" not in _check() and "'void'" in _check(), _check()
    with pytest.raises(IntegrityError):
        _receipt(org["org_id"], status="refunded")
    assert _alembic("upgrade", "head").returncode == 0
    assert "'refunded'" in _check()


# ── B · D2 · the webhook marks the receipt ──────────────────────────────────

@pytest.mark.parametrize("with_sub,answer", [(True, "cancel_queued"), (False, "noted")])
def test_an_approved_full_refund_marks_its_receipt(client, make_org, monkeypatch, caplog, with_sub, answer):
    caplog.set_level(logging.DEBUG)
    _configure(monkeypatch)
    calls = _plant(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    other, _ = _receipt(org["org_id"])
    r = _post(client, _envelope("adjustment.created", _refund_of(txn, sub if with_sub else None, customer=ctm)))
    assert r.status_code == 200 and r.json()["status"] == answer, r.text
    assert _status(inv) == "refunded"
    assert _status(other) == "paid", "a receipt of another transaction was marked"
    assert calls == [], "the webhook called Paddle"
    assert REASON not in caplog.text and "l52-reason-marker" not in caplog.text, "Paddle's text reached a log"


def test_a_dashboard_refund_partial_with_every_item_full_marks_it(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    data = _refund_of(txn, sub, customer=ctm, kind="partial",
                      items=[{"item_id": "txnitm_a", "type": "full", "amount": "4000"},
                             {"item_id": "txnitm_b", "type": "full", "amount": "900"}])
    assert _post(client, _envelope("adjustment.updated", data)).status_code == 200
    assert _status(inv) == "refunded"


def test_pending_then_approved_marks_once_at_the_approval_and_a_replay_changes_nothing(client, make_org, monkeypatch,
                                                                                      caplog):
    caplog.set_level(logging.INFO, logger="foxy.refund_receipts")
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    adj = "adj_l57_" + _uid()
    assert _post(client, _envelope("adjustment.created",
                                   _refund_of(txn, sub, customer=ctm, adj=adj, status="pending_approval"))).status_code == 200
    assert _status(inv) == "paid", "a refund pending approval marked the receipt"
    approved = _envelope("adjustment.updated", _refund_of(txn, sub, customer=ctm, adj=adj))
    assert _post(client, approved).status_code == 200
    assert _status(inv) == "refunded"
    assert _post(client, approved).json()["status"] == "duplicate"
    again = _envelope("adjustment.updated", _refund_of(txn, sub, customer=ctm, adj=adj))   # Paddle's next delivery
    assert _post(client, again).status_code == 200
    assert _status(inv) == "refunded"
    assert caplog.text.count("marked refunded") == 1, caplog.text


@pytest.mark.parametrize("change", [
    {"status": "rejected"},
    {"status": "pending_approval"},
    {"kind": "partial", "items": [{"item_id": "txnitm_p", "type": "partial", "amount": "1000"}]},
    {"action": "credit"},
    {"action": "chargeback"},
], ids=["rejected", "pending", "partial", "credit", "chargeback"])
def test_anything_but_an_approved_full_refund_leaves_the_receipt_paid(client, make_org, monkeypatch, change):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm, **change))).status_code == 200
    assert _status(inv) == "paid"


def test_another_workspaces_receipt_is_left_and_the_ids_logged(client, make_org, monkeypatch, caplog):
    """Amendment 1, i · the adjustment's workspace is KNOWN (its subscription) and is not the receipt's: left."""
    caplog.set_level(logging.INFO, logger="foxy.refund_receipts")
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    elsewhere = make_org(access="pro")
    inv, txn = _receipt(elsewhere["org_id"])
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    assert _status(inv) == "paid"
    assert f"is workspace {elsewhere['org_id']}'s; left as it is" in caplog.text, caplog.text
    assert REASON not in caplog.text


def test_an_unknown_workspace_still_marks_the_receipt_its_transaction_names(client, make_org, monkeypatch):
    """Amendment 1, i · no workspace holds the refund's subscription or customer: the transaction alone names the
    receipt, and Paddle's signature says Paddle sent the refund."""
    _configure(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    data = _refund_of(txn, "sub_l57_nobody_" + _uid(), customer="ctm_l57_nobody_" + _uid())
    assert _post(client, _envelope("adjustment.created", data)).json()["status"] == "cancel_queued"
    assert _status(inv) == "refunded"


def test_a_refund_after_the_receipt_was_voided_leaves_it_void(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"], status="void")
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    assert _status(inv) == "void"


# ── B · D3 · a refund that arrives before its receipt ───────────────────────

def test_a_refund_stored_before_its_receipt_gives_a_refunded_receipt(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    txn = "txn_l57_" + _uid()
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    assert _statuses(txn) == []
    r = _post(client, _envelope("transaction.completed", _renewal(org["org_id"], txn, sub, ctm)))
    assert r.status_code == 200 and r.json()["status"] == "renewed", r.text
    assert _statuses(txn) == ["refunded"]


def test_an_unknown_workspaces_stored_refund_counts_and_another_workspaces_does_not(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    unknown, known_other = "txn_l57_" + _uid(), "txn_l57_" + _uid()
    _stored(_refund_of(unknown, "sub_l57_gone_" + _uid()), status="received", org_id=None)
    _stored(_refund_of(known_other, sub, customer=ctm), org_id=make_org(access="pro")["org_id"])
    assert _post(client, _envelope("transaction.completed", _renewal(org["org_id"], unknown, sub, ctm))).status_code == 200
    assert _post(client, _envelope("transaction.completed", _renewal(org["org_id"], known_other, sub, ctm))).status_code == 200
    assert _statuses(unknown) == ["refunded"]
    assert _statuses(known_other) == ["paid"], "another workspace's refund marked this one's receipt"


def test_a_replayed_purchase_after_the_refund_leaves_the_receipt_refunded(client, make_org, monkeypatch):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    txn = "txn_l57_" + _uid()
    assert _post(client, _envelope("transaction.completed", _renewal(org["org_id"], txn, sub, ctm))).status_code == 200
    assert _statuses(txn) == ["paid"]
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    assert _statuses(txn) == ["refunded"]
    assert _post(client, _envelope("transaction.completed", _renewal(org["org_id"], txn, sub, ctm))).status_code == 200
    assert _statuses(txn) == ["refunded"], "a later delivery of the purchase turned the refund back to paid"


def test_f1_a_refund_kept_as_ids_only_names_no_transaction(client, make_org, monkeypatch, capsys):
    """Amendment 1, ii · F1, pinned: an approved full refund that names no subscription, from a customer no workspace
    holds, is stored as ids only (#23, `_event_stamp`). It names no transaction afterwards: a receipt written later
    reads `paid`, and the backfill's dry run lists nothing for it. #23's shape is kept on purpose."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    txn = "txn_l57_" + _uid()
    body = _envelope("adjustment.created", _refund_of(txn, None, customer="ctm_l57_nobody_" + _uid()))
    assert _post(client, body).json()["status"] == "org_not_found"
    kept = _row(json.loads(body)["event_id"]).payload
    assert "data" not in kept and kept.get("org_not_found") is True, kept
    assert _post(client, _envelope("transaction.completed", _renewal(org["org_id"], txn, sub, ctm))).status_code == 200
    assert _statuses(txn) == ["paid"]
    assert refund_receipts.main([]) == 0
    assert txn not in capsys.readouterr().out


# ── B · D2 · staff Replay marks it too; the cancel is unchanged ─────────────

@pytest.mark.parametrize("row_status", ["received", "failed"])
def test_replay_of_a_refund_row_marks_the_receipt_and_cancels_as_before(client, make_org, make_staff, staff_login,
                                                                        monkeypatch, row_status):
    _configure(monkeypatch)
    calls = _plant(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    row = _stored(_refund_of(txn, sub, customer=ctm), status=row_status, org_id=org["org_id"])
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row}/replay")
    assert r.status_code == 200 and r.json()["result"] == "cancelled", r.text
    assert calls == [_now_cancel(sub)], calls
    assert _status(inv) == "refunded"


def test_replay_of_a_refund_with_no_subscription_marks_the_receipt(client, make_org, make_staff, staff_login,
                                                                   monkeypatch):
    _configure(monkeypatch)
    calls = _plant(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    row = _stored(_refund_of(txn, None, customer=ctm), status="failed", org_id=org["org_id"])
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row}/replay")
    assert r.status_code == 200 and r.json()["result"] == "nothing_to_cancel", r.text
    assert calls == [] and _status(inv) == "refunded"


def test_a_replay_whose_cancel_raises_takes_the_mark_back_and_keeps_the_row(client, make_org, make_staff, staff_login,
                                                                            monkeypatch):
    """Amendment 1 · Replay marks and cancels in one transaction: a cancel that raises undoes the mark, and the row
    keeps its status (L52 rework 1, R2)."""
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    _plant(monkeypatch, {("POST", f"/subscriptions/{sub}/cancel"): _http_error(500)})
    inv, txn = _receipt(org["org_id"])
    row = _stored(_refund_of(txn, sub, customer=ctm), status="received", org_id=org["org_id"])
    r = _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row}/replay")
    assert r.status_code == 500, r.text
    assert _status(inv) == "paid", "the mark stayed while its cancel was taken back"
    with SessionLocal() as db:
        assert db.get(PaymentEvent, uuid.UUID(row)).status == "received"


def test_replay_follows_the_workspace_rule(client, make_org, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch)
    _plant(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    elsewhere = make_org(access="pro")
    inv, txn = _receipt(elsewhere["org_id"])
    row = _stored(_refund_of(txn, None, customer=ctm), status="failed", org_id=org["org_id"])
    assert _staff(make_staff, staff_login).post(f"/admin/v1/billing/payment-events/{row}/replay").status_code == 200
    assert _status(inv) == "paid"


# ── C · D4 · python -m app.refund_receipts ──────────────────────────────────

def _backfill_world(make_org) -> dict:
    """Stored rows of each kind, and the receipts they name."""
    org, other = make_org(access="pro"), make_org(access="pro")
    w: dict = {"org": org["org_id"]}
    for name, change, row_org in [
        ("full", {}, org["org_id"]),
        ("unknown", {}, None),
        ("foreign", {}, other["org_id"]),
        ("credit", {"action": "credit"}, org["org_id"]),
        ("partial", {"kind": "partial", "items": [{"item_id": "i", "type": "partial", "amount": "100"}]},
         org["org_id"]),
        ("pending", {"status": "pending_approval"}, org["org_id"]),
    ]:
        w[name], txn = _receipt(org["org_id"], cents=4900 if name != "unknown" else 199000)
        w[name + "_txn"] = txn
        _stored(_refund_of(txn, "sub_l57_" + _uid(), customer="ctm_l57_" + _uid(), **change), org_id=row_org)
    # the same refund delivered twice (created, then updated): its receipt is listed once
    _stored(_refund_of(w["full_txn"], "sub_l57_" + _uid()), org_id=org["org_id"], event_type="adjustment.created")
    return w


def test_the_dry_run_lists_the_receipts_and_changes_nothing(make_org, capsys):
    w = _backfill_world(make_org)
    assert refund_receipts.main([]) == 0
    out = capsys.readouterr().out
    assert "a dry run, nothing is changed" in out and "2 receipt(s) would be marked refunded" in out, out
    listed = [line for line in out.splitlines() if line.startswith("  receipt ")]
    assert sorted(line.split()[1] for line in listed) == sorted([w["full"], w["unknown"]]), out
    assert f"  receipt {w['full']}  workspace {w['org']}  {w['full_txn']}  4900 USD (minor units)" in out, out
    assert f"{w['unknown_txn']}  199000 USD" in out, out
    for name in ("full", "unknown", "foreign", "credit", "partial", "pending"):
        assert _status(w[name]) == "paid", name
    for word in (REASON, "l52-reason-marker", "ctm_", "sub_", "adj_"):
        assert word not in out, f"the dry run printed {word!r}"


def test_apply_marks_exactly_those_and_a_second_apply_marks_nothing(make_org, capsys):
    w = _backfill_world(make_org)
    assert refund_receipts.main(["--apply"]) == 0
    out = capsys.readouterr().out
    assert "2 receipt(s) marked refunded" in out, out
    assert _status(w["full"]) == _status(w["unknown"]) == "refunded"
    for name in ("foreign", "credit", "partial", "pending"):
        assert _status(w[name]) == "paid", name
    assert refund_receipts.main(["--apply"]) == 0
    again = capsys.readouterr().out
    assert "0 receipt(s) marked refunded" in again and "  receipt " not in again, again


def test_the_command_runs_as_deploy_l14_will_run_it(make_org):
    w = _backfill_world(make_org)
    done = _run("app.refund_receipts")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "2 receipt(s) would be marked refunded" in done.stdout, done.stdout
    assert _status(w["full"]) == "paid"


# ── D · the totals and the customer's list ──────────────────────────────────

def test_a_refunded_receipt_is_in_neither_revenue_total(client, make_org, monkeypatch, boss):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"], cents=50_000)
    rev = boss.get("/admin/v1/revenue").json()["revenue_30d_cents"]
    series = boss.get("/admin/v1/stats/timeseries?metric=revenue&days=7").json()["total"]
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    assert _status(inv) == "refunded"
    assert boss.get("/admin/v1/revenue").json()["revenue_30d_cents"] == rev - 50_000
    assert boss.get("/admin/v1/stats/timeseries?metric=revenue&days=7").json()["total"] == series - 50_000


def test_the_customer_sees_the_receipt_as_refunded(client, make_org, monkeypatch, login):
    _configure(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    assert _post(client, _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))).status_code == 200
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    rows = {x["id"]: x for x in c.get("/v1/invoices").json()}
    assert rows[inv]["status"] == "refunded" and rows[inv]["amount_cents"] == 4900


# ── E · D5 · void a Paddle test receipt ─────────────────────────────────────

def test_paddle_live_404_not_found_voids_and_the_chain_says_so(make_org, monkeypatch, boss):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    calls = _plant(monkeypatch, {("GET", f"/transactions/{txn}"): _http_error(404, NOT_FOUND)})
    row = _listed(boss, org["org_id"])[inv]
    assert (row["voidable"], row["refusal"], row["note"]) == (True, None, admin_orgs.PADDLE_NOTE), row
    assert calls == [], "the list asked Paddle"
    r = _void(boss, org["org_id"], inv)
    assert (r.status_code, r.json()) == (200, {"status": "void", "invoice_id": inv}), r.text
    assert calls == [("GET", f"/transactions/{txn}", None)], calls
    assert _status(inv) == "void"
    (a,) = _voids()
    assert a.detail == {"reason": "a sandbox test receipt", "previous_status": "paid", "provider": "paddle",
                        "reference": txn, "amount_cents": 4900, "currency": "usd", "paddle": "not in live",
                        "paddle_request_id": REQUEST_ID}, a.detail
    assert a.seq is not None and a.chain_hash, "not chained"
    after = _listed(boss, org["org_id"])[inv]
    assert after["status"] == "void" and after["void_reason"] == "a sandbox test receipt" and not after["voidable"]


def test_a_refunded_sandbox_receipt_voids(make_org, monkeypatch, boss):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"], status="refunded")
    _plant(monkeypatch, {("GET", f"/transactions/{txn}"): _http_error(404, NOT_FOUND)})
    assert _listed(boss, org["org_id"])[inv]["voidable"] is True
    assert _void(boss, org["org_id"], inv).status_code == 200
    assert _status(inv) == "void"
    assert _voids()[0].detail["previous_status"] == "refunded"


@pytest.mark.parametrize("meta", [None, {"request_id": "<b>not an id</b>"}, {"request_id": "x" * 65}],
                         ids=["none", "not-shaped", "too-long"])
def test_only_a_request_id_shaped_like_one_is_kept(make_org, monkeypatch, boss, meta):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    body = {"error": NOT_FOUND["error"], **({"meta": meta} if meta is not None else {})}
    _plant(monkeypatch, {("GET", f"/transactions/{txn}"): _http_error(404, body)})
    assert _void(boss, org["org_id"], inv).status_code == 200
    detail = _voids()[0].detail
    assert detail["paddle"] == "not in live" and "paddle_request_id" not in detail, detail


@pytest.mark.parametrize("status,words", [("paid", admin_orgs.PADDLE_HAS_IT),
                                          ("refunded", admin_orgs.PADDLE_HAS_IT_REFUNDED)])
def test_a_payment_paddle_live_holds_is_refused_and_nothing_changes(make_org, monkeypatch, boss, status, words):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"], status=status)
    _plant(monkeypatch, {("GET", f"/transactions/{txn}"): {"data": {"id": txn, "status": "completed"}}})
    r = _void(boss, org["org_id"], inv)
    assert (r.status_code, r.json()["detail"]) == (409, words), r.text
    assert _status(inv) == status and _voids() == []


@pytest.mark.parametrize("answer", [
    _http_error(500), _http_error(401), _http_error(403, {"error": {"code": "forbidden"}}),
    _http_error(404, {"error": {"code": "entity_archived"}, "meta": {"request_id": REQUEST_ID}}),
    _http_error(404), TimeoutError("timed out"), urllib.error.URLError("refused"), ValueError("not JSON"),
], ids=["500", "401", "403", "404-other-code", "404-no-body", "timeout", "no-connection", "not-json"])
def test_any_other_answer_changes_nothing_502(make_org, monkeypatch, boss, answer):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    calls = _plant(monkeypatch, {("GET", f"/transactions/{txn}"): answer})
    r = _void(boss, org["org_id"], inv)
    assert (r.status_code, r.json()["detail"]) == (502, admin_orgs.PADDLE_NO_ANSWER), r.text
    assert len(calls) == 1 and _status(inv) == "paid" and _voids() == []


@pytest.mark.parametrize("env,key,why", [
    ("sandbox", LIVE_KEY, "on Paddle's sandbox"),
    ("live", "pdl_sdbx_apikey_l57", "not a live key"),
    ("live", "0123456789abcdef", "not a live key"),
    ("live", "", "holds no Paddle key"),
], ids=["sandbox-env", "sandbox-key", "unprefixed-key", "no-key"])
def test_paddle_is_not_asked_unless_live_with_a_live_key(make_org, monkeypatch, boss, env, key, why):
    _live(monkeypatch, key)
    monkeypatch.setattr(paddle.get_settings(), "paddle_env", env)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    calls = _plant(monkeypatch, {("GET", f"/transactions/{txn}"): _http_error(404, NOT_FOUND)})
    r = _void(boss, org["org_id"], inv)
    assert r.status_code == 409 and why in r.json()["detail"] and "refund" in r.json()["detail"], r.text
    if key:
        assert key not in r.json()["detail"], "the refusal printed the key"
    row = _listed(boss, org["org_id"])[inv]
    assert row["voidable"] is False and why in row["refusal"] and row["note"] is None, row
    assert calls == [] and _status(inv) == "paid" and _voids() == []


def test_a_void_receipt_a_stripe_receipt_and_an_open_paddle_receipt_are_refused_unasked(make_org, monkeypatch, boss):
    _live(monkeypatch)
    org = make_org(access="pro")
    void, _ = _receipt(org["org_id"], status="void")
    stripe, _ = _receipt(org["org_id"], provider="stripe")
    opened, _ = _receipt(org["org_id"], status="open")
    calls = _plant(monkeypatch)
    assert _void(boss, org["org_id"], void).json()["detail"] == "This receipt is already void."
    r = _void(boss, org["org_id"], stripe)
    assert r.status_code == 409 and "Stripe" in r.json()["detail"], r.text
    r = _void(boss, org["org_id"], opened)
    assert (r.status_code, r.json()["detail"]) == (
        409, "Only a paid or refunded Paddle receipt can be voided; this one is open."), r.text
    assert calls == [] and _voids() == []


def test_a_paddle_receipt_that_names_no_transaction_is_never_put_in_a_paddle_path(make_org, monkeypatch, boss):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, _ = _receipt(org["org_id"], txn="txn_../../subscriptions/sub_x")
    calls = _plant(monkeypatch)
    r = _void(boss, org["org_id"], inv)
    assert r.status_code == 409 and "names no Paddle transaction" in r.json()["detail"], r.text
    assert calls == []


def test_a_manual_receipt_voids_as_before_without_asking_paddle(make_org, monkeypatch, boss):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, ref = _receipt(org["org_id"], provider="manual", cents=None)
    calls = _plant(monkeypatch)
    assert _listed(boss, org["org_id"])[inv]["note"] is None
    assert _void(boss, org["org_id"], inv, "the bank transfer bounced").status_code == 200
    assert calls == []
    (a,) = _voids()
    assert a.detail == {"reason": "the bank transfer bounced", "previous_status": "paid", "provider": "manual",
                        "reference": ref, "amount_cents": None, "currency": "usd"}, a.detail


def test_step_up_and_superadmin_are_still_required_and_paddle_is_not_asked(make_org, make_staff, staff_login,
                                                                           monkeypatch):
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    calls = _plant(monkeypatch, {("GET", f"/transactions/{txn}"): _http_error(404, NOT_FOUND)})
    s = make_staff("superadmin")
    assert _void(staff_login(s["email"], s["password"], with_step_up=False), org["org_id"], inv).json()[
        "detail"] == "step_up_required"
    o = make_staff("operator")
    assert _void(staff_login(o["email"], o["password"]), org["org_id"], inv).status_code == 403
    assert calls == [] and _status(inv) == "paid"


def test_two_presses_void_once(make_org, make_staff, staff_login, monkeypatch, boss):
    """Forced overlap: the first press has read the receipt and is waiting on Paddle when the second press runs whole
    (it reads, asks, locks and voids). The first then locks, reads the receipt again, and is told it is already void.
    Two staff, so neither waits on the other's session row."""
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    s = make_staff("superadmin")
    second_staff = staff_login(s["email"], s["password"])
    out: dict = {}
    calls: list = []

    def _request(method, path, body=None):
        # records, never asserts: the route reads any exception from here as "Paddle did not answer"
        calls.append((method, path))
        if "thread" not in out:
            out["thread"] = threading.Thread(target=lambda: out.__setitem__(
                "second", _void(second_staff, org["org_id"], inv, "pressed at the same time")))
            out["thread"].start()
            out["thread"].join(timeout=30)
            out["waited"] = out["thread"].is_alive()
        raise _http_error(404, NOT_FOUND)

    monkeypatch.setattr(paddle, "_request", _request)
    first = _void(boss, org["org_id"], inv)
    out["thread"].join(timeout=30)
    assert out["waited"] is False, "the second press waited on the first: a lock was held while Paddle answered"
    assert out["second"].status_code == 200, out["second"].text
    assert (first.status_code, first.json()["detail"]) == (409, "This receipt is already void."), first.text
    assert len(calls) == 2 and len(_voids()) == 1 and _status(inv) == "void"


def test_a_refund_while_paddle_answers_a_void_is_not_held_and_the_void_records_it(client, make_org, monkeypatch,
                                                                                  boss):
    """Amendment 1, a · forced overlap: while the void waits on Paddle, the refund webhook for the same receipt runs.
    With no row lock held it finishes at once and marks the receipt `refunded`; the void then locks the row, reads it
    again and records `refunded` as the status it voided. Held, the refund would wait behind the Paddle call."""
    _live(monkeypatch)
    org, sub, ctm = _refund_sub(make_org)
    inv, txn = _receipt(org["org_id"])
    body = _envelope("adjustment.created", _refund_of(txn, sub, customer=ctm))
    out: dict = {}

    def _request(method, path, body_=None):
        if path == f"/transactions/{txn}" and "thread" not in out:
            out["thread"] = threading.Thread(target=lambda: out.__setitem__("refund", _post(client, body)))
            out["thread"].start()
            out["thread"].join(timeout=15)
            out["held"] = out["thread"].is_alive()
            out["during"] = None if out["held"] else _status(inv)
        raise _http_error(404, NOT_FOUND)

    monkeypatch.setattr(paddle, "_request", _request)
    r = _void(boss, org["org_id"], inv)
    out["thread"].join(timeout=30)
    assert out["held"] is False, "the refund waited behind the Paddle call: the void held the row while Paddle answered"
    assert out["refund"].json()["status"] == "cancel_queued", out["refund"].text
    assert out["during"] == "refunded"
    assert r.status_code == 200, r.text
    assert _status(inv) == "void"
    assert _voids()[0].detail["previous_status"] == "refunded", "the void wrote over a refund it never read"


def test_no_transaction_of_the_void_is_open_while_paddle_answers(make_org, monkeypatch, boss):
    """Amendment 2, R2 · the route's read wrote nothing, so its transaction is ended (a rollback) before Paddle is
    asked: while the stub answers, no backend of this database sits idle in a transaction whose last statement read
    `invoices`. The workspace is scoped again for the locked read, which then voids as before."""
    _live(monkeypatch)
    org = make_org(access="pro")
    inv, txn = _receipt(org["org_id"])
    seen: dict = {}

    def _request(method, path, body=None):
        # records, never asserts (memory: stub asserts become route errors)
        with engine.connect() as conn:
            seen["open"] = conn.execute(text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() "
                "AND state LIKE 'idle in transaction%' AND query ILIKE '%invoices%'")).scalar_one()
        raise _http_error(404, NOT_FOUND)

    monkeypatch.setattr(paddle, "_request", _request)
    r = _void(boss, org["org_id"], inv)
    assert r.status_code == 200, r.text
    assert seen["open"] == 0, f"{seen['open']} transaction(s) of the void stayed open while Paddle answered"
    assert _status(inv) == "void" and _voids()[0].detail["paddle"] == "not in live"
