"""Sign-up, plans and payment: the routes a workspace buys, changes and leaves a plan through, and the two
processor webhooks (#507: this docstring once described only the Stripe webhook).

  POST /v1/signup                       a new workspace, created locked, its first key and an invited admin
  POST /v1/billing/checkout-session     Stripe's anonymous checkout for a paid plan; 503 while Paddle is configured
  POST /v1/billing/upgrade-session      the same for the workspace the caller is signed in to
  GET  /v1/billing/upgrade-request      whether someone here already asked for a bigger plan
  POST /v1/billing/upgrade-request      ask this workspace's admins for a bigger plan
  POST /v1/billing/demo-request         book a demo from the plan page
  GET  /v1/billing/plan                 the caller's plan and subscription
  GET  /v1/billing/plans                the plans this deployment can sell
  GET  /v1/billing/access               whether the dashboard is unlocked, and what it needs if not
  POST /v1/billing/card-setup-session   a $0 card authorisation (Stripe Checkout, mode=setup)
  POST /v1/billing/portal               a billing-portal session to manage the subscription
  POST /v1/billing/cancel               cancel without contacting support
  POST /v1/billing/redeem               redeem an evaluation code on an existing workspace
  POST /v1/webhooks/stripe              Stripe's events, below
  POST /v1/webhooks/paddle              Paddle's events, the same shape (`paddle_webhook`)

The Stripe webhook is durable and idempotent. Every verified event is FIRST written to stripe_events (UNIQUE stripe_event_id →
ON CONFLICT DO NOTHING), so a Stripe retry/replay is a no-op and the billing feed
is fully auditable from the admin site. The event is then dispatched and its
stripe_events row is stamped processed|ignored|failed IN THE SAME transaction as
the org/invoice mutation — a change without a logged event (or vice-versa) can't
happen. Handled events:

  checkout.session.completed (mode=setup)     → record a card on file ($0 auth, P3 §4)
  checkout.session.completed                  → provision org + tag the lead converted
  payment_method.attached / detached          → keep card_on_file honest (portal edits)
  customer.subscription.updated / deleted     → patch subscription_status
  invoice.paid / payment_failed / finalized   → upsert invoices history
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session
from starlette.status import HTTP_200_OK

from .. import (account_audit, billing_processor, billing_state, paddle, password_reset, refund_receipts,
               user_notifications)
from ..org_notifications import looks_like_email
from ..anchor import head_of
from ..auth import (
    current_pepper_id, hash_key, require_role, require_step_up_user, require_user,
    resolve_org, under_previous_pepper, unusable_legacy_hash,
)
from ..config import get_settings
from ..db import SessionLocal, get_db
from ..models import (
    ApiKey, EvaluationCampaign, EvaluationRedemption, Invoice, MarketingLead, Organization,
    PaymentEvent, StripeEvent, User,
)
from .leads import LeadRequest, upsert_lead
from .logs import limiter

log = logging.getLogger("foxy.billing")
router = APIRouter()

_SUBSCRIPTION_EVENTS = ("customer.subscription.updated", "customer.subscription.deleted")
_INVOICE_EVENTS = ("invoice.paid", "invoice.payment_failed", "invoice.finalized")
# Card-on-file lifecycle (P3 §4). `attached` also covers a card added through the
# Stripe billing portal, so the flag stays true no matter which route was used.
_CARD_EVENTS = ("payment_method.attached", "payment_method.detached")


def _event_stamp(result: dict, org_id, event_id: str, event_type: str) -> dict:
    """The columns a dispatched webhook row is stamped with.

    #23 · A WEBHOOK FOR A WORKSPACE THAT DOES NOT EXIST KEEPS NO PAYLOAD. A soft
    delete never cancels the subscription at the processor, so after the org
    row is purged every renewal still arrives, resolves to `org_not_found`, and
    used to be committed `processed` with the FULL payload — name, email,
    billing address — accumulating the purged person's data indefinitely on a
    row no census can reach (org_id is NULL). Such a row now holds only what an
    operator needs to reconcile it: the processor's ids, the event type and the
    mark. The status stays `processed` (the console's vocabulary is unchanged);
    the fact is in the payload. Cancelling at the processor on delete is its
    own entry.

    L52 · two more outcomes. `cancel_queued` (C · #650, an approved full refund) leaves the row `received` with its
    workspace: that row is the marker the worker's `refund_cancels.sweep` acts on, and it keeps its payload, which the
    cancel reads. `failed` (D4 · #662 item 4, a purchase no price matches) stamps `failed` with the reason in `error`,
    so the row is red and replayable on the payment-events page; the webhook still answers 200, since a retry would
    fail the same way.
    """
    if result.get("status") == "cancel_queued":
        return {"org_id": org_id}
    if result.get("status") == "failed":
        return {"status": "failed", "error": str(result.get("reason") or "failed")[:500], "org_id": org_id}
    stamp = {"status": "ignored" if result.get("status") == "ignored" else "processed",
             "org_id": org_id, "processed_at": func.now()}
    if result.get("status") == "org_not_found":
        stamp["payload"] = {"id": event_id, "type": event_type, "org_not_found": True,
                            **{k: result[k] for k in ("customer", "org") if k in result}}
    return stamp


def _generate_api_key() -> str:
    """A new plaintext key, shown once. #580 · its plain SHA-256 is no longer returned: nothing may store it."""
    return "foxy_sk_" + secrets.token_hex(24)


class SignupRequest(BaseModel):
    email: str
    name: str | None = None
    plan: str | None = None          # self-serve signup is always the free tier
    offer_code: str | None = Field(default=None, max_length=128)


def _normalise_offer_code(value: str) -> str:
    return value.strip().upper()


def _offer_email_hash(email_addr: str) -> str:
    """Hash email with a domain-separated pepper for redemption uniqueness."""
    pepper = get_settings().api_key_pepper.encode("utf-8")
    return hmac.new(pepper, f"judge-offer-email:{email_addr}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _offer_code_hash(code: str) -> str:
    """Return the non-reversible, domain-separated campaign-code fingerprint."""
    pepper = get_settings().api_key_pepper.encode("utf-8")
    return hmac.new(pepper, f"judge-offer-code:{code}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


# #417 B5 · the two functions above stay the WRITERS: what is stored is always
# under the current API_KEY_PEPPER, byte-identical to before. These two are what
# a LOOKUP matches — the current pepper's hash, then the previous pepper's while
# a rotation is open. Offers are never re-hashed and carry no pepper id:
# retiring the previous pepper ends every code created before the rotation, and
# the one-per-email rule for redemptions made before it
# (deploy/SECRET_ROTATION_RUNBOOK.md).

def _offer_email_hashes(email_addr: str) -> list[str]:
    """The dedupe is enforced on the STORED value (`uq_evaluation_offer_email`),
    so a check on the current hash alone let the same address redeem again the
    day the pepper changed."""
    return [_offer_email_hash(email_addr),
            *under_previous_pepper(f"judge-offer-email:{email_addr}")]


def _offer_code_hashes(code: str) -> list[str]:
    return [_offer_code_hash(code), *under_previous_pepper(f"judge-offer-code:{code}")]


def _claim_database_campaign(
    db: Session, email_addr: str, supplied: str,
) -> dict | None:
    """Claim an active staff-managed campaign, if the code matches one.

    A transaction advisory lock serializes capacity checks across API workers.
    The row is re-read under ``FOR UPDATE`` after the lock so revocation and
    redemption cannot race with one another.
    """
    now = datetime.now(timezone.utc)
    candidate = db.execute(
        select(EvaluationCampaign.id).where(
            EvaluationCampaign.code_hash.in_(_offer_code_hashes(supplied)),
        )
    ).scalar_one_or_none()
    if candidate is None:
        return None

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:offer_id))"),
                   {"offer_id": str(candidate)})
    campaign = db.execute(
        select(EvaluationCampaign).where(EvaluationCampaign.id == candidate)
        .with_for_update()
    ).scalar_one_or_none()
    if campaign is None or campaign.status != "active":
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")
    if ((campaign.starts_at is not None and campaign.starts_at > now) or
            (campaign.ends_at is not None and campaign.ends_at <= now)):
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")

    email_hash = _offer_email_hash(email_addr)
    already_redeemed = db.execute(
        select(EvaluationRedemption.id).where(
            EvaluationRedemption.offer_id == campaign.offer_id,
            EvaluationRedemption.email_hash.in_(_offer_email_hashes(email_addr)),
        ).limit(1)
    ).scalar_one_or_none()
    redeemed_count = db.execute(
        select(func.count()).select_from(EvaluationRedemption).where(
            EvaluationRedemption.offer_id == campaign.offer_id,
        )
    ).scalar_one()
    if already_redeemed is not None or int(redeemed_count) >= campaign.max_redemptions:
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")

    expires_at = now + timedelta(days=campaign.duration_days)
    return {
        "offer_id": campaign.offer_id,
        "email_hash": email_hash,
        "credits": campaign.credits,
        "expires_at": expires_at,
    }


def _claim_judge_offer(db: Session, email_addr: str, offer_code: str | None) -> dict | None:
    """Validate a database campaign or configured judge code in this txn.

    Database campaigns are the normal staff-managed path. The environment-backed
    offer remains as a deployment-safe fallback so existing installations can
    upgrade to migration 0036 without losing their launch code.
    """
    if not offer_code:
        return None

    settings = get_settings()
    supplied = _normalise_offer_code(offer_code)
    if not supplied:
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")
    try:
        database_offer = _claim_database_campaign(db, email_addr, supplied)
    except ProgrammingError:
        # Keep the deployment-configured launch offer usable while an older
        # instance is being migrated. The failed table lookup aborts the
        # transaction, so clear it before evaluating the fallback.
        db.rollback()
        log.warning("evaluation_campaigns table is unavailable; using env offer fallback")
        database_offer = None
    if database_offer is not None:
        return database_offer

    configured = _normalise_offer_code(settings.judge_offer_code)
    offer_id = settings.judge_offer_id.strip()[:64]
    unavailable = (
        not configured
        or not supplied
        or not offer_id
        or not hmac.compare_digest(supplied, configured)
        or settings.judge_offer_credits <= 0
        or settings.judge_offer_days <= 0
        or settings.judge_offer_max_redemptions <= 0
    )
    if unavailable:
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")

    # Production and integration tests use PostgreSQL. Keeping this guarded makes
    # lightweight local database experiments degrade safely instead of failing on
    # PostgreSQL-specific lock syntax.
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:offer_id))"),
                   {"offer_id": offer_id})

    email_hash = _offer_email_hash(email_addr)
    already_redeemed = db.execute(
        select(EvaluationRedemption.id).where(
            EvaluationRedemption.offer_id == offer_id,
            EvaluationRedemption.email_hash.in_(_offer_email_hashes(email_addr)),
        ).limit(1)
    ).scalar_one_or_none()
    redeemed_count = db.execute(
        select(func.count()).select_from(EvaluationRedemption).where(
            EvaluationRedemption.offer_id == offer_id,
        )
    ).scalar_one()
    if already_redeemed is not None or int(redeemed_count) >= settings.judge_offer_max_redemptions:
        # Do not distinguish an exhausted campaign from a previously redeemed
        # email; the public signup route must not disclose campaign activity.
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")

    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.judge_offer_days)
    return {
        "offer_id": offer_id,
        "email_hash": email_hash,
        "credits": settings.judge_offer_credits,
        "expires_at": expires_at,
    }


@router.post("/v1/signup")
@limiter.limit("5/minute")
def signup(payload: SignupRequest, request: Request, db: Session = Depends(get_db)):
    """Self-serve signup (Phase 6 · 6A): provision a free-tier org + a peppered SDK
    key + an INVITED admin (a set-password link is emailed — no shared password).
    Returns the SDK key ONCE. Since P2 the org is locked until it buys a plan or
    staff approve a demo; the key works from that moment."""
    email_addr = payload.email.strip().lower()
    if not looks_like_email(email_addr):
        raise HTTPException(status_code=422, detail="a valid email is required")

    # Validate any evaluation offer BEFORE the account-exists check so the offer's
    # per-email redemption cap surfaces its own 422 ahead of the generic duplicate-
    # account 409 — a judge re-redeeming the same code gets the offer-specific reason
    # (and offer capacity is never disclosed via a different status code).
    offer = _claim_judge_offer(db, email_addr, payload.offer_code)

    existing = db.execute(select(Organization).where(
        func.lower(Organization.contact_email) == email_addr,
        Organization.deleted_at.is_(None),
    )).scalars().first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="an account already exists for this email")

    plaintext_key = _generate_api_key()
    # P2 (the owner, 2026-10-14): a new account is created LOCKED, free, no
    # approval, so `billing_state.awaiting_approval` holds it until it buys a
    # plan or staff approve a demo. No 7-day clock is started here: approval
    # starts it, because approving takes a day or two and stamping it here would
    # quietly hand someone a five-day demo. `approval_status` stays NULL, which
    # now means "nobody approved this"; Book a demo writes "pending".
    #
    # An evaluation offer is never locked. That relationship was already
    # approved by whoever issued the code, and routing a judge through a queue
    # they have already been invited past would be absurd.
    locked = not offer
    org = Organization(
        # #580 · the key lives in its peppered row below; the legacy column gets a value nobody holds.
        name=(payload.name or email_addr).strip()[:255], api_key_hash=unusable_legacy_hash(),
        plan_tier="premium" if offer else "free", contact_email=email_addr,
        approval_status=None,
        trial_ends_at=None,
        monthly_log_quota=None if offer else get_settings().quota_for("free"),
        evaluation_offer_id=offer["offer_id"] if offer else None,
        evaluation_credit_limit=offer["credits"] if offer else None,
        evaluation_credits_used=0,
        evaluation_ends_at=offer["expires_at"] if offer else None,
    )
    if offer:
        billing_state.grant_by_staff(org)   # #564: an offer staff issued is a grant, so no card gate
    db.add(org)
    db.flush()
    if offer:
        db.add(EvaluationRedemption(
            offer_id=offer["offer_id"], org_id=org.id, email_hash=offer["email_hash"],
            credits_granted=offer["credits"], expires_at=offer["expires_at"],
        ))
    db.add(ApiKey(org_id=org.id, name="primary",
                  key_prefix=plaintext_key[:11] + "…" + plaintext_key[-4:],
                  key_hash=hash_key(plaintext_key), status="active",
                  pepper_id=current_pepper_id()))
    placeholder = bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode()
    admin = User(org_id=org.id, email=email_addr, password_hash=placeholder, role="admin")
    db.add(admin)
    lead = db.execute(select(MarketingLead).where(
        func.lower(MarketingLead.email) == email_addr,
        MarketingLead.status != "churned")).scalars().first()
    if lead is not None:
        lead.status, lead.converted_org_id = "converted", org.id
    db.commit()
    db.refresh(admin)
    # Email the invited admin a set-password link (reuse the 5D invite flow).
    password_reset.issue_reset(db, admin, admin.email, password_reset.sign_in_url(), invite=True)
    response = {
        "status": "created", "org_id": str(org.id), "api_key": plaintext_key,
        "message": "Check your email to set your password.",
        # Honest at the one moment it matters: telling someone only to set a
        # password, when the workspace behind it answers 402 until it has a plan
        # or a demo, is the "broken page" outcome. welcome.html reads this.
        "locked": locked,
    }
    if locked:
        response["message"] = (
            "Check your email to set your password. Then sign in and choose a "
            "plan, or request a demo."           # L36 · welcome.html's own line says when demos open
        )
    if offer:
        response["evaluation_offer"] = {
            "label": "Premium judge access",
            "credits_total": offer["credits"],
            "credits_remaining": offer["credits"],
            "expires_at": offer["expires_at"].isoformat(),
            "no_auto_charge": True,
        }
    return response


class CheckoutRequest(BaseModel):
    email: str
    plan: str = "pro"


#: The published list prices, US dollars, per billing period: pricing.html's two price
#: cards, held to them by tests/test_list_prices.py so the plan page and the pricing page
#: cannot quote two numbers. The processor's amount is still the one charged and
#: is confirmed at checkout; this is the commercial promise the site already makes.
#: L49 (O3) · a year is two months free: 12 months for the price of 10.
LIST_PRICES_USD = {"pro": {"month": 49, "year": 490}, "max": {"month": 199, "year": 1990}}


@router.post("/v1/billing/checkout-session")
@limiter.limit("5/minute")
def checkout_session(payload: CheckoutRequest, request: Request):
    """Create a Stripe Checkout Session for a paid plan and return its URL; the
    webhook provisions the org once payment completes. (Phase 6 · 6A)"""
    s = get_settings()
    # L52 · A · #660 · A PADDLE DEPLOYMENT SELLS NOTHING HERE, live or sandbox. This
    # checkout has no workspace, so a purchase through it has nowhere to land, and no
    # page calls it since the site stopped selling anonymously; every buyer comes
    # through `upgrade-session` with a workspace. It answers as an unconfigured
    # deployment does and never calls Paddle (L49 · A did this for the sandbox only:
    # `open_to(None)` is True in live). Placed before the Stripe config check, so the
    # Stripe path below keeps its exact original ordering (503 before the email check).
    # A checkout made by hand in Paddle still lands on the webhook's no-workspace door,
    # `_paddle_provision`.
    if paddle.configured():
        raise HTTPException(status_code=503, detail="billing not configured")
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    email_addr = payload.email.strip().lower()
    if not looks_like_email(email_addr):
        raise HTTPException(status_code=422, detail="a valid email is required")
    requested_plan = payload.plan.strip().lower()
    plan = billing_state.PLANS.get(requested_plan)
    price_id = getattr(s, plan[0], "") if plan else ""
    if not plan or not price_id:
        raise HTTPException(status_code=422, detail="unknown or unconfigured plan")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        canonical_plan = get_settings().canonical_plan(requested_plan)
        session = stripe.checkout.Session.create(
            mode=plan[1],
            line_items=[{"price": price_id, "quantity": 1}],
            customer_email=email_addr,
            metadata={"foxy_plan": canonical_plan},
            success_url=f"{s.dashboard_url}?checkout=success",
            cancel_url=f"{s.dashboard_url}?checkout=cancel",
        )
        return {"checkout_url": session.url}
    except HTTPException:
        raise
    except Exception as exc:                # noqa: BLE001
        log.warning("checkout session failed: %s", exc)
        raise HTTPException(status_code=502, detail="could not start checkout")


class UpgradeRequest(BaseModel):
    plan: str = "pro"
    # L49 · B · `month` (the default, so the desktop and any older client buy what they bought before) or `year`.
    # Anything else is a plan this deployment does not sell: 422 "unknown or unconfigured plan".
    interval: str = "month"


def _interval(payload: UpgradeRequest) -> str:
    return (payload.interval or "").strip().lower()


#: L49 · Amendment 2, Q3 · the words a workspace already holding a live Paddle subscription is answered with (409),
#: shown verbatim by the dashboard's two buy surfaces. Changing plan or billing period for a subscriber is a feature
#: of its own; until it exists, support does it.
_ALREADY_SUBSCRIBED = ("This workspace already has a subscription. To change plan or billing period, "
                       "email support@foxyaudit.tech.")
_ALREADY_SUBSCRIBED_ENDING = ("This workspace already has a subscription, which ends on {date}. To change plan or "
                              "billing period, email support@foxyaudit.tech.")
#: rework 1 · R7: `paddle.map_status` stores `paused` as `past_due`, so the sentence is true of both.
_PAST_DUE_FIRST = ("This workspace's subscription is waiting on a payment or paused. Open Manage billing, "
                   "or email support@foxyaudit.tech.")


def _paddle_says_ended(org: Organization) -> bool:
    """Rework 1 · R3 · does Paddle say this workspace's subscription has ended? Asked only before a 409.

    Staff Set plan writes `subscription_status = "active"` and keeps a `paddle_subscription_id` whose subscription may
    have ended long ago, so the stored status alone would refuse that workspace forever. Paddle's own `canceled` lets
    the checkout open; `active`, `past_due`, `paused` (anything else) keeps the 409; a failed GET keeps it too, so
    there are never two subscriptions. The failure is logged by type, never its text.

    L50-a · Paddle's 404 is ended as well: no subscription there, nothing to bill twice. After the sandbox run the
    owner's workspace holds a SANDBOX subscription id, which live Paddle answers 404 for. Only a 404: any other
    refusal (a 403 from a key without `subscription.read`) cannot tell, so the 409 stands."""
    try:
        entity = paddle.get_subscription(org.paddle_subscription_id.strip())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return True
        log.warning("paddle subscription check failed for org %s: HTTP %s", org.id, exc.code)
        return False
    except Exception as exc:                 # noqa: BLE001
        log.warning("paddle subscription check failed for org %s: %s", org.id, type(exc).__name__)
        return False
    return str((entity or {}).get("status") or "").strip().lower() == "canceled"


def _held_subscription_refusal(org: Organization) -> str | None:
    """The 409's sentence when this workspace already holds a live Paddle subscription, else None.

    Live means a `paddle_subscription_id` whose stored status is `active` or `past_due`, with or without a scheduled
    cancel: a second checkout would open a SECOND subscription at Paddle and both would bill. A cancelled one (or none)
    buys again."""
    if not (org.paddle_subscription_id or "").strip():
        return None
    status = (org.subscription_status or "").strip().lower()
    if status in billing_state.PAST_DUE:
        return _PAST_DUE_FIRST
    if status != "active":
        return None
    ends = org.subscription_cancel_at
    return (_ALREADY_SUBSCRIBED_ENDING.format(date=ends.astimezone(timezone.utc).date().isoformat())
            if ends else _ALREADY_SUBSCRIBED)


# ── "ask an admin to upgrade" (P4 · #56) ────────────────────────────────────
#
# `upgrade-session` below is `require_role("admin")`, correctly: buying a plan
# spends company money and not everyone on a team should be able to. The cost
# was that a member who wanted a bigger plan had no in-product path at all —
# a 403 that says "ask an admin" is an instruction, not a door.
#
# So this is the door, and it deliberately does NOT start a purchase. It writes
# one notification and nothing else; the admin still decides and still pays.
# The two guards on this file's tests exist to keep that true.
#
# `require_user`, not `require_role`, because a member IS the audience. It is
# the same dependency the gate itself hangs off, so nothing new was invented to
# express "any signed-in member of this org".
#
# REACHABLE WHILE LOCKED, and that took no change to `auth._GATE_EXEMPT`:
# `/v1/billing/` is already exempt and has to be — a lock whose only remedy sits
# behind the lock is a brick. That prefix already carries every route in this
# file, including two that move money (`upgrade-session`, `checkout-session`),
# so a rate-limited write that creates one notification widens nothing. A locked
# member is precisely who most needs to reach it: the lock overlay is the whole
# dashboard for them, and the plan buttons on it are admin-only.


def _upgrade_request_view(user: User, row, *, created: bool | None = None) -> dict:
    """The one shape both verbs answer with.

    `can_purchase` is the SERVER's answer to "may this person buy", so the page
    cannot drift from the route the way a client-side role check would. It is
    the same test `require_role("admin")` applies one route down.
    """
    view = {
        "can_purchase": billing_state.can_buy(user),
        "requested_at": row.created_at.isoformat() if row is not None else None,
        "cooldown_hours": user_notifications.UPGRADE_REQUEST_COOLDOWN_HOURS,
    }
    if created is not None:
        view["created"] = created
    return view


@router.get("/v1/billing/upgrade-request")
@limiter.limit("60/minute")
def upgrade_request_state(request: Request, user: User = Depends(require_user),
                          db: Session = Depends(get_db)):
    """Has anyone here already asked, and when. A pure read.

    The control has to survive a refresh, and the only honest place for that
    state is the row itself — a flag in a page variable would say "sent" until
    the tab closed and then forget, on the one screen whose whole job is telling
    somebody where they stand.
    """
    return _upgrade_request_view(
        user, user_notifications.latest_upgrade_request(db, user.org_id))


@router.post("/v1/billing/upgrade-request")
@limiter.limit("5/minute")
def upgrade_request_create(request: Request, user: User = Depends(require_user),
                           db: Session = Depends(get_db)):
    """Notify this workspace's admins that somebody wants a bigger plan.

    Writes at most one notification per org per cooldown window. A second press
    is answered, not ignored: same 200, same timestamp, `created: false`, so the
    page can say the admins were already told and when rather than pretending
    to send again or appearing to do nothing.
    """
    row, created = user_notifications.record_upgrade_request(db, user.org_id, user)
    return _upgrade_request_view(user, row, created=created)


def _no_demo_to_request(lock) -> dict:
    """The 409 body for a workspace that is not waiting for a grant, by its lock.

    ``reason`` carries the lock's own code (``none`` when it is open), so a client
    can switch on the shared vocabulary; ``message`` is the sentence for a person.
    A payment lock answers with that lock's own sentence, which names the payment
    to make and is written once, in ``billing_state``.
    """
    reason = lock.reason if lock is not None else billing_state.NONE
    if lock is None:
        message = "This workspace already has access, so there is no demo to request."
    elif reason == billing_state.TRIAL_EXPIRED:
        message = ("This workspace has had its demo. Choose a plan to keep going, or "
                   "email support@foxyaudit.tech to talk to us.")
    elif reason == billing_state.EVALUATION_EXPIRED:
        message = ("This workspace has had its evaluation. Choose a plan to keep going, or "
                   "email support@foxyaudit.tech to talk to us.")
    else:
        message = lock.message
    return {"code": "not_awaiting_approval", "reason": reason, "message": message}


@router.post("/v1/billing/demo-request")
@limiter.limit("5/minute")
def demo_request_create(request: Request, background: BackgroundTasks,
                        user: User = Depends(require_user),
                        db: Session = Depends(get_db)):
    """Book a demo from the plan page (pre-paddle P1): the request staff see.

    Two writes, in this order. The workspace is marked ``pending``, which puts it
    at the top of the console's approvals queue and turns the plan page's
    sentence into "your demo request is with our team". Then the request is filed
    as a ``demo`` lead through the site's own lead path, so it reaches the staff
    inbox and the founders' email exactly as the public form's would. The first
    is the record and the second is the doorbell: a failed doorbell is logged by
    type and does not undo the record, which the queue already shows.

    Any member may ask, since it spends nothing. Only a workspace without access
    can (409 otherwise: there is nothing to approve), and a second press answers
    with the first request instead of filing another. The org row is locked FOR
    NO KEY UPDATE: two presses serialise, and a row that merely references the
    workspace (a session's, a notification's) is not blocked by it.

    ⚠ ``populate_existing`` IS THE LOCK'S OTHER HALF (rework 1). ``require_user``
    loads this Organization into the same session, and a locking SELECT that
    returns a row the identity map still holds hands back THAT object, unrefreshed:
    the checks below would read the values from before the lock. A press that
    reached the lock after staff's Approve committed would write ``pending`` over
    ``approved`` and lock the workspace again, and a press that waited on another's
    lock would file a second lead. Measured: today nothing keeps that object alive
    (the identity map holds a clean object weakly), so the SELECT happens to build a
    fresh one; one reference on the request (a ``request.state`` stash, a loaded
    relationship) and both happen. Refreshing under the lock makes the checks read
    what the lock protects, whatever else holds the row.

    The 409 says what is true of THIS workspace (rework 1): open, a demo or an
    evaluation that already ran, or a payment to make. It used to say "already has
    access" to all four.
    """
    org = db.execute(select(Organization).where(Organization.id == user.org_id)
                     .with_for_update(key_share=True)
                     .execution_options(populate_existing=True)).scalar_one()
    if not billing_state.awaiting_approval(org):
        lock = billing_state.dashboard_lock(org)
        db.rollback()
        raise HTTPException(status_code=409, detail=_no_demo_to_request(lock))
    if billing_state.demo_requested(org):
        message = billing_state.pending_lock(org, buyer=billing_state.can_buy(user)).message
        db.rollback()
        return {"demo_requested": True, "created": False, "message": message}
    org.approval_status = "pending"
    # Read before the commit: it ends the tenant scope, and a lazy reload after
    # it would run outside the walls this request was given. L36 (F1): `message`
    # is the lock's sentence from now on (B2), so the page draws it at once.
    org_id, org_name, contact, requester = str(org.id), org.name, org.contact_email, user.email
    message = billing_state.pending_lock(org, buyer=billing_state.can_buy(user)).message
    db.commit()
    lead_db = SessionLocal()
    try:
        upsert_lead(lead_db, background, LeadRequest(
            email=requester, company=(org_name or "")[:255] or None, source="demo",
            subject="demo request from the app",
            message=(f"{requester} asked for a demo from the plan page in the app. "
                     f"Workspace: {org_name} (id {org_id}, contact {contact or 'none'}). "
                     "Approve it in the console: Organizations, awaiting approval only.")),
                    keep_existing=True)
    except Exception as exc:                # noqa: BLE001 - the record is already kept
        log.warning("demo request for org %s filed no lead: %s", org_id, type(exc).__name__)
    finally:
        lead_db.close()
    return {"demo_requested": True, "created": True, "message": message}


@router.post("/v1/billing/upgrade-session")
@limiter.limit("5/minute")
def upgrade_session(request: Request, payload: UpgradeRequest,
                    admin: User = Depends(require_role(billing_state.BUYER_ROLE)),
                    db: Session = Depends(get_db)):
    """Buy a plan for the workspace you are ALREADY signed in to (E1 · #36).

    A SECOND DOOR, NOT A REWRITE
    ----------------------------
    ``/v1/billing/checkout-session`` above is the acquisition flow: anonymous, by
    email, and the webhook provisions a brand-new org from it. That works and the
    sale page depends on it, so it is untouched. (L52 · A: no page calls it any
    more, and with Paddle configured it answers 503.) What it cannot do is upgrade
    somebody who already has a workspace — its Stripe metadata carries no org
    identity, so the webhook has nothing to match on, misses the customer lookup
    (an org that never paid has no ``stripe_customer_id``), and provisions a
    SECOND organisation. The customer pays and lands in an empty workspace while
    the original — holding every audit event they have — stays locked.

    That is the exit door an expired evaluation needs and did not have. This
    route is it: same Checkout, plus ``foxy_org_id``, which is the only thing
    ``_handle_checkout`` needs to upgrade instead of provision. It follows the
    card-setup session's existing pattern for carrying the org.

    Reachable while locked: ``/v1/billing/`` is in ``auth._GATE_EXEMPT``, and it
    has to be — a lock whose only remedy is behind the lock is a brick.
    """
    s = get_settings()
    # M2 — the processor branch, and it is deliberately ONE `if` on this route
    # rather than a new endpoint. The dashboard, the desktop and the admin
    # console all already call `/v1/billing/upgrade-session`; branching here
    # means all three buy through Paddle with zero client changes.
    #
    # `paddle.configured()` is the switch: no `PADDLE_API_KEY`, no Paddle. The
    # Stripe branch below is untouched and still runs when it is the only one
    # configured, which today is neither of them — both are unset, both 503.
    if paddle.configured():
        # L49 · A · in Paddle's sandbox only a workspace on PADDLE_SANDBOX_ORGS buys; every other one is answered
        # exactly as an unconfigured deployment answers it, and never falls through to the Stripe branch below.
        if not paddle.open_to(admin.org_id):
            raise HTTPException(status_code=503, detail="billing not configured")
        return _paddle_upgrade_session(db, admin, payload)
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    org = db.get(Organization, admin.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    requested_plan = payload.plan.strip().lower()
    plan = billing_state.PLANS.get(requested_plan)
    price_id = getattr(s, plan[0], "") if plan else ""
    # L49 · B · Stripe has monthly prices only: a yearly request is a plan it does not sell, never a monthly checkout.
    if not plan or not price_id or _interval(payload) != paddle.MONTH:
        raise HTTPException(status_code=422, detail="unknown or unconfigured plan")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        kwargs = {
            "mode": plan[1],
            "line_items": [{"price": price_id, "quantity": 1}],
            "metadata": {"foxy_org_id": str(org.id),
                         "foxy_plan": s.canonical_plan(requested_plan)},
            "success_url": f"{s.dashboard_url}?checkout=success",
            "cancel_url": f"{s.dashboard_url}?checkout=cancel",
        }
        # Reuse the Stripe customer if this org has ever had one, so an upgrade
        # does not fork a second customer record against the same workspace.
        if org.stripe_customer_id:
            kwargs["customer"] = org.stripe_customer_id
        elif org.contact_email:
            kwargs["customer_email"] = org.contact_email
        session = stripe.checkout.Session.create(**kwargs)
        return {"checkout_url": session.url, "plan": s.canonical_plan(requested_plan)}
    except HTTPException:
        raise
    except Exception as exc:                # noqa: BLE001
        log.warning("upgrade session failed for org %s: %s", org.id, exc)
        raise HTTPException(status_code=502, detail="could not start checkout")


def _paddle_upgrade_session(db: Session, admin: User, payload: UpgradeRequest) -> dict:
    """The Paddle half of `upgrade_session` (M2).

    Same response shape as the Stripe branch — `{checkout_url, plan}` — because
    three shipped clients already read exactly those two keys and this phase is
    not allowed to make any of them change.

    Same status codes, for the same reasons: 503 unconfigured, 404 no workspace,
    422 unknown or unpriced plan, 502 when the processor call fails.
    """
    org = db.get(Organization, admin.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    # L49 · Amendment 2, Q3 · a workspace already holding a live Paddle subscription would open a SECOND one here, and
    # both would bill. Refused before anything reaches Paddle, with words the buy surfaces show as they are.
    refusal = _held_subscription_refusal(org)
    if refusal and _paddle_says_ended(org):
        refusal = None                       # rework 1 · R3: the stored status was stale; Paddle says it ended
    if refusal:
        raise HTTPException(status_code=409, detail=refusal)
    requested_plan = get_settings().canonical_plan(payload.plan.strip().lower())
    interval = _interval(payload)
    if interval not in paddle.INTERVALS or not paddle.price_for(requested_plan, interval):
        # Covers "no such tier", "no such interval" and "this deployment has no
        # price for it". One answer, so a probe cannot tell which exist from the status.
        raise HTTPException(status_code=422, detail="unknown or unconfigured plan")
    try:
        url = paddle.create_checkout(str(org.id), requested_plan,
                                     email=org.contact_email or None, interval=interval)
    except Exception as exc:                 # noqa: BLE001
        # TYPE, never str(exc): the API key travels in a header on this request
        # and a urllib error renders the request it failed on.
        log.warning("paddle upgrade session failed for org %s: %s",
                    org.id, type(exc).__name__)
        raise HTTPException(status_code=502, detail="could not start checkout")
    return {"checkout_url": url, "plan": requested_plan}


def _ts(value) -> datetime | None:
    """Stripe unix timestamp → tz-aware datetime (or None)."""
    if not value:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


@router.post("/v1/webhooks/stripe", status_code=HTTP_200_OK)
async def stripe_webhook(
    request: Request,
    stripe_signature: str = Header(default="", alias="stripe-signature"),
):
    settings = get_settings()
    if not settings.stripe_webhook_secret:
        raise HTTPException(status_code=503, detail="Stripe not configured")

    body = await request.body()
    try:
        import stripe

        event = stripe.Webhook.construct_event(
            body, stripe_signature, settings.stripe_webhook_secret
        )
    except ImportError:
        raise HTTPException(status_code=503, detail="stripe package not installed")
    except stripe.error.SignatureVerificationError:
        raise HTTPException(status_code=400, detail="Invalid webhook signature")
    except Exception as exc:
        log.warning("stripe webhook parse error: %s", exc)
        raise HTTPException(status_code=400, detail="Webhook parse error")

    # Signature is verified above; read fields from the plain JSON. (The stripe
    # Event object's .get() is NOT dict-compatible in stripe v15+ — it raises
    # AttributeError — so never call .get() on it.)
    payload_json = json.loads(body)
    event_id = payload_json.get("id", "")
    event_type = payload_json.get("type", "")
    data_obj = payload_json.get("data", {}).get("object", {})

    db: Session = SessionLocal()
    try:
        # (1) Idempotent durable log. No returned id → we've seen this event: no-op.
        row_id = db.execute(
            pg_insert(StripeEvent)
            .values(stripe_event_id=event_id, type=event_type,
                    payload=payload_json, status="received")
            .on_conflict_do_nothing(index_elements=["stripe_event_id"])
            .returning(StripeEvent.id)
        ).scalar_one_or_none()
        if row_id is None:
            db.rollback()
            return {"status": "duplicate", "type": event_type}

        # (2) Dispatch + stamp the event row in the SAME transaction as the mutation.
        try:
            if event_type == "checkout.session.completed" and data_obj.get("mode") == "setup":
                # A card-on-file setup, NOT a purchase — there is no plan to
                # provision and no payment to record (P3 §4.1).
                result, org_id = _handle_card_setup(db, data_obj)
            elif event_type == "checkout.session.completed":
                result, org_id = _handle_checkout(db, data_obj)
            elif event_type in _CARD_EVENTS:
                result, org_id = _handle_payment_method(db, event_type, data_obj)
            elif event_type in _SUBSCRIPTION_EVENTS:
                result, org_id = _handle_subscription_change(db, data_obj)
            elif event_type in _INVOICE_EVENTS:
                result, org_id = _handle_invoice(db, data_obj)
            else:
                result, org_id = {"status": "ignored", "type": event_type}, None

            db.execute(
                update(StripeEvent).where(StripeEvent.id == row_id)
                .values(**_event_stamp(result, org_id, event_id, event_type))
            )
            db.commit()
            # Post-commit side-effect (never before the row is durable): a fresh
            # Checkout provisioning emails the new admin a set-password link. API
            # keys are deliberately created only from the authenticated dashboard.
            if (event_type == "checkout.session.completed"
                    and result.get("status") == "provisioned"):
                _deliver_credentials(db, org_id)
            return result
        except Exception as exc:  # noqa: BLE001 — persist the failure, never drop the record
            # #104 · the Paddle twin's fix (#99), mirrored: the rollback discards
            # the received row, so the UPDATE this used to run matched nothing and
            # every failed Stripe event was dropped. Re-insert instead, and store
            # the exception TYPE — `str(exc)` on a DB error carries the statement
            # and its bound parameters into a page staff read.
            db.rollback()
            _stripe_record_failure(db, payload_json, event_id, event_type,
                                   type(exc).__name__)
            log.warning("stripe event %s (%s) failed: %s",
                        event_id, event_type, type(exc).__name__)
            raise HTTPException(status_code=500, detail="event processing failed")
    finally:
        db.close()


def _stripe_record_failure(db: Session, payload: dict, event_id: str,
                           event_type: str, reason: str) -> None:
    """Persist a failed Stripe event AFTER its transaction has been rolled back —
    `_paddle_record_failure` for the Stripe table (#104). RE-INSERTS, because the
    received row was written inside the dispatch transaction and the rollback
    took it; ON CONFLICT DO UPDATE so it stays correct if the received row is
    ever committed first. `reason` is an exception type name or a constraint
    name, never `str(exc)`."""
    db.execute(
        pg_insert(StripeEvent)
        .values(stripe_event_id=event_id, type=event_type, payload=payload,
                status="failed", error=reason[:500])
        .on_conflict_do_update(index_elements=["stripe_event_id"],
                               set_={"status": "failed", "error": reason[:500]})
    )
    db.commit()


# ─────────────────────── Paddle webhook (M2) ────────────────────────────────
# A SEPARATE ROUTE, not a rename. `/v1/webhooks/stripe` is a wire contract with
# an endpoint configured at the processor; touching it would break a live
# integration to save a path. Paddle gets its own path, its own table and its own
# handlers, and the two share only the durability SHAPE — which is
# processor-independent and is the reason replay is safe.

#: The events M2 acts on. Everything else is logged and ignored: a processor
#: sends far more than any application handles, and the durable log records all
#: of it either way. (L52 · C adds `paddle.ADJUSTMENT_EVENTS`, `_paddle_apply_adjustment`.)
_PADDLE_PURCHASE_EVENTS = ("transaction.completed", "subscription.created")
#: L52 · D4 · #662 item 4 · a purchase at a price no tier matches: the row's `error`, and the reason Replay re-reads.
UNPRICED = "no matching price"
#: ... and the operators' once-per-transaction alert for it (`notify.alert_operators_once`).
_UNPRICED_MARKER = "ops.paddle_unpriced_purchase"
_PADDLE_STATE_EVENTS = (
    "subscription.activated", "subscription.updated",
    "subscription.canceled", "subscription.past_due", "subscription.paused",
    "subscription.resumed", "subscription.trialing",
)


def _paddle_org(db: Session, data: dict) -> Organization | None:
    """Resolve the workspace an event belongs to, most reliable route first.

    `custom_data.foxy_org_id` is the contract this integration is built on — the
    same one `foxy_org_id` has in Stripe's Checkout metadata, and the fix for
    register #36: without it the webhook cannot tell an upgrade from a new
    customer and provisions a second, empty workspace for someone who already
    had one. Paddle copies custom_data from the transaction onto the subscription
    it creates, so it survives onto every later event.

    The id lookups are the fallback for an event that legitimately has no custom
    data — anything created inside Paddle's own dashboard rather than by us.
    """
    org_id = paddle.org_id_from(data)
    if org_id:
        try:
            org = db.get(Organization, uuid.UUID(str(org_id)))
        except (TypeError, ValueError):
            log.warning("paddle event carried an unparseable foxy_org_id")
            org = None
        if org is not None:
            return org
        log.warning("paddle event carried an unknown foxy_org_id")

    sub_id = str(data.get("id") or data.get("subscription_id") or "").strip()
    if sub_id.startswith("sub_"):
        org = db.execute(select(Organization).where(
            Organization.paddle_subscription_id == sub_id)).scalars().first()
        if org is not None:
            return org
    customer_id = str(data.get("customer_id") or "").strip()
    if customer_id:
        return db.execute(select(Organization).where(
            Organization.paddle_customer_id == customer_id)).scalars().first()
    return None


def _paddle_provision(db: Session, data: dict, plan_tier: str) -> tuple[dict, str | None]:
    """An ANONYMOUS sale-page purchase completed: create the workspace.

    No commit — the caller commits once, together with the event row, and the
    invite email is sent only AFTER that commit.

    This is `_handle_checkout`'s provisioning body, applied to a Paddle payload.
    The two rules it carries are not negotiable and are the reason it is reused
    rather than rewritten:

    * **`api_key_hash` is bound to an unrecoverable random value.** It is a
      required legacy column, and minting a real key here would create a bearer
      secret that has to travel by email. The buyer creates their first named key
      from the dashboard, where plaintext is shown once over an authenticated
      session.
    * **No bearer key is ever emailed.** The invite is a set-password link only.
    """
    customer_email = (data.get("customer_email")
                      or ((data.get("customer") or {}).get("email") if
                          isinstance(data.get("customer"), dict) else None)
                      or "unknown").strip().lower()
    customer_id = str(data.get("customer_id") or "").strip()
    subscription_id = str(data.get("subscription_id") or data.get("id") or "").strip()

    if customer_id:
        existing = db.execute(select(Organization).where(
            Organization.paddle_customer_id == customer_id)).scalar_one_or_none()
        if existing is not None:
            # Already provisioned by an earlier event for this customer. Not an
            # error and not a second workspace — the same answer the Stripe path
            # gives, so a renewal or a re-delivery is inert.
            return ({"status": "already_provisioned", "org_id": str(existing.id)},
                    str(existing.id))

    org = Organization(
        name=customer_email, api_key_hash=unusable_legacy_hash(),
        paddle_customer_id=customer_id or None,
        paddle_subscription_id=subscription_id if subscription_id.startswith("sub_") else None,
        plan_tier=plan_tier, subscription_status="active",
        contact_email=customer_email,
        monthly_log_quota=get_settings().quota_for(plan_tier),
    )
    db.add(org)
    db.flush()   # assign org.id without committing

    db.add(User(
        org_id=org.id, email=customer_email,
        password_hash=bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode(),
        role="admin",
    ))

    # Funnel close: tag an active lead for this email as converted.
    lead = db.execute(
        select(MarketingLead).where(
            func.lower(MarketingLead.email) == customer_email,
            MarketingLead.status != "churned",
        )
    ).scalars().first()
    if lead is not None:
        lead.status = "converted"
        lead.converted_org_id = org.id

    log.info("Paddle: provisioned org %s on %s", org.id, plan_tier)
    return {"status": "provisioned", "org_id": str(org.id),
            "plan_tier": plan_tier}, str(org.id)


def _record_paddle_payment(db: Session, org: Organization, data: dict) -> None:
    """One Paddle transaction, as a customer-visible receipt.

    Keyed on the transaction id, which makes it idempotent: a replayed webhook
    and a staff replay both land on the row already there rather than showing
    the customer the same payment twice.

    The amount is stored in MINOR UNITS exactly as Paddle sent it — see
    `paddle.amount_of` for why nothing is divided by 100 on the way in.

    L51 (#657) · ONLY A TRANSACTION IS A PAYMENT: a `txn_` id with an amount. Both purchase events reach this
    function, and `subscription.created`'s object is a subscription (a `sub_` id, no totals), so every purchase wrote
    a second receipt keyed on the subscription with no amount, which the billing card showed as "None". The plan,
    the ids and the stamp are still set from either event by the caller; only the receipt waits for the money.
    """
    txn = str((data or {}).get("id") or "").strip()
    if not txn:
        # No id means no idempotency key, and a receipt that can duplicate
        # itself on every retry is worse than no receipt.
        log.warning("paddle transaction carried no id; no receipt recorded")
        return
    if not txn.startswith("txn_"):
        return                                     # a subscription event: its transaction brings the receipt
    amount, currency = paddle.amount_of(data)
    if amount is None:
        log.warning("paddle transaction %s carried no total; no receipt recorded", txn)
        return
    starts, ends = paddle.billing_period(data)
    # L57 · D3 · Paddle does not order `transaction.*` against `adjustment.*`: a full refund of this transaction that
    # arrived first writes the receipt `refunded`. A receipt already written is never rewritten (`record_payment`).
    status = "refunded" if refund_receipts.refund_stored_for(db, txn, org.id) else "paid"
    billing_state.record_payment(
        db, org, provider="paddle", reference=txn, amount_cents=amount,
        currency=currency, status=status, period_start=starts, period_end=ends)


def _paddle_renewal(db: Session, org: Organization,
                    data: dict) -> tuple[dict, str | None]:
    """A recurring charge succeeded. Confirm the money; do NOT rewrite the plan.

    No commit — the caller commits once, together with the event row.

    THE DEFECT THIS EXISTS TO STOP (register #97)
    ---------------------------------------------
    Paddle fires ``transaction.completed`` on every renewal, carrying the same
    ``custom_data`` and the same price as the original purchase. Re-applying the
    tier from that price is invisible while the two agree — and the moment staff
    downgrade somebody by hand through ``POST /admin/v1/organizations/{id}/plan``,
    the next renewal silently puts the purchased tier back. Monthly, silent, and
    the two paths that fight are the two paths this product actually uses to
    change a plan.

    So a renewal is allowed to say "they are still paying" and nothing more:

    * ``subscription_status = "active"`` and ``past_due_since = None`` — a
      completed charge is exactly the evidence that a dunning clock should stop.
    * the Paddle ids are bound if they were missing, because an id we did not
      have is new information rather than a contradiction.
    * the evaluation and the trial end, for the same reason they end on a
      purchase: this org is paying.
    * ``plan_tier`` and ``monthly_log_quota`` are NOT touched. Whatever set them
      last — a purchase, or a human — keeps them.

    A divergence between the renewal's price and the stored tier is logged at
    INFO rather than acted on. It is the normal shape of a staff downgrade, so
    it is not a warning; but it is worth being able to find in a log when
    somebody asks why a customer is on a tier their invoice does not match.
    """
    priced_tier = paddle.plan_from(data)
    customer_id = str(data.get("customer_id") or "").strip()
    subscription_id = str(data.get("subscription_id") or data.get("id") or "").strip()
    if customer_id and not org.paddle_customer_id:
        org.paddle_customer_id = customer_id
    if subscription_id.startswith("sub_") and not org.paddle_subscription_id:
        org.paddle_subscription_id = subscription_id

    org.subscription_status = "active"
    org.past_due_since = None
    # #586 · the evaluation, the trial and the staff grant (#564) end in one call, as on every processor payment.
    billing_state.on_processor_payment(db, org, via="paddle_renewal")
    # A renewal is money the customer paid, so it earns a receipt too. Without
    # this they would see month one and then silence.
    _record_paddle_payment(db, org, data)

    stored = (org.plan_tier or "").strip().lower()
    if priced_tier and priced_tier != stored:
        log.info("Paddle renewal for org %s is priced %s while the org is on %s; "
                 "leaving the stored tier alone", org.id, priced_tier, stored or "none")
    return ({"status": "renewed", "org_id": str(org.id), "plan_tier": org.plan_tier},
            str(org.id))


def _paddle_apply_purchase(db: Session, data: dict,
                           occurred: datetime | None = None) -> tuple[dict, str | None]:
    """A purchase completed: put the right workspace on the plan it paid for.

    No commit — the caller commits once, together with the event row.

    TWO DOORS, AND THE BRANCH IS THE ABSENCE OF A FIELD. An AUTHENTICATED upgrade
    carries `custom_data.foxy_org_id` and upgrades THAT workspace; an ANONYMOUS
    sale-page purchase carries none, because no workspace existed when the
    checkout was created, and provisions one. That is exactly the branch
    `_handle_checkout` makes for Stripe, and keeping one rule for both processors
    is what stops a paying customer landing in a second empty workspace.

    The tier comes from the PRICE ID, not from `custom_data.foxy_plan`. The price
    is what Paddle actually charged for; custom data is something we put on the
    checkout and is the field a determined buyer would try to edit. Resolving
    from the price means an org cannot be granted a tier it did not pay for.

    NOT EVERY `transaction.completed` IS A DECISION. A renewal carries the same
    payload shape and is told apart by the transaction's `origin` — see
    `paddle.chooses_a_plan` and `_paddle_renewal`.
    """
    # A RENEWAL IS NOT A DECISION (register #97). Checked before either door,
    # because a renewal reaches both: an authenticated purchase's custom_data is
    # copied onto the subscription and so onto every later transaction, while an
    # anonymous one's carries no org id and has to be resolved by customer id.
    if not paddle.chooses_a_plan(data):
        org = _paddle_org(db, data)
        if org is None:
            return {"status": "org_not_found"}, None
        return _paddle_renewal(db, org, data)

    plan_tier = paddle.plan_from(data)
    claimed_org = paddle.org_id_from(data)
    txn = str(data.get("id") or "").strip()
    if not claimed_org:
        # The anonymous door. Price it before creating anything: provisioning a
        # workspace on a tier we cannot identify would be inventing a plan.
        # L52 · D4 · #662 item 4 · money was taken: the row is `failed` and the
        # operators are told (after the commit); there is no workspace to hold a receipt.
        if plan_tier is None:
            log.error("paddle purchase %s with no workspace matched no configured price; nothing was created", txn)
            return {"status": "failed", "reason": UNPRICED, "transaction": txn}, None
        return _paddle_provision(db, data, plan_tier)

    org = _paddle_org(db, data)
    if org is None:
        return {"status": "org_not_found"}, None
    if plan_tier is None:
        # A real purchase we cannot price. Do NOT guess a tier — record it as a
        # failure a human can see rather than granting an arbitrary plan.
        # L52 · D4 · #662 item 4 · and it IS recorded so now: `failed` (red and replayable once the price is
        # configured; Replay then applies the plan) and the operators alerted after the commit. Money was taken, so
        # the receipt is recorded (idempotent on the `txn_` id): the buyer's page finds it and, with the plan
        # unchanged, says so. Plan, quota and status are untouched.
        _record_paddle_payment(db, org, data)
        log.error("paddle purchase %s for org %s matched no configured price; the receipt is recorded and no plan "
                  "was applied", txn, org.id)
        return {"status": "failed", "reason": UNPRICED, "transaction": txn}, str(org.id)

    # L50-b · `subscription.created` is ordered like every other subscription event: older than the workspace's stamp,
    # it changes nothing (a late one would clear a cancel the customer scheduled since, and set `active`). The webhook
    # passes no time for `transaction.*`, which are not ordered here, so for them the claim always passes.
    if not _claim_state_time(db, org, occurred):
        return {"status": "ignored", "reason": "stale"}, str(org.id)
    customer_id = str(data.get("customer_id") or "").strip()
    subscription_id = str(data.get("subscription_id") or data.get("id") or "").strip()
    if customer_id:
        org.paddle_customer_id = customer_id
    if subscription_id.startswith("sub_"):
        org.paddle_subscription_id = subscription_id
    org.plan_tier = plan_tier
    org.monthly_log_quota = get_settings().quota_for(plan_tier)
    org.subscription_status = "active"
    org.past_due_since = None            # nothing is owed the moment this lands
    org.subscription_cancel_at = None    # L49 · a new purchase is a new subscription: no end is scheduled for it
    # The clear is the point — see billing_state.end_evaluation. Without it an
    # expired evaluator pays and stays locked, which is register #36 and the
    # exact defect M0 fixed on the staff path.
    # #586 · with the trial (register #101) and the staff grant (#564), in one call.
    billing_state.on_processor_payment(db, org, via="paddle_purchase")
    # The customer-visible receipt (register #94). `payment_events` records the
    # webhook for staff; this is the row the person who paid can actually see.
    _record_paddle_payment(db, org, data)
    log.info("Paddle: upgraded org %s to %s", org.id, plan_tier)
    return {"status": "upgraded", "org_id": str(org.id), "plan_tier": plan_tier}, str(org.id)


def _claim_state_time(db: Session, org: Organization, occurred: datetime | None) -> bool:
    """L50-c · may an event of time `occurred` apply to this workspace? True, and the stamp moved to it, when no event
    newer than it has been applied; False (stale) otherwise. An event with no time cannot be placed: it applies and
    stamps nothing (rework 1, R2).

    ONE CONDITIONAL UPDATE, its row count the answer, and run BEFORE the state is applied. A read-then-compare let two
    deliveries handled at once both pass on the old stamp: the older one then waited at its write and overwrote the
    newer state, moving the stamp back. The UPDATE takes the row's lock (FOR NO KEY UPDATE strength, the one any write
    of these non-key columns takes) and re-reads the stamp under it, so the second delivery waits for the first to
    commit and then sees its stamp. The lock lasts to the commit; the webhook takes no other lock, never the admin
    chain's advisory lock, and staff actions lock this row before the chain, so the order cannot deadlock (memory
    `for-update-deadlocks-with-admin-chain`). The row is then re-read, so what is applied starts from the state the
    lock protects (`past_due_since` reads the status it had)."""
    if occurred is None:
        return True
    claimed = db.execute(
        update(Organization)
        .where(Organization.id == org.id,
               (Organization.paddle_state_at.is_(None)) | (Organization.paddle_state_at <= occurred))
        .values(paddle_state_at=occurred)
        .execution_options(synchronize_session=False)
    ).rowcount
    db.refresh(org)
    return claimed == 1


def _paddle_apply_subscription(db: Session, data: dict,
                               occurred: datetime | None = None) -> tuple[dict, str | None]:
    """A subscription's state changed: map it onto the stored vocabulary.

    `past_due_since` is stamped only on the transition INTO past_due, exactly as
    the Stripe path does and for the same reason: Paddle emits
    `subscription.updated` repeatedly while Retain works a dunning schedule, and
    re-stamping on each one would restart the grace window forever so the lock
    would never fire.
    """
    org = _paddle_org(db, data)
    if org is None:
        return {"status": "org_not_found"}, None
    mapped = paddle.map_status(data.get("status"))
    if mapped is None:
        # An unrecognised status. Leave the stored value alone — guessing what a
        # vendor's new status means about access is how a paying customer gets
        # locked out by somebody else's release note. Checked before the claim
        # below (L50-c), so an event that applies nothing moves no stamp.
        return {"status": "ignored", "reason": "unmapped subscription status"}, str(org.id)
    # Rework 1 · R2 · Paddle delivers out of order: a state event older than the last one applied to this workspace
    # changes nothing (it would bring back a cancel the customer undid, or move the status backwards). An event with
    # no `occurred_at` cannot be placed, so it applies, as before, and stamps nothing. L50-c · decided by one
    # conditional UPDATE under the row's lock (`_claim_state_time`).
    if not _claim_state_time(db, org, occurred):
        return {"status": "ignored", "reason": "stale"}, str(org.id)

    sub_id = str(data.get("id") or "").strip()
    if sub_id.startswith("sub_") and not org.paddle_subscription_id:
        org.paddle_subscription_id = sub_id
    customer_id = str(data.get("customer_id") or "").strip()
    if customer_id and not org.paddle_customer_id:
        org.paddle_customer_id = customer_id

    was = (org.subscription_status or "").strip().lower()
    org.subscription_status = mapped
    if mapped in billing_state.PAST_DUE:
        if was not in billing_state.PAST_DUE:
            org.past_due_since = datetime.now(timezone.utc)
    elif org.past_due_since is not None:
        org.past_due_since = None        # paid, cancelled, or otherwise moved on
    # L49 · D · every state event carries the whole subscription entity (Paddle's webhook reference), so each one says
    # whether an end is scheduled: a scheduled cancel stores its date, anything else clears it (the customer resumed
    # in Paddle's portal, the cancel took effect, or a pause was scheduled, which ends nothing). A late, older event
    # that clears a fresh date heals itself: the next Cancel press meets `subscription_locked_pending_changes` and
    # reads the date back (Amendment 2, Found 3).
    org.subscription_cancel_at = paddle.scheduled_cancel_at(data)
    log.info("Paddle: org %s subscription status → %s", org.id, mapped)
    return {"status": "updated", "subscription_status": mapped}, str(org.id)


def _adjustment_org(db: Session, data: dict) -> Organization | None:
    """The workspace an adjustment belongs to: the subscription it names, else its customer. Not `_paddle_org`, which
    reads the entity's own `id` first; an adjustment's is its `adj_` id, and it carries no custom data."""
    sub = str(data.get("subscription_id") or "").strip()
    if sub.startswith("sub_"):
        org = db.execute(select(Organization).where(
            Organization.paddle_subscription_id == sub)).scalars().first()
        if org is not None:
            return org
    customer = str(data.get("customer_id") or "").strip()
    if customer:
        return db.execute(select(Organization).where(
            Organization.paddle_customer_id == customer)).scalars().first()
    return None


def _paddle_apply_adjustment(db: Session, data: dict) -> tuple[dict, str | None]:
    """L52 · C · #650 · a refund ends the subscription it paid for. No commit, and NO PADDLE CALL here.

    An approved FULL refund that names a subscription (`paddle.refund_to_cancel`) returns `cancel_queued`: the
    webhook commits its row `received` with the workspace, and the worker (`refund_cancels`) cancels that
    subscription immediately at Paddle, once. Not in this request: the webhook is `async` on one uvicorn process,
    `paddle._request` blocks (timeout 20 s, up to three calls when a period-end cancel must be cleared first), and
    Paddle wants an answer within five seconds. A refund for a subscription no workspace holds is still queued: it is
    in this Paddle account, and the refund says it ends.

    Everything else is recorded and changes nothing (foxy-extras plans/paddle-live.md, Amendment 1, answer 3): a
    refund pending approval or rejected, one that names no subscription, a partial refund, a credit, a chargeback (the
    last three at WARNING: a person decides). Paddle's `subscription.canceled` then ends the plan through
    `_paddle_apply_subscription`. Logs carry the action, the status and Paddle's ids, never the adjustment's `reason`.

    L57 · D2 · an approved full refund, with or without a subscription, first marks its transaction's receipt
    `refunded` (`refund_receipts.mark_refunded`), in this transaction, under the one workspace rule. The answers below
    and the row's stamp are as before.
    """
    adj = str(data.get("id") or "").strip()
    action = str(data.get("action") or "").strip().lower()
    status = str(data.get("status") or "").strip().lower()
    sub = str(data.get("subscription_id") or "").strip()
    org = _adjustment_org(db, data)
    org_id = str(org.id) if org is not None else None
    refund_receipts.mark_refunded(db, data, org.id if org is not None else None)
    if paddle.refund_to_cancel(data):
        log.info("paddle refund %s approved in full: subscription %s is queued for an immediate cancel", adj, sub)
        return {"status": "cancel_queued", "adjustment": adj}, org_id
    if action == "refund" and status != "approved":
        log.info("paddle refund %s is %s: nothing changes until Paddle approves it", adj, status or "without a status")
    elif action == "refund" and not sub.startswith("sub_"):
        log.info("paddle refund %s names no subscription: nothing to cancel", adj)
    elif action == "refund":
        log.warning("paddle partial refund %s on %s: the subscription is left running; a person decides", adj, sub)
    elif action in ("credit", "chargeback"):
        log.warning("paddle %s %s on %s: nothing changes here; a person decides", action, adj, sub or "no subscription")
    else:
        log.info("paddle adjustment %s (%s, %s): nothing changes here", adj, action or "no action", status or "no status")
    if org is None:
        return {"status": "org_not_found"}, None
    return {"status": "noted", "action": action, "adjustment_status": status}, org_id


def _alert_unpriced_purchase(db: Session, txn: str, org_id: str | None) -> None:
    """L52 · D4 · #662 item 4 · tell the operators, once per transaction, that money was taken and no plan applied.
    After the commit, like `_deliver_credentials`, and best effort: an alert that fails must not undo the record."""
    from .. import notify
    where = f"workspace {org_id}" if org_id else "no workspace (a checkout made outside this product)"
    body = (f"Paddle took a payment, {txn}, for {where}, at a price this deployment does not sell, so no plan was "
            "applied. Add the price to its PADDLE_PRICE_* setting and replay the event (Payment events), or refund "
            "it in Paddle.")
    try:
        notify.alert_operators_once(
            db, get_settings().alert_email, marker=_UNPRICED_MARKER, key=txn, title="A payment applied no plan",
            body=body, preheader=f"{txn} matched no configured price",
            subject="[Foxy Audit] a payment applied no plan", target_type="payment_event",
            announce=lambda: log.error("paddle purchase %s matched no configured price; operators alerted", txn))
    except Exception as exc:                 # noqa: BLE001 - the record is committed; the alert is best effort
        db.rollback()
        log.error("paddle purchase %s: the operator alert failed (%s)", txn, type(exc).__name__)


def _paddle_record_failure(db: Session, envelope: dict, event_id: str,
                           event_type: str, reason: str) -> None:
    """Persist a failed Paddle event AFTER its transaction has been rolled back.

    RE-INSERTS rather than updating, and that is the whole point. The received
    row is written inside the same transaction as the dispatch — deliberately, so
    a ``processed`` stamp and the mutation it describes are atomic — which means
    ``db.rollback()`` on a failure takes the row with it. The UPDATE that used to
    follow therefore matched ZERO rows and committed nothing: the comment above
    it said "persist the failure, never drop the record", and the record was
    dropped.

    Found by writing a test that asked the table what was in it (P1). Both the
    register entry and this phase's brief described the path as stamping the
    event ``failed``; it did not, and #99 could not be answered without this.

    ON CONFLICT DO UPDATE rather than a bare insert, so it stays correct if a
    future change commits the received row before dispatching.

    L52 · F · a retry now runs on a row that already exists (`failed`), so the
    rollback leaves that row in place and this updates it. The update applies only
    while the row is `failed`, the state this delivery's rollback leaves a row it
    claimed in. Any other committed state is a concurrent delivery's outcome and
    stays: `processed` or `ignored`, and (rework 1 · R3) `received`, which is C's
    refund marker that the worker cancels from; turned `failed`, the sweep would
    never take it and nobody would be told.
    """
    db.execute(
        pg_insert(PaymentEvent)
        .values(provider="paddle", provider_event_id=event_id, type=event_type,
                payload=envelope, status="failed", error=reason[:500])
        .on_conflict_do_update(index_elements=["provider_event_id"],
                               set_={"status": "failed", "error": reason[:500]},
                               where=PaymentEvent.status == "failed")
    )
    db.commit()

@router.post("/v1/webhooks/paddle", status_code=HTTP_200_OK)
async def paddle_webhook(
    request: Request,
    paddle_signature: str = Header(default="", alias="paddle-signature"),
):
    """Durable, idempotent Paddle webhook handling (M2).

    The shape is `stripe_webhook`'s, kept deliberately identical because it is
    processor-independent and it is what makes replay safe: the event is written
    to `payment_events` FIRST (UNIQUE `provider_event_id` → ON CONFLICT DO
    NOTHING, so a retry is a no-op, unless the stored row failed here for a
    reason that is not a constraint's: L52 · F runs that one again), then dispatched, then the row is stamped
    processed|ignored|failed IN THE SAME TRANSACTION as the org mutation. A
    committed change with no logged event, or an event logged as processed whose
    mutation rolled back, cannot happen.

    ⚠ THE IDEMPOTENCY KEY IS `event_id`, NOT `notification_id`. Paddle sends
    both. `notification_id` is unique per DELIVERY ATTEMPT and `event_id` is
    unique per EVENT; Paddle guarantees at-least-once delivery and retries on
    exponential backoff whenever this endpoint does not answer 200 within five
    seconds. Keying on `notification_id` would make every retry a fresh row and
    re-run every side effect it guards.

    Signature verification happens over the RAW BYTES, before anything is parsed
    or stored — an unverified body is not evidence of anything and must never
    reach the database.
    """
    if not paddle.webhook_configured():
        raise HTTPException(status_code=503, detail="Paddle not configured")

    body = await request.body()
    try:
        paddle.verify_signature(body, paddle_signature)
    except paddle.SignatureError:
        # Deliberately one message for malformed, stale and wrong. Telling a
        # caller WHICH check failed helps nobody but an attacker probing it.
        raise HTTPException(status_code=400, detail="Invalid webhook signature")

    try:
        envelope = paddle.parse_event(body)
        event_id = str(envelope.get("event_id") or "")
        event_type = str(envelope.get("event_type") or "")
        data_obj = envelope.get("data") or {}
        if not event_id or not event_type:
            raise ValueError("envelope is missing event_id or event_type")
    except Exception as exc:                 # noqa: BLE001
        log.warning("paddle webhook parse error: %s", type(exc).__name__)
        raise HTTPException(status_code=400, detail="Webhook parse error")

    db: Session = SessionLocal()
    try:
        # (1) Idempotent durable log. No returned id → we have seen this event.
        row_id = db.execute(
            pg_insert(PaymentEvent)
            .values(provider="paddle", provider_event_id=event_id, type=event_type,
                    payload=envelope, status="received")
            .on_conflict_do_nothing(index_elements=["provider_event_id"])
            .returning(PaymentEvent.id)
        ).scalar_one_or_none()
        if row_id is None:
            # L52 · F · A RETRY OF AN EVENT THAT FAILED HERE RUNS AGAIN. The row is already stored, and until L52 that
            # answered every retry "duplicate", so a 500 was never retried at all. A row stored `failed` with any
            # error but a constraint's (`integrity:...`, which fails the same way every time) is claimed by ONE
            # conditional UPDATE back to `received` and handled again in this transaction. Its row lock lasts to the
            # commit, so a second retry at the same moment waits, then finds the row no longer `failed` and is a
            # duplicate. `processed`, `ignored`, `integrity:` and `received` rows (being handled, or C's refund
            # markers, which the worker acts on) stay duplicates.
            row_id = db.execute(
                update(PaymentEvent)
                .where(PaymentEvent.provider_event_id == event_id,
                       PaymentEvent.status == "failed",
                       func.coalesce(PaymentEvent.error, "").notlike("integrity:%"))
                .values(status="received", error=None)
                .returning(PaymentEvent.id)
            ).scalar_one_or_none()
        if row_id is None:
            db.rollback()
            return {"status": "duplicate", "type": event_type}

        # (2) Dispatch + stamp the event row in the SAME transaction as the mutation.
        # Rework 1 · R2 · `subscription.*` events carry their time into the ordering; `transaction.*` do not.
        occurred = paddle.occurred_at(envelope) if event_type.startswith("subscription.") else None
        try:
            if event_type in _PADDLE_PURCHASE_EVENTS:
                result, org_id = _paddle_apply_purchase(db, data_obj, occurred)
            elif event_type in _PADDLE_STATE_EVENTS:
                result, org_id = _paddle_apply_subscription(db, data_obj, occurred)
            elif event_type in paddle.ADJUSTMENT_EVENTS:
                result, org_id = _paddle_apply_adjustment(db, data_obj)    # L52 · C · #650
            else:
                result, org_id = {"status": "ignored", "type": event_type}, None

            db.execute(
                update(PaymentEvent).where(PaymentEvent.id == row_id)
                .values(**_event_stamp(result, org_id, event_id, event_type))
            )
            db.commit()
            # L52 · D4 · after the commit, like the invite below: a purchase no price matches pages the operators once.
            # A transaction only: the same purchase's `subscription.created` fails its row too, unalerted.
            if result.get("reason") == UNPRICED and str(result.get("transaction") or "").startswith("txn_"):
                _alert_unpriced_purchase(db, result["transaction"], org_id)
            # Post-commit side-effect, NEVER before the row is durable: a fresh
            # anonymous purchase emails the new admin a set-password link. The
            # ordering is `stripe_webhook`'s and the reason is the same — a mail
            # failure must not be able to roll back the provisioning and let a
            # retry create a second workspace. `_deliver_credentials` is
            # best-effort and swallows its own errors for that reason. API keys
            # are deliberately never emailed; the buyer mints one from the
            # dashboard after setting a password.
            if result.get("status") == "provisioned":
                _deliver_credentials(db, org_id)
            return result
        except IntegrityError as exc:
            # A CONSTRAINT REFUSED THE WRITE, AND A RETRY CANNOT CHANGE THAT.
            #
            # `paddle_customer_id` is UNIQUE, so one Paddle customer mapping to
            # two organisations lands here (register #99). The constraint stays:
            # two workspaces sharing a billing customer is real corruption, and
            # finding it late is worse than finding it loudly.
            #
            # What changes is the ANSWER. `paddle.py` records the contract —
            # Paddle retries whenever the endpoint does not answer 200 within
            # five seconds — so the old 500 bought a retry schedule that could
            # only reproduce the same violation, forever, on the path money
            # arrives on. Retrying is for a delivery that might succeed next
            # time; a uniqueness violation is deterministic, and the thousandth
            # attempt fails identically. So: keep the row, name the reason,
            # answer 200, and let it surface on the payment-events page where a
            # human can act on it.
            #
            # The reason carries the CONSTRAINT NAME and nothing else. `str(exc)`
            # on an IntegrityError contains the statement and its bound
            # parameters — customer ids, emails — and this row is read by staff.
            # `diag.constraint_name` is a bare SQL identifier.
            db.rollback()
            constraint = getattr(
                getattr(getattr(exc, "orig", None), "diag", None),
                "constraint_name", None)
            reason = "integrity:" + (constraint or "unknown_constraint")
            _paddle_record_failure(db, envelope, event_id, event_type, reason)
            log.error("paddle event %s (%s) violated %s; not retryable, "
                      "answering 200 so Paddle stops", event_id, event_type, reason)
            return {"status": "failed", "reason": reason, "event_id": event_id}
        except Exception as exc:  # noqa: BLE001 — persist the failure, never drop the record
            # Same re-insert, same reason: the rollback above discarded the
            # received row, so the UPDATE this used to run matched nothing and
            # every failed Paddle event was silently lost.
            db.rollback()
            _paddle_record_failure(db, envelope, event_id, event_type,
                                   type(exc).__name__)
            log.warning("paddle event %s (%s) failed: %s",
                        event_id, event_type, type(exc).__name__)
            # Still a 500, still deliberately: anything that is NOT a constraint
            # violation may well be transient (a lock timeout, a provider blip).
            # Paddle retries on its schedule (live: up to 60 attempts over about
            # two days), and since L52 · F its retry claims this `failed` row and
            # runs the handler again (above). Before L52 the retry met the stored
            # row and was answered "duplicate", so it never ran.
            raise HTTPException(status_code=500, detail="event processing failed")
    finally:
        db.close()


def _upgrade_existing_org(db: Session, org_id: str, customer_id: str,
                          subscription_id: str, plan_tier: str) -> tuple[dict, str | None]:
    """A signed-in workspace paid: upgrade THAT org rather than making a new one.

    Reached only from ``/v1/billing/upgrade-session``, which is the only thing
    that puts ``foxy_org_id`` in the Checkout metadata.

    THE CLEAR IS THE POINT (E1 · #36)
    ---------------------------------
    Wiping the four evaluation fields is what actually ends the evaluation
    regime, and M0 moved that to ``billing_state.end_evaluation`` — read its
    docstring for why, and for why the ``EvaluationRedemption`` row stays. It
    lives there because staff activation
    (``admin_orgs.set_organization_plan``) has to do exactly the same thing, and
    two copies of "what ends an evaluation" is the shape D1 was written to stop.
    """
    try:
        oid = uuid.UUID(str(org_id))
    except (TypeError, ValueError):
        log.warning("checkout carried an unparseable foxy_org_id: %r", org_id)
        return {"status": "org_not_found", "org": str(org_id)}, None
    org = db.execute(
        select(Organization).where(Organization.id == oid)
    ).scalar_one_or_none()
    if org is None:
        log.warning("checkout carried an unknown foxy_org_id: %s", org_id)
        return {"status": "org_not_found", "org": str(org_id)}, None

    org.plan_tier = plan_tier
    org.monthly_log_quota = get_settings().quota_for(plan_tier)
    if customer_id:
        org.stripe_customer_id = customer_id
    if subscription_id:
        org.stripe_subscription_id = subscription_id
    org.subscription_status = "active"
    org.past_due_since = None            # nothing is owed the moment this lands
    # #586 · the evaluation, the trial (register #101) and the staff grant (#564) end in one call.
    billing_state.on_processor_payment(db, org, via="stripe_upgrade")

    log.info("Upgraded org %s to %s for customer %s", org.id, plan_tier, customer_id)
    return {"status": "upgraded", "org_id": str(org.id), "plan_tier": plan_tier}, str(org.id)


def _handle_checkout(db: Session, session: dict) -> tuple[dict, str | None]:
    """Provision a new Organization when a Stripe checkout completes, and mark the
    matching marketing lead converted. No commit here — the caller commits once.

    Two doors arrive here. An ANONYMOUS checkout (the sale page) carries only
    ``foxy_plan`` and provisions. An AUTHENTICATED one carries ``foxy_org_id``
    too and upgrades the org that bought it — see ``_upgrade_existing_org``. The
    branch is on the metadata alone, so the acquisition flow is bit-for-bit what
    it was.
    """
    customer_id = session.get("customer", "")
    customer_email = (session.get("customer_email") or "unknown").strip().lower()
    subscription_id = session.get("subscription", "")
    metadata = session.get("metadata") or {}
    plan_tier = get_settings().canonical_plan(metadata.get("foxy_plan") or "pro")
    if plan_tier not in {"pro", "max", "premium"}:
        plan_tier = "pro"

    upgrading = (metadata.get("foxy_org_id") or "").strip()
    if upgrading:
        # Deliberately BEFORE the stripe_customer_id lookup below. An evaluation
        # org that never paid has no customer id, so that lookup would miss and
        # fall through to provisioning a second workspace — the exact bug.
        return _upgrade_existing_org(db, upgrading, customer_id, subscription_id, plan_tier)

    existing = db.execute(
        select(Organization).where(Organization.stripe_customer_id == customer_id)
    ).scalar_one_or_none()
    if existing:
        return {"status": "already_provisioned", "org_id": str(existing.id)}, str(existing.id)

    # ``organizations.api_key_hash`` is a required legacy column. Keep it bound to
    # an unrecoverable random value rather than minting a bearer key that would need
    # to be transported by email. The buyer creates their first named key after
    # setting a password and signing in to the dashboard.
    org = Organization(
        name=customer_email, api_key_hash=unusable_legacy_hash(), stripe_customer_id=customer_id,
        stripe_subscription_id=subscription_id, plan_tier=plan_tier,
        subscription_status="active", contact_email=customer_email,
        monthly_log_quota=get_settings().quota_for(plan_tier),
    )
    db.add(org)
    db.flush()   # assign org.id without committing

    # Make the org usable without sending a bearer secret over email. The invited
    # admin sets a password, signs in, and creates a named SDK key in /v1/keys,
    # where plaintext is returned exactly once over the authenticated session.
    db.add(User(
        org_id=org.id, email=customer_email,
        password_hash=bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode(),
        role="admin",
    ))

    # Funnel close: tag an active lead for this email as converted.
    lead = db.execute(
        select(MarketingLead).where(
            func.lower(MarketingLead.email) == customer_email,
            MarketingLead.status != "churned",
        )
    ).scalars().first()
    if lead is not None:
        lead.status = "converted"
        lead.converted_org_id = org.id

    log.info("Provisioned org %s for customer %s", org.id, customer_id)
    return {"status": "provisioned", "org_id": str(org.id)}, str(org.id)


def _deliver_credentials(db: Session, org_id: str | None) -> None:
    """After checkout commits, email only a password-set invitation.

    Bearer API keys must never be sent by email. The recipient creates a named key
    after signing in, where the dashboard can display it once over an authenticated
    session. Delivery is best-effort so a mail failure cannot trigger a duplicate
    Stripe provisioning attempt.
    """
    if not org_id:
        return
    try:
        admin = db.execute(
            select(User).where(User.org_id == uuid.UUID(str(org_id)), User.role == "admin")
        ).scalars().first()
        if admin is None:
            return
        password_reset.issue_reset(db, admin, admin.email,
                                   password_reset.sign_in_url(), invite=True)
    except Exception as exc:                # noqa: BLE001
        log.warning("credential delivery failed for org %s: %s", org_id, exc)


def _handle_subscription_change(db: Session, subscription: dict) -> tuple[dict, str | None]:
    """Update org subscription_status when Stripe notifies us.

    Also stamps `past_due_since` on the way IN to past_due and clears it on the
    way out, which is what makes the D1 grace window measurable. Only on the
    transition: Stripe emits `customer.subscription.updated` repeatedly while it
    works through its retry schedule, and re-stamping on each one would restart
    the window every time, so it would never expire and the lock would never
    fire.
    """
    customer_id = subscription.get("customer", "")
    status_map = {
        "active": "active", "past_due": "past_due", "canceled": "cancelled",
        # Stripe's `unpaid` means the retries are exhausted, which is strictly
        # worse than past_due. Stored AS `unpaid` since #41: for a year it was
        # folded into past_due, so nothing downstream could tell "retrying" from
        # "gave up", and `logs.py`'s old `{cancelled, unpaid}` capture block was
        # half dead code. What it MEANS for access is billing_state's decision:
        # it sits beside past_due there — locks the dashboard after the grace
        # window, never blocks capture — so un-mapping it cannot drop an org
        # into ENDED and refuse it its own evidence, the failure the old mapping
        # existed to avoid.
        "unpaid": "unpaid", "trialing": "active",
    }
    mapped = status_map.get(subscription.get("status", "unknown"),
                            subscription.get("status", "unknown"))

    org = db.execute(
        select(Organization).where(Organization.stripe_customer_id == customer_id)
    ).scalar_one_or_none()
    if org is None:
        return {"status": "org_not_found", "customer": customer_id}, None
    was = (org.subscription_status or "").strip().lower()
    org.subscription_status = mapped
    if mapped in billing_state.PAST_DUE:
        if was not in billing_state.PAST_DUE:
            org.past_due_since = datetime.now(timezone.utc)
    elif org.past_due_since is not None:
        org.past_due_since = None            # paid, cancelled, or otherwise moved on
    log.info("Updated org %s status → %s", org.id, mapped)
    return {"status": "updated", "subscription_status": mapped}, str(org.id)


def _handle_invoice(db: Session, inv: dict) -> tuple[dict, str | None]:
    """Upsert one invoice into the per-org billing history."""
    customer_id = inv.get("customer", "")
    org = db.execute(
        select(Organization).where(Organization.stripe_customer_id == customer_id)
    ).scalar_one_or_none()
    if org is None:
        return {"status": "org_not_found", "customer": customer_id}, None

    # Scope RLS to this org before writing the RLS-protected invoices row (no-op
    # under the superuser role, required under a hardened one — as worker.py does).
    db.execute(text("SELECT set_config('app.current_org', :oid, true)"),
               {"oid": str(org.id)})

    amount = inv.get("amount_paid") or inv.get("amount_due") or inv.get("total") or 0
    values = {
        "org_id": org.id,
        "stripe_invoice_id": inv.get("id", ""),
        "amount_cents": int(amount),
        "currency": (inv.get("currency") or "usd")[:3],
        "status": (inv.get("status") or "open")[:16],
        "period_start": _ts(inv.get("period_start")),
        "period_end": _ts(inv.get("period_end")),
    }
    db.execute(
        pg_insert(Invoice).values(**values)
        .on_conflict_do_update(
            index_elements=["stripe_invoice_id"],
            set_={"status": values["status"], "amount_cents": values["amount_cents"],
                  "period_start": values["period_start"], "period_end": values["period_end"]},
        )
    )
    return {"status": "invoice_recorded", "invoice": values["stripe_invoice_id"]}, str(org.id)


# ─────────────── plan view + billing portal (P1 · §E) ───────────────────────

class PlanResponse(BaseModel):
    plan_tier: str | None = None
    subscription_status: str | None = None
    trial_ends_at: str | None = None
    monthly_log_quota: int | None = None     # NULL = unlimited
    has_billing_account: bool = False        # a Stripe or Paddle customer exists → portal available (L49 · E)
    # #396 · how long a deleted workspace is kept before the purge (settings
    # `workspaces_purge_days`). Served here so the delete dialogs quote the
    # deployment's own number instead of a literal that drifts from it.
    workspace_purge_days: int = 30
    # L49 · D · when the subscription is scheduled to end (cancelled at period end), or None. The dashboard says
    # "Cancels on <date>" from it and stops offering Cancel, so a reload shows what the press did.
    subscription_cancel_at: str | None = None
    # L52 · rework 1 · R1 · the `txn_` ids of this workspace's purchases that took money and applied no plan
    # (`_unapplied_payments`), newest first, at most five; `[]` when none.
    unapplied_payments: list[str] = Field(default_factory=list)


#: L52 · rework 1 · R1 · how many unapplied purchases the plan read lists at most.
_UNAPPLIED_LISTED = 5


def _unapplied_payments(db: Session, org_id) -> list[str]:
    """L52 · rework 1 · R1 · the `txn_` ids of this workspace's Paddle `transaction.completed` events stored `failed`
    with `UNPRICED` (D4: money taken at a price no tier matches, no plan applied), newest first, at most five.

    The dashboard's return from checkout shows D4's line ("the plan did not change, do not pay again") when its own
    transaction is listed. It used to read `subscription_status`, which can say `active` while no plan applied: a
    staff-granted workspace is `active` already, and the unpriced purchase's own `subscription.*` event writes
    `active` with no price check. The receipt and this row's `failed` stamp commit together, so once the wait finds
    the receipt the row is here. A Replay that applies the plan stamps the row `processed`, and it leaves the list.
    `payment_events` has no RLS (platform-only): the workspace is the WHERE clause."""
    ids = db.execute(
        select(PaymentEvent.payload["data"]["id"].astext)
        .where(PaymentEvent.provider == "paddle", PaymentEvent.org_id == org_id,
               PaymentEvent.type == "transaction.completed", PaymentEvent.status == "failed",
               PaymentEvent.error == UNPRICED)
        .order_by(PaymentEvent.received_at.desc())
        .limit(_UNAPPLIED_LISTED)
    ).scalars().all()
    return [i for i in ids if i]


@router.get("/v1/billing/plan", response_model=PlanResponse)
def billing_plan(org: Organization = Depends(resolve_org), db: Session = Depends(get_db)):
    """Current plan / subscription snapshot for the caller's org (session or key). `db` is the session `resolve_org`
    scoped (FastAPI hands one `get_db` per request to both)."""
    return PlanResponse(
        plan_tier=org.plan_tier,
        subscription_status=org.subscription_status,
        trial_ends_at=org.trial_ends_at.isoformat() if org.trial_ends_at else None,
        monthly_log_quota=org.monthly_log_quota,
        # L49 · E · Paddle's customer portal now opens for a Paddle customer (`billing_portal`), so Manage billing and
        # Cancel show for one, on the dashboard and the desktop alike, with no client change.
        has_billing_account=bool(org.stripe_customer_id or org.paddle_customer_id),
        workspace_purge_days=get_settings().workspaces_purge_days,
        subscription_cancel_at=(org.subscription_cancel_at.astimezone(timezone.utc).isoformat()
                                if org.subscription_cancel_at else None),
        unapplied_payments=_unapplied_payments(db, org.id),
    )


@router.get("/v1/billing/plans")
def billing_plans(org: Organization = Depends(resolve_org)):
    """The plans this deployment can actually sell, for the in-dashboard upgrade
    page (P2 §10.2 — it must not bounce anyone to the marketing site).

    A tier only appears in ``plans`` if ``billing_state.sellable`` (the one test ``checkout_open`` reads): the
    processor ``upgrade_session`` will use has a key and a price id for it, so a
    half-configured deployment offers nothing it cannot complete. No
    processor amount is returned: that lives at the processor and is confirmed at
    checkout. Quota and anchor cadence DO come from config, so they are real.

    ``catalog`` is the plan page's (pre-paddle P1): Pro and Max always, with the
    published list price (``LIST_PRICES_USD``, the pricing page's own number, not
    one invented here) and whether each can be bought on this deployment today.
    ``checkout_open`` is false while no processor is configured, which is when
    ``upgrade-session`` answers 503 "billing not configured"; the page then says
    payments open soon instead of offering a button that cannot work.

    ⚠ BOTH PROCESSORS, and that is what this function's guard is for.
    M2 taught ``upgrade_session`` to use Paddle but left this listing reading only
    ``stripe_price_*``. On a Paddle-only deployment every tier was skipped, the
    upgrade page rendered "No upgrade options available", and the working Paddle
    checkout behind it was unreachable — the button was fine and the list that
    decides whether to show it was empty. The fix then read EITHER processor's
    price, which over-corrected: a Stripe price on a Paddle deployment, or a price
    id with no key, listed a tier the checkout refuses (rework 1, ``sellable``).

    L49 · every answer is for THIS workspace (``sellable(tier, org, ...)``): in Paddle's sandbox a workspace off
    ``PADDLE_SANDBOX_ORGS`` is listed nothing and told checkout is shut. A tier is in ``plans`` when it sells at
    the month (rework 1, R5: what a client sending no interval buys); the catalog keeps ``price_usd_month`` and
    ``sellable`` (monthly) as they were and adds
    ``price_usd_year`` and ``sellable_year``.
    """
    s = get_settings()
    current = (org.plan_tier or "free").strip().lower()

    def _sells(tier: str, interval: str) -> bool:
        return billing_state.sellable(tier, org, interval=interval)

    out = []
    for tier, (_price_attr, mode) in billing_state.PLANS.items():
        # rework 1 · R5: `plans` is what a client that sends no interval can buy, so monthly: the desktop's
        # `plan_choices` reads it and posts no interval. `checkout_open` stays any tier at any interval.
        if not _sells(tier, paddle.MONTH):
            continue                       # not sellable monthly on this deployment, to this workspace
        out.append({
            "tier": tier,
            "mode": mode,                  # subscription | payment (one-time)
            "monthly_log_quota": s.quota_for(tier),
            "anchor_cadence_hours": s.anchor_cadence_for(tier),
            "current": tier == current,
        })
    catalog = [{
        "tier": tier,
        "price_usd_month": prices["month"],
        "price_usd_year": prices["year"],
        "monthly_log_quota": s.quota_for(tier),
        "seat_limit": s.seat_limit_for(tier),
        "anchor_cadence_hours": s.anchor_cadence_for(tier),
        "sellable": _sells(tier, paddle.MONTH),
        "sellable_year": _sells(tier, paddle.YEAR),
        "current": tier == current,
    } for tier, prices in LIST_PRICES_USD.items()]
    return {"current_tier": current, "plans": out, "catalog": catalog,
            "checkout_open": billing_state.checkout_open(org)}


@router.post("/v1/billing/portal")
@limiter.limit("10/minute")
def billing_portal(request: Request, admin: User = Depends(require_role("admin")),
                   db: Session = Depends(get_db)):
    """Create a Stripe billing-portal session so an admin can manage the
    subscription (update card, cancel, view invoices). Admin only. Returns 503
    when billing isn't configured and 400 before the org has a Stripe customer.

    L49 · E · a Paddle customer gets Paddle's customer portal instead: a fresh
    session each press (`POST /customers/{id}/portal-sessions`, its link is
    temporary and never cached here), opened on the overview. On a Paddle
    deployment a workspace that never paid is the 400, not a 503: billing is on,
    there is just nothing to manage yet."""
    s = get_settings()
    org = db.get(Organization, admin.org_id)
    if org is not None and (org.paddle_customer_id or "").strip():
        if not paddle.configured():
            raise HTTPException(status_code=503, detail="billing not configured")
        try:
            url = paddle.portal_url(org.paddle_customer_id.strip(),
                                    (org.paddle_subscription_id or "").strip() or None)
        except Exception as exc:             # noqa: BLE001
            # TYPE, never str(exc): the API key travels in a header on this request.
            log.warning("paddle portal failed for org %s: %s", org.id, type(exc).__name__)
            raise HTTPException(status_code=502, detail="could not open billing portal")
        return {"portal_url": url}
    if paddle.configured() and not (org is not None and org.stripe_customer_id):
        raise HTTPException(status_code=400,
                            detail="no billing account yet: start a paid plan first")
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    if org is None or not org.stripe_customer_id:          # rework 1 · R9: the org loaded above, once
        raise HTTPException(status_code=400,
                            detail="no billing account yet: start a paid plan first")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        session = stripe.billing_portal.Session.create(
            customer=org.stripe_customer_id,
            return_url=f"{s.dashboard_url}?billing=portal",
        )
        return {"portal_url": session.url}
    except HTTPException:
        raise
    except Exception as exc:                 # noqa: BLE001
        log.warning("billing portal failed: %s", exc)
        raise HTTPException(status_code=502, detail="could not open billing portal")


# ─────────────────── payment gate: card on file, never charged (P3 §4) ───────
# The owner's decision: "card captured at signup, never charged without consent."
# The card is collected through a Stripe Checkout session in SETUP mode — a $0
# authorisation that validates the card and stores the payment method, with no
# line items and therefore no possible charge. Nothing added here creates one:
# upgrading goes through /v1/billing/upgrade-session, which the user has to
# start themselves (§4.2).

@router.get("/v1/billing/access")
def billing_access(request: Request, org: Organization = Depends(resolve_org), db: Session = Depends(get_db)):
    """Whether this org's dashboard is unlocked, and what is needed if it is not.

    Honest locked state (§4.6): the UI has to be able to say what is missing and
    why, instead of rendering a broken dashboard. Always 200 — this is the
    endpoint that EXPLAINS the 402, so it must stay readable while locked.

    D1 — `locked` and `reason` answer DIFFERENT questions and the dashboard needs
    both:

    * **`locked`** — is the dashboard actually blocked? Render the locked state
      from this, and only this.
    * **`reason`** — which condition applies, locked or not. A `past_due` org
      inside its grace window is *not* locked and very much needs telling; that
      warning is the entire purpose of the window. It carries the same vocabulary
      as the 402 body's `code`, so the UI switches on one set of strings:
      `none` · `card_required` · `subscription_incomplete` ·
      `subscription_past_due` · `subscription_cancelled` · `trial_expired` ·
      `evaluation_expired` · `evaluation_credits_exhausted` · `account_pending`
      (#565: `billing_state.describe` returns all nine).

    `capture_blocked` is reported separately because it does not follow `locked`:
    a `past_due` org keeps recording evidence while its dashboard is locked, and
    a `cancelled` org stops recording while its dashboard stays open.
    """
    # Whether THIS workspace is asked for a card: the card gate's own answer (billing_state.card_asked).
    required = billing_state.card_asked(org)
    now = datetime.now(timezone.utc)
    # L38 · #631 · B2 offers the plans only to a person who can buy: the cookie path records who is asking
    # (`resolve_org`), and a key is nobody who can
    buyer = billing_state.can_buy(getattr(request.state, "session_user", None))
    lock = billing_state.dashboard_lock(org, now, buyer=buyer)
    condition = billing_state.describe(org, now, buyer=buyer)
    return {
        "card_required": required,
        "card_on_file": bool(org.card_on_file),
        "locked": lock is not None,
        "reason": condition.reason,
        "card": ({"brand": org.card_brand, "last4": org.card_last4,
                  "added_at": org.card_added_at.isoformat() if org.card_added_at else None}
                 if org.card_on_file else None),
        "plan_tier": org.plan_tier,
        "subscription_status": org.subscription_status,
        # #572 · `free_tier_is_free: True` was here and is gone: since pre-paddle P2 there is no free tier, and no
        # client read it (only test_payment_gate.py did).
        # P2 · `grace_ends_at` WAS here and is gone (register #48). One fact had
        # two representations: this ISO string, and the same date built into
        # `message` by `billing_state.describe` ("Update it by 2026-08-14 to keep
        # your dashboard."). The sentence is the one anybody reads — the
        # dashboard renders `message` verbatim into #billBanner — and the field
        # was read by NOTHING: not the dashboard, not the admin console, and not
        # `desktop/`, which never calls this route at all. Checked all three
        # before deleting rather than after.
        #
        # Two representations of one fact is how they drift, and this project
        # already decided which home wins: the sentence that names a condition is
        # written once, by the code that decided it, and every surface renders it
        # verbatim rather than keeping a copy. Sending a machine-readable twin
        # that nobody consumes is the shape of that rule, without the substance.
        "capture_blocked": billing_state.capture_block(org, now) is not None,
        "message": condition.message,
        # pre-paddle P1 · the plan page shows Book a demo until somebody presses
        # it, then says the request is with the team. Read off the row, so it
        # survives a refresh and is the same answer for every member.
        "demo_requested": billing_state.demo_requested(org),
        # rework 1 · how many events this workspace's ledger holds: the height of
        # its chain (`anchor.head_of`, one indexed row, not a count). The lock
        # overlay says "recording starts when your workspace opens" only when it
        # is 0; a workspace that recorded before it was locked is shown its count
        # and its export, because that evidence is its own and stays reachable.
        "events_recorded": head_of(db, org.id)[1],
    }


@router.post("/v1/billing/card-setup-session")
@limiter.limit("10/minute")
def card_setup_session(request: Request, admin: User = Depends(require_role("admin")),
                       db: Session = Depends(get_db)):
    """Start a $0 card authorisation (Stripe Checkout, mode='setup').

    mode='setup' takes NO line_items and creates a SetupIntent, so Stripe validates
    the card and saves it against the customer without moving any money. That is
    what makes "captured, not charged" true — it is not a charge we refund later."""
    s = get_settings()
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    org = db.get(Organization, admin.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        kwargs = {
            "mode": "setup",
            "success_url": f"{s.dashboard_url}?card=added",
            "cancel_url": f"{s.dashboard_url}?card=cancelled",
            "metadata": {"foxy_org_id": str(org.id), "foxy_purpose": "card_on_file"},
        }
        if org.stripe_customer_id:
            kwargs["customer"] = org.stripe_customer_id
        else:
            kwargs["customer_creation"] = "always"
            if org.contact_email:
                kwargs["customer_email"] = org.contact_email
        session = stripe.checkout.Session.create(**kwargs)
        return {"checkout_url": session.url, "mode": "setup", "amount": 0}
    except HTTPException:
        raise
    except Exception as exc:                 # noqa: BLE001
        log.warning("card setup session failed: %s", exc)
        raise HTTPException(status_code=502, detail="could not start card setup")


@router.post("/v1/billing/cancel", dependencies=[Depends(require_step_up_user)])
@limiter.limit("5/minute")
def cancel_subscription(request: Request, admin: User = Depends(require_role("admin")),
                        db: Session = Depends(get_db)):
    """Cancel without contacting support (§4.5).

    Cancels at period end rather than immediately, so the customer keeps what they
    have already paid for; Stripe's webhook flips subscription_status when it
    finalises. Step-up gated like every other irreversible account action.

    L49 · D · a workspace holding a Paddle subscription cancels through Paddle
    (`_paddle_cancel`); the Stripe branch below is unchanged."""
    org = db.get(Organization, admin.org_id)
    if org is not None and (org.paddle_subscription_id or "").strip():
        return _paddle_cancel(db, admin, org)
    s = get_settings()
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    if org is None or not org.stripe_subscription_id:
        raise HTTPException(status_code=400, detail="no active subscription to cancel")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        sub = stripe.Subscription.modify(org.stripe_subscription_id,
                                         cancel_at_period_end=True)
    except HTTPException:
        raise
    except Exception as exc:                 # noqa: BLE001
        log.warning("cancel failed for org %s: %s", org.id, exc)
        raise HTTPException(status_code=502, detail="could not cancel the subscription")
    period_end = (sub.get("current_period_end") if isinstance(sub, dict)
                  else getattr(sub, "current_period_end", None))
    ends = _ts(period_end)
    account_audit.record_account_action(
        db, org_id=org.id, actor_email=admin.email, action="billing.cancel",
        target=str(org.id), detail={"cancel_at_period_end": True})
    db.commit()
    return {"status": "cancelling", "cancel_at_period_end": True,
            "access_until": ends.isoformat() if ends else None}


#: L49 · D · the 409 when Paddle holds a scheduled change on the subscription that is not a cancel (a pause): it
#: refuses a cancel on top of it, and only support can untangle the two.
_OTHER_CHANGE_SCHEDULED = ("Another change to this subscription is already scheduled at Paddle, so it cannot be "
                           "cancelled here. Email support@foxyaudit.tech and we will sort it out.")


def _paddle_cancel(db: Session, admin: User, org: Organization) -> dict:
    """Cancel a Paddle subscription at the end of the period already paid for (L49 · D, Amendment 2 Q1).

    `POST /subscriptions/{id}/cancel` with `effective_from: next_billing_period`: Paddle keeps it `active` (or
    `past_due`) until `scheduled_change.effective_at`, sends `subscription.canceled` on that day, and the webhook
    moves `subscription_status` then. The date is kept on the workspace (`subscription_cancel_at`) so the dashboard
    shows it after a reload and does not offer Cancel twice.

    A second press never reaches a 502:
    * a stored date answers at once, and Paddle is not called;
    * otherwise, when Paddle refuses with `subscription_locked_pending_changes` (cancelled in Paddle's portal, the
      webhook not here yet, or a late older event cleared the date), the subscription is read back: a scheduled
      cancel is stored and returned; any other scheduled change is a 409 in words.
    Same answer shape as the Stripe branch. `billing.cancel` goes into account activity when THIS press cancelled.
    """
    if not paddle.configured():
        raise HTTPException(status_code=503, detail="billing not configured")
    if (org.subscription_status or "").strip().lower() in billing_state.ENDED:
        raise HTTPException(status_code=400, detail="no active subscription to cancel")

    def _answer(ends):
        return {"status": "cancelling", "cancel_at_period_end": True,
                "access_until": ends.astimezone(timezone.utc).isoformat() if ends else None}

    if org.subscription_cancel_at is not None:
        return _answer(org.subscription_cancel_at)
    sub_id = org.paddle_subscription_id.strip()
    cancelled_now = True
    try:
        try:
            entity = paddle.cancel_at_period_end(sub_id)
        except urllib.error.HTTPError as exc:
            if exc.code != 400 or paddle.error_code(exc) != paddle.LOCKED_PENDING_CHANGES:
                raise
            cancelled_now = False
            entity = paddle.get_subscription(sub_id)
            if paddle.scheduled_cancel_at(entity) is None:
                raise HTTPException(status_code=409, detail=_OTHER_CHANGE_SCHEDULED)
    except HTTPException:
        raise
    except urllib.error.HTTPError as exc:
        if billing_processor._paddle_says_gone(exc):
            # Paddle says it is already cancelled or gone: there is nothing to cancel, and the webhook that says so
            # moves the status. A 400 in the words the page already has, never a 502 the press cannot fix.
            raise HTTPException(status_code=400, detail="no active subscription to cancel")
        log.warning("paddle cancel failed for org %s: HTTP %s", org.id, exc.code)
        raise HTTPException(status_code=502, detail="could not cancel the subscription")
    except Exception as exc:                 # noqa: BLE001
        # TYPE, never str(exc): the API key travels in a header on this request.
        log.warning("paddle cancel failed for org %s: %s", org.id, type(exc).__name__)
        raise HTTPException(status_code=502, detail="could not cancel the subscription")
    ends = paddle.scheduled_cancel_at(entity)
    org.subscription_cancel_at = ends
    if cancelled_now:
        account_audit.record_account_action(
            db, org_id=org.id, actor_email=admin.email, action="billing.cancel",
            target=str(org.id), detail={"cancel_at_period_end": True, "processor": "paddle"})
    db.commit()
    return _answer(ends)


class RedeemRequest(BaseModel):
    code: str = Field(min_length=1, max_length=128)


@router.post("/v1/billing/redeem", dependencies=[Depends(require_step_up_user)])
@limiter.limit("5/minute")
def redeem_offer(request: Request, payload: RedeemRequest,
                 admin: User = Depends(require_role("admin")),
                 db: Session = Depends(get_db)):
    """Redeem an evaluation code on an EXISTING organization (round 2 · item 7).

    Signup already does this for a brand-new org. The difference here is that the
    org has a life already, and an evaluation offer is NOT purely additive:
    setting ``evaluation_offer_id`` puts ingestion behind
    ``evaluation_credits_exhausted`` / ``evaluation_expired`` in logs.py. So this
    endpoint refuses far more often than it accepts, and every refusal names its
    own reason.

    Two of the four planned guards did not survive contact with the code:

    * The plan's guard 3 was "refuse if this org already redeemed THIS offer_id".
      ``EvaluationRedemption`` carries ``uq_evaluation_redemption_org``, a UNIQUE
      on ``org_id`` alone — the schema already allows exactly one redemption per
      org, ever. Checking per-offer would let a second campaign through the guard
      and then fail on an IntegrityError instead of a clean 409, so the check
      here is the schema's: ANY prior redemption refuses.

    * The plan's guard 4 was "set only the four evaluation fields; do not touch
      plan_tier, monthly_log_quota or trial_ends_at". That leaves the grant inert.
      logs.py gates ingestion in order: ``trial_expired`` (free tier past
      ``trial_ends_at``) → ``subscription_inactive`` → ``credits_exhausted``
      (``monthly_log_quota``) → the evaluation pair. Guard 1 has already limited
      us to free orgs, so an org arriving here is either past its trial — where
      gate 1 rejects every capture and the credits can never be spent — or inside
      it, where the free monthly quota still caps the grant below the credits
      issued. Applying signup's exact field set is what makes the offer mean what
      it says, and on a free org it is an upgrade rather than the downgrade the
      guard was written to prevent.

    What has NOT been solved, and is disclosed in the UI before the user confirms:
    when the window closes, gate 4 stops capture entirely, so an org that could
    previously capture up to its free quota can capture nothing until it upgrades.
    Nothing clears the evaluation fields on expiry today.
    """
    supplied = _normalise_offer_code(payload.code)
    if not supplied:
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")
    now = datetime.now(timezone.utc)

    # Lock the org BEFORE reading its billing state: two codes redeemed at once
    # must not both pass the no-stacking guard. Nothing else takes the campaign
    # lock and then the org lock, so org → campaign cannot cycle.
    org = db.execute(
        select(Organization).where(Organization.id == admin.org_id).with_for_update()
    ).scalar_one_or_none()
    if org is None or org.deleted_at is not None:
        raise HTTPException(status_code=404, detail="organization not found")

    # Order matters, and not in the order the plan listed them. Because a granted
    # offer sets plan_tier="premium" (see the docstring), an org that has already
    # redeemed LOOKS paid — so running the paid-plan guard first answers a second
    # attempt with "you are on a paid plan", which is both wrong and unactionable.
    # The evaluation-specific reasons have to come first.

    # Guard 2 — one offer at a time, no stacking.
    if org.evaluation_ends_at is not None and org.evaluation_ends_at > now:
        raise HTTPException(status_code=409, detail={
            "code": "evaluation_active",
            "message": "This workspace already has an evaluation offer running. "
                       "Offers do not stack.",
        })

    # Guard 3 — the schema's rule, not the plan's: one redemption per org, ever.
    if db.execute(select(EvaluationRedemption.id).where(
            EvaluationRedemption.org_id == org.id)).scalar_one_or_none() is not None:
        raise HTTPException(status_code=409, detail={
            "code": "already_redeemed",
            "message": "This workspace has already redeemed an evaluation offer.",
        })

    # Guard 1 — never let a gift silently replace a plan someone is paying for.
    # A Stripe subscription is the money signal and is decisive on its own;
    # plan_tier only counts as "paid" when no evaluation offer explains it, since
    # a lapsed offer leaves the tier behind.
    paying = bool(org.stripe_subscription_id) or (org.subscription_status or "").lower() in {
        "active", "trialing", "past_due"}
    if paying or ((org.plan_tier or "free").lower() != "free"
                  and org.evaluation_offer_id is None):
        raise HTTPException(status_code=409, detail={
            "code": "paid_plan",
            "message": "This workspace is on a paid plan. An evaluation offer would replace it "
                       "with a capped, expiring one, so it cannot be redeemed here.",
        })

    # Campaign-side checks: status, window, per-email cap and capacity, all under
    # an advisory lock. Its refusals stay deliberately opaque — an authenticated
    # customer must not be able to probe campaign capacity either.
    offer = _claim_database_campaign(db, (admin.email or "").strip().lower(), supplied)
    if offer is None:
        raise HTTPException(status_code=422, detail="This evaluation offer is unavailable")

    org.evaluation_offer_id = offer["offer_id"]
    org.evaluation_credit_limit = offer["credits"]
    org.evaluation_credits_used = 0
    org.evaluation_ends_at = offer["expires_at"]
    # Guard 4, overruled — see the docstring. Identical to what signup applies.
    org.plan_tier = "premium"
    org.trial_ends_at = None
    org.monthly_log_quota = None
    billing_state.grant_by_staff(org)    # #564: as signup with an offer, no card gate

    db.add(EvaluationRedemption(
        offer_id=offer["offer_id"], org_id=org.id, email_hash=offer["email_hash"],
        credits_granted=offer["credits"], expires_at=offer["expires_at"],
    ))
    account_audit.record_account_action(
        db, org_id=org.id, actor_email=admin.email, action="billing.redeem_evaluation",
        target=offer["offer_id"], detail={"credits": offer["credits"],
                                          "expires_at": offer["expires_at"].isoformat()})
    try:
        db.commit()
    except IntegrityError:
        # uq_evaluation_redemption_org / uq_evaluation_offer_email — the same
        # refusals as above, lost a race. Report them as the guards, not as a 500.
        db.rollback()
        raise HTTPException(status_code=409, detail={
            "code": "already_redeemed",
            "message": "This workspace has already redeemed an evaluation offer.",
        })
    return {
        "status": "redeemed",
        "credits_total": offer["credits"],
        "credits_remaining": offer["credits"],
        "expires_at": offer["expires_at"].isoformat(),
        "no_auto_charge": True,
    }


def _org_for_customer(db: Session, customer_id: str | None) -> Organization | None:
    if not customer_id:
        return None
    return db.execute(select(Organization).where(
        Organization.stripe_customer_id == str(customer_id))).scalars().first()


def _mark_card(org: Organization, card: dict | None) -> None:
    """Record that a card exists, plus a display label. Never stores anything
    chargeable — no payment-method id, no token, no PAN."""
    org.card_on_file = True
    org.card_brand = (str(card.get("brand"))[:32] if card and card.get("brand") else None)
    org.card_last4 = (str(card.get("last4"))[:4] if card and card.get("last4") else None)
    org.card_added_at = datetime.now(timezone.utc)


def _handle_card_setup(db: Session, session: dict) -> tuple[dict, str | None]:
    """checkout.session.completed with mode='setup' — the $0 authorisation landed.

    No commit here; the caller commits once with the event row."""
    org_id = (session.get("metadata") or {}).get("foxy_org_id")
    org = None
    if org_id:
        try:
            org = db.get(Organization, uuid.UUID(str(org_id)))
        except (ValueError, AttributeError):
            org = None
    if org is None:
        org = _org_for_customer(db, session.get("customer"))
    if org is None:
        return {"status": "ignored", "reason": "no matching org"}, None
    # Bind the customer so later portal / cancel calls have one.
    if session.get("customer") and not org.stripe_customer_id:
        org.stripe_customer_id = str(session["customer"])
    _mark_card(org, None)
    return {"status": "card_on_file", "org_id": str(org.id)}, str(org.id)


def _handle_payment_method(db: Session, event_type: str,
                           pm: dict) -> tuple[dict, str | None]:
    """payment_method.attached / .detached — keeps the flag honest when the card
    is managed from the Stripe billing portal rather than our setup session."""
    org = _org_for_customer(db, pm.get("customer"))
    if org is None:
        return {"status": "ignored", "reason": "no matching org"}, None
    if event_type == "payment_method.attached":
        _mark_card(org, pm.get("card") or {})
        return {"status": "card_on_file", "org_id": str(org.id)}, str(org.id)
    # Detached: only clear if Stripe has no other card for this customer. A
    # customer swapping cards fires detached AFTER attached, and clearing blindly
    # would lock a paying customer out of their dashboard for replacing a card.
    try:
        import stripe
        stripe.api_key = get_settings().stripe_secret_key
        remaining = stripe.PaymentMethod.list(customer=org.stripe_customer_id, type="card")
        still_has = bool(getattr(remaining, "data", None) or
                         (remaining.get("data") if isinstance(remaining, dict) else None))
    except Exception as exc:                 # noqa: BLE001
        # Cannot confirm — leave the flag alone. Failing OPEN here only risks
        # showing an unlocked dashboard; failing closed would lock a customer out
        # on a transient Stripe error.
        log.warning("could not list payment methods for org %s: %s", org.id, exc)
        return {"status": "unchanged", "org_id": str(org.id)}, str(org.id)
    if still_has:
        return {"status": "unchanged", "org_id": str(org.id)}, str(org.id)
    org.card_on_file = False
    org.card_brand = org.card_last4 = None
    return {"status": "card_removed", "org_id": str(org.id)}, str(org.id)
