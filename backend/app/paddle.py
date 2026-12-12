"""Paddle Billing — checkout creation, signature verification, status mapping.

M2. Built DIRECTLY beside the Stripe code, not behind a shared abstraction: M1
proposed a provider seam and was cut, because an abstraction seam's job is to
hold two live implementations and Stripe has never run here — no key in the
environment, no payment ever taken. Stripe gets deleted once Paddle takes a real
payment; until then the two sit side by side and neither knows about the other.

No SDK dependency. Paddle's REST API is three fields over HTTPS, and
``openai_judge.py`` already set the precedent of using stdlib ``urllib`` rather
than adding a vendor package to the image.

EVERY DETAIL BELOW WAS READ OFF PADDLE'S LIVE DOCUMENTATION, not from memory.
Where the docs disagreed with the brief, the docs won and the report says so.

WHAT THE DOCS ACTUALLY SAY
--------------------------
* Signature header ``Paddle-Signature``, format ``ts=<unix>;h1=<hex>``. The
  signed payload is ``f"{ts}:{raw_body}"`` — HMAC-SHA256 under the notification
  destination's secret. Verified over the RAW BYTES: re-serialising parsed JSON
  changes the bytes and the digest can never match.
* The envelope is ``{event_id, event_type, occurred_at, notification_id, data}``.
  **``event_id`` (``evt_…``) is unique per EVENT; ``notification_id`` (``ntf_…``)
  is unique per DELIVERY ATTEMPT.** Paddle guarantees at-least-once delivery and
  retries whenever the endpoint does not answer 200 within five seconds, so
  ``event_id`` is the only correct idempotency key.
* ``custom_data`` set on a transaction is **copied by Paddle onto the
  subscription** it creates, and onto later transactions from that subscription.
  That is what keeps ``foxy_org_id`` reachable on every subsequent event.
* Subscription statuses are exactly ``trialing`` · ``active`` · ``past_due`` ·
  ``paused`` · ``canceled``.

SECRETS NEVER LEAVE THIS MODULE. The API key and the webhook secret are read
from settings at call time and never logged, never returned, never serialised.
Exception TYPES are logged, never ``str(exc)`` — a urllib error can carry the
request URL, and the API key travels in a header on that request.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .config import get_settings

log = logging.getLogger("foxy.paddle")

_SANDBOX_API = "https://sandbox-api.paddle.com"
_LIVE_API = "https://api.paddle.com"

#: The billing periods a tier can be bought for (L49 · O3). `month` is the default everywhere, so a client that names
#: no interval (the desktop, an older dashboard) buys exactly what it bought before.
MONTH, YEAR = "month", "year"
INTERVALS = (MONTH, YEAR)

#: plan tier → interval → the config attribute holding that price. Only the two tiers M2 sells.
#: L49 · C · each attribute is a comma list of price ids: the first is sold, every one is recognised (`plan_from`).
_PRICE_ATTRS = {
    "pro": {MONTH: "paddle_price_pro", YEAR: "paddle_price_pro_yearly"},
    "max": {MONTH: "paddle_price_max", YEAR: "paddle_price_max_yearly"},
}

# ── transaction origin: who decided this charge (M3b · register #97) ────────
# Verbatim from Paddle's transaction object schema — "Describes how this
# transaction was created" — read off the get-transaction API reference. All six
# values are listed so the next reader does not have to go and find them again:
ORIGIN_API = "api"                    # created via the Paddle API — OUR first purchase
ORIGIN_WEB = "web"                    # created by Paddle.js for a checkout
ORIGIN_SUBSCRIPTION_UPDATE = "subscription_update"          # a change, billed now
ORIGIN_SUBSCRIPTION_RECURRING = "subscription_recurring"    # A RENEWAL
ORIGIN_SUBSCRIPTION_CHARGE = "subscription_charge"          # one-time charge on a sub
ORIGIN_SUBSCRIPTION_PAYMENT_METHOD_CHANGE = "subscription_payment_method_change"

#: The origins that mean SOMEBODY CHOSE THIS PLAN, so the tier the price implies
#: is an instruction rather than an echo of an old one.
#:
#: `api` is what this product's own first purchases carry: the backend creates
#: the transaction with `POST /transactions` and Paddle.js only opens it, so it
#: is API-created even though a human clicked Buy. `web` covers a checkout that
#: creates its own transaction. `subscription_update` is a real plan change
#: billed immediately.
#:
#: Everything else — a renewal, a one-time charge, a $0 payment-method update —
#: re-states a decision already made, and must never overwrite one made since.
PLAN_CHOOSING_ORIGINS = frozenset({
    ORIGIN_API, ORIGIN_WEB, ORIGIN_SUBSCRIPTION_UPDATE,
})


def origin_of(data: dict) -> str:
    """The transaction's `origin`, lowercased. "" when the field is absent."""
    return str((data or {}).get("origin") or "").strip().lower()


def chooses_a_plan(data: dict) -> bool:
    """Whether this transaction may SET the org's tier.

    True for a first purchase or a deliberate change; False for a renewal, which
    only re-charges a decision already recorded.

    AN ABSENT `origin` COUNTS AS CHOOSING, and that direction is deliberate.
    Paddle always sends the field, so the fallback is only reachable on a payload
    that is malformed or predates it. Of the two ways to be wrong, failing to
    upgrade somebody who has just paid is far worse than re-applying a tier that
    already matches — and the second only bites once staff have downgraded by
    hand, which is a state a human can see and correct.
    """
    origin = origin_of(data)
    return True if not origin else origin in PLAN_CHOOSING_ORIGINS


#: Paddle's subscription status → the vocabulary already stored in
#: `organizations.subscription_status` and read by `billing_state`.
#:
#: THIS MAPPING IS NOT ALLOWED TO INVENT A NEW STORED VALUE. Three surfaces and
#: `desktop/foxy_client.py` match the existing strings, several verbatim as
#: constants, so a new one would be a cross-surface break rather than a rename.
#:
#: `trialing` → `active` mirrors what the Stripe path already stores.
#: `paused` → `past_due` is the one genuine judgement here, and it is
#: conservative in the direction that protects the customer: a paused
#: subscription bills nothing, so it is not `active`; but it has not ended and
#: the customer has not left, so calling it `cancelled` would stop capture — and
#: evidence, unlike a payment, cannot be recreated afterwards. `past_due` locks
#: the dashboard after the grace window while capture keeps running, which is
#: exactly the intended treatment of "not paying right now, not gone".
_STATUS_MAP = {
    "active": "active",
    "trialing": "active",
    "past_due": "past_due",
    "paused": "past_due",
    "canceled": "cancelled",
}


def configured() -> bool:
    """True when this deployment can call Paddle at all.

    The API key alone is the switch. `billing.upgrade_session` branches on this,
    so an unset key means every Paddle path is dark and the Stripe branch runs
    exactly as it does today.
    """
    return bool(get_settings().paddle_api_key)


def webhook_configured() -> bool:
    """True when an inbound webhook signature can be verified.

    Separate from `configured()` on purpose — they are different settings and a
    deployment can legitimately hold one without the other. Answering the webhook
    with the API key's state would report the wrong fault.
    """
    return bool(get_settings().paddle_webhook_secret)


def api_base() -> str:
    """Sandbox unless explicitly told otherwise.

    Defaulting to sandbox is the safe direction: a misconfigured `PADDLE_ENV`
    fails against test money rather than real money.
    """
    return _LIVE_API if is_live() else _SANDBOX_API


def is_live() -> bool:
    """`PADDLE_ENV` says live. Anything else, a typo included, is the sandbox."""
    return (get_settings().paddle_env or "").strip().lower() == "live"


def _sandbox_orgs() -> frozenset[str]:
    raw = getattr(get_settings(), "paddle_sandbox_orgs", "") or ""
    return frozenset(part.strip().lower() for part in raw.split(",") if part.strip())


def open_to(org_id) -> bool:
    """May this workspace open a Paddle checkout here? (L49 · A · O4)

    In `live`, everyone: the list is ignored. In the sandbox, only a workspace named in `PADDLE_SANDBOX_ORGS`, so
    the owner can test with sandbox keys on production while every other workspace is answered exactly as an
    unconfigured deployment answers it. `org_id=None` is the anonymous sale-page checkout, which has no workspace to
    list, so the sandbox never sells to it. An empty list in the sandbox sells to nobody. Ids are compared as
    trimmed lowercase strings and never parsed, so a malformed entry matches nothing rather than failing a request.
    """
    if is_live():
        return True
    return org_id is not None and str(org_id).strip().lower() in _sandbox_orgs()


def price_ids(plan_tier: str, interval: str = MONTH) -> list[str]:
    """Every configured price id for a tier and interval, in order: the first is sold, the rest are retired prices
    still recognised. Empty when the tier or the interval is unknown or unset."""
    attr = _PRICE_ATTRS.get((plan_tier or "").strip().lower(), {}).get((interval or "").strip().lower())
    raw = (getattr(get_settings(), attr, "") or "") if attr else ""
    return [part.strip() for part in raw.split(",") if part.strip()]


def price_for(plan_tier: str, interval: str = MONTH) -> str:
    """The Paddle price id this deployment SELLS for a tier and interval (the list's first), or "" if it cannot."""
    ids = price_ids(plan_tier, interval)
    return ids[0] if ids else ""


def map_status(paddle_status: str | None) -> str | None:
    """Paddle's subscription status → our stored vocabulary. None when unknown.

    An unknown status returns None and the caller leaves the stored value alone.
    Paddle can add a status; guessing what an unrecognised one means about access
    is how a customer gets locked out by a vendor's release note.
    """
    return _STATUS_MAP.get((paddle_status or "").strip().lower())


def _request(method: str, path: str, body: dict | None = None) -> dict:
    """One authenticated JSON call to Paddle. Raises on any non-2xx.

    Never logs the key, the header, or `str(exc)`: a `urllib` error renders the
    request URL, and `HTTPError.read()` can echo request context. Only the
    exception type and the status code are considered safe to record.
    """
    settings = get_settings()
    # L49 · a GET carries no body (Paddle's read routes take none); every write sends JSON, `{}` at least.
    payload = None if method == "GET" and body is None else json.dumps(body or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{api_base()}{path}", data=payload, method=method,
        headers={
            "Authorization": f"Bearer {settings.paddle_api_key}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        log.warning("paddle %s %s failed with HTTP %s", method, path, exc.code)
        raise
    except Exception as exc:                       # noqa: BLE001
        log.warning("paddle %s %s failed: %s", method, path, type(exc).__name__)
        raise


def create_checkout(org_id: str | None, plan_tier: str, *,
                    email: str | None = None, interval: str = MONTH) -> str:
    """Create a Paddle transaction and return the hosted checkout URL.

    ``custom_data.foxy_org_id`` is the whole point: it is the same contract
    ``foxy_org_id`` has in Stripe's Checkout metadata, and it is what lets the
    webhook upgrade THIS workspace instead of provisioning a second empty one
    (register #36). Paddle copies it onto the subscription it creates, so every
    later subscription event carries it too.

    ``org_id=None`` was the ANONYMOUS sale-page purchase, which has had no caller
    since L52 · A (`/v1/billing/checkout-session` answers 503 with Paddle
    configured): the key is OMITTED rather than sent empty. The webhook branches
    on its absence to provision instead of upgrade, and an empty string would
    look like a present-but-unresolvable org and be recorded as a failure.

    ⚠ REQUIRES A DEFAULT PAYMENT LINK configured in the Paddle dashboard
    (Checkout → Checkout settings → Default payment link). Paddle refuses to
    create ANY transaction without one, and the returned `checkout.url` is that
    link plus `?_ptxn=<transaction id>`. We deliberately do not override it
    per-transaction: the override has to be an approved domain that loads
    Paddle.js, and this application's dashboard does not.

    ``interval`` (L49 · B) picks the monthly or the yearly price; the tier the
    webhook grants still comes from the price id (`plan_from`).
    """
    price_id = price_for(plan_tier, interval)
    if not price_id:
        raise ValueError(f"no Paddle price configured for plan {plan_tier!r} ({interval})")
    custom: dict = {"foxy_plan": plan_tier}
    if org_id:
        custom["foxy_org_id"] = str(org_id)
    body: dict = {
        "items": [{"price_id": price_id, "quantity": 1}],
        "custom_data": custom,
    }
    if email:
        # Prefills the buyer's email at checkout. Paddle creates the customer
        # record itself as part of the checkout journey, so we deliberately do
        # NOT pre-create one — that would fork a second customer for anyone who
        # already exists under the same address.
        body["customer"] = {"email": email}
    data = (_request("POST", "/transactions", body) or {}).get("data") or {}
    url = ((data.get("checkout") or {}).get("url") or "").strip()
    if not url:
        # Almost always the missing default payment link. Say so: the alternative
        # is an operator staring at an empty 502 for an hour.
        raise RuntimeError(
            "Paddle returned no checkout URL. Is a default payment link set "
            "under Checkout settings?"
        )
    return url


# ── subscriptions and the customer portal (L49 · D, D2, E) ──────────────────
# Read off Paddle's API reference on 2026-11-05 (foxy-extras plans/paddle.md, L49 Step 0):
#   POST  /subscriptions/{id}/cancel            effective_from next_billing_period | immediately; returns the
#                                               subscription; a scheduled cancel is scheduled_change.action "cancel"
#                                               with .effective_at                       (subscription.write)
#   GET   /subscriptions/{id}                   the subscription                         (subscription.read, in .write)
#   PATCH /subscriptions/{id}                   {"scheduled_change": null} removes a scheduled change (subscription.write)
#   POST  /customers/{ctm}/portal-sessions      {"subscription_ids": [...]} -> data.urls.general.overview, a link that
#                                               is "temporary and shouldn't be cached"   (customer_portal_session.write)
# A subscription holding a scheduled change refuses another with 400 `subscription_locked_pending_changes`.

LOCKED_PENDING_CHANGES = "subscription_locked_pending_changes"


def error_code(exc: BaseException) -> str:
    """Paddle's `error.code` on a refused call, lowercased; "" when there is none.

    An HTTPError's body is a stream, so it is read ONCE and the answer kept on the exception: every reader then sees
    the same code. The body is inspected here only, never logged and never returned to a client.
    """
    cached = getattr(exc, "_foxy_paddle_code", None)
    if cached is not None:
        return cached
    code = rid = ""
    if isinstance(exc, urllib.error.HTTPError):
        try:
            body = json.loads(exc.read().decode("utf-8", "replace"))
        except Exception:                                   # noqa: BLE001: an unreadable body has no code
            body = None
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict):
            code = str(error.get("code") or "").strip().lower()
        # L57 · D5 · the same one read keeps Paddle's `meta.request_id`, and only when it has a request id's shape
        meta = body.get("meta") if isinstance(body, dict) else None
        rid = str(meta.get("request_id") or "").strip() if isinstance(meta, dict) else ""
        rid = rid if _REQUEST_ID.fullmatch(rid) else ""
    try:
        exc._foxy_paddle_code = code
        exc._foxy_paddle_request_id = rid
    except Exception:                                       # noqa: BLE001: a frozen exception just re-reads nothing
        pass
    return code


#: L57 · D5 · Paddle's `meta.request_id` is a UUID ("Every response includes a `meta.request_id`", developer.paddle.com,
#: read 2026-11-10). Anything else in that place is not kept.
_REQUEST_ID = re.compile(r"[0-9A-Za-z-]{1,64}")


def request_id(exc: BaseException) -> str:
    """Paddle's `meta.request_id` on a refused call, read by `error_code`'s one read of the body; "" when there is none.
    What Paddle support needs to find the answer it gave, and nothing else from the body."""
    error_code(exc)
    return getattr(exc, "_foxy_paddle_request_id", "") or ""


def _parse_ts(raw) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def scheduled_cancel_at(subscription: dict) -> datetime | None:
    """When this subscription is scheduled to cancel: `scheduled_change.effective_at` when its `action` is `cancel`.
    None for no scheduled change and for a pause or a resume, which say nothing about the subscription ending."""
    change = (subscription or {}).get("scheduled_change") or {}
    if not isinstance(change, dict) or str(change.get("action") or "").strip().lower() != "cancel":
        return None
    return _parse_ts(change.get("effective_at"))


def cancel_at_period_end(subscription_id: str) -> dict:
    """Ask Paddle to end a subscription when the period already paid for ends. Returns the subscription entity."""
    return (_request("POST", f"/subscriptions/{subscription_id}/cancel",
                     {"effective_from": "next_billing_period"}) or {}).get("data") or {}


def get_subscription(subscription_id: str) -> dict:
    """The subscription entity as Paddle holds it now."""
    return (_request("GET", f"/subscriptions/{subscription_id}") or {}).get("data") or {}


def get_transaction(transaction_id: str) -> dict:
    """L57 · D5 · the transaction as this Paddle account holds it (`GET /transactions/{id}`, `transaction.read`).
    `_request` raises on anything but 2xx. Paddle answers 404 with `error.code` `not_found` for an id this account
    does not hold, and lists "an entity in another environment" among the causes, while a sandbox key on the live API
    answers 403 `forbidden` (developer.paddle.com/errors/shared/not_found and /build/tools/sandbox, read 2026-11-10)."""
    return (_request("GET", f"/transactions/{transaction_id}") or {}).get("data") or {}


#: L57 · D5 · a live API key names its environment ("pdl_live_apikey_..."; production's since 2026-11-10).
LIVE_KEY_PREFIX = "pdl_live_"


def live_key_state() -> str:
    """L57 · D5 · whether this deployment can ask Paddle LIVE about a payment: "live" only when `PADDLE_ENV` says live
    (`is_live`) AND the key starts with `pdl_live_`; else "sandbox", "no_key" or "not_live_key". Register #680: a
    404 under the other environment's key or address proves nothing, so either half alone is not enough. Names the
    reason, never the key."""
    if not is_live():
        return "sandbox"
    key = (get_settings().paddle_api_key or "").strip()
    if not key:
        return "no_key"
    return "live" if key.startswith(LIVE_KEY_PREFIX) else "not_live_key"


def clear_scheduled_change(subscription_id: str) -> dict:
    """Remove a subscription's scheduled change (Paddle's documented fix for `subscription_locked_pending_changes`)."""
    return (_request("PATCH", f"/subscriptions/{subscription_id}",
                     {"scheduled_change": None}) or {}).get("data") or {}


def portal_url(customer_id: str, subscription_id: str | None = None) -> str:
    """A fresh link to the customer's Paddle portal overview (card, invoices, the subscription). Never cache it: the
    token on it is temporary. Raises when Paddle answers with no link."""
    body = {"subscription_ids": [subscription_id]} if subscription_id else {}
    data = (_request("POST", f"/customers/{customer_id}/portal-sessions", body) or {}).get("data") or {}
    url = str((((data.get("urls") or {}).get("general") or {}).get("overview") or "")).strip()
    if not url:
        raise RuntimeError("Paddle returned no customer portal URL")
    return url


# ── inbound ─────────────────────────────────────────────────────────────────

class SignatureError(Exception):
    """The Paddle-Signature header is missing, malformed, stale, or wrong."""


def _parse_signature_header(header: str) -> tuple[int, str]:
    """`ts=<unix>;h1=<hex>` → (ts, h1). Raises SignatureError on anything else."""
    ts_raw = sig = ""
    for part in (header or "").split(";"):
        key, _, value = part.partition("=")
        if key.strip() == "ts":
            ts_raw = value.strip()
        elif key.strip() == "h1":
            sig = value.strip()
    if not ts_raw or not sig:
        raise SignatureError("malformed Paddle-Signature header")
    try:
        return int(ts_raw), sig
    except ValueError:
        raise SignatureError("malformed Paddle-Signature timestamp")


def verify_signature(body: bytes, header: str, *, now: float | None = None) -> None:
    """Verify a Paddle webhook signature. Returns None; raises SignatureError.

    ``body`` MUST be the raw bytes as received. Re-serialising parsed JSON
    reorders keys and changes whitespace, and the digest will never match again —
    a failure that looks exactly like an attack.

    The comparison is ``hmac.compare_digest``. Not a style preference: there is a
    published advisory against a Paddle library for using ``==`` here
    (GHSA-mjgf-xj26-9qf9), because a byte-at-a-time comparison leaks the expected
    digest through timing and lets an attacker forge a signature one nibble at a
    time. Constant time or nothing.

    A stale timestamp is rejected before the digest is computed, bounding replay
    of a captured-but-valid request. See `paddle_signature_tolerance_seconds`
    for why the window is 300s rather than Paddle's own 5.
    """
    secret = get_settings().paddle_webhook_secret
    if not secret:
        raise SignatureError("paddle webhook secret is not configured")
    ts, supplied = _parse_signature_header(header)

    tolerance = max(0, int(get_settings().paddle_signature_tolerance_seconds))
    if abs((now if now is not None else time.time()) - ts) > tolerance:
        raise SignatureError("Paddle-Signature timestamp is outside the tolerance window")

    signed_payload = str(ts).encode("ascii") + b":" + body
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        raise SignatureError("Paddle-Signature does not match")


def parse_event(body: bytes) -> dict:
    """The verified envelope as a plain dict. Call only AFTER verify_signature."""
    return json.loads(body.decode("utf-8"))


def org_id_from(data: dict) -> str | None:
    """The workspace this event belongs to, from Paddle's custom_data.

    Present on transactions and — because Paddle copies custom_data onto the
    subscription it creates — on subscription events too.
    """
    custom = (data or {}).get("custom_data") or {}
    value = str(custom.get("foxy_org_id") or "").strip()
    return value or None


def plan_from(data: dict) -> str | None:
    """Which tier was bought, resolved from the PRICE ID rather than trusted.

    `custom_data.foxy_plan` is only a fallback. The price id is what Paddle
    actually charged for, and it is the one field a buyer editing a checkout
    cannot talk us out of — so an org can never be granted a tier it did not pay
    for by tampering with custom data.

    L49 · B and C · EVERY configured id counts, monthly and yearly, sold and
    retired: a subscriber on a price that was later replaced renews on it and
    keeps the tier it bought. Only the first id of each list is ever sold.
    """
    known: dict[str, str] = {}
    for tier, by_interval in _PRICE_ATTRS.items():       # first match wins, in this table's order, as before L49
        for interval in by_interval:
            for pid in price_ids(tier, interval):
                known.setdefault(pid, tier)
    for item in (data or {}).get("items") or []:
        price_id = ((item or {}).get("price") or {}).get("id") or (item or {}).get("price_id")
        if price_id and price_id in known:
            return known[price_id]
    return None


def amount_of(data: dict) -> tuple[int | None, str]:
    """The total a customer actually paid, in MINOR UNITS, and its currency.

    `details.totals.grand_total` and `currency_code`, read off Paddle's
    transaction schema. Paddle sends the amount as a STRING in the lowest
    denomination — "1000" is 10 USD, and also ¥1000, and also 1.000 KWD. It is
    stored exactly as sent and never divided here: how many minor units make a
    major one is a property of the currency (ISO 4217), and dividing by 100
    everywhere understates yen 100x and overstates dinar 10x. Formatting is the
    reader's job, and both surfaces already know how.

    Returns (None, code) when the total is missing or not an integer, never a
    zero. Since L51 (#657) a transaction with no total records no receipt at all
    (`_record_paddle_payment` logs a warning instead), so a missing amount never
    reaches the customer from Paddle.
    """
    code = str((data or {}).get("currency_code") or "usd").strip().lower()[:3] or "usd"
    raw = (((data or {}).get("details") or {}).get("totals") or {}).get("grand_total")
    if raw is None:
        return None, code
    try:
        return int(str(raw).strip()), code
    except (TypeError, ValueError):
        log.warning("paddle transaction carried a non-integer grand_total")
        return None, code


def billing_period(data: dict) -> tuple[datetime | None, datetime | None]:
    """`billing_period.starts_at` / `.ends_at`, both RFC 3339. A one-time charge
    has no period, and None is the honest answer for it."""
    bp = (data or {}).get("billing_period") or {}
    return _parse_ts(bp.get("starts_at")), _parse_ts(bp.get("ends_at"))   # L49 rework 1 · R9: the one parser

#: L52 · C · the events that carry an adjustment (a refund, a credit, a chargeback). Paddle creates an auto-approved
#: refund, and every credit, already `approved`, so `adjustment.created` can itself be the approval;
#: `adjustment.updated` is Paddle's decision on one created `pending_approval` (developer.paddle.com, read 2026-11-07).
ADJUSTMENT_EVENTS = ("adjustment.created", "adjustment.updated")


def _word(value) -> str:
    return str(value or "").strip().lower()


def refund_is_full(adjustment: dict) -> bool:
    """`type: full` (Paddle: "The grand total for the related transaction is adjusted"), or every item `full`. A
    refund made in Paddle's dashboard may come as `partial` with each item refunded in full; S4 shows which. No totals
    comparison (foxy-extras plans/paddle-live.md, Amendment 1, answer 3)."""
    a = adjustment or {}
    if _word(a.get("type")) == "full":
        return True
    items = a.get("items") or []
    return bool(items) and all(_word((item or {}).get("type")) == "full" for item in items)


def refund_to_cancel(adjustment: dict) -> str | None:
    """L52 · C · #650 · the subscription this adjustment says to end NOW, or None.

    The Refund Policy 1.4: "A refund ends the subscription it paid for." So: an APPROVED, FULL `refund` that names a
    subscription. Everything else is None and changes nothing here: `pending_approval` (Paddle has not decided yet),
    `rejected`, a partial refund (the policy's exceptions, an outage or a charge made in error, where the customer
    may keep the plan), a credit (no money goes back), a chargeback (the bank took the money back: a person decides)
    and a refund that names no subscription. A full refund of a one-off charge on a live subscription (Paddle origin
    `subscription_charge`) ends that subscription too: accepted, since this product makes no such charge (Amendment 1).
    """
    a = adjustment or {}
    if _word(a.get("action")) != "refund" or _word(a.get("status")) != "approved" or not refund_is_full(a):
        return None
    sub = str(a.get("subscription_id") or "").strip()
    return sub if sub.startswith("sub_") else None


def refunded_transaction(adjustment: dict) -> str | None:
    """L57 · D2 · #655 · the transaction an APPROVED, FULL `refund` gives back, or None: its receipt then reads
    `refunded` (`refund_receipts.mark_refunded`). `refund_to_cancel`'s test without the subscription: a refund that
    names none gave the money back all the same. Pending, rejected, partial, a credit and a chargeback are None.
    `transaction_id` is required on every adjustment ("ID of the Transaction that this adjustment belongs to",
    developer.paddle.com, `adjustment.created`, read 2026-11-10)."""
    a = adjustment or {}
    if _word(a.get("action")) != "refund" or _word(a.get("status")) != "approved" or not refund_is_full(a):
        return None
    txn = str(a.get("transaction_id") or "").strip()
    return txn if txn.startswith("txn_") else None


def occurred_at(envelope: dict) -> datetime | None:
    """The event's own RFC-3339 timestamp, if it parses."""
    return _parse_ts((envelope or {}).get("occurred_at"))   # L49 rework 1 · R9: the one parser
