"""Cancel a workspace's subscription at the processor that holds it (#396).

Until #396, ``POST /v1/account/delete`` set ``organizations.deleted_at`` and
nothing else: Paddle (and the dormant Stripe path) went on renewing, and after
the 30-day purge removed the org row every renewal webhook was still committed
with ``org_id = None`` — a stream of a purged person's billing identity landing
in ``paddle_events`` indefinitely. Owner decision 2026-09-21 (a): cancel at
delete, behind a SECOND confirmation, and tell every member afterwards.

This module is the ONE outward call. It knows which column holds which
processor's subscription id and how each processor is told to cancel; it does
not know about workspaces, confirmations or emails. ``routers/account.py``
calls it after the second confirmation and BEFORE it commits ``deleted_at``,
so a cancel that fails leaves the workspace exactly as it was — the route
answers 502 and says so — and a cancel that succeeds is recorded on the org
(``subscription_status = "cancelled"``) in the same transaction as the delete.

⚠ THE ORDER IS DELIBERATE: processor first, ledger second. If the commit fails
after a successful cancel the customer has stopped paying for a workspace that
still exists, which they can delete again; the other order — deleted in our
ledger, still billing at Paddle — is the defect this module exists to close.

Paddle: ``POST /subscriptions/{id}/cancel`` with ``effective_from:
"immediately"`` (Paddle Billing API). Immediately rather than at the next
billing period: the workspace is gone, so a paid-through period buys nothing,
and a renewal that fires inside the 30-day reversal window would be a renewal
of a deleted workspace. L49 (D2): a subscription that already holds a
scheduled cancel refuses with ``subscription_locked_pending_changes``, so the
scheduled change is removed first (``PATCH scheduled_change: null``) and the
immediate cancel sent once more. Stripe: ``stripe.Subscription.cancel`` — the twin is
wired for the day Stripe runs here; today no org carries a Stripe id
(models.py: "Stripe has never run here — no key, no payment").

Tests plant a double at each processor's transport (``paddle._request``, the
``stripe`` module) rather than at this module, so the path, method and body
each processor receives are what is asserted.
"""

from __future__ import annotations

import logging
import urllib.error

from . import paddle
from .config import get_settings

log = logging.getLogger("foxy.billing_processor")

#: The stored word that means "nothing left to cancel" (paddle.map_status).
CANCELLED = "cancelled"
#: What `cancel_subscription` returns: the processor cancelled it now, or it
#: told us there was nothing left to cancel — already cancelled there, or the
#: subscription no longer exists. Both END the subscription, which is what a
#: delete needs; they are recorded apart because they are different facts.
RESULT_CANCELLED = "cancelled"
RESULT_ALREADY_CANCELLED = "already_cancelled"


class ProcessorError(Exception):
    """The processor did not confirm the cancellation. `processor` names it;
    the message carries the exception TYPE of the underlying failure, never
    its text (a urllib error renders the request URL)."""

    def __init__(self, processor: str, cause: BaseException | None = None):
        self.processor = processor
        self.cause_type = type(cause).__name__ if cause is not None else "unknown"
        super().__init__(f"{processor} cancel failed ({self.cause_type})")


def held_subscriptions(org) -> list[tuple[str, str]]:
    """Every (processor, subscription id) this org still holds — the ones a
    delete has to cancel. Empty for a free workspace, for one whose
    subscription is already recorded as cancelled, and for an id-less org.

    Both processors are checked rather than one "current" processor: the two
    id columns are deliberately separate (models.py), and an org that somehow
    carried both would need both cancelled.
    """
    if (org.subscription_status or "").strip().lower() == CANCELLED:
        return []
    held = []
    if (org.paddle_subscription_id or "").strip():
        held.append(("paddle", org.paddle_subscription_id.strip()))
    if (org.stripe_subscription_id or "").strip():
        held.append(("stripe", org.stripe_subscription_id.strip()))
    return held


# ── "already gone" answers ───────────────────────────────────────────────────
# A subscription cancelled in the processor's own dashboard, or by a webhook we
# missed, is still `active` here — and both processors REFUSE to cancel a
# subscription that is already cancelled or that no longer exists. Treating
# that refusal as "try again" made every delete of such a workspace a 502
# forever (review of bf32ebe, finding 1). The processor saying "there is
# nothing left to cancel" is the outcome a delete needs, so it is a success of
# its own kind, recorded as such. Everything else — auth, network, a 5xx, an
# error we do not recognise — stays a ProcessorError: guessing that an unknown
# refusal means "gone" is how a subscription keeps billing.
#
# Paddle Billing answers 404 for an unknown id and 400 with an error `code`
# naming the subscription's state for one that is already canceled; the codes
# are matched by the words they carry ("cancel", "canceled", "not_found")
# rather than an exact list, because Paddle adds codes between releases and
# the body is inspected here only — never logged, never returned to a client.
_GONE_WORDS = ("cancel", "not_found", "notfound")


def _paddle_says_gone(exc: urllib.error.HTTPError) -> bool:
    if exc.code == 404:
        return True
    if exc.code not in (400, 409, 422):
        return False
    # `paddle.error_code` reads the body once and keeps the answer (L49): `_cancel_paddle` asks it first.
    code = paddle.error_code(exc)                   # "" for an unreadable body, which is not "gone"
    return any(word in code for word in _GONE_WORDS)


def _stripe_says_gone(exc: BaseException) -> bool:
    """stripe.error.InvalidRequestError: `resource_missing` for an unknown id,
    or a message saying the subscription is already canceled. Matched by name
    and attributes so the module need not be importable to reason about it."""
    if type(exc).__name__ != "InvalidRequestError":
        return False
    if str(getattr(exc, "code", "") or "") == "resource_missing":
        return True
    return "cancel" in str(getattr(exc, "user_message", "") or str(exc)).lower()


def _restore_period_end(subscription_id: str) -> None:
    """Put a customer's period-end cancel back after D2 removed it and the immediate cancel failed (rework 1, R1).
    Best effort: its outcome is logged by exception type, never its text, and it never raises.

    L50 · Amendment 5 · Paddle refusing the put-back with `subscription_locked_pending_changes` means a scheduled change
    is on the subscription. L51 (H1) · that is all it means: the PATCH may have returned 200, and the change may be a
    scheduled resume rather than the cancel D2 removed, so the log says only what is known, at error level (a person
    has to look), and never "the subscription may renew" or "the removal did not apply"."""
    try:
        paddle.cancel_at_period_end(subscription_id)
        log.warning("paddle: the period-end cancel was put back after a failed immediate cancel")
    except urllib.error.HTTPError as exc:
        if exc.code == 400 and paddle.error_code(exc) == paddle.LOCKED_PENDING_CHANGES:
            log.error("paddle: the period-end cancel was not put back: a scheduled change is on the subscription; "
                      "check it in Paddle")
        else:
            log.error("paddle: the period-end cancel could NOT be put back (HTTP %s); the subscription may renew",
                      exc.code)
    except Exception as exc:                        # noqa: BLE001 - best effort, reported by type
        log.error("paddle: the period-end cancel could NOT be put back (%s); the subscription may renew",
                  type(exc).__name__)


def _cancel_paddle(subscription_id: str) -> str:
    if not paddle.configured():
        # An id with no key to act on it: the cancel cannot happen, and saying
        # "cancelled" would be the lie this module exists to prevent.
        raise ProcessorError("paddle", RuntimeError("PADDLE_API_KEY is not set"))

    def _now() -> None:
        paddle._request("POST", f"/subscriptions/{subscription_id}/cancel",
                        {"effective_from": "immediately"})

    try:
        try:
            _now()
        except urllib.error.HTTPError as exc:
            # L49 · D2 · a subscription the customer already cancelled at period end (`POST /v1/billing/cancel`, or
            # Paddle's portal) holds a scheduled change, and Paddle refuses any other change to it with
            # `subscription_locked_pending_changes`. Its documented fix: remove the scheduled change, then retry.
            # Once: a second refusal, or a failed removal, is the answer below like any other.
            if exc.code != 400 or paddle.error_code(exc) != paddle.LOCKED_PENDING_CHANGES:
                raise
            try:
                paddle.clear_scheduled_change(subscription_id)
                _now()
            except Exception as failed:                # noqa: BLE001 - re-raised below, after the put-back
                # L49 rework 1 · R1 · the customer's period-end cancel was just removed and the immediate cancel
                # failed: left alone, the subscription would renew. Put the period-end cancel back (best effort),
                # then answer the failure as before (the delete's 502). Not when Paddle says it is already gone.
                # L50-d · the removal itself too: a PATCH that fails, above all one that times out, may have landed.
                if not (isinstance(failed, urllib.error.HTTPError) and _paddle_says_gone(failed)):
                    _restore_period_end(subscription_id)
                raise
    except urllib.error.HTTPError as exc:
        if _paddle_says_gone(exc):
            return RESULT_ALREADY_CANCELLED
        raise ProcessorError("paddle", exc) from exc
    except Exception as exc:                        # noqa: BLE001 — every other failure is one answer
        raise ProcessorError("paddle", exc) from exc
    return RESULT_CANCELLED


def _cancel_stripe(subscription_id: str) -> str:
    key = get_settings().stripe_secret_key
    if not key:
        raise ProcessorError("stripe", RuntimeError("STRIPE_SECRET_KEY is not set"))
    try:
        import stripe
        stripe.api_key = key
        stripe.Subscription.cancel(subscription_id)
    except Exception as exc:                        # noqa: BLE001
        if _stripe_says_gone(exc):
            return RESULT_ALREADY_CANCELLED
        raise ProcessorError("stripe", exc) from exc
    return RESULT_CANCELLED


_CANCEL = {"paddle": _cancel_paddle, "stripe": _cancel_stripe}


def cancel_subscription(processor: str, subscription_id: str) -> str:
    """Tell one processor to cancel one subscription, now.

    Returns RESULT_CANCELLED when it did, RESULT_ALREADY_CANCELLED when the
    processor answered that it was already cancelled or no longer exists, and
    raises ProcessorError for anything else."""
    try:
        cancel = _CANCEL[processor]
    except KeyError:
        raise ProcessorError(processor, KeyError("unknown processor")) from None
    result = cancel(subscription_id)
    log.info("subscription %s at %s", result, processor)
    return result
