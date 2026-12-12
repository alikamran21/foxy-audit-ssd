"""What an organisation's billing state means for access (D1).

One place that answers three different questions, because before this they were
answered in three places that could not agree:

* ``auth.py`` locked the dashboard for a missing CARD and knew nothing about
  subscriptions at all.
* ``logs.py`` blocked capture on ``{cancelled, unpaid}``.
* ``account.py`` computed ``ingestion_blocked`` from its own copy of that set.

None of the three could say WHICH condition applied, which is what
``GET /v1/billing/access`` now needs in order for the dashboard to render "add a
card" differently from "your last payment failed". Those are different problems
with different fixes, and one message covering both helps nobody.

THE STORED VOCABULARY IS NOT STRIPE'S
-------------------------------------
``billing._handle_subscription_change`` maps Stripe's status names onto ours
before they are stored, and the mapping is lossy in one direction that matters
here — and was, until #41: Stripe's ``unpaid`` — retries exhausted, Stripe has
given up — was stored as ``past_due``, so a stored ``past_due`` covered both
"their bank declined once and Stripe is retrying" and "this subscription is
over and nobody paid". It is stored verbatim now and the two are told apart;
the grace window below still applies to both, because the consequence of a
failed payment is the same at either stage and the window is why that
consequence is not an instant lock.

``canceled`` is stored ``cancelled``; ``trialing`` is stored ``active``.
Everything else Stripe sends is stored verbatim, which is how ``incomplete`` and
``incomplete_expired`` reach us.

WHAT LOCKS, AND WHAT DOES NOT
-----------------------------
The dashboard lock and the capture block are deliberately NOT the same set:

* **Capture is never blocked by ``past_due``.** Evidence is the thing a customer
  would most regret losing and cannot recreate afterwards; a declined card is
  recoverable and their audit trail is not. ``auth.py`` already states this
  principle for the card gate ("a missing card can never cause a customer to
  silently lose audit evidence") and it applies with more force to a customer
  who is mid-retry.
* **``cancelled`` does not lock the dashboard**, though it does stop capture.
  That is today's shipped behaviour and it is kind: someone who left can still
  read and export the evidence they already paid for. Leaving is not owing.
* **An evaluation whose CREDITS ran out does not lock either** (E1). That org is
  still inside a live offer — the window is open, the allowance is simply spent —
  so it keeps reading its own evidence. Only the WINDOW closing locks.

M4a ADDED THE TWO CONDITIONS THAT ARE NOT ABOUT MONEY
-----------------------------------------------------
Until then the lock meant one thing — *you owe us, or you never paid* — and that
sentence was here, and M4a made it false. A demo waiting for approval owes
nothing and has failed at nothing; a demo on day 8 was never asked for a card.
Both are the same new shape: **a granted window that has not opened, or has
closed.** So the lock now means *you owe us, you never paid, or your access was
time-boxed and this is not that time.*

They are also the two places where the dashboard lock and the CAPTURE BLOCK
agree, which is otherwise rare here. A pending workspace must not record either:
the usual "evidence survives every payment problem" reasoning protects a
relationship that exists, and there is not one yet.

WHAT SCOPES THE TRIAL LOCK, AND WHY IT IS NOT A FLAG OR A DATE
--------------------------------------------------------------
It could lock out grandfathered free organisations, which is the one outcome the
owner ruled out, and nobody has production access to count them. So it is scoped
by CONSTRUCTION: it fires only on ``approval_status == "approved"``, a column
nothing but the demo route writes, and migration 0064 back-fills nothing. Every
organisation that already exists holds NULL and is exempt without anybody
counting anything — no cutoff date to be wrong the moment it passes, and no
setting whose default decides whether real customers keep their dashboards.

P2 ENDED THE GRANDFATHERING, AND THE TRIAL LOCK'S SCOPE DID NOT MOVE
--------------------------------------------------------------------
The owner, 2026-10-14 (foxy-extras plans/pre-paddle-fixes.md, P2): no dashboard
without payment or a staff grant, for new accounts and existing free ones alike.
That is ``awaiting_approval``'s job now, not the trial lock's: a free workspace
nobody approved is locked by ``pending_lock`` whatever its trial stamp says, so
the trial lock still fires only on ``approved`` and still means one thing, an
approved demo whose week is over.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import paddle
from .config import get_settings

log = logging.getLogger("foxy.billing_state")

# ── the stored statuses, grouped by what they mean ──────────────────────────
#: Never activated: a subscription was created and its first payment never
#: completed (an abandoned SCA challenge, a declined first charge). Nothing was
#: ever paid, so there is no grace to extend.
NEVER_ACTIVATED = frozenset({"incomplete", "incomplete_expired"})
#: Owing: paid before, not paying now. Recoverable — see the grace window.
#: ``unpaid`` is Stripe's "retries exhausted" and is stored verbatim since #41;
#: it is HERE and not in ENDED because the consequence D1 chose for a failed
#: payment — lock the dashboard once the grace window ends, never stop the
#: evidence — does not change when the bank has said no for the last time.
#: The stamp is taken on the transition INTO this set, so past_due → unpaid
#: keeps the window that was already running rather than restarting it.
PAST_DUE = frozenset({"past_due", "unpaid"})
#: Over. Blocks capture, not the dashboard.
ENDED = frozenset({"cancelled"})

# ── the reasons, as the wire sees them ──────────────────────────────────────
# These strings are the shared vocabulary between the 402 body's `code` and
# `/v1/billing/access`'s `reason`. One vocabulary, so the dashboard needs one
# switch rather than two that can drift apart.
NONE = "none"
CARD_REQUIRED = "card_required"
SUBSCRIPTION_INCOMPLETE = "subscription_incomplete"
SUBSCRIPTION_PAST_DUE = "subscription_past_due"
SUBSCRIPTION_CANCELLED = "subscription_cancelled"
TRIAL_EXPIRED = "trial_expired"
SUBSCRIPTION_INACTIVE = "subscription_inactive"   # capture-side name, unchanged
#: #50 — the monthly-quota gate, moved here from logs.py. String unchanged.
#: CAPTURE-SIDE, like SUBSCRIPTION_INACTIVE: a 402 on ingest, never a dashboard
#: lock, so it is in `CAPTURE_ONLY` below. L45 · #633 · the desktop's scan reads
#: that set and `LOCK_REASONS` by name, as the dashboard's does since L44, so the
#: trailing comments here keep nothing out of it any more.
CREDITS_EXHAUSTED = "credits_exhausted"   # capture-side name, not a lock
# E1 — the evaluation pair, moved here from logs.py. These two strings are
# unchanged from the 402 bodies logs.py used to build inline, so the SDK and any
# client already switching on them keep working.
EVALUATION_EXPIRED = "evaluation_expired"
EVALUATION_CREDITS_EXHAUSTED = "evaluation_credits_exhausted"
# M4a — the only new reason this phase adds, and it is genuinely new: no existing
# string describes "signed up, waiting for a human". Reusing `trial_expired` for
# it would tell someone whose clock has not started that it has run out.
ACCOUNT_PENDING = "account_pending"

#: L44 · #633 · THE REASONS, BY NAME. What a client words (the dashboard's lock and the desktop's actions): every
#: reason a lock or a 402 body can carry. `CAPTURE_ONLY` is an ingest 402 and never a lock. Every `Condition` this
#: module builds carries one of the two, or `NONE` (backend/tests/test_tidy_l44.py), and the dashboard's scan reads
#: `LOCK_REASONS` itself, so a lowercase constant that is not a reason (`BUYER_ROLE`) cannot join it. So does the
#: desktop's (`desktop/test_lock_402_reasons.py`, L45).
LOCK_REASONS = frozenset({CARD_REQUIRED, SUBSCRIPTION_INCOMPLETE, SUBSCRIPTION_PAST_DUE, SUBSCRIPTION_CANCELLED,
                          TRIAL_EXPIRED, EVALUATION_EXPIRED, EVALUATION_CREDITS_EXHAUSTED, ACCOUNT_PENDING})
CAPTURE_ONLY = frozenset({SUBSCRIPTION_INACTIVE, CREDITS_EXHAUSTED})


@dataclass(frozen=True)
class Condition:
    """One billing condition, ready to become either a 402 body or a banner."""
    reason: str
    message: str


def _aware(value: datetime | None) -> datetime | None:
    """Treat a naive stamp as UTC. Columns are timestamptz, but a row written by
    a test or a manual UPDATE can still arrive without a zone."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def on_a_paid_plan(org) -> bool:
    """True when this org is on a tier a subscription is supposed to cover.

    A free-tier org has no subscription to fail, so no subscription state can
    ever lock it — whatever ``subscription_status`` happens to hold. An unset
    tier counts as free: that is what every org created outside billing has.
    """
    return (org.plan_tier or "").strip().lower() not in {"", "free"}


def is_free_tier(org) -> bool:
    """The one reading of "free": any tier but a paid one, an unset tier included.

    pre-paddle-B rework 1. ``awaiting_approval`` read an unset tier as free (through
    ``on_a_paid_plan``) while ``trial_lock`` and ``capture_block``'s trial branch
    compared ``plan_tier`` to the string ``"free"``, so a workspace with no tier
    (``scripts/seed_org.py`` makes them, and so did everything created before
    billing) was queued as free, opened by staff, and then never closed at day 7:
    an open-ended grant from a 7-day button. Every reader of "free" here calls this
    instead, so the queue and the clock cannot disagree about one row again.
    ``approve_demo`` also writes ``"free"`` onto such a row, for the readers outside
    this module (``config.py``'s quota, seat and key tables, where an unset tier
    means "unlimited").
    """
    return not on_a_paid_plan(org)


def entitlement_is_earned(org, now: datetime | None = None) -> bool:
    """False when this org's tier was left behind by a LAPSED evaluation offer (M4a).

    THE ONE PREDICATE entitlement decisions route through, and it is deliberately
    TIER-AGNOSTIC. The obvious shape — ``on_paid_premium(org)``, testing
    ``plan_tier == "premium"`` directly — is what the plan specified and what this
    function replaced, because re-breaking it proved the obvious shape silently
    kills :data:`judge_routing.PLATFORM_KEY_TIERS`: with the tier hardcoded in
    two places, deleting the constant's membership test changed no behaviour at
    all, and adding ``"max"`` to that constant would have granted nothing while
    appearing to. The constant decides WHICH tiers are privileged; this decides
    whether the tier a row carries means anything. One job each.

    ``plan_tier="premium"`` needs the second question asked at all because it has
    two meanings now that Premium is sold. An evaluation offer sets exactly that
    string, and ``evaluation_lock``'s docstring explains at length why leaving it
    there when the window shuts is deliberate rather than a bug. So the tier
    alone can no longer answer "is this org a customer?", while five entitlements
    were still asking it that way — including the one that spends Foxy's own LLM
    key.

    The row already carries the distinguishing fact, and ``evaluation_offer_id``
    has exactly three writers, which is what makes this sound:

    * ``billing.signup`` with an offer, and ``billing.redeem_offer`` — SET it, at
      the same moment they set the tier. So "premium with an offer" can only ever
      mean an evaluation.
    * ``end_evaluation`` — CLEARS it, on every purchase path and, since M0, on
      staff activation. An evaluator who buys therefore reads earned.
    * expiry — writes nothing. A lapsed evaluator keeps the marker forever, which
      is precisely how it stays distinguishable.

    A LIVE offer still counts as earned. Not needing your own provider key is most
    of what a judge offer is FOR, and narrowing this to money-only would have
    gutted the offer while claiming to fix a leak. The window closing is the
    event that withdraws it, and ``evaluation_lock`` owns that comparison — a
    second copy of it here is a second place for it to be wrong.
    """
    if not getattr(org, "evaluation_offer_id", None):
        return True
    return evaluation_lock(org, now) is None


# `on_paid_premium` and `evaluation_is_live` were here, exactly as the plan
# specified them, and both folded into `entitlement_is_earned` above. Named in
# case somebody comes looking: the tier-specific version made
# judge_routing.PLATFORM_KEY_TIERS dead code, which re-breaking caught and
# review would not have. The reasoning that was in their docstrings moved with
# them rather than being deleted.

def grace_ends_at(org) -> datetime | None:
    """When a ``past_due`` org stops being given the benefit of the doubt.

    ``None`` means "we do not know when this started", and the caller must read
    that as *not yet locked*. Every row that existed before ``past_due_since``
    was added reads that way, as does any status set by hand rather than by the
    webhook. Failing open on missing data is the same choice ``grandfathered``
    makes below, for the same reason: the alternative is locking real customers
    out over a column nobody populated.
    """
    started = _aware(getattr(org, "past_due_since", None))
    if started is None:
        return None
    days = max(0, int(get_settings().subscription_past_due_grace_days))
    return started + timedelta(days=days)


def subscription_lock(org, now: datetime | None = None) -> Condition | None:
    """The subscription condition that locks this org's dashboard, if any.

    Card state is NOT considered here — the card gate is a separate decision
    with its own flag and its own grandfather clause. See ``card_lock``.
    """
    if not get_settings().subscription_lock_enabled or not on_a_paid_plan(org):
        return None
    status = (org.subscription_status or "").strip().lower()
    if status in NEVER_ACTIVATED:
        return Condition(
            SUBSCRIPTION_INCOMPLETE,
            "Your subscription was never completed, so no payment has been made. "
            "Finish setting up billing to unlock your dashboard.",
        )
    if status in PAST_DUE:
        ends = grace_ends_at(org)
        if ends is not None and (now or datetime.now(timezone.utc)) >= ends:
            return Condition(
                SUBSCRIPTION_PAST_DUE,
                "Your last payment failed and the grace period has ended. "
                "Update your payment method to unlock your dashboard. Your "
                "audit evidence has kept recording throughout.",
            )
    return None


def grandfathered(org) -> bool:
    """True when this org must never be card-gated, whatever the flag says.

    Three independent exemptions, and each is needed:

    * **Created before the cutoff.** This is the rule that makes the flag safe to
      turn on. `card_on_file` is false on every row written before that column
      existed, so without a date exemption, enabling the gate locks out every
      customer the product already has — all at once, for a card they were never
      asked for. The cutoff is UNSET by default, which exempts everyone: a date
      baked into config is wrong the moment it passes.

    * **Has a subscription with ANY processor.** A paying customer demonstrably
      has a card at that processor; `card_on_file` only tracks the newer
      $0-authorisation flow and so under-reports reality for anyone who
      subscribed before it existed. Locking a paying customer out over a flag
      that post-dates their payment would be absurd, and it stays true for
      anyone who subscribes through Checkout rather than the setup session.

      **Both processors count (M2 · register #95.)** This read only
      `stripe_subscription_id`, so the moment Paddle took a payment, the newest
      paying customers in the system would have been the only ones NOT exempt —
      precisely inverted. Dormant today (`require_card_on_file` is off and
      `card_gate_grandfather_before` is unset, so `grandfathered` already returns
      True for everyone) and wrong the instant either is turned on.

    The date rule alone satisfies "flipping the flag locks nobody out today". The
    subscription rule is what keeps that true tomorrow.

    Note this exempts a `past_due` org from the CARD gate — it holds a
    subscription id — and that is still correct. The subscription lock is what
    answers for a failed payment, and it answers with a message about the payment
    rather than about a card.

    * **Holds a staff grant (#564, migration 0091).** Set plan, Approve demo,
      Extend trial and an evaluation offer each open a workspace without a
      payment, so none writes a subscription id, and with the gate armed every
      one of them created after the cutoff was locked for a card nobody asked
      for: an invoice customer activated by hand (#95's own case), a demo, a new
      evaluation, against the "No card" copy. ``staff_grant`` is the flag each
      grant sets. A grant that ended is still locked, by the trial or the
      evaluation lock, which ``dashboard_lock`` tries before this gate, and a
      purchase replaces it (``end_grant`` clears the flag, #581).
    """
    if (getattr(org, "stripe_subscription_id", None)
            or getattr(org, "paddle_subscription_id", None)
            or getattr(org, "staff_grant", False)):
        return True
    raw = (get_settings().card_gate_grandfather_before or "").strip()
    if not raw:
        # No cutoff chosen, so nobody has decided which orgs are new enough to
        # gate. Exempt everyone rather than guess — the alternative is locking
        # out every existing customer on a config nobody set.
        return True
    created = getattr(org, "created_at", None)
    if created is None:
        # A row with no creation stamp predates the columns we could judge it by;
        # exempt it rather than lock somebody out on missing data.
        return True
    try:
        cutoff = datetime.fromisoformat(raw)
    except ValueError:
        log.warning("card_gate_grandfather_before is not an ISO datetime; "
                    "treating every org as grandfathered")
        return True
    return _aware(created) < _aware(cutoff)


def card_asked(org) -> bool:
    """Is this workspace asked for a card: the deployment's switch is on and the gate does not exempt it.

    One answer for the gate below and for ``/v1/billing/access``'s ``card_required`` (L2 round 2), which repeated
    the switch alone and told a workspace on a staff grant that a card is required while the gate let it through.
    """
    return bool(get_settings().require_card_on_file) and not grandfathered(org)


def card_lock(org) -> Condition | None:
    """The card gate (P3 §4): this workspace is asked for a card and there is none."""
    if not card_asked(org) or org.card_on_file:
        return None
    return Condition(
        CARD_REQUIRED,
        "Add a payment method to unlock your dashboard. "
        "Your card is verified, not charged.",
    )


#: One message for both surfaces. The expiry is the same fact whether it is
#: refusing a capture or explaining a locked dashboard, and the action is the
#: same action, so saying it twice in two voices would only invite drift.
#: Shared by the capture block and, since M4a, the dashboard's trial lock. One
#: fact ends both, so one sentence says it — the alternative is two wordings of
#: "your trial ended" that nothing keeps in step.
_TRIAL_EXPIRED_MESSAGE = (
    "Your demo has ended. Upgrade to continue capturing events."
)

_EVALUATION_EXPIRED_MESSAGE = (
    "Your evaluation offer has ended. Upgrade to unlock your workspace and "
    "continue capturing events. Everything you already recorded is kept, and "
    "stays verifiable."
)


def evaluation_lock(org, now: datetime | None = None) -> Condition | None:
    """The evaluation WINDOW has closed. This one locks (E1 · register #36).

    The owner's decision is a lock that requires an upgrade, not a quiet fall
    back to the free tier — the evaluation is the whole relationship, and when it
    ends the org is told to buy rather than silently demoted to something it
    never signed up for.

    WHY ``plan_tier`` STILL READS "premium" ON A LOCKED ORG
    ------------------------------------------------------
    Granting an offer sets ``plan_tier="premium"`` (``billing.py`` signup and
    redeem), and nothing here resets it, so a locked org still reads premium and
    still gets premium seat limits and anchor cadence. That looks like a bug and
    is not: "correcting" it to ``free`` would hand back the free monthly quota,
    ``capture_block`` would stop firing, and capture would resume — which is the
    opposite of the decision above. The lock is what ends the regime; the tier
    label is left alone until money changes it. ``_upgrade_existing_org`` in
    ``billing.py`` is the one place that rewrites both, together.
    """
    if not getattr(org, "evaluation_offer_id", None):
        return None
    ends = _aware(getattr(org, "evaluation_ends_at", None))
    if ends is None or (now or datetime.now(timezone.utc)) < ends:
        return None
    return Condition(EVALUATION_EXPIRED, _EVALUATION_EXPIRED_MESSAGE)


def end_evaluation(org) -> None:
    """Clear the four LIVE evaluation fields. The one way out of the regime.

    Extracted from ``billing._upgrade_existing_org`` in M0 because a second
    caller needed it: ``admin_orgs.set_organization_plan``, the path staff use
    when a customer pays outside the payment processor. The reasoning below is
    that function's, moved here with the code rather than re-derived.

    THE CLEAR IS THE POINT (E1 · #36)
    ---------------------------------
    Wiping these four fields is what actually ends the evaluation regime. Leave
    them and this module keeps entering the evaluation branch forever: the
    window is still in the past, ``evaluation_lock`` still fires, the dashboard
    stays locked and capture stays refused — the customer paid and nothing
    changed. Before E1, no code path in the product ever unset
    ``evaluation_offer_id``; before M0, no STAFF path did, so a customer who
    paid by invoice and was activated by hand stayed exactly as locked.

    The ``EvaluationRedemption`` row is NOT deleted, here or by either caller.
    ``models.py`` puts a UNIQUE on ``org_id`` alone: one redemption per org,
    ever. That row is the record that this workspace already had its offer, and
    deleting it would silently re-arm a second redemption. Clearing the org's
    LIVE fields is what ends the regime; the history stays.

    Safe on an org that never had an offer — every field is already at the value
    this writes. And safe on a LIVE offer, not only an expired one: these four
    fields can only ever ADD a refusal in ``capture_block``/``dashboard_lock``
    (``evaluation_expired``, ``evaluation_credits_exhausted``) and never lift
    one, so clearing them cannot move an org from allowed to blocked. What it
    does NOT do is set the tier that replaces the offer; both callers do that
    themselves, and ``evaluation_lock``'s docstring is the long version of why
    the tier and these fields may only ever move together.
    """
    org.evaluation_offer_id = None
    org.evaluation_credit_limit = None
    org.evaluation_credits_used = 0
    org.evaluation_ends_at = None


def end_evaluation_audited(db, org, *, via: str) -> None:
    """``end_evaluation``, plus the row that says it happened (register #57).

    THE GRANT WAS AUDITED AND THE EXIT WAS NOT, which is the wrong way round:
    redeeming an offer writes ``billing.redeem_evaluation``, while ending one
    rewrites ``plan_tier``, ``monthly_log_quota`` and ``subscription_status`` and
    clears four evaluation fields — a strictly larger change, at the moment a
    prospect becomes a customer. On a product whose subject is audit trails, that
    was a hole at the most consequential transition an account has.

    WHY THIS IS A WRAPPER AND NOT A CHANGE TO ``end_evaluation``. That function
    is pure — it takes an org and touches four attributes — and several tests and
    the staff path rely on being able to call it without a session. Handing it a
    ``db`` would make every caller of a field-clearing helper a caller of an
    audit writer. Instead the two moves are bound together HERE, in one call, so
    the order cannot be got wrong: the offer id has to be read BEFORE it is
    cleared, and a caller doing that by hand is a caller who will one day do it
    afterwards and record ``None``.

    NOTHING IS RECORDED WHEN NOTHING ENDED. ``end_evaluation`` is deliberately
    safe on an org that never had an offer, and all four call sites run
    unconditionally — so writing a row every time would tell most customers their
    evaluation ended when they never had one. That is fabricated history on the
    one page that exists to be trustworthy.

    THE CUSTOMER-SIDE TRAIL, not the staff one. ``record_admin_action`` answers
    "which staff member did this" and is already written by
    ``set_organization_plan``; this answers "what happened to my workspace", and
    when a customer buys, no staff member was involved at all. It is the trail
    the grant is on, so the exit belongs beside it.

    ``actor_email`` is None on purpose. A webhook knows an organisation paid; it
    does not know WHICH admin clicked buy, and naming the billing contact would
    assert something unverified on an audit row. ``via`` records the mechanism,
    which is the part that is actually known.
    """
    from .account_audit import record_account_action

    offer_id = getattr(org, "evaluation_offer_id", None)
    end_evaluation(org)
    if not offer_id:
        return
    record_account_action(
        db, org_id=org.id, actor_email=None,
        action="billing.evaluation_ended", target=str(offer_id),
        detail={"via": via},
    )

def end_trial(org) -> None:
    """A customer who has paid is not on a trial (M3b · register #101).

    SEPARATE FROM ``end_evaluation`` ON PURPOSE. They read as the same gesture
    and are not: an evaluation is a granted regime with credits and a window,
    and a trial is the free tier's clock. ``set_organization_plan`` ends an
    evaluation even when it sets somebody to FREE — where the trial is
    *granted*, not ended — so folding one into the other would be wrong on the
    one path that already gets both right.

    WHY THIS EXISTS AT ALL
    ----------------------
    ``trial_ends_at`` was stamped at signup then (since pre-paddle P2 signup
    leaves it NULL, #572) and, before this, was cleared in
    exactly one place: ``redeem_offer``. **No purchase path cleared it.** Neither
    processor's upgrade touched it, so buying a plan left the stamp behind
    forever and an org reading Pro / Active / 25,000 credits was still told its
    trial ended in seven days. Observed live 2026-08-06.

    Harmless today by luck rather than design: ``capture_block``'s trial gate
    requires ``plan_tier == "free"``, so a paid org is never blocked by it. M4a
    adds a trial condition to ``dashboard_lock``, and a paid org carrying a stale
    stamp is precisely the row a scoping error would lock out — someone who has
    just paid. Clearing it now deletes that class of row before the lock exists.

    Safe on an org that never had a trial: the field is already NULL. This does
    NOT grant one: only staff do (#572), through ``approve_demo`` (Approve demo,
    Set plan "free", an approving Extend trial) and Extend trial on an open
    workspace.

    M4a: it also clears a pending demo marker, because somebody who bought is no
    longer an applicant waiting in a queue and should not appear in one. That is
    DATA HYGIENE, not the safety property — ``awaiting_approval`` independently
    refuses to call a paying org pending, so a purchase path that never reaches
    this function still cannot lock a customer out. Two different jobs: this one
    keeps the stored row honest for a SQL query; that one keeps the behaviour
    right regardless.
    """
    org.trial_ends_at = None
    if getattr(org, "approval_status", None) == "pending":
        org.approval_status = None


def grant_by_staff(org) -> None:
    """#564 · the staff grant: a workspace Foxy's staff opened (Approve demo, Extend trial, Set plan, an evaluation
    offer at signup or redeem, the seed script) is exempt from the card gate (`grandfathered`). #581: the one
    writer of the flag, so a new grant path cannot forget it."""
    org.staff_grant = True


def end_grant(org) -> None:
    """#564 · a payment replaces a staff grant. A purchase with a subscription id is exempt from the card gate by
    that id; one without (a one-time payment) meets the gate as any other payer does. #581: its own step, for the
    three paths a processor's money arrives on (the Paddle purchase and renewal, the Stripe upgrade), which since #586
    call it through `on_processor_payment`: a new payment path calls that, not this. It rode on `end_trial` before, so
    Set plan, which ends a trial and grants, depended on granting after it."""
    org.staff_grant = False


def on_processor_payment(db, org, *, via: str) -> None:
    """#586 · what a processor's money ends, in one call: the evaluation (its exit recorded, `end_evaluation_audited`),
    the trial clock and a pending demo application (`end_trial`), and the staff grant (`end_grant`). The three paths
    that money arrives on (the Paddle purchase and renewal, the Stripe upgrade) each called the three by hand, so a
    new path could forget one. `via` names the path in the evaluation's exit record. Stages; the caller commits."""
    end_evaluation_audited(db, org, via=via)
    end_trial(org)
    end_grant(org)


#: When live demos restart (L36, C1): B1 and B2 below name it from here, so the backend writes the month once. The
#: sale pages and welcome.html are static files with no build step and keep their own copies; when the date moves,
#: `git grep -n "March 2027"` lists every one.
DEMOS_RESTART = "March 2027"

#: Split at the first ". " by both consoles: the first sentence is the heading.
#: Neither promises an email: nothing sends one when staff approve a demo.
_CHOOSE_A_PLAN_MESSAGE = (
    "Choose a plan to open your workspace. Pick Pro or Max, or request a demo: "
    f"live demos restart in {DEMOS_RESTART}."
)
_DEMO_REQUESTED_MESSAGE = (
    "Your demo request is with our team. You are in the first round when live "
    f"demos restart in {DEMOS_RESTART}, and this page gives way to your dashboard once "
    "we open your demo."
)
#: L36 (W3): added to the requested pair only while checkout is open; with no processor there is no plan to choose.
#: L38 (#631): and only to a person who can buy (`BUYER_ROLE`); a member's pair ends at "once we open your demo".
_CHOOSE_A_PLAN_NOW = " You can choose a plan now instead."

#: plan → (Stripe price-id setting, Stripe Checkout mode). Subscriptions recur; the lifetime "guardian" tier is a
#: one-time charge (mode=payment). Here since L38 so `checkout_open` reads the same tiers `/v1/billing/plans` lists.
PLANS = {
    "pro":       ("stripe_price_pro", "subscription"),
    "max":       ("stripe_price_max", "subscription"),
    "companion": ("stripe_price_companion", "subscription"),
    "guardian":  ("stripe_price_guardian", "payment"),
}

#: L38 · #631 · the one role that can buy a plan: `upgrade-session` is `require_role(BUYER_ROLE)`, and `can_purchase`
#: on `/v1/billing/upgrade-request` is this test.
BUYER_ROLE = "admin"   # a role, not a lock reason: not in LOCK_REASONS


def can_buy(user) -> bool:
    """May this person buy a plan for their workspace? None (an SDK key, the ingest) is nobody who can."""
    return getattr(user, "role", None) == BUYER_ROLE


def sellable(tier: str, org=None, *, interval: str = paddle.MONTH) -> bool:
    """Can ``upgrade_session`` sell this tier, for this billing period, to this workspace here today, through the
    processor it will actually use? (pre-paddle-B rework 1; moved here from the router in L38; L49 adds the workspace
    and the interval.)

    ``upgrade_session`` takes Paddle whenever ``paddle.configured()`` and Stripe
    only otherwise, so the answer is that processor's price id, never "either
    one's": a Stripe price on a Paddle deployment would offer a button whose
    checkout answers 422. And a price id is not enough on its own: with no
    processor key the route answers 503 "billing not configured", which is the
    plan page's "payments open soon", not a buy button.

    L49 · A · ``org`` (a workspace or its id; None is the anonymous checkout): in Paddle's sandbox only a workspace on
    ``PADDLE_SANDBOX_ORGS`` can buy (``paddle.open_to``), so for anyone else this is False and every reader says
    "payments open soon", exactly as ``upgrade_session``'s 503 does. L49 · B · ``interval``: Paddle sells ``month`` and
    ``year`` from their own settings; Stripe has monthly prices only, so a year is never on sale through it.
    """
    if paddle.configured():
        if not paddle.open_to(getattr(org, "id", org)):
            return False
        return bool(paddle.price_for(tier, interval))
    if interval != paddle.MONTH:
        return False
    s = get_settings()
    plan = PLANS.get(tier)
    return bool(s.stripe_secret_key and plan and getattr(s, plan[0], ""))


def checkout_open(org=None) -> bool:
    """Can a plan be bought by this workspace on this deployment today? A processor is configured AND a tier is on sale
    through it, at either interval (L49), to this workspace (L49 · A: the sandbox allowlist).

    The one switch: ``GET /v1/billing/plans`` reports it as ``checkout_open`` (without it ``upgrade-session`` answers
    503 or 422, and the plan page says payments open soon), and ``pending_lock`` offers the plans only while it holds.
    L38 (#631): it meant "a key is set", so a key with no price said "choose a plan now" over columns that each said
    "Not on sale here yet"; it is now true exactly when the listing's ``plans`` holds a tier."""
    return any(sellable(tier, org, interval=i) for tier in PLANS for i in paddle.INTERVALS)


def awaiting_approval(org) -> bool:
    """True while a free workspace has no grant: nobody paid and nobody approved it.

    THE OWNER'S RULE, 2026-10-14 (foxy-extras plans/pre-paddle-fixes.md, P2): no
    dashboard without payment or a staff grant. A new account (email or Google)
    and every existing free workspace are locked alike, so this reads
    ``!= "approved"``. Until P2 it read ``== "pending"`` precisely so that NULL,
    every free workspace that predates migration 0064, stayed grandfathered; the
    owner ended that, and a rule needs no data migration and no flag to undo it.

    The three ways out, each checked by construction rather than by a marker
    somebody had to write:

    * **paid**: any tier but free. MONEY OUTRANKS THE QUEUE, and this clause is
      load-bearing: a purchase path that forgets ``end_trial`` still cannot lock
      a paying customer out (register #101's sibling).
    * **an evaluation offer**: it sets ``premium``, so the clause above already
      covers it; checked again so a tier edited by hand cannot lock a live one.
      A lapsed one is ``evaluation_lock``'s, with its own words.
    * **a staff grant**: ``approve_demo`` writes ``approved``. Its week is then the
      trial lock's business, which says the demo ended rather than "choose a plan
      to open your workspace" about a workspace that was open.
    """
    if on_a_paid_plan(org):
        return False
    if getattr(org, "evaluation_offer_id", None):
        return False
    return (getattr(org, "approval_status", None) or "").strip().lower() != "approved"


def demo_requested(org) -> bool:
    """True when somebody in this workspace pressed Book a demo and staff have not
    answered. ``pending`` meant "signed up for a demo" under M4a's flag, which is
    the same request, so those rows read as asked too."""
    return (awaiting_approval(org)
            and (getattr(org, "approval_status", None) or "").strip().lower() == "pending")


def pending_lock(org, *, buyer: bool = False) -> Condition | None:
    """A free workspace with no grant cannot be used (M4a; P2 widened who that is).

    Locking rather than showing an empty dashboard is the honest version, and
    the sentence says what to do. ``/v1/auth/`` and ``/v1/billing/`` stay
    reachable through ``_GATE_EXEMPT``, so the person can sign out, buy a plan or
    book a demo; the export, verify and coverage stay reachable too, because a
    lock never withholds evidence already recorded.

    ``buyer`` (L38, #631): the caller is a person who can buy (``can_buy``); only
    then does the requested pair offer the plans. The default is nobody's.
    """
    if not awaiting_approval(org):
        return None
    if demo_requested(org):
        return Condition(ACCOUNT_PENDING, _DEMO_REQUESTED_MESSAGE
                         + (_CHOOSE_A_PLAN_NOW if buyer and checkout_open(org) else ""))   # L49: for THIS workspace
    return Condition(ACCOUNT_PENDING, _CHOOSE_A_PLAN_MESSAGE)


def trial_lock(org, now: datetime | None = None) -> Condition | None:
    """Day 7 closes an approved demo's dashboard (M4a). NEW — and the dangerous one.

    Until now trial expiry lived only in ``capture_block``: a free org past its
    trial kept reading its dashboard and simply stopped recording. The owner
    wants day 7 to lock.

    THE SCOPE IS THE WHOLE PROBLEM
    ------------------------------
    Existing free organisations were grandfathered by an explicit owner decision
    when this was written, and nobody had production access to count them. So
    this is scoped **by construction** rather than by a number: the first
    condition is ``approval_status == "approved"``, which only staff approval
    writes. Since P2 (2026-10-14) the free workspaces it does not cover are locked
    by ``pending_lock`` instead, so the scope still separates two sentences, "the
    demo ended" and "choose a plan", rather than locked from open.

    The other two conditions are not redundant with it, they are the ones that
    keep it true afterwards. ``is_free_tier`` means an approved demo that
    BUYS stops being locked by this the moment the tier changes, and
    ``trial_ends_at is not None`` means a demo still waiting (NULL until
    approval) reads as *not started* rather than *expired* — the same reading
    ``capture_block``'s trial branch has always taken, confirmed rather than
    assumed. Since M3b every purchase path also clears the stamp, so a paying
    customer carrying a stale one — precisely the row a scoping error would lock
    out — no longer exists either.

    It emits ``trial_expired``, which is already in the shared vocabulary and
    already has dashboard copy, so this lock needs no new wording anywhere. The
    message is ``capture_block``'s, word for word: the same fact ends both, and
    two sentences saying it differently is how they drift apart.
    """
    if not (getattr(org, "approval_status", None) or "").strip().lower() == "approved":
        return None
    if not is_free_tier(org):
        return None
    ends = _aware(getattr(org, "trial_ends_at", None))
    if ends is None or (now or datetime.now(timezone.utc)) < ends:
        return None
    return Condition(TRIAL_EXPIRED, _TRIAL_EXPIRED_MESSAGE)


def approve_demo(org, now: datetime | None = None, days: int | None = None) -> None:
    """A human said yes — start the demo, and start its clock now (M4a).

    THE CLOCK STARTS HERE AND NOWHERE ELSE. That is the whole reason approval is
    a state rather than a boolean somebody flips: reviewing a request takes a day
    or two, so a ``trial_ends_at`` stamped at signup would quietly hand out a
    five-day demo and call it seven. Signup deliberately leaves the field NULL,
    which ``capture_block`` and ``trial_lock`` both already read as *not started*
    rather than *expired*, so the wait between signing up and being approved
    spends none of the applicant's days. #572 · it is not free of cost: since
    pre-paddle P2 the workspace is locked until it is approved or paid for.

    Sits beside ``end_trial`` and ``end_evaluation`` for the same reason those
    exist: the two fields have to move together, and a caller that sets one is a
    caller that will eventually forget the other.

    Idempotent in the only sense that matters — approving twice re-starts the
    clock, which is what a staff member pressing the button again is asking for.
    ``admin_orgs.approve_organization`` refuses anything that is not
    ``awaiting_approval``, so a paid or already-approved workspace is never put on
    a 7-day clock by it. ``days`` is for the two staff tools that grant a window of
    their own length (``extend_trial`` and Set plan "free", rework 1): the clock
    still starts here, at the grant.

    An unset tier becomes ``"free"`` (rework 1), and a demo with no quota gets the
    free one whatever its tier said (rework 2: a stored ``"free"`` with a NULL
    quota was an uncapped demo). ``is_free_tier`` already reads an unset tier as
    free; the row saying it too keeps ``config.py``'s tables, which give an unset
    tier no limit, from handing a demo unlimited seats and keys. Seats and keys
    follow the tier (there is no per-workspace column for them); events follow the
    quota, which is the one signup writes. A quota staff set by hand is kept.

    Every caller is a staff grant, so the grant's flag is set here, once (#564).
    """
    org.approval_status = "approved"
    grant_by_staff(org)
    org.trial_ends_at = ((now or datetime.now(timezone.utc))
                         + timedelta(days=get_settings().trial_days if days is None else days))
    if not (org.plan_tier or "").strip():
        org.plan_tier = "free"
    if getattr(org, "monthly_log_quota", None) is None:
        org.monthly_log_quota = get_settings().quota_for("free")


def dashboard_lock(org, now: datetime | None = None, *, buyer: bool = False) -> Condition | None:
    """Everything that locks the dashboard, most actionable condition first.

    The evaluation one is reported first because it is the most specific: an
    expired-evaluation org reads ``plan_tier="premium"`` with no subscription at
    all, so any other gate that fired would describe it in terms of a plan it
    never bought.

    Then the money one, ahead of the card one. A failed or never-completed
    payment is a specific thing the customer must go and do; a missing card is a
    policy requirement of this deployment. An org in both states is better told
    "your payment failed" than "add a card" — the first is what is actually
    costing them access, and the card they would be asked for is very likely the
    one that just declined.

    M4a adds two, at the two ends:

    ``pending_lock`` goes FIRST because it is the most specific state there is —
    the workspace has not been approved, so it has no plan, no subscription and
    no card to have a problem with, and any other gate that spoke would describe
    a relationship that has not started.

    ``trial_lock`` goes ahead of the CARD gate rather than last. A demo whose 7
    days are up is on the free tier, so the subscription gate cannot fire on it
    and the order between those two is unobservable — but the card gate can, in a
    deployment that has set a cutoff, and "your trial ended, upgrade" is the true
    answer where "add a card" is a policy detail that would not unlock anything.
    """
    return (pending_lock(org, buyer=buyer)
            or evaluation_lock(org, now)
            or trial_lock(org, now)
            or subscription_lock(org, now)
            or card_lock(org))


def capture_block(org, now: datetime, pending: int = 1,
                  used_this_month: int | None = None) -> Condition | None:
    """The condition that stops this org capturing ``pending`` more events, if any.

    Ordered exactly as ``logs.py`` documented it — trial → subscription → the
    monthly quota → the evaluation pair, expiry before credits — because that
    order is asserted elsewhere and the message a customer gets should name the
    first thing that went wrong, not the last.

    ``used_this_month`` is the ledger count the quota is judged against (#50).
    Only ingest has it — it costs a query on ``audit_logs`` that the other
    callers (``/v1/billing/access``, ``/v1/usage``, ``describe``) never made —
    so it is optional, and ``None`` means the quota is not judged here, exactly
    as those callers never judged it. Ingest passes it, and the quota gate that
    used to sit inline AFTER this call now sits inside it, in its documented
    place.

    ``pending`` is the size of the batch being asked about. It exists because the
    evaluation allowance is all-or-nothing per batch: eight credits spent of ten
    refuses a batch of five outright rather than part-writing it. The default of
    1 answers the question every OTHER caller is asking — "can this org capture
    at all?" — which is what ``/v1/billing/access`` and ``/v1/usage`` need.

    The ordering caveat E1 left here — the quota gate sitting outside this
    function and therefore AFTER the evaluation pair — is closed by #50. It was
    unobservable for every org the product creates (both grant paths set
    ``monthly_log_quota = NULL`` alongside the evaluation fields) and reachable
    only where staff tooling set both by hand; it is now the documented order
    on that path too, and the last capture rule outside this module is in it.

    Deliberately unchanged by D1: ``past_due`` and ``incomplete`` lock the
    dashboard and DO NOT appear here. See the module docstring.

    M4a puts the pending state ahead of everything, and this is one of the two
    places where the capture side and the dashboard side genuinely agree: a
    workspace nobody has approved must not record either. It is not the usual
    "evidence survives every payment problem" case — there is no relationship
    yet to preserve evidence for, and a demo that captures before approval is the
    free-access farming the approval exists to stop.
    """
    # NOT named `pending` — that is this function's batch-size parameter, and
    # shadowing it turned `pending > 0` below into `None > 0`, a TypeError on
    # every ingest by an org holding an evaluation offer. Caught by the full
    # suite, not by this phase's own guards.
    unapproved = pending_lock(org)
    if unapproved is not None:
        return unapproved
    if (is_free_tier(org)
            and org.trial_ends_at is not None
            and now >= _aware(org.trial_ends_at)):
        return Condition(TRIAL_EXPIRED, _TRIAL_EXPIRED_MESSAGE)
    if on_a_paid_plan(org) and (org.subscription_status or "").strip().lower() in ENDED:
        return Condition(
            SUBSCRIPTION_INACTIVE,
            "Your subscription is not active. Update billing to continue capturing events.",
        )
    # `pending <= 0` means a batch that adds nothing new — every row was a
    # duplicate of one already in the chain. That has always been answered with
    # the original receipts rather than a 402, and re-answering it with money
    # talk would break idempotent retries for no gain: no credit is spent.
    quota = getattr(org, "monthly_log_quota", None)
    if (used_this_month is not None and quota is not None and pending > 0
            and int(used_this_month) + pending > quota):
        return Condition(
            CREDITS_EXHAUSTED,
            "Monthly audit-event credits are exhausted. Upgrade to continue capturing events.",
        )
    if getattr(org, "evaluation_offer_id", None) and pending > 0:
        expired = evaluation_lock(org, now)
        if expired is not None:
            return expired
        limit = org.evaluation_credit_limit or 0
        if (org.evaluation_credits_used or 0) + pending > limit:
            return Condition(
                EVALUATION_CREDITS_EXHAUSTED,
                "This evaluation offer has no remaining event credits. "
                "Upgrade to continue capturing events.",
            )
    return None


def describe(org, now: datetime | None = None, *, buyer: bool = False) -> Condition:
    """The single condition worth telling this org about, locking or not.

    ``/v1/billing/access`` reports this as ``reason`` alongside a separate
    ``locked`` boolean, and the two are not the same question. A ``past_due``
    org inside its grace window is NOT locked but very much wants to hear about
    it — that warning is the whole point of the window. So the dashboard reads
    ``locked`` to decide whether to block, and ``reason`` to decide what to say.

    Most severe first, so an org in two states is told about the one that
    actually stops it working.
    """
    now = now or datetime.now(timezone.utc)
    lock = dashboard_lock(org, now, buyer=buyer)   # subscription first, then the card
    if lock is not None:
        return lock
    status = (org.subscription_status or "").strip().lower()
    if get_settings().subscription_lock_enabled and on_a_paid_plan(org) and status in PAST_DUE:
        # Inside the grace window, or with no start recorded. Not locked yet.
        ends = grace_ends_at(org)
        when = (f" Update it by {ends.date().isoformat()} to keep your dashboard."
                if ends is not None else "")
        return Condition(
            SUBSCRIPTION_PAST_DUE,
            "Your last payment failed." + (when or " Update your payment method."),
        )
    blocked = capture_block(org, now)
    if blocked is not None:
        # Rename the capture-side code for the dashboard's vocabulary: the org
        # is not locked out, but new evidence is not being recorded, and that is
        # worth a banner.
        if blocked.reason == SUBSCRIPTION_INACTIVE:
            return Condition(SUBSCRIPTION_CANCELLED, blocked.message)
        return blocked
    return Condition(NONE, "No action needed.")


def record_payment(db, org, *, provider: str, reference: str | None,
                   amount_cents: int | None = None, currency: str = "usd",
                   status: str = "paid",
                   period_start=None, period_end=None) -> bool:
    """Write the customer-visible record of a payment (M3f · register #94). True when this workspace holds the
    receipt (written now, or already there); False when another workspace's receipt holds the reference.

    ONE place, because two very different paths produce the same fact: the Paddle
    webhook when a transaction completes, and `admin_orgs.set_organization_plan`
    when a staff member types the reference a customer paid against. Before this,
    the first lived only in `payment_events` (a staff webhook log, not a receipt)
    and the second only in `admin_actions` — so a customer who had paid saw an
    empty billing page either way.

    WHAT THIS DELIBERATELY DOES NOT CARRY. No processor payload. #102 was opened
    this week because `payload` was reachable through the staff data browser, and
    a customer-visible table is a worse place for it than that one. An amount, a
    currency, a date, a status and a reference is the whole receipt.

    IDEMPOTENT on `(provider, provider_ref)`, which migration 0063 made UNIQUE:
    a replayed webhook and a staff member pressing Apply twice both land on the
    row that is already there. A reference of None cannot be deduplicated — NULLs
    are distinct — so callers that have no reference get one row per call, and
    both of this phase's callers always have one.

    RLS: `invoices` is FORCE ROW LEVEL SECURITY with an `org_isolation` policy on
    `org_id` (migration 0015). The GUC is set first for the same reason
    `_handle_invoice` sets it — a no-op under the superuser the app connects as,
    and required the moment anything runs under the confined `foxy_app` role.

    L46 · #640 · ANOTHER WORKSPACE'S REFERENCE. The UNIQUE is global, which is right for a processor's own id. Set
    plan refuses a reference another workspace's receipt holds before it changes anything
    (`_refuse_a_taken_reference`, a 409), but that check reads before this write, so two staff applying one reference
    to two workspaces at once can both pass it. Then the second either reads the first's committed row below, or (the
    first not yet committed when it read, or a confined role that cannot see another workspace's row at all) inserts
    and meets the UNIQUE. That insert was an IntegrityError at the commit, a 500; it runs in a savepoint now, and both
    ways answer False, so Set plan refuses it as the check would have. The Paddle webhook ignores the answer: no
    receipt for an event naming another workspace's id, as before, and logged.
    """
    from sqlalchemy import select as _select, text as _text
    from sqlalchemy.exc import IntegrityError

    from .models import Invoice

    db.execute(_text("SELECT set_config('app.current_org', :oid, true)"),
               {"oid": str(org.id)})
    if reference:
        existing = db.execute(
            _select(Invoice).where(Invoice.provider == provider,
                                   Invoice.provider_ref == reference)
        ).scalar_one_or_none()
        if existing is not None:
            if existing.org_id != org.id:      # another workspace's committed receipt: see the docstring
                log.warning("payment reference already recorded against another "
                            "org; no receipt written for org %s", org.id)
                return False
            return True
    receipt = Invoice(
        org_id=org.id, provider=provider, provider_ref=reference,
        stripe_invoice_id=None,          # only a real Stripe invoice ever has one
        amount_cents=amount_cents,
        currency=(currency or "usd")[:3].lower(),
        status=(status or "paid")[:16],
        period_start=period_start, period_end=period_end,
    )
    if not reference:                    # NULLs are distinct: nothing to collide with
        db.add(receipt)
        return True
    try:
        with db.begin_nested():          # a savepoint: a refused insert takes back only itself
            db.add(receipt)
            db.flush()
    except IntegrityError as exc:
        if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) != "uq_invoices_provider_ref":
            raise
        log.warning("payment reference recorded against another org meanwhile; "
                    "no receipt written for org %s", org.id)
        return False
    return True
